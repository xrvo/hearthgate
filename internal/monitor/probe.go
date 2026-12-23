package monitor

// The public probe: one hostname checked from home the way a visitor reaches
// it. The classification and hints come from internal/project
// (project.CheckHostnameDNS, TLSFailure, CertificateFinding, AppFailure,
// TunnelHints); this file only runs the steps and picks the first failing
// hop.
//
// Everything that comes back from the network is hostile: only the DNS
// addresses (canonicalised by internal/project), the leaf certificate's expiry
// and the HTTP status code are kept, the answer's head is read through a size
// cap, and nothing from the answer is echoed as text.

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

// DefaultProbeJitter is the most a probe waits before it starts, so the
// probes of several hostnames started together don't line up.
const DefaultProbeJitter = 10 * time.Second

const (
	// maxResponseHead caps what is read of the HEAD answer: its status line
	// and headers. An answer that doesn't fit is no answer.
	maxResponseHead = 64 << 10
	// maxInterim is how many 1xx answers may precede the real one.
	maxInterim = 4
	// maxDNSAddrs caps the addresses a sample keeps of one DNS answer.
	maxDNSAddrs = 16
)

// reVersion is what may follow ProbeUserAgentPrefix in the User-Agent.
var reVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)

// ProbeOptions configure NewPublicProbe.
type ProbeOptions struct {
	// Version is Hearthgate's version, sent as the User-Agent
	// "Hearthgate-probe/<Version>". Required: letters, digits and . + _ -.
	Version string
	// Clock is the probe's time and waits; SystemClock when nil.
	Clock Clock
	// Lookup resolves hostnames; the system resolver when nil.
	Lookup project.Lookup
	// Tunnel returns the latest probes through home WireGuard
	// (Reader.LatestGateway). When home gives no TLS answer through the edge
	// and a fresh round says the tunnel is down, the probe blames the tunnel instead of the
	// gateway. Nil never blames the tunnel.
	Tunnel func() (GatewaySample, bool)
	// Jitter is the most a probe waits, at random, before it starts;
	// DefaultProbeJitter when 0. Negative is an error.
	Jitter time.Duration
}

// PublicProbe is the production Probe implementation. Make one with
// NewPublicProbe; it is safe for concurrent use.
type PublicProbe struct {
	clock  Clock
	ua     string
	lookup project.Lookup
	tunnel func() (GatewaySample, bool)
	jitter time.Duration

	// Fixed in production; tests change them through probe_export_test.go.
	timeout   time.Duration       // bounds each step
	randN     func(n int64) int64 // a jitter in [0, n)
	roots     *x509.CertPool      // nil: the system's roots
	onStep    func(step string)   // called once a step's timeout is armed
	dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	httpsPort int // 0: project.EdgeHTTPS(cfg)

	mu  sync.Mutex          // guards dns
	dns map[dnsKey]dnsEntry // good DNS answers, kept for DNSCacheTTL
}

type dnsKey struct{ hostname, edge, ca string }

type dnsEntry struct {
	answer  project.DNSAnswer
	finding project.Finding
	at      time.Time
}

var _ Probe = (*PublicProbe)(nil)

// NewPublicProbe returns a probe, or an error when o.Version can't go in a
// header or o.Jitter is negative.
func NewPublicProbe(o ProbeOptions) (*PublicProbe, error) {
	if !reVersion.MatchString(o.Version) {
		return nil, fmt.Errorf("probe: version %q is not letters, digits and . + _ -", o.Version)
	}
	if o.Jitter < 0 {
		return nil, fmt.Errorf("probe: negative jitter %s", o.Jitter)
	}
	p := &PublicProbe{
		clock:   o.Clock,
		ua:      ProbeUserAgentPrefix + o.Version,
		lookup:  o.Lookup,
		tunnel:  o.Tunnel,
		jitter:  o.Jitter,
		timeout: ProbeTimeout,
		randN:   rand.Int64N,
		dial:    (&net.Dialer{Control: checkProbeEndpoint}).DialContext,
		dns:     map[dnsKey]dnsEntry{},
	}
	if p.clock == nil {
		p.clock = SystemClock
	}
	if p.jitter == 0 {
		p.jitter = Scaled(DefaultProbeJitter)
	}
	return p, nil
}

// checkProbeEndpoint refuses disallowed resolved IPs (loopback, link-local,
// internal subnets, etc.) before PublicProbe opens a TCP connection.
func checkProbeEndpoint(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("invalid endpoint address %q", address)
	}
	ip := ap.Addr().Unmap()
	if !config.ValidEndpointIP(ip) {
		return fmt.Errorf("endpoint address %s is not allowed", ip)
	}
	return nil
}

// Probe waits a random jitter, then checks t.Hostname through the edge. See
// the Probe interface. The sample's Finding is the hop that took the
// hostname down when it is down; when it is up, the first hop that warned
// (DNS elsewhere or missing, a certificate close to expiry), or nil.
func (p *PublicProbe) Probe(ctx context.Context, cfg *config.Settings, t ProbeTarget) ProbeSample {
	if d := p.jitterDelay(); d > 0 {
		timer := p.clock.NewTimer(d)
		select {
		case <-timer.C():
		case <-ctx.Done():
			timer.Stop()
		}
	}
	s := ProbeSample{Hostname: t.Hostname, At: p.clock.Now(), HandshakeOnly: t.HandshakeOnly}
	if ctx.Err() != nil {
		return s
	}
	if !published(cfg, t.Hostname) {
		// The hostname would go into SNI and a Host header: only what
		// hearthgate.yml publishes (validated there) is probed.
		s.Finding = &project.Finding{Status: project.StatusSkip, Message: "not a published hostname, so not probed"}
		return s
	}

	answer, dnsFinding := p.checkDNS(ctx, cfg, t.Hostname)
	s.DNS, s.DNSAddrs = dnsResult(answer)

	fail, warn := p.path(ctx, cfg, t, &s)
	s.Up = fail == nil
	switch {
	case fail != nil:
		s.Finding = fail
	case dnsFinding.Status != project.StatusOK:
		s.Finding = &dnsFinding
	default:
		s.Finding = warn
	}
	return s
}

// path runs the connect, TLS and HEAD steps. fail is the hop that took the
// hostname down, nil when it is up; warn is a certificate that works but
// fails the checks (close to expiry).
func (p *PublicProbe) path(ctx context.Context, cfg *config.Settings, t ProbeTarget, s *ProbeSample) (fail, warn *project.Finding) {
	hostname, addr := t.Hostname, project.EdgeHTTPS(cfg)
	if p.httpsPort != 0 {
		addr = net.JoinHostPort(cfg.Edge.Address, strconv.Itoa(p.httpsPort))
	}
	failed := func(f project.Finding) (*project.Finding, *project.Finding) { return &f, warn }

	// TCP to the edge's public port.
	stepCtx, done := p.step(ctx, "connect")
	start := p.clock.Now()
	raw, err := p.dial(stepCtx, "tcp", addr)
	if done() {
		err = &net.OpError{Op: "dial", Net: "tcp", Err: p.timeoutError()}
	}
	if err != nil {
		if raw != nil {
			raw.Close()
		}
		return failed(project.TLSFailure(cfg, hostname, addr, err))
	}
	defer raw.Close()
	s.Connect = p.clock.Now().Sub(start)

	// TLS with the hostname as SNI: through the edge and the tunnel to
	// the gateway at home.
	tc := project.TLSConfig(cfg, hostname)
	tc.Time = p.clock.Now
	tc.RootCAs = p.roots
	conn := tls.Client(raw, tc)
	stepCtx, done = p.step(ctx, "tls")
	start = p.clock.Now()
	err = conn.HandshakeContext(stepCtx)
	if done() {
		err = p.timeoutError()
	}
	if err != nil {
		var unverified *tls.CertificateVerificationError
		if errors.As(err, &unverified) && len(unverified.UnverifiedCertificates) > 0 {
			s.CertExpiry = wireTime(unverified.UnverifiedCertificates[0].NotAfter)
			s.CertIssued = wireTime(unverified.UnverifiedCertificates[0].NotBefore)
		}
		f := project.TLSFailure(cfg, hostname, addr, err)
		if f.Hop == project.HopGateway {
			f = p.blameTunnel(cfg, f)
		}
		return failed(f)
	}
	s.TLS = p.clock.Now().Sub(start)
	certs := conn.ConnectionState().PeerCertificates
	now := p.clock.Now()
	if len(certs) > 0 {
		s.CertExpiry = wireTime(certs[0].NotAfter)
		s.CertIssued = wireTime(certs[0].NotBefore)
	}
	if f := project.CertificateFinding(cfg, hostname, addr, certs, now); f.Status != project.StatusOK {
		if !usable(certs, hostname, now) {
			return failed(f)
		}
		warn = &f
	}
	if t.HandshakeOnly {
		return nil, warn
	}

	// HEAD /: the app behind the gateway.
	stepCtx, done = p.step(ctx, "request")
	start = p.clock.Now()
	status, err := p.head(stepCtx, conn, hostname)
	if done() {
		status, err = 0, p.timeoutError()
	}
	if err != nil {
		return failed(project.AppFailure(cfg, hostname, addr, 0, err))
	}
	s.Request = p.clock.Now().Sub(start)
	s.HTTPStatus = status
	if status == http.StatusBadGateway || status == http.StatusGatewayTimeout {
		return failed(project.AppFailure(cfg, hostname, addr, status, nil))
	}
	return nil, warn
}

// head sends HEAD / over conn and returns the answer's status code.
func (p *PublicProbe) head(ctx context.Context, conn *tls.Conn, hostname string) (int, error) {
	// A read blocked on a silent gateway returns once ctx ends.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+hostname+"/", nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", p.ua)
	req.Close = true
	if err := req.Write(conn); err != nil {
		return 0, err
	}
	br := bufio.NewReader(io.LimitReader(conn, maxResponseHead))
	for range maxInterim + 1 {
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		code := resp.StatusCode
		switch {
		case code < 100 || code > 599:
			return 0, fmt.Errorf("malformed status code")
		case code < 200 && code != http.StatusSwitchingProtocols:
			continue // an interim answer: the real one follows
		}
		return code, nil
	}
	return 0, fmt.Errorf("more than %d interim answers", maxInterim)
}

// blameTunnel turns a gateway failure into a tunnel failure when the latest
// probe through home WireGuard, still fresh, says the tunnel is down: from
// the edge's port, a dead tunnel and a dead gateway look the same
// (TLSFailure).
func (p *PublicProbe) blameTunnel(cfg *config.Settings, gateway project.Finding) project.Finding {
	if p.tunnel == nil {
		return gateway
	}
	g, ok := p.tunnel()
	if !ok || Stale(g.At, p.clock.Now(), GatewayStatusInterval) {
		return gateway
	}
	why := TunnelWhy(g.Status)
	if why == "" {
		return gateway
	}
	return project.Finding{
		Hop:      project.HopTunnel,
		Status:   project.StatusFail,
		Hostname: gateway.Hostname,
		Message:  fmt.Sprintf("%s: no TLS answer came back through the edge, and the tunnel to home is down: %s", gateway.Hostname, why),
		Detail:   gateway.Message,
		Hints:    project.TunnelHints(cfg),
	}
}

// checkDNS returns hostname's DNS answer and finding for it, from the
// cache when a good answer for the same edge is under DNSCacheTTL old.
// Failed lookups aren't cached, so a new record shows on the next probe.
func (p *PublicProbe) checkDNS(ctx context.Context, cfg *config.Settings, hostname string) (project.DNSAnswer, project.Finding) {
	key := dnsKey{hostname, cfg.Edge.Address, cfg.TLS.CA}
	now := p.clock.Now()
	p.mu.Lock()
	e, ok := p.dns[key]
	p.mu.Unlock()
	if ok && fresh(e.at, now) {
		return e.answer, e.finding
	}

	stepCtx, done := p.step(ctx, "dns")
	answer, finding := project.CheckHostnameDNS(stepCtx, p.lookup, cfg.Edge.Address, cfg.TLS.CA, hostname)
	timedOut := done()
	if answer.Err != nil || len(answer.Edge) == 0 || timedOut || ctx.Err() != nil {
		return answer, finding
	}
	p.mu.Lock()
	for k, old := range p.dns {
		if !fresh(old.at, now) {
			delete(p.dns, k)
		}
	}
	p.dns[key] = dnsEntry{answer: answer, finding: finding, at: now}
	p.mu.Unlock()
	return answer, finding
}

func fresh(at, now time.Time) bool {
	return !now.Before(at) && now.Sub(at) < DNSCacheTTL
}

// dnsResult sums up a DNS answer for a ProbeSample.
func dnsResult(a project.DNSAnswer) (DNSResult, []string) {
	if a.Err != nil {
		return DNSMissing, nil
	}
	set := map[string]bool{}
	for _, addr := range a.Addrs {
		set[addr] = true
	}
	var addrs []string
	for addr := range set {
		addrs = append(addrs, addr)
	}
	sort.Strings(addrs)
	if len(addrs) > maxDNSAddrs {
		addrs = addrs[:maxDNSAddrs]
	}
	switch {
	case len(a.Edge) == 0:
		return DNSUnknown, addrs
	case a.AtEdge():
		return DNSEdge, addrs
	default:
		return DNSElsewhere, addrs
	}
}

// usable reports whether a visitor's browser could still use the
// certificate: it is there, names hostname and has not expired. One that
// works but is project.CertificateLate only warns.
func usable(certs []*x509.Certificate, hostname string, now time.Time) bool {
	return len(certs) > 0 && certs[0].VerifyHostname(hostname) == nil && now.Before(certs[0].NotAfter)
}

func published(cfg *config.Settings, hostname string) bool {
	for _, p := range cfg.Publish {
		if p.Hostname == hostname {
			return true
		}
	}
	return false
}

func (p *PublicProbe) jitterDelay() time.Duration {
	if p.jitter <= 0 {
		return 0
	}
	return time.Duration(p.randN(int64(p.jitter)))
}

var errStepTimeout = errors.New("probe step timed out")

func (p *PublicProbe) timeoutError() error {
	return fmt.Errorf("no answer within %s", p.timeout)
}

// step bounds one step by p.timeout on the probe's clock. The returned
// done stops the clock and reports whether the step ran out of time.
func (p *PublicProbe) step(ctx context.Context, name string) (context.Context, func() bool) {
	ctx, cancel := context.WithCancelCause(ctx)
	timer := p.clock.NewTimer(p.timeout)
	stop := make(chan struct{})
	go func() {
		select {
		case <-timer.C():
			cancel(errStepTimeout)
		case <-stop:
		}
	}()
	if p.onStep != nil {
		p.onStep(name)
	}
	return ctx, func() bool {
		timer.Stop()
		close(stop)
		timedOut := errors.Is(context.Cause(ctx), errStepTimeout)
		cancel(nil)
		return timedOut
	}
}
