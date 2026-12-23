package monitor_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
)

const probeHost = "photos.example.net"

// pt0 is the probe tests' fake now; certificates are dated from it.
var pt0 = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

const day = 24 * time.Hour

// probeCert makes a self-signed certificate for name that expires at
// notAfter. As its own root it also stands in for a trusted chain.
func probeCert(t *testing.T, name string, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test CA"},
		DNSNames:     []string{name},
		NotBefore:    notAfter.Add(-90 * day),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// edgeConfig is a configuration whose edge is 127.0.0.1, publishing
// probeHost, with tls.ca ca.
func edgeConfig(t *testing.T, ca string) *config.Settings {
	t.Helper()
	cfg, err := config.ParseSettings([]byte("edge: {address: 127.0.0.1}\npublish: {" + probeHost + ": photos:2342}\ntls: {ca: " + ca + "}\n"))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

func portOf(ln net.Listener) int { return ln.Addr().(*net.TCPAddr).Port }

// acceptWith hands each connection on ln to handle, then closes it.
func acceptWith(ln net.Listener, handle func(net.Conn)) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
}

// refusedPort is a local port nothing listens on.
func refusedPort(t *testing.T) int {
	ln := listenLocal(t)
	port := portOf(ln)
	ln.Close()
	return port
}

// silentPort accepts connections and never answers them.
func silentPort(t *testing.T) int {
	ln := listenLocal(t)
	quit := make(chan struct{})
	t.Cleanup(func() { close(quit) })
	acceptWith(ln, func(c net.Conn) { <-quit })
	return portOf(ln)
}

// closingPort accepts connections and closes them at once.
func closingPort(t *testing.T) int {
	ln := listenLocal(t)
	acceptWith(ln, func(net.Conn) {})
	return portOf(ln)
}

// gatewayPort is a TLS gateway presenting cert and serving h.
func gatewayPort(t *testing.T, cert tls.Certificate, h http.Handler) int {
	t.Helper()
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return portOf(s.Listener)
}

// rawGatewayPort completes TLS with cert, reads the request head and
// writes answer as the reply.
func rawGatewayPort(t *testing.T, cert tls.Certificate, answer string) int {
	ln := listenLocal(t)
	acceptWith(ln, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		br := bufio.NewReader(tc)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
		}
		tc.Write([]byte(answer))
	})
	return portOf(ln)
}

func status(code int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
}

// lookupTable answers each name with its addresses, or not found.
type lookupTable struct {
	mu    sync.Mutex
	addrs map[string][]string
	calls map[string]int
	block bool // wait for ctx instead of answering
}

func (l *lookupTable) lookup(ctx context.Context, name string) ([]string, error) {
	l.mu.Lock()
	if l.calls == nil {
		l.calls = map[string]int{}
	}
	l.calls[name]++
	addrs, ok := l.addrs[name]
	block := l.block
	l.mu.Unlock()
	if block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return addrs, nil
}

func (l *lookupTable) count(name string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls[name]
}

func atEdge() *lookupTable {
	return &lookupTable{addrs: map[string][]string{probeHost: {"127.0.0.1"}}}
}

type probeSetup struct {
	lookup *lookupTable
	tunnel func() (monitor.GatewaySample, bool)
	roots  *x509.CertPool
	clock  *fake.Clock
	steps  chan string
	port   int
}

// newTestProbe makes a probe on a fake clock at pt0, without jitter.
func newTestProbe(t *testing.T, s probeSetup) (*monitor.PublicProbe, *fake.Clock) {
	t.Helper()
	if s.lookup == nil {
		s.lookup = atEdge()
	}
	if s.clock == nil {
		s.clock = fake.NewClock(pt0)
	}
	p, err := monitor.NewPublicProbe(monitor.ProbeOptions{
		Version: "1.2.3", Clock: s.clock, Lookup: s.lookup.lookup, Tunnel: s.tunnel,
	})
	if err != nil {
		t.Fatal(err)
	}
	hooks := monitor.ProbeHooks{
		Rand:      func(int64) int64 { return 0 },
		Roots:     s.roots,
		Dial:      new(net.Dialer).DialContext,
		HTTPSPort: s.port,
	}
	if s.steps != nil {
		hooks.OnStep = func(step string) { s.steps <- step }
	}
	p.SetTestHooks(hooks)
	return p, s.clock
}

func probeCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestProbeClassification(t *testing.T) {
	good := probeCert(t, probeHost, pt0.Add(60*day))
	expired := probeCert(t, probeHost, pt0.Add(-time.Hour))
	other := probeCert(t, "other.example.net", pt0.Add(60*day))
	closeToExpiry := probeCert(t, probeHost, pt0.Add(5*day))
	roots := x509.NewCertPool()
	for _, c := range []tls.Certificate{good, expired, other, closeToExpiry} {
		roots.AddCert(c.Leaf)
	}
	probed := pt0.Add(-5 * time.Second)
	tunnelDown := func() (monitor.GatewaySample, bool) {
		return monitor.GatewaySample{At: probed, Status: monitor.TunnelDown}, true
	}
	tunnelNever := func() (monitor.GatewaySample, bool) {
		return monitor.GatewaySample{At: probed, Status: monitor.TunnelNoInterface}, true
	}
	tunnelUp := func() (monitor.GatewaySample, bool) {
		return monitor.GatewaySample{At: probed, Status: monitor.TunnelOldFiles}, true
	}
	tunnelStale := func() (monitor.GatewaySample, bool) {
		return monitor.GatewaySample{At: pt0.Add(-time.Hour), Status: monitor.TunnelDown}, true
	}
	elsewhere := &lookupTable{addrs: map[string][]string{probeHost: {"203.0.113.9", "127.0.0.1", "203.0.113.9"}}}
	missing := &lookupTable{}
	tooBig := "HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("a", 100<<10) + "\r\n\r\n"

	for _, c := range []struct {
		name    string
		port    func(t *testing.T) int
		ca      string // tls.ca; letsencrypt verifies against the test roots
		setup   probeSetup
		up      bool
		hop     project.Hop // the finding's hop; HopNone for no finding
		status  project.Status
		code    int
		expiry  time.Time
		message string // in the finding's message
		hints   func(cfg *config.Settings) []string
	}{
		{name: "edge: dial refused", port: refusedPort, hop: project.HopEdge, status: project.StatusFail,
			message: "cannot connect to the edge",
			hints: func(cfg *config.Settings) []string {
				return project.TLSFailure(cfg, probeHost, project.EdgeHTTPS(cfg), &net.OpError{Op: "dial"}).Hints
			}},
		{name: "edge refused while DNS points elsewhere", port: refusedPort, setup: probeSetup{lookup: elsewhere},
			hop: project.HopEdge, status: project.StatusFail},
		{name: "gateway: accepted with no TLS answer", port: closingPort, hop: project.HopGateway, status: project.StatusFail,
			message: "no TLS answer came back from home",
			hints: func(cfg *config.Settings) []string {
				return project.TLSFailure(cfg, probeHost, project.EdgeHTTPS(cfg), errors.New("EOF")).Hints
			}},
		{name: "gateway: the tunnel is up", port: closingPort, setup: probeSetup{tunnel: tunnelUp},
			hop: project.HopGateway, status: project.StatusFail},
		{name: "gateway: the tunnel's status is stale", port: closingPort, setup: probeSetup{tunnel: tunnelStale},
			hop: project.HopGateway, status: project.StatusFail},
		{name: "tunnel: no answer and the probe of 45899 timed out", port: closingPort, setup: probeSetup{tunnel: tunnelDown},
			hop: project.HopTunnel, status: project.StatusFail, message: "the tunnel to home is down: Hearthgate's probe of gateway:45899 got no answer",
			hints: project.TunnelHints},
		{name: "tunnel: home has no tunnel interface", port: closingPort, setup: probeSetup{tunnel: tunnelNever},
			hop: project.HopTunnel, status: project.StatusFail, message: "home WireGuard has no tunnel interface"},
		{name: "certificate: wrong name, not verified", ca: config.CAInternal,
			port: func(t *testing.T) int { return gatewayPort(t, other, status(200)) },
			hop:  project.HopCertificate, status: project.StatusFail, expiry: other.Leaf.NotAfter,
			message: "certificate is for a different name"},
		{name: "certificate: wrong name, verified", setup: probeSetup{roots: roots},
			port: func(t *testing.T) int { return gatewayPort(t, other, status(200)) },
			hop:  project.HopCertificate, status: project.StatusFail, expiry: other.Leaf.NotAfter,
			message: "the certificate is for a different name"}, // was Go's "is not valid"
		{name: "certificate: expired, not verified", ca: config.CAInternal,
			port: func(t *testing.T) int { return gatewayPort(t, expired, status(200)) },
			hop:  project.HopCertificate, status: project.StatusFail, expiry: expired.Leaf.NotAfter,
			message: "certificate expired on 2026-11-24"},
		{name: "certificate: expired, verified", setup: probeSetup{roots: roots},
			port: func(t *testing.T) int { return gatewayPort(t, expired, status(200)) },
			hop:  project.HopCertificate, status: project.StatusFail, expiry: expired.Leaf.NotAfter,
			message: "the certificate expired on 2026-11-24"}, // was Go's "is not valid"
		{name: "certificate: untrusted chain",
			port: func(t *testing.T) int { return gatewayPort(t, good, status(200)) },
			hop:  project.HopCertificate, status: project.StatusFail, expiry: good.Leaf.NotAfter,
			hints: func(cfg *config.Settings) []string {
				return project.TLSFailure(cfg, probeHost, project.EdgeHTTPS(cfg), x509.UnknownAuthorityError{}).Hints
			}},
		{name: "certificate: not renewed still serves visitors", setup: probeSetup{roots: roots},
			port: func(t *testing.T) int { return gatewayPort(t, closeToExpiry, status(200)) },
			up:   true, hop: project.HopCertificate, status: project.StatusFail, code: 200, expiry: closeToExpiry.Leaf.NotAfter,
			message: "expires in 5 days and has not been renewed"},
		{name: "app: 502 from Caddy", setup: probeSetup{roots: roots},
			port: func(t *testing.T) int { return gatewayPort(t, good, status(502)) },
			hop:  project.HopApp, status: project.StatusFail, code: 502, expiry: good.Leaf.NotAfter,
			message: "cannot reach the app (502)",
			hints: func(cfg *config.Settings) []string {
				return project.AppFailure(cfg, probeHost, project.EdgeHTTPS(cfg), 502, nil).Hints
			}},
		{name: "app: 504 from Caddy", setup: probeSetup{roots: roots},
			port: func(t *testing.T) int { return gatewayPort(t, good, status(504)) },
			hop:  project.HopApp, status: project.StatusFail, code: 504, expiry: good.Leaf.NotAfter,
			message: "(504)"},
		{name: "app: 405 counts as up", setup: probeSetup{roots: roots},
			port: func(t *testing.T) int { return gatewayPort(t, good, status(405)) },
			up:   true, code: 405, expiry: good.Leaf.NotAfter},
		{name: "app: 200 is up, unverified CA", ca: config.CALetsEncryptStaging,
			port: func(t *testing.T) int { return gatewayPort(t, good, status(200)) },
			up:   true, code: 200, expiry: good.Leaf.NotAfter},
		{name: "app: a malformed status line", setup: probeSetup{roots: roots},
			port: func(t *testing.T) int { return rawGatewayPort(t, good, "HTTP/1.1 000 Zero\r\n\r\n") },
			hop:  project.HopApp, status: project.StatusFail, expiry: good.Leaf.NotAfter, message: "no HTTP answer came back"},
		{name: "app: an answer head over the cap", setup: probeSetup{roots: roots},
			port: func(t *testing.T) int { return rawGatewayPort(t, good, tooBig) },
			hop:  project.HopApp, status: project.StatusFail, expiry: good.Leaf.NotAfter, message: "no HTTP answer came back"},
		{name: "app: interim answers before the real one", setup: probeSetup{roots: roots},
			port: func(t *testing.T) int {
				return rawGatewayPort(t, good, "HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 504 Gateway Timeout\r\n\r\n")
			},
			hop: project.HopApp, status: project.StatusFail, code: 504, expiry: good.Leaf.NotAfter},
		{name: "dns: elsewhere warns while up", setup: probeSetup{roots: roots, lookup: elsewhere},
			port: func(t *testing.T) int { return gatewayPort(t, good, status(200)) },
			up:   true, hop: project.HopDNS, status: project.StatusWarn, code: 200, expiry: good.Leaf.NotAfter,
			message: "which is not the edge"},
		{name: "dns: missing warns while up", setup: probeSetup{roots: roots, lookup: missing},
			port: func(t *testing.T) int { return gatewayPort(t, good, status(200)) },
			up:   true, hop: project.HopDNS, status: project.StatusWarn, code: 200, expiry: good.Leaf.NotAfter,
			message: "does not resolve yet"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ca := c.ca
			if ca == "" {
				ca = config.CALetsEncrypt
			}
			cfg := edgeConfig(t, ca)
			setup := c.setup
			setup.port = c.port(t)
			p, _ := newTestProbe(t, setup)
			s := p.Probe(probeCtx(t), cfg, monitor.ProbeTarget{Hostname: probeHost})
			if s.Hostname != probeHost || !s.At.Equal(pt0) || s.Up != c.up || s.HTTPStatus != c.code || !s.CertExpiry.Equal(c.expiry) {
				t.Errorf("sample = %+v", s)
			}
			if c.hop == project.HopNone {
				if s.Finding != nil {
					t.Fatalf("finding = %+v, want none", *s.Finding)
				}
				return
			}
			f := s.Finding
			if f == nil {
				t.Fatalf("no finding, want hop %s", c.hop)
			}
			if f.Hop != c.hop || f.Status != c.status || f.Hostname != probeHost || !strings.Contains(f.Message, c.message) {
				t.Errorf("finding = %+v", *f)
			}
			if c.hints != nil && !reflect.DeepEqual(withoutExact(f.Hints), withoutExact(c.hints(cfg))) {
				t.Errorf("hints = %q, want %q", f.Hints, c.hints(cfg))
			}
		})
	}
}

// TestProbeSample checks the parts of a sample beyond the hop: timings,
// DNS, and a hostname that isn't published.
func TestProbeSample(t *testing.T) {
	cert := probeCert(t, probeHost, pt0.Add(60*day))
	port := gatewayPort(t, cert, status(200))
	cfg := edgeConfig(t, config.CAInternal)
	lookup := &lookupTable{addrs: map[string][]string{probeHost: {"::ffff:127.0.0.1", "127.0.0.1"}}}
	p, _ := newTestProbe(t, probeSetup{lookup: lookup, port: port})
	s := p.Probe(probeCtx(t), cfg, monitor.ProbeTarget{Hostname: probeHost})
	if !s.Up || s.Finding != nil || s.DNS != monitor.DNSEdge || !reflect.DeepEqual(s.DNSAddrs, []string{"127.0.0.1"}) {
		t.Errorf("sample = %+v", s)
	}

	elsewhere := &lookupTable{addrs: map[string][]string{probeHost: {"203.0.113.9", "2001:db8::1", "127.0.0.1", "203.0.113.9"}}}
	p, _ = newTestProbe(t, probeSetup{lookup: elsewhere, port: refusedPort(t)})
	s = p.Probe(probeCtx(t), edgeConfig(t, config.CAInternal), monitor.ProbeTarget{Hostname: probeHost})
	if s.DNS != monitor.DNSElsewhere || !reflect.DeepEqual(s.DNSAddrs, []string{"127.0.0.1", "2001:db8::1", "203.0.113.9"}) {
		t.Errorf("elsewhere: %s %q", s.DNS, s.DNSAddrs)
	}
	if s.Connect != 0 || s.TLS != 0 || s.Request != 0 {
		t.Errorf("times past a refused dial: %+v", s)
	}

	p, _ = newTestProbe(t, probeSetup{lookup: &lookupTable{}, port: port})
	s = p.Probe(probeCtx(t), cfg, monitor.ProbeTarget{Hostname: probeHost})
	if s.DNS != monitor.DNSMissing || s.DNSAddrs != nil {
		t.Errorf("missing: %s %q", s.DNS, s.DNSAddrs)
	}

	// An edge.address that doesn't resolve: nothing to compare with, and
	// nothing to connect to.
	unresolved := edgeConfig(t, config.CAInternal)
	unresolved.Edge.Address = "edge.invalid"
	p, _ = newTestProbe(t, probeSetup{lookup: lookup, port: port})
	p.SetTestHooks(monitor.ProbeHooks{Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		// What net.Dialer returns, without asking the system's resolver.
		return nil, &net.OpError{Op: "dial", Net: network, Err: &net.DNSError{Err: "no such host", Name: "edge.invalid", IsNotFound: true}}
	}})
	s = p.Probe(probeCtx(t), unresolved, monitor.ProbeTarget{Hostname: probeHost})
	if s.DNS != monitor.DNSUnknown || s.Up || s.Finding == nil || s.Finding.Hop != project.HopEdge {
		t.Errorf("unresolved edge: %+v", s)
	}

	// Only published hostnames go into SNI and the Host header.
	var accepted atomic.Int32
	ln := listenLocal(t)
	acceptWith(ln, func(net.Conn) { accepted.Add(1) })
	stray := edgeConfig(t, config.CAInternal)
	p.SetTestHooks(monitor.ProbeHooks{HTTPSPort: portOf(ln)})
	for _, name := range []string{"other.example.net", "photos.example.net\r\nX-Evil: 1", ""} {
		s = p.Probe(probeCtx(t), stray, monitor.ProbeTarget{Hostname: name})
		if s.Up || s.Finding == nil || s.Finding.Status != project.StatusSkip || strings.Contains(s.Finding.Message, name+":") {
			t.Errorf("%q: %+v", name, s)
		}
	}
	if accepted.Load() != 0 || lookup.count("other.example.net") != 0 {
		t.Errorf("an unpublished hostname was probed")
	}
}

func TestProbeRequest(t *testing.T) {
	cert := probeCert(t, probeHost, pt0.Add(60*day))
	type seen struct{ method, uri, host, ua string }
	got := make(chan seen, 4)
	port := gatewayPort(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- seen{r.Method, r.RequestURI, r.Host, r.Header.Get("User-Agent")}
		w.WriteHeader(204)
	}))
	p, _ := newTestProbe(t, probeSetup{port: port})
	if p.UserAgent() != "Hearthgate-probe/1.2.3" {
		t.Errorf("UserAgent = %q", p.UserAgent())
	}
	s := p.Probe(probeCtx(t), edgeConfig(t, config.CAInternal), monitor.ProbeTarget{Hostname: probeHost})
	if !s.Up || s.HTTPStatus != 204 {
		t.Errorf("sample = %+v", s)
	}
	want := seen{"HEAD", "/", probeHost, monitor.ProbeUserAgentPrefix + "1.2.3"}
	if r := <-got; r != want {
		t.Errorf("request = %+v, want %+v", r, want)
	}

	for _, v := range []string{"", "1.2.3\r\nX-Evil: 1", "1.2 3", "-1", strings.Repeat("1", 65), "1/2"} {
		if _, err := monitor.NewPublicProbe(monitor.ProbeOptions{Version: v}); err == nil {
			t.Errorf("version %q accepted", v)
		}
	}
	for _, v := range []string{"dev", "0.2.0", "0.2.0-rc.1+abc", strings.Repeat("1", 64)} {
		if _, err := monitor.NewPublicProbe(monitor.ProbeOptions{Version: v}); err != nil {
			t.Errorf("version %q: %v", v, err)
		}
	}
}

func TestProbeHandshakeOnly(t *testing.T) {
	cert := probeCert(t, probeHost, pt0.Add(60*day))
	var requests atomic.Int32
	port := gatewayPort(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(502)
	}))
	cfg := edgeConfig(t, config.CAInternal)
	p, _ := newTestProbe(t, probeSetup{port: port})

	s := p.Probe(probeCtx(t), cfg, monitor.ProbeTarget{Hostname: probeHost, HandshakeOnly: true})
	if !s.Up || s.Finding != nil || !s.HandshakeOnly || s.HTTPStatus != 0 || s.Request != 0 || !s.CertExpiry.Equal(cert.Leaf.NotAfter) {
		t.Errorf("handshake only: %+v", s)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("handshake only sent %d requests", n)
	}

	s = p.Probe(probeCtx(t), cfg, monitor.ProbeTarget{Hostname: probeHost})
	if s.Up || s.HandshakeOnly || s.Finding == nil || s.Finding.Hop != project.HopApp || requests.Load() != 1 {
		t.Errorf("with the request: %+v", s)
	}

	// A handshake that fails is still down in this mode.
	p2, _ := newTestProbe(t, probeSetup{port: closingPort(t)})
	s = p2.Probe(probeCtx(t), edgeConfig(t, config.CAInternal), monitor.ProbeTarget{Hostname: probeHost, HandshakeOnly: true})
	if s.Up || s.Finding == nil || s.Finding.Hop != project.HopGateway {
		t.Errorf("handshake only, no answer: %+v", s)
	}
}

// waitStep reads steps until step comes.
func waitStep(t *testing.T, steps <-chan string, step string) {
	t.Helper()
	for {
		select {
		case got := <-steps:
			if got == step {
				return
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("step %s never started", step)
		}
	}
}

// probeAsync runs one probe and returns its sample's channel.
func probeAsync(ctx context.Context, p *monitor.PublicProbe, cfg *config.Settings, target monitor.ProbeTarget) <-chan monitor.ProbeSample {
	out := make(chan monitor.ProbeSample, 1)
	go func() { out <- p.Probe(ctx, cfg, target) }()
	return out
}

func notYet(t *testing.T, out <-chan monitor.ProbeSample, what string) {
	t.Helper()
	select {
	case s := <-out:
		t.Fatalf("%s: the probe ended early: %+v", what, s)
	case <-time.After(50 * time.Millisecond):
	}
}

func sampleFrom(t *testing.T, out <-chan monitor.ProbeSample) monitor.ProbeSample {
	t.Helper()
	select {
	case s := <-out:
		return s
	case <-time.After(10 * time.Second):
		t.Fatal("the probe never ended")
	}
	return monitor.ProbeSample{}
}

// TestProbeTimeouts holds each step until ProbeTimeout passes on the clock,
// and not before.
func TestProbeTimeouts(t *testing.T) {
	cert := probeCert(t, probeHost, pt0.Add(60*day))
	hold := make(chan struct{})
	hanging := gatewayPort(t, cert, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hold:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(hold) }) // before the server's Close, which waits for the handler
	answering := gatewayPort(t, cert, status(200))

	for _, c := range []struct {
		name   string
		port   int
		lookup *lookupTable
		step   string
		check  func(t *testing.T, s monitor.ProbeSample)
	}{
		{"dns", answering, &lookupTable{block: true}, "dns", func(t *testing.T, s monitor.ProbeSample) {
			// DNS doesn't decide Up; the rest of the probe goes on.
			if !s.Up || s.DNS != monitor.DNSMissing || s.Finding == nil || s.Finding.Hop != project.HopDNS || s.HTTPStatus != 200 {
				t.Errorf("sample = %+v", s)
			}
		}},
		{"tls", silentPort(t), nil, "tls", func(t *testing.T, s monitor.ProbeSample) {
			if s.Up || s.Finding == nil || s.Finding.Hop != project.HopGateway || !strings.Contains(s.Finding.Message, "no answer within 10s") || s.TLS != 0 {
				t.Errorf("sample = %+v", s)
			}
		}},
		{"request", hanging, nil, "request", func(t *testing.T, s monitor.ProbeSample) {
			if s.Up || s.Finding == nil || s.Finding.Hop != project.HopApp || !strings.Contains(s.Finding.Message, "no answer within 10s") || s.HTTPStatus != 0 {
				t.Errorf("sample = %+v", s)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			steps := make(chan string, 16)
			p, clk := newTestProbe(t, probeSetup{lookup: c.lookup, steps: steps, port: c.port})
			if p.StepTimeout() != monitor.ProbeTimeout {
				t.Fatalf("step timeout = %s", p.StepTimeout())
			}
			out := probeAsync(probeCtx(t), p, edgeConfig(t, config.CAInternal), monitor.ProbeTarget{Hostname: probeHost})
			waitStep(t, steps, c.step)
			if n := clk.Waiters(); n != 1 {
				t.Fatalf("%d timers waiting during %s, want 1", n, c.step)
			}
			clk.Advance(monitor.ProbeTimeout - time.Millisecond)
			notYet(t, out, c.step)
			clk.Advance(time.Millisecond)
			c.check(t, sampleFrom(t, out))
		})
	}
}

func TestProbeJitter(t *testing.T) {
	skipTestTiming(t)
	cert := probeCert(t, probeHost, pt0.Add(60*day))
	port := gatewayPort(t, cert, status(200))
	cfg := edgeConfig(t, config.CAInternal)

	// The default: up to DefaultProbeJitter, drawn per probe.
	clk := fake.NewClock(pt0)
	lookup := atEdge()
	p, err := monitor.NewPublicProbe(monitor.ProbeOptions{Version: "1.2.3", Clock: clk, Lookup: lookup.lookup})
	if err != nil {
		t.Fatal(err)
	}
	if p.Jitter() != monitor.DefaultProbeJitter || monitor.DefaultProbeJitter >= monitor.DefaultProbeInterval/2 {
		t.Errorf("jitter = %s", p.Jitter())
	}
	var asked []int64
	var mu sync.Mutex
	p.SetTestHooks(monitor.ProbeHooks{
		Dial:      new(net.Dialer).DialContext,
		HTTPSPort: port,
		Rand: func(n int64) int64 {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, n)
			return int64(7 * time.Second)
		},
	})
	out := probeAsync(probeCtx(t), p, cfg, monitor.ProbeTarget{Hostname: probeHost})
	clk.BlockUntil(probeCtx(t), 1)
	clk.Advance(7*time.Second - time.Millisecond)
	notYet(t, out, "jitter")
	if lookup.count(probeHost) != 0 {
		t.Error("the probe started during its jitter")
	}
	clk.Advance(time.Millisecond)
	s := sampleFrom(t, out)
	if !s.Up || !s.At.Equal(pt0.Add(7*time.Second)) {
		t.Errorf("after the jitter: %+v", s)
	}
	mu.Lock()
	if !reflect.DeepEqual(asked, []int64{int64(monitor.DefaultProbeJitter)}) {
		t.Errorf("rand asked for %v", asked)
	}
	mu.Unlock()

	// A chosen jitter, and the real random source stays under it.
	p, err = monitor.NewPublicProbe(monitor.ProbeOptions{Version: "1.2.3", Clock: clk, Lookup: lookup.lookup, Jitter: 3 * time.Second})
	if err != nil || p.Jitter() != 3*time.Second {
		t.Fatalf("jitter 3s: %v, %s", err, p.Jitter())
	}
	p.SetTestHooks(monitor.ProbeHooks{Dial: new(net.Dialer).DialContext})
	if _, err := monitor.NewPublicProbe(monitor.ProbeOptions{Version: "1.2.3", Jitter: -time.Second}); err == nil {
		t.Error("negative jitter accepted")
	}

	// Cancelled during the jitter: back at once, without probing.
	ctx, cancel := context.WithCancel(probeCtx(t))
	before := lookup.count(probeHost)
	out = probeAsync(ctx, p, cfg, monitor.ProbeTarget{Hostname: probeHost})
	clk.BlockUntil(probeCtx(t), 1)
	cancel()
	s = sampleFrom(t, out)
	if s.Up || s.Finding != nil || lookup.count(probeHost) != before {
		t.Errorf("cancelled: %+v", s)
	}
}

// TestProbeJitterSpread: the real random source spreads probes over
// [0, jitter).
func TestProbeJitterSpread(t *testing.T) {
	clk := fake.NewClock(pt0)
	p, err := monitor.NewPublicProbe(monitor.ProbeOptions{Version: "1.2.3", Clock: clk, Lookup: atEdge().lookup, Jitter: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	p.SetTestHooks(monitor.ProbeHooks{Dial: new(net.Dialer).DialContext, HTTPSPort: refusedPort(t)})
	cfg := edgeConfig(t, config.CAInternal)
	seen := map[time.Duration]bool{}
	for i := range 20 {
		start := clk.Now()
		out := probeAsync(probeCtx(t), p, cfg, monitor.ProbeTarget{Hostname: probeHost})
		clk.BlockUntil(probeCtx(t), 1)
		// Advance in steps until the probe leaves its jitter.
		var s monitor.ProbeSample
		for done := false; !done; {
			select {
			case s = <-out:
				done = true
			default:
				if clk.Now().Sub(start) > 2*time.Second {
					t.Fatalf("probe %d waited over the jitter", i)
				}
				clk.Advance(50 * time.Millisecond)
				time.Sleep(time.Millisecond)
			}
		}
		seen[s.At.Sub(start)] = true
	}
	if len(seen) < 2 {
		t.Errorf("20 probes all waited the same: %v", seen)
	}
}

func TestProbeDNSCache(t *testing.T) {
	cfg := edgeConfig(t, config.CAInternal)
	lookup := atEdge()
	rp := refusedPort(t)
	p, clk := newTestProbe(t, probeSetup{lookup: lookup, port: rp})
	probe := func() monitor.ProbeSample {
		return p.Probe(probeCtx(t), cfg, monitor.ProbeTarget{Hostname: probeHost})
	}
	probe()
	clk.Advance(monitor.DNSCacheTTL - time.Second)
	if s := probe(); lookup.count(probeHost) != 1 || s.DNS != monitor.DNSEdge {
		t.Errorf("within the TTL: %d lookups, %s", lookup.count(probeHost), s.DNS)
	}
	clk.Advance(time.Second)
	probe()
	if n := lookup.count(probeHost); n != 2 {
		t.Errorf("after the TTL: %d lookups", n)
	}

	// A new edge.address isn't answered from the old one's cache.
	moved := *cfg
	moved.Edge.Address = "127.0.0.2"
	if s := p.Probe(probeCtx(t), &moved, monitor.ProbeTarget{Hostname: probeHost}); lookup.count(probeHost) != 3 || s.DNS != monitor.DNSElsewhere {
		t.Errorf("moved edge: %d lookups, %s", lookup.count(probeHost), s.DNS)
	}

	// A failed lookup isn't kept: the record may be created any minute.
	missing := &lookupTable{}
	p, _ = newTestProbe(t, probeSetup{lookup: missing, port: rp})
	for range 2 {
		p.Probe(probeCtx(t), cfg, monitor.ProbeTarget{Hostname: probeHost})
	}
	if n := missing.count(probeHost); n != 2 {
		t.Errorf("failed lookups: %d, want 2", n)
	}
}

// TestProbeConcurrent probes several hostnames at once (run with -race).
func TestProbeConcurrent(t *testing.T) {
	cert := probeCert(t, probeHost, pt0.Add(60*day))
	port := gatewayPort(t, cert, status(200))
	cfg := edgeConfig(t, config.CAInternal)
	p, _ := newTestProbe(t, probeSetup{port: port})
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s := p.Probe(probeCtx(t), cfg, monitor.ProbeTarget{Hostname: probeHost}); !s.Up {
				errs <- fmt.Sprintf("probe %d: %+v", i, s)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// TestProbeRefusesBlockedEndpointIPs verifies that PublicProbe's default
// dialer enforces config.ValidEndpointIP before connecting, refusing loopback,
// link-local and Hearthgate internal subnets.
func TestProbeRefusesBlockedEndpointIPs(t *testing.T) {
	var accepted atomic.Int32
	ln := listenLocal(t)
	acceptWith(ln, func(net.Conn) { accepted.Add(1) })
	port := portOf(ln)

	clk := fake.NewClock(pt0)
	p, err := monitor.NewPublicProbe(monitor.ProbeOptions{
		Version: "1.2.3",
		Clock:   clk,
		Lookup:  atEdge().lookup,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Only zero out jitter and set port; keep the production dialer with Control intact.
	p.SetTestHooks(monitor.ProbeHooks{Rand: func(int64) int64 { return 0 }, HTTPSPort: port})

	for _, addr := range []string{"127.0.0.1", "169.254.169.254", "10.210.1.3"} {
		cfg, err := config.ParseSettings([]byte("edge: {address: " + addr + "}\npublish: {" + probeHost + ": photos:2342}\ntls: {ca: internal}\n"))
		if err != nil {
			t.Fatal(err)
		}
		s := p.Probe(probeCtx(t), cfg, monitor.ProbeTarget{Hostname: probeHost})
		if s.Up || s.Finding == nil || s.Finding.Hop != project.HopEdge || !strings.Contains(s.Finding.Message, "not allowed") {
			t.Errorf("%s: got %+v (finding=%+v), want HopEdge not allowed", addr, s, s.Finding)
		}
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("loopback listener accepted %d connections, want 0", n)
	}
}

// withoutExact is hints without TLSFailure's last one, Go's own words for the
// error, which a made-up error can't match.
func withoutExact(hints []string) []string {
	var out []string
	for _, h := range hints {
		if !strings.HasPrefix(h, project.ExactErrorHint) {
			out = append(out, h)
		}
	}
	return out
}

// withValidity is cert with its validity replaced by two GeneralizedTimes,
// written as given. Its signature no longer matches; no test checks it.
func withValidity(t *testing.T, cert tls.Certificate, notBefore, notAfter string) tls.Certificate {
	t.Helper()
	type tbs struct{ Version, Serial, Alg, Issuer, Validity, Subject, Key, Extensions asn1.RawValue }
	var c struct {
		TBS tbs
		Alg asn1.RawValue
		Sig asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.Certificate[0], &c); err != nil {
		t.Fatal(err)
	}
	var v []byte
	for _, s := range []string{notBefore, notAfter} {
		v = append(append(v, asn1.TagGeneralizedTime, byte(len(s))), s...)
	}
	c.TBS.Validity = asn1.RawValue{FullBytes: append([]byte{0x30, byte(len(v))}, v...)}
	der, err := asn1.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: cert.PrivateKey}
}

// Whatever zone a certificate's times are in, the sample's are in UTC, on the
// checked path and on the refused one, and an event with them can be saved.
func TestProbeCertificateTimesAreUTC(t *testing.T) {
	cert := withValidity(t, probeCert(t, probeHost, pt0.Add(60*day)), "20200101000000+2400", "20400101000000+2400")
	port := gatewayPort(t, cert, status(200))
	for _, ca := range []string{config.CAInternal, config.CALetsEncryptStaging, config.CALetsEncrypt} {
		p, _ := newTestProbe(t, probeSetup{port: port})
		s := p.Probe(probeCtx(t), edgeConfig(t, ca), monitor.ProbeTarget{Hostname: probeHost})
		if want := time.Date(2039, 12, 31, 0, 0, 0, 0, time.UTC); s.CertExpiry != want {
			t.Errorf("%s: expiry %v, want %v (%+v)", ca, s.CertExpiry, want, s.Finding)
		}
		if want := time.Date(2019, 12, 31, 0, 0, 0, 0, time.UTC); s.CertIssued != want {
			t.Errorf("%s: issued %v, want %v", ca, s.CertIssued, want)
		}
		store := monitor.NewHistoryStore(monitor.StoreOptions{Dir: t.TempDir(), Clock: fake.NewClock(pt0)})
		store.AddProbe(s)
		store.AddEvent(monitor.Event{Kind: monitor.EventCertRenewed, Hostname: probeHost, Expiry: s.CertExpiry})
		if err := store.Save(); err != nil {
			t.Errorf("%s: Save: %v", ca, err)
		}
	}

	// A year that JSON can't hold is no time.
	cert = withValidity(t, cert, "20200101000000Z", "99991231235959-2300")
	p, _ := newTestProbe(t, probeSetup{port: gatewayPort(t, cert, status(200))})
	if s := p.Probe(probeCtx(t), edgeConfig(t, config.CAInternal), monitor.ProbeTarget{Hostname: probeHost}); !s.CertExpiry.IsZero() || s.CertIssued.IsZero() {
		t.Errorf("times %v, %v", s.CertExpiry, s.CertIssued)
	}
}
