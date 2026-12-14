// Hearthgate's probes on hearthgate-mgmt. The sampler calls PathProber.Read
// every PathTunnelInterval: it probes gateway:45899, which is the tunnel
// status and the nudge that brings home to re-handshake after the edge is
// recreated, and each agent's port every PathAgentInterval. The contract is
// pathprobe.go.

package monitor

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
)

// Dialer opens the probes' TCP connections; *net.Dialer is one.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// PathProberOptions configure NewPathProber.
type PathProberOptions struct {
	// Dialer is how probes connect; a plain *net.Dialer when nil.
	Dialer Dialer
	// Host is what the probes dial; config.GatewayAlias when empty.
	Host string
	// AgentPorts returns the agents' ports in the current settings. Nil, or
	// an empty answer, probes no agent.
	AgentPorts func() []int
	// EdgeHash returns the hash of the edge files Hearthgate last rendered
	// (render.EdgeHash); "" while there is none, and then any answer on
	// 45899 reads as TunnelOldFiles. Nil is always "".
	EdgeHash func() string
	// Clock stamps the probes and decides when agents are due; SystemClock
	// when nil. The connect timeout and the wait run on real time.
	Clock Clock
}

// PathProber is the GatewayStatus implementation: it probes the path through
// home WireGuard the way a hub does. Make one with NewPathProber; it is safe
// for concurrent use, though the sampler calls Read one at a time.
type PathProber struct {
	dialer  Dialer
	host    string
	ports   func() []int
	hash    func() string
	clock   Clock
	connect time.Duration // PathConnectTimeout; tests shorten it
	wait    time.Duration // PathWait; tests shorten it

	mu             sync.Mutex
	agents         map[int]PathProbe // the latest probe of each agent port
	agentsAt       time.Time         // the start of the latest full agent round
	sawTunnel      bool              // Read has completed at least one tunnel probe
	lastTunnelUp   bool              // TunnelUp() of the previous Read
	invalidateNext bool              // force a full agent probe on the next Read
}

var _ GatewayStatus = (*PathProber)(nil)

// NewPathProber returns a prober with o's settings.
func NewPathProber(o PathProberOptions) *PathProber {
	p := &PathProber{
		dialer: o.Dialer, host: o.Host, ports: o.AgentPorts, hash: o.EdgeHash, clock: o.Clock,
		connect: PathConnectTimeout, wait: PathWait,
		agents: map[int]PathProbe{},
	}
	if p.dialer == nil {
		p.dialer = &net.Dialer{}
	}
	if p.host == "" {
		p.host = config.GatewayAlias
	}
	if p.clock == nil {
		p.clock = SystemClock
	}
	return p
}

// agentDue is how close to PathAgentInterval a round may come and still
// count as due, so a run a little early on the sampler's 10 s grid doesn't
// push the agents back a whole cadence.
const agentDue = PathAgentInterval - PathTunnelInterval/2

// InvalidateAgents forces the next Read to re-probe every agent port instead
// of reusing cached probes.
func (p *PathProber) InvalidateAgents() {
	p.mu.Lock()
	p.invalidateNext = true
	p.mu.Unlock()
}

// Read probes gateway:45899 and, when they are due, the agents' ports, and
// returns what they saw. Agents are also probed immediately when new, when the
// tunnel recovers from not-up to up, when InvalidateAgents was called, or
// individually when their cached probe was PathRefused or PathTimeout while
// the tunnel is up. It returns an error only when ctx ends; a probe that
// couldn't run is a sample with Result PathError.
func (p *PathProber) Read(ctx context.Context) (GatewaySample, error) {
	if err := ctx.Err(); err != nil {
		return GatewaySample{}, err
	}
	tunnel := p.Probe(ctx, config.EdgeHashPort)
	if err := ctx.Err(); err != nil {
		return GatewaySample{}, err
	}
	hash := ""
	if p.hash != nil {
		hash = p.hash()
	}
	status := ReadTunnel(tunnel, hash)
	tunnelUp := status == TunnelUp || status == TunnelOldFiles
	ports := agentPorts(p.ports)
	now := tunnel.At

	p.mu.Lock()
	for port := range p.agents {
		if !slices.Contains(ports, port) {
			delete(p.agents, port)
		}
	}
	recovered := p.sawTunnel && !p.lastTunnelUp && tunnelUp
	invalidated := p.invalidateNext
	p.invalidateNext = false
	full := len(ports) > 0 && (p.agentsAt.IsZero() || now.Before(p.agentsAt) || now.Sub(p.agentsAt) >= agentDue || recovered || invalidated)
	var probe []int
	for _, port := range ports {
		prev, seen := p.agents[port]
		retry := tunnelUp && (prev.Result == PathRefused || prev.Result == PathTimeout)
		if full || !seen || retry {
			probe = append(probe, port)
		}
	}
	p.mu.Unlock()

	var wg sync.WaitGroup
	got := make([]PathProbe, len(probe))
	for i, port := range probe {
		wg.Go(func() { got[i] = p.Probe(ctx, port) })
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return GatewaySample{}, err
	}

	g := GatewaySample{At: tunnel.At, Tunnel: tunnel, Status: status}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.sawTunnel = true
	p.lastTunnelUp = tunnelUp
	for _, r := range got {
		p.agents[r.Port] = r
	}
	if full {
		p.agentsAt = now
	}
	for _, port := range ports {
		r := p.agents[port]
		g.Agents = append(g.Agents, AgentPort{PathProbe: r, Status: ReadAgent(r, g.Status)})
		if g.AgentsAt.IsZero() || r.At.Before(g.AgentsAt) {
			g.AgentsAt = r.At
		}
	}
	return g, nil
}

// agentPorts is f's answer, sorted, without duplicates or anything outside
// the agent range.
func agentPorts(f func() []int) []int {
	if f == nil {
		return nil
	}
	var out []int
	for _, port := range f() {
		if port >= config.AgentPortFirst && port <= config.AgentPortLast && !slices.Contains(out, port) {
			out = append(out, port)
		}
	}
	slices.Sort(out)
	return out
}

// Probe probes host:port once: connect within PathConnectTimeout, then wait
// PathWait for data or a close. On config.EdgeHashPort it keeps up to
// EdgeAnswerMax bytes of the answer.
func (p *PathProber) Probe(ctx context.Context, port int) (r PathProbe) {
	r = PathProbe{Port: port, At: p.clock.Now()}
	defer func() { r.Took = p.clock.Now().Sub(r.At) }()

	dctx, cancel := context.WithTimeout(ctx, p.connect)
	conn, err := p.dialer.DialContext(dctx, "tcp", net.JoinHostPort(p.host, strconv.Itoa(port)))
	timedOut := dctx.Err() != nil && ctx.Err() == nil
	cancel()
	if err != nil {
		r.Result, r.Detail = dialResult(err, timedOut), err.Error()
		if r.Result != PathError {
			r.Detail = ""
		}
		return r
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	r.Result = readResult(conn, p.wait, port == config.EdgeHashPort, &r.Answer)
	return r
}

// dialResult classifies a failed connect.
func dialResult(err error, timedOut bool) PathResult {
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr):
		return PathError // gateway didn't resolve: Hearthgate isn't on mgmt, or home WireGuard is gone
	case timedOut || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		return PathTimeout
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		// RST or ICMP unreachable from home: the spikes saw "refused"
		// both for an edge with no server on the port and for a home
		// with no wg0.
		return PathRefused
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return PathTimeout
	}
	return PathError
}

// readResult waits up to wait on conn: data, a close with none, or quiet.
// With keep, the bytes read (at most EdgeAnswerMax) go to answer, reading on
// until the far end closes, the cap or the wait.
func readResult(conn net.Conn, wait time.Duration, keep bool, answer *string) PathResult {
	if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return PathError
	}
	buf := make([]byte, EdgeAnswerMax)
	n := 0
	for n < len(buf) {
		m, err := conn.Read(buf[n:])
		n += m
		if n > 0 && !keep {
			break
		}
		if err != nil {
			if n > 0 {
				break
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				return PathOpen
			}
			return PathClosed // EOF, a reset or any other end with no data
		}
	}
	if keep {
		*answer = string(buf[:n])
	}
	return PathData
}

// ReadTunnel is the tunnel's status from a probe of config.EdgeHashPort,
// given the hash of the edge files Hearthgate last rendered ("" for none).
func ReadTunnel(p PathProbe, edgeHash string) TunnelStatus {
	switch p.Result {
	case PathTimeout:
		return TunnelDown
	case PathRefused:
		return TunnelNoInterface
	case PathData:
		if edgeHash != "" && p.Answer == render.EdgeAnswer(edgeHash) {
			return TunnelUp
		}
		return TunnelOldFiles
	case PathClosed, PathOpen:
		return TunnelOldFiles
	}
	return TunnelUnknown
}

// ReadAgent is an agent's status from a probe of its port, read with the
// tunnel's status.
func ReadAgent(p PathProbe, tunnel TunnelStatus) AgentStatus {
	if tunnel == TunnelDown || tunnel == TunnelNoInterface {
		if p.Result == "" || p.Result == PathError {
			return AgentUnknown
		}
		return AgentNoTunnel
	}
	switch p.Result {
	case PathTimeout:
		return AgentNoTunnel
	case PathRefused:
		if tunnel == TunnelUp || tunnel == TunnelOldFiles {
			return AgentNotOnEdge
		}
		return AgentUnknown // refused, but the tunnel's own state is unknown
	case PathClosed:
		return AgentDown
	case PathOpen, PathData:
		return AgentUp
	}
	return AgentUnknown
}

// TunnelUp reports whether the path through the tunnel answered: the edge
// runs Hearthgate's files or older ones.
func (g GatewaySample) TunnelUp() bool {
	return g.Status == TunnelUp || g.Status == TunnelOldFiles
}

// TunnelWhy says, for the log and the map, why the tunnel isn't up; "" when
// it is or its state is unknown.
func TunnelWhy(s TunnelStatus) string {
	switch s {
	case TunnelDown:
		return "Hearthgate's probe of " + config.GatewayAlias + ":" + strconv.Itoa(config.EdgeHashPort) + " got no answer"
	case TunnelNoInterface:
		return "home WireGuard has no tunnel interface"
	}
	return ""
}
