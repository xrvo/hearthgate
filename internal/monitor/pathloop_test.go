package monitor_test

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/render"
)

var (
	pathT0   = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	pathHash = strings.Repeat("ab", 32)
)

const (
	pathConnect = 100 * time.Millisecond
	pathWait    = 200 * time.Millisecond
)

func newPathProber(t *testing.T, d *fake.Dialer, ports *[]int, hash string) (*monitor.PathProber, *fake.Clock) {
	t.Helper()
	clk := fake.NewClock(pathT0)
	p := monitor.NewPathProber(monitor.PathProberOptions{
		Dialer: d, Clock: clk,
		AgentPorts: func() []int { return *ports },
		EdgeHash:   func() string { return hash },
	})
	p.SetTimings(pathConnect, pathWait)
	return p, clk
}

// Each way a port can answer reads as the step 3 and 4 findings say.
func TestPathProbeResults(t *testing.T) {
	answer := render.EdgeAnswer(pathHash)
	for _, c := range []struct {
		name   string
		port   int
		answer fake.Answer
		want   monitor.PathResult
		keep   string // Answer
	}{
		{"no connect: tunnel or home down", 45801, fake.Answer{Result: monitor.PathTimeout}, monitor.PathTimeout, ""},
		{"refused: no server at the edge", 45801, fake.Answer{Result: monitor.PathRefused}, monitor.PathRefused, ""},
		{"gateway doesn't resolve", 45801, fake.Answer{Result: monitor.PathError}, monitor.PathError, ""},
		{"closed: agent down", 45801, fake.Answer{Result: monitor.PathClosed}, monitor.PathClosed, ""},
		{"quiet: agent up", 45801, fake.Answer{Result: monitor.PathOpen}, monitor.PathOpen, ""},
		{"banner: agent up, nothing kept", 45801, fake.Answer{Result: monitor.PathData, Data: "SSH-2.0-beszel\r\n"}, monitor.PathData, ""},
		{"45899 answers the hash", 45899, fake.Answer{Result: monitor.PathData, Data: answer}, monitor.PathData, answer},
		{"45899 answer capped", 45899, fake.Answer{Result: monitor.PathData, Data: strings.Repeat("x", 300)}, monitor.PathData, strings.Repeat("x", monitor.EdgeAnswerMax)},
		{"45899 quiet", 45899, fake.Answer{Result: monitor.PathOpen}, monitor.PathOpen, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := &fake.Dialer{}
			d.Set(c.port, c.answer)
			var none []int
			p, _ := newPathProber(t, d, &none, pathHash)
			start := time.Now()
			r := p.Probe(context.Background(), c.port)
			took := time.Since(start)
			if r.Result != c.want || r.Answer != c.keep || r.Port != c.port || !r.At.Equal(pathT0) {
				t.Errorf("probe = %+v, want %s with answer %q", r, c.want, c.keep)
			}
			if (r.Detail != "") != (c.want == monitor.PathError) {
				t.Errorf("detail %q for %s", r.Detail, r.Result)
			}
			if got := d.Calls(); len(got) != 1 || got[0] != "gateway:"+strconv.Itoa(c.port) {
				t.Errorf("dialled %v", got)
			}
			// Only a timeout waits for the connect; only a quiet port waits
			// the whole wait.
			switch c.want {
			case monitor.PathTimeout:
				if took < pathConnect {
					t.Errorf("timed out after %v", took)
				}
			case monitor.PathOpen:
				if took < pathWait {
					t.Errorf("open after %v", took)
				}
			default:
				if took >= pathWait {
					t.Errorf("%s took %v", c.want, took)
				}
			}
		})
	}
}

func TestReadTunnel(t *testing.T) {
	probe := func(r monitor.PathResult, answer string) monitor.PathProbe {
		return monitor.PathProbe{Port: 45899, Result: r, Answer: answer}
	}
	good := render.EdgeAnswer(pathHash)
	for _, c := range []struct {
		p    monitor.PathProbe
		hash string
		want monitor.TunnelStatus
	}{
		{probe(monitor.PathData, good), pathHash, monitor.TunnelUp},
		{probe(monitor.PathData, render.EdgeAnswer(strings.Repeat("cd", 32))), pathHash, monitor.TunnelOldFiles},
		{probe(monitor.PathData, good), "", monitor.TunnelOldFiles}, // nothing rendered to compare with
		{probe(monitor.PathData, good+"\n"), pathHash, monitor.TunnelOldFiles},
		{probe(monitor.PathClosed, ""), pathHash, monitor.TunnelOldFiles},
		{probe(monitor.PathOpen, ""), pathHash, monitor.TunnelOldFiles},
		{probe(monitor.PathTimeout, ""), pathHash, monitor.TunnelDown},
		{probe(monitor.PathRefused, ""), pathHash, monitor.TunnelNoInterface},
		{probe(monitor.PathError, ""), pathHash, monitor.TunnelUnknown},
		{monitor.PathProbe{}, pathHash, monitor.TunnelUnknown},
	} {
		if got := monitor.ReadTunnel(c.p, c.hash); got != c.want {
			t.Errorf("ReadTunnel(%s %q, hash %q) = %s, want %s", c.p.Result, c.p.Answer, c.hash, got, c.want)
		}
	}
}

func TestReadAgent(t *testing.T) {
	up, old, down, none, unknown := monitor.TunnelUp, monitor.TunnelOldFiles, monitor.TunnelDown, monitor.TunnelNoInterface, monitor.TunnelUnknown
	for _, c := range []struct {
		r      monitor.PathResult
		tunnel monitor.TunnelStatus
		want   monitor.AgentStatus
	}{
		{monitor.PathOpen, up, monitor.AgentUp},
		{monitor.PathData, old, monitor.AgentUp},
		{monitor.PathClosed, up, monitor.AgentDown},
		{monitor.PathRefused, up, monitor.AgentNotOnEdge},
		{monitor.PathRefused, old, monitor.AgentNotOnEdge},
		{monitor.PathRefused, unknown, monitor.AgentUnknown},
		{monitor.PathTimeout, up, monitor.AgentNoTunnel},
		{monitor.PathOpen, down, monitor.AgentNoTunnel}, // an older probe, read with the tunnel now down
		{monitor.PathRefused, none, monitor.AgentNoTunnel},
		{monitor.PathError, up, monitor.AgentUnknown},
		{monitor.PathError, down, monitor.AgentUnknown},
		{"", down, monitor.AgentUnknown},
	} {
		if got := monitor.ReadAgent(monitor.PathProbe{Port: 45801, Result: c.r}, c.tunnel); got != c.want {
			t.Errorf("ReadAgent(%s, tunnel %s) = %s, want %s", c.r, c.tunnel, got, c.want)
		}
	}
}

// Read probes 45899 every time and the agents every 30 s; a new agent is
// probed at once, a removed one is dropped.
func TestPathProberRead(t *testing.T) {
	d := &fake.Dialer{}
	d.Set(45899, fake.Answer{Result: monitor.PathData, Data: render.EdgeAnswer(pathHash)})
	d.Set(45801, fake.Answer{Result: monitor.PathOpen})
	d.Set(45802, fake.Answer{Result: monitor.PathClosed})
	// 45803: nothing set, so refused: the edge has no server for it.
	ports := []int{45803, 45801, 45802, 45801, 45899, 80} // out of range and duplicates are ignored
	p, clk := newPathProber(t, d, &ports, pathHash)
	ctx := context.Background()

	read := func() monitor.GatewaySample {
		t.Helper()
		g, err := p.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	statuses := func(g monitor.GatewaySample) string {
		var out []string
		for _, a := range g.Agents {
			out = append(out, strconv.Itoa(a.Port)+"="+string(a.Status))
		}
		return strings.Join(out, " ")
	}

	g := read()
	if g.Status != monitor.TunnelUp || !g.TunnelUp() || !g.At.Equal(pathT0) || g.Tunnel.Port != 45899 {
		t.Fatalf("tunnel %+v", g)
	}
	if got := statuses(g); got != "45801=up 45802=down 45803=not-on-edge" {
		t.Errorf("agents %s", got)
	}
	if !g.AgentsAt.Equal(pathT0) || len(d.Calls()) != 4 {
		t.Errorf("agents at %v, calls %v", g.AgentsAt, d.Calls())
	}

	// 10 s later with the tunnel still up, a new agent is probed at once while
	// healthy/closed agents stay cached; 45803 (PathRefused) is also retried.
	clk.Advance(monitor.PathTunnelInterval)
	d.Set(45804, fake.Answer{Result: monitor.PathOpen})
	ports = append(ports, 45804)
	g = read()
	if calls := d.Calls(); g.Status != monitor.TunnelUp || len(calls) != 7 ||
		!slices.Equal(slices.Sorted(slices.Values(calls[4:])), []string{"gateway:45803", "gateway:45804", "gateway:45899"}) {
		t.Fatalf("tunnel %s, calls %v", g.Status, calls)
	}
	if got := statuses(g); got != "45801=up 45802=down 45803=not-on-edge 45804=up" {
		t.Errorf("agents %s", got)
	}
	if !g.AgentsAt.Equal(pathT0) {
		t.Errorf("agents at %v: the oldest of their probes", g.AgentsAt)
	}

	// 10 s later the tunnel goes down: only the tunnel is probed; the agents
	// keep their probes, read with the tunnel as it is now.
	clk.Advance(monitor.PathTunnelInterval)
	d.Set(45899, fake.Answer{Result: monitor.PathTimeout})
	g = read()
	if g.Status != monitor.TunnelDown || g.TunnelUp() || len(d.Calls()) != 8 {
		t.Fatalf("tunnel %s, calls %v", g.Status, d.Calls())
	}
	if got := statuses(g); got != "45801=no-tunnel 45802=no-tunnel 45803=no-tunnel 45804=no-tunnel" {
		t.Errorf("agents with the tunnel down: %s", got)
	}

	// 30 s after the last full round (and with the tunnel back up) every
	// remaining agent is probed again; a removed one is gone.
	clk.Advance(monitor.PathTunnelInterval)
	d.Set(45899, fake.Answer{Result: monitor.PathData, Data: "hearthgate-edge files=sha256:old"})
	ports = []int{45801, 45804}
	g = read()
	if g.Status != monitor.TunnelOldFiles || statuses(g) != "45801=up 45804=up" || len(d.Calls()) != 11 {
		t.Errorf("tunnel %s, agents %s, calls %v", g.Status, statuses(g), d.Calls())
	}
	if !g.AgentsAt.Equal(pathT0.Add(3 * monitor.PathTunnelInterval)) {
		t.Errorf("agents at %v", g.AgentsAt)
	}

	// No agents: none probed, none listed.
	ports = nil
	clk.Advance(monitor.PathTunnelInterval)
	g = read()
	if g.Agents != nil || !g.AgentsAt.IsZero() || len(d.Calls()) != 12 {
		t.Errorf("no agents: %+v, calls %v", g, d.Calls())
	}
}

// TestPathProberImmediateReprobe checks that healthy/closed agents stay on the
// 30 s cadence while PathRefused/PathTimeout agents (when tunnel is up),
// tunnel recovery (down -> up), and InvalidateAgents re-probe immediately.
func TestPathProberImmediateReprobe(t *testing.T) {
	d := &fake.Dialer{}
	d.Set(45899, fake.Answer{Result: monitor.PathData, Data: render.EdgeAnswer(pathHash)})
	d.Set(45801, fake.Answer{Result: monitor.PathData, Data: "banner\n"})
	d.Set(45802, fake.Answer{Result: monitor.PathClosed})
	d.Set(45803, fake.Answer{Result: monitor.PathRefused})
	d.Set(45804, fake.Answer{Result: monitor.PathTimeout})
	ports := []int{45801, 45802, 45803, 45804}
	p, clk := newPathProber(t, d, &ports, pathHash)
	ctx := context.Background()

	readCalls := func() (monitor.GatewaySample, []string) {
		t.Helper()
		before := len(d.Calls())
		g, err := p.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return g, slices.Sorted(slices.Values(d.Calls()[before:]))
	}

	// t=0: full initial probe of tunnel + all 4 agents.
	if _, got := readCalls(); !slices.Equal(got, []string{"gateway:45801", "gateway:45802", "gateway:45803", "gateway:45804", "gateway:45899"}) {
		t.Fatalf("t=0 calls = %v", got)
	}

	// t=10s: tunnel stays up. PathRefused (45803) and PathTimeout (45804)
	// re-probe immediately; healthy PathData (45801) and PathClosed (45802) wait.
	clk.Advance(monitor.PathTunnelInterval)
	d.Set(45803, fake.Answer{Result: monitor.PathOpen})
	d.Set(45804, fake.Answer{Result: monitor.PathOpen})
	g, got := readCalls()
	if !slices.Equal(got, []string{"gateway:45803", "gateway:45804", "gateway:45899"}) {
		t.Fatalf("t=10s calls = %v, want 45803, 45804, 45899", got)
	}
	if g.Agents[2].Status != monitor.AgentUp || g.Agents[3].Status != monitor.AgentUp {
		t.Fatalf("recovered agents = %+v", g.Agents)
	}

	// t=20s: all agents are now healthy/closed -> none re-probed before agentDue.
	clk.Advance(monitor.PathTunnelInterval)
	if _, got := readCalls(); !slices.Equal(got, []string{"gateway:45899"}) {
		t.Fatalf("t=20s calls = %v, want only 45899", got)
	}

	// t=30s: agentDue reached -> full round probes all 4 agents.
	clk.Advance(monitor.PathTunnelInterval)
	if _, got := readCalls(); !slices.Equal(got, []string{"gateway:45801", "gateway:45802", "gateway:45803", "gateway:45804", "gateway:45899"}) {
		t.Fatalf("t=30s calls = %v", got)
	}

	// t=40s: tunnel goes down -> no agent probes.
	clk.Advance(monitor.PathTunnelInterval)
	d.Set(45899, fake.Answer{Result: monitor.PathTimeout})
	if _, got := readCalls(); !slices.Equal(got, []string{"gateway:45899"}) {
		t.Fatalf("t=40s (tunnel down) calls = %v, want only 45899", got)
	}

	// t=50s (< agentDue since t=30s): tunnel recovers -> all agents re-probe immediately.
	clk.Advance(monitor.PathTunnelInterval)
	d.Set(45899, fake.Answer{Result: monitor.PathData, Data: render.EdgeAnswer(pathHash)})
	if _, got := readCalls(); !slices.Equal(got, []string{"gateway:45801", "gateway:45802", "gateway:45803", "gateway:45804", "gateway:45899"}) {
		t.Fatalf("t=50s (tunnel recovered) calls = %v", got)
	}

	// t=60s (< agentDue since t=50s): InvalidateAgents forces immediate full re-probe.
	clk.Advance(monitor.PathTunnelInterval)
	p.InvalidateAgents()
	if _, got := readCalls(); !slices.Equal(got, []string{"gateway:45801", "gateway:45802", "gateway:45803", "gateway:45804", "gateway:45899"}) {
		t.Fatalf("t=60s (invalidated) calls = %v", got)
	}

	// t=70s: back to normal cadence -> only 45899 probed.
	clk.Advance(monitor.PathTunnelInterval)
	if _, got := readCalls(); !slices.Equal(got, []string{"gateway:45899"}) {
		t.Fatalf("t=70s calls = %v, want only 45899", got)
	}
}

// A gateway that doesn't resolve is a sample with an unknown tunnel, and a
// cancelled read is an error.
func TestPathProberErrors(t *testing.T) {
	d := &fake.Dialer{}
	d.Set(45899, fake.Answer{Result: monitor.PathError})
	var none []int
	p, _ := newPathProber(t, d, &none, pathHash)
	g, err := p.Read(context.Background())
	if err != nil || g.Status != monitor.TunnelUnknown || g.Tunnel.Result != monitor.PathError || g.Tunnel.Detail == "" {
		t.Errorf("read = %+v, %v", g, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Read(ctx); err == nil {
		t.Error("a cancelled read returned a sample")
	}
}
