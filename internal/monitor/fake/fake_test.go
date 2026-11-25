package fake_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
)

// The fakes satisfy the contract's interfaces.
var (
	_ monitor.Clock         = (*fake.Clock)(nil)
	_ monitor.Probe         = (*fake.Probe)(nil)
	_ monitor.GatewayStatus = (*fake.GatewayStatus)(nil)
	_ monitor.AccessLog     = (*fake.AccessLog)(nil)
	_ monitor.EdgePoll      = (*fake.EdgePoll)(nil)
	_ monitor.Store         = (*fake.Store)(nil)
	_ monitor.Reader        = (*fake.Store)(nil)
	_ monitor.Recorder      = (*fake.Store)(nil)
	_ monitor.Control       = (*fake.Control)(nil)
)

var t0 = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return c
}

func TestClockMovesOnlyWhenAdvanced(t *testing.T) {
	clk := fake.NewClock(t0)
	if !clk.Now().Equal(t0) {
		t.Fatalf("Now = %v, want %v", clk.Now(), t0)
	}
	a := clk.After(10 * time.Second)
	b := clk.NewTimer(5 * time.Second)
	if clk.Waiters() != 2 {
		t.Fatalf("Waiters = %d, want 2", clk.Waiters())
	}
	clk.Advance(4 * time.Second)
	select {
	case <-a:
		t.Fatal("After fired early")
	case <-b.C():
		t.Fatal("timer fired early")
	default:
	}
	clk.Advance(time.Second)
	if got := <-b.C(); !got.Equal(t0.Add(5 * time.Second)) {
		t.Fatalf("timer sent %v", got)
	}
	clk.Advance(time.Hour)
	if got := <-a; !got.Equal(t0.Add(10 * time.Second)) {
		t.Fatalf("After sent %v", got)
	}
	if clk.Waiters() != 0 {
		t.Fatalf("Waiters = %d after firing", clk.Waiters())
	}
}

func TestClockTimerStopAndReset(t *testing.T) {
	clk := fake.NewClock(t0)
	tm := clk.NewTimer(time.Minute)
	if !tm.Stop() {
		t.Fatal("Stop of a waiting timer reported false")
	}
	if tm.Stop() {
		t.Fatal("second Stop reported true")
	}
	clk.Advance(2 * time.Minute)
	select {
	case <-tm.C():
		t.Fatal("stopped timer fired")
	default:
	}
	tm.Reset(time.Minute)
	clk.Advance(time.Minute)
	<-tm.C()

	// Reset drains a value that fired but was never received.
	tm.Reset(time.Second)
	clk.Advance(time.Second)
	tm.Reset(time.Minute)
	select {
	case <-tm.C():
		t.Fatal("Reset left a stale value in C")
	default:
	}
	if fired := clk.NewTimer(0); len(fired.C()) != 1 {
		t.Fatal("a zero timer did not fire at once")
	}
}

func TestClockBlockUntilDrivesALoop(t *testing.T) {
	clk := fake.NewClock(t0)
	c := ctx(t)
	ticks := make(chan time.Time)
	go func() {
		for {
			select {
			case now := <-clk.After(time.Minute):
				ticks <- now
			case <-c.Done():
				return
			}
		}
	}()
	// A simulated hour, one cadence at a time.
	for i := 1; i <= 60; i++ {
		if !clk.BlockUntil(c, 1) {
			t.Fatal("loop never waited")
		}
		clk.Advance(time.Minute)
		if got := <-ticks; !got.Equal(t0.Add(time.Duration(i) * time.Minute)) {
			t.Fatalf("tick %d at %v", i, got)
		}
	}
	short, cancel := context.WithCancel(context.Background())
	cancel()
	if clk.BlockUntil(short, 5) {
		t.Fatal("BlockUntil reported success after its context ended")
	}
}

func TestProbe(t *testing.T) {
	clk := fake.NewClock(t0)
	p := &fake.Probe{Clock: clk}
	cfg := &config.Config{}
	if s := p.Probe(ctx(t), cfg, monitor.ProbeTarget{Hostname: "a.example.com"}); !s.Up || s.Hostname != "a.example.com" || !s.At.Equal(t0) {
		t.Fatalf("default sample = %+v", s)
	}
	f := &project.Finding{Hop: project.HopTunnel, Status: project.StatusFail}
	p.Set(monitor.ProbeSample{Hostname: "b.example.com", Finding: f})
	s := p.Probe(ctx(t), cfg, monitor.ProbeTarget{Hostname: "b.example.com", HandshakeOnly: true})
	if s.Up || s.Finding.Hop != project.HopTunnel || !s.HandshakeOnly {
		t.Fatalf("set sample = %+v", s)
	}
	if n := len(p.Calls()); n != 2 {
		t.Fatalf("Calls = %d, want 2", n)
	}
}

func TestGatewayStatus(t *testing.T) {
	var g fake.GatewayStatus
	if _, err := g.Read(ctx(t)); !errors.Is(err, fake.ErrNoStatusFile) {
		t.Fatalf("Read before Set: %v", err)
	}
	g.Set(monitor.GatewaySample{WG0Up: true, Agents: []monitor.AgentPort{{Port: 51821, Open: true}}}, nil)
	s, err := g.Read(ctx(t))
	if err != nil || !s.WG0Up || len(s.Agents) != 1 {
		t.Fatalf("Read = %+v, %v", s, err)
	}
	s.Agents[0].Open = false
	if again, _ := g.Read(ctx(t)); !again.Agents[0].Open {
		t.Fatal("Read shares its Agents slice")
	}
	if g.Reads() != 3 {
		t.Fatalf("Reads = %d", g.Reads())
	}
}

func TestAccessLog(t *testing.T) {
	var a fake.AccessLog
	if s, err := a.Collect(ctx(t), nil); s != nil || err != nil {
		t.Fatalf("empty Collect = %v, %v", s, err)
	}
	a.Queue(monitor.TrafficSample{Hostname: "a.example.com"}, monitor.TrafficSample{Hostname: "b.example.com"})
	if s, _ := a.Collect(ctx(t), nil); len(s) != 2 {
		t.Fatalf("Collect = %d samples, want 2", len(s))
	}
	if s, _ := a.Collect(ctx(t), nil); len(s) != 0 {
		t.Fatal("Collect returned samples twice")
	}
	boom := errors.New("boom")
	a.Fail(boom)
	if _, err := a.Collect(ctx(t), nil); err != boom {
		t.Fatalf("Collect error = %v", err)
	}
}

func TestEdgePoll(t *testing.T) {
	lock := &monitor.OpLock{}
	e := &fake.EdgePoll{Lock: lock}
	if _, err := e.Poll(ctx(t), &config.Config{}, nil); !errors.Is(err, monitor.ErrNoSSH) {
		t.Fatalf("Poll without SSH: %v", err)
	}
	cfg := &config.Config{SSH: "deploy@203.0.113.5"}
	e.Set(monitor.EdgeSample{Installed: true, Files: map[string]string{"tunnel/wg0.conf": "ab"}}, nil)
	s, err := e.Poll(ctx(t), cfg, []string{"tunnel/wg0.conf"})
	if err != nil || !s.Installed || s.Files["tunnel/wg0.conf"] != "ab" {
		t.Fatalf("Poll = %+v, %v", s, err)
	}

	// While an operation holds the lock, the poll waits.
	if !lock.TryLock() {
		t.Fatal("lock was held")
	}
	short, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := e.Poll(short, cfg, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Poll under a held lock: %v", err)
	}
	lock.Unlock()
	if n := len(e.Polls()); n != 1 {
		t.Fatalf("Polls = %d, want 1", n)
	}
}

func TestStoreLatestAndWatch(t *testing.T) {
	var st fake.Store
	c := ctx(t)
	changes := st.Watch(c)

	if _, ok := st.LatestProbe("a.example.com"); ok {
		t.Fatal("LatestProbe on an empty store")
	}
	st.AddProbe(monitor.ProbeSample{Hostname: "a.example.com", Up: true})
	if got := <-changes; !got.Has(monitor.ChangeProbe) {
		t.Fatalf("change = %b", got)
	}
	if s, ok := st.LatestProbe("a.example.com"); !ok || !s.Up {
		t.Fatalf("LatestProbe = %+v, %v", s, ok)
	}

	st.AddGateway(monitor.GatewaySample{WG0Up: true})
	st.AddEdge(monitor.EdgeSample{Installed: true})
	st.AddEvent(monitor.Event{At: t0, Kind: monitor.EventTunnelUp})
	want := monitor.ChangeGateway | monitor.ChangeEdge | monitor.ChangeEvents
	var got monitor.Change
	for got != want {
		got |= <-changes
	}
	if g, ok := st.LatestGateway(); !ok || !g.WG0Up {
		t.Fatal("LatestGateway lost the sample")
	}
	if e, ok := st.LatestEdge(); !ok || !e.Installed {
		t.Fatal("LatestEdge lost the sample")
	}

	st.Reset()
	if got := <-changes; got != monitor.ChangeAll {
		t.Fatalf("Reset sent %b", got)
	}
	if _, ok := st.LatestGateway(); ok || st.Resets() != 1 {
		t.Fatal("Reset kept the gateway sample")
	}
}

func TestStoreRange(t *testing.T) {
	var st fake.Store
	s := monitor.Series{Metric: monitor.MetricAvailability, Hostname: "a.example.com"}
	st.SetSeries(s, []monitor.Point{
		{T: t0.Add(30 * time.Minute), V: 1, N: 1},
		{T: t0.Add(90 * time.Minute), V: 0.5, N: 2},
	})
	pts := st.Range(s, t0, t0.Add(3*time.Hour), time.Hour)
	if len(pts) != 3 {
		t.Fatalf("Range = %d points, want 3", len(pts))
	}
	if pts[0].V != 1 || pts[1].N != 2 || pts[2].N != 0 || !pts[2].T.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("Range = %+v", pts)
	}
	for _, bad := range []struct {
		from, to time.Time
		step     time.Duration
	}{
		{t0, t0.Add(time.Hour), 0},
		{t0, t0.Add(time.Hour), 30 * time.Second},
		{t0, t0, time.Minute},
		{t0, t0.Add(time.Duration(monitor.MaxRangePoints+1) * time.Minute), time.Minute},
	} {
		if got := st.Range(s, bad.from, bad.to, bad.step); got != nil {
			t.Errorf("Range(%v, %v, %v) = %d points, want nil", bad.from, bad.to, bad.step, len(got))
		}
	}

	st.AddTraffic(t0.Add(time.Hour), []monitor.TrafficSample{
		{Hostname: "a.example.com", Minute: t0, ByClass: [5]uint64{0, 3, 0, 1, 1}},
		{Hostname: "b.example.com", Minute: t0.Add(time.Minute), ByClass: [5]uint64{0, 2}},
	})
	all := st.Range(monitor.Series{Metric: monitor.MetricRequests}, t0, t0.Add(time.Hour), time.Hour)
	if len(all) != 1 || all[0].V != 7 {
		t.Fatalf("requests for all hostnames = %+v", all)
	}
	one := st.Range(monitor.Series{Metric: monitor.MetricRequests, Hostname: "b.example.com"}, t0, t0.Add(time.Hour), time.Hour)
	if one[0].V != 2 {
		t.Fatalf("requests for one hostname = %+v", one)
	}
}

func TestStoreEvents(t *testing.T) {
	var st fake.Store
	st.AddEvent(monitor.Event{At: t0.Add(2 * time.Hour), Kind: monitor.EventTunnelUp})
	st.AddEvent(monitor.Event{At: t0, Kind: monitor.EventTunnelDown})
	st.AddEvent(monitor.Event{At: t0.Add(5 * time.Hour), Kind: monitor.EventOperation})
	got := st.Events(t0, t0.Add(5*time.Hour))
	if len(got) != 2 || got[0].Kind != monitor.EventTunnelDown || got[1].Kind != monitor.EventTunnelUp {
		t.Fatalf("Events = %+v", got)
	}
}

func TestControl(t *testing.T) {
	st := &fake.Store{}
	c := &fake.Control{Store: st}
	if c.Settings().ProbeInterval != monitor.DefaultProbeInterval {
		t.Fatal("Settings did not start from the defaults")
	}
	bad := monitor.DefaultSettings()
	bad.HistoryDays = 7
	if c.SetSettings(bad) == nil {
		t.Fatal("SetSettings accepted 7 days")
	}
	good := monitor.DefaultSettings()
	good.ProbeInterval = 30 * time.Second
	if err := c.SetSettings(good); err != nil || c.Settings().ProbeInterval != 30*time.Second {
		t.Fatalf("SetSettings: %v", err)
	}
	c.Kick(monitor.SourceEdge)
	c.Kick(monitor.SourceProbe)
	if k := c.Kicks(); len(k) != 2 || k[0] != monitor.SourceEdge {
		t.Fatalf("Kicks = %v", k)
	}
	if err := c.ResetHistory(); err != nil || st.Resets() != 1 {
		t.Fatal("ResetHistory did not reset the store")
	}
}
