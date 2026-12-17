package monitor_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
)

var dayStart = time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)

// testGateway is a probe round at the clock's time, with the tunnel up
// unless down is set.
type testGateway struct {
	clk   monitor.Clock
	down  atomic.Bool
	reads atomic.Int64
	err   atomic.Pointer[error]
}

func (g *testGateway) Read(ctx context.Context) (monitor.GatewaySample, error) {
	g.reads.Add(1)
	if e := g.err.Load(); e != nil {
		return monitor.GatewaySample{}, *e
	}
	now := g.clk.Now()
	st := monitor.TunnelUp
	if g.down.Load() {
		st = monitor.TunnelDown
	}
	return monitor.GatewaySample{At: now, Tunnel: monitor.PathProbe{Port: 45899, Result: monitor.PathData, At: now}, Status: st}, nil
}

// testEdge is fake.EdgePoll stamped with the clock's time once it holds the
// lock, with a Close like *EdgePoller's.
type testEdge struct {
	fake.EdgePoll
	clk     monitor.Clock
	ats     []time.Time
	entered atomic.Int64 // polls started, the lock taken or not
	closes  atomic.Int64
	mu      sync.Mutex
}

func (e *testEdge) Poll(ctx context.Context, cfg *config.Settings, paths []string) (monitor.EdgeSample, error) {
	e.entered.Add(1)
	s, err := e.EdgePoll.Poll(ctx, cfg, paths)
	if err == nil {
		s.At = e.clk.Now()
		e.mu.Lock()
		e.ats = append(e.ats, s.At)
		e.mu.Unlock()
	}
	return s, err
}

func (e *testEdge) Close(ctx context.Context) error { e.closes.Add(1); return nil }

func (e *testEdge) times() []time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.ats)
}

type rig struct {
	t     *testing.T
	ctx   context.Context
	clk   *fake.Clock
	store *monitor.HistoryStore
	cfg   atomic.Pointer[config.Settings]
	probe *fake.Probe
	gw    *testGateway
	edge  *testEdge
	lock  *monitor.OpLock
	smp   *monitor.Sampler
	done  chan struct{}
	stop  context.CancelFunc
	loops int
}

func testConfig(ssh string, hosts ...string) *config.Settings {
	cfg := &config.Settings{
		TLS:    config.TLSSettings{CA: "letsencrypt"},
		Agents: []config.EdgeAgent{{Name: "hub", Port: 45800}},
	}
	if ssh != "" {
		user, host, _ := strings.Cut(ssh, "@")
		cfg.Edge.Address = host
		cfg.Edge.SSH = &config.SSHSettings{User: user, Port: config.DefaultSSHPort, Dir: config.DefaultSSHDir}
	}
	for _, h := range hosts {
		cfg.Publish = append(cfg.Publish, config.Published{Hostname: h})
	}
	return cfg
}

func newRig(t *testing.T, root bool) *rig {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	clk := fake.NewClock(dayStart)
	r := &rig{t: t, ctx: ctx, clk: clk, lock: new(monitor.OpLock), done: make(chan struct{}), loops: 3}
	r.store = monitor.NewHistoryStore(monitor.StoreOptions{Clock: clk, Logf: t.Logf})
	r.cfg.Store(testConfig("deploy@vps", "a.example.com", "b.example.com"))
	r.probe = &fake.Probe{Clock: clk}
	r.gw = &testGateway{clk: clk}
	r.edge = &testEdge{clk: clk}
	r.edge.Lock = r.lock
	r.edge.Set(monitor.EdgeSample{Installed: true, HasLoad: true, Load1: 0.5}, nil)
	opts := monitor.SamplerOptions{
		Store: r.store,
		Config: func() (*config.Settings, error) {
			if c := r.cfg.Load(); c != nil {
				return c, nil
			}
			return nil, errors.New("not set up")
		},
		Probe: r.probe, Gateway: r.gw, Edge: r.edge,
		EdgePaths: func() []string { return []string{"docker-compose.yml"} },
		Clock:     clk, Logf: t.Logf,
	}
	if root {
		opts.SettingsRoot, _ = openRoot(t)
	}
	smp, err := monitor.NewSampler(opts)
	if err != nil {
		t.Fatal(err)
	}
	r.smp = smp
	return r
}

func (r *rig) start(waiting int) {
	runCtx, stop := context.WithCancel(r.ctx)
	r.stop = stop
	go func() { r.smp.Run(runCtx); close(r.done) }()
	r.settle(waiting)
}

// settle waits until n loops wait on the clock under the current settings.
func (r *rig) settle(n int) {
	r.t.Helper()
	for !monitor.SamplerSettled(r.smp, r.loops) || !r.clk.BlockUntil(r.ctx, n) {
		if r.ctx.Err() != nil {
			r.t.Fatalf("the sampler never settled with %d loops waiting (%d are)", n, r.clk.Waiters())
		}
		time.Sleep(time.Millisecond)
	}
}

// step advances the clock by 10 s and waits for the loops to settle.
func (r *rig) step(waiting int) {
	r.clk.Advance(10 * time.Second)
	r.settle(waiting)
}

func (r *rig) finish() {
	r.stop()
	select {
	case <-r.done:
	case <-r.ctx.Done():
		r.t.Fatal("Run didn't return")
	}
}

func probesOf(p *fake.Probe, host string) (n int, handshakeOnly int) {
	for _, c := range p.Calls() {
		if c.Hostname == host {
			n++
			if c.HandshakeOnly {
				handshakeOnly++
			}
		}
	}
	return
}

func eventsOf(st monitor.Reader, kind monitor.EventKind) []monitor.Event {
	var out []monitor.Event
	for _, e := range st.Events(time.Time{}, dayStart.Add(48*time.Hour)) {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// TestSamplerDay runs a simulated day on the fake clock: every source at its
// cadence, an operation holding the OpLock, a settings change, an outage of
// one hostname and of the tunnel.
func TestSamplerDay(t *testing.T) {
	skipTestTiming(t)
	r := newRig(t, true)
	at := func(h, m int) time.Time {
		return dayStart.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
	}
	r.start(3)

	waiting := 3
	var polls int64 // the edge polls started by 03:00
	for r.clk.Now().Before(dayStart.Add(24 * time.Hour)) {
		if r.clk.Now().Add(10 * time.Second).Equal(at(3, 5)) {
			// The 03:05 poll will wait for the lock, not for the clock.
			waiting = 2
		}
		r.step(waiting)
		switch now := r.clk.Now(); {
		case now.Equal(at(3, 0)):
			// An operation starts: the edge poll waits for it, the rest go on.
			if !r.lock.TryLock() {
				t.Fatal("the OpLock is held between polls")
			}
			polls = r.edge.entered.Load()
		case now.Equal(at(3, 5)):
			// settle counts only the loops waiting on the clock: wait too
			// for the edge loop to take its 03:05 tick and block on the
			// lock, or it could wake only at 03:10, when its tick is a
			// whole cadence late and it polls once instead of twice.
			waitFor(t, func() bool { return r.edge.entered.Load() > polls })
		case now.Equal(at(3, 10)):
			r.lock.Unlock()
			waiting = 3
			r.settle(waiting)
		case now.Equal(at(6, 0)):
			s := r.smp.Settings()
			s.ProbeInterval = 5 * time.Minute
			s.HandshakeOnly = []string{"a.example.com"}
			if err := r.smp.SetSettings(s); err != nil {
				t.Fatal(err)
			}
			r.settle(waiting)
		case now.Equal(at(12, 0)):
			r.probe.Set(monitor.ProbeSample{Hostname: "b.example.com", Up: false,
				Finding: &project.Finding{Hop: project.HopApp, Status: project.StatusFail, Message: "b.example.com: 502"}})
		case now.Equal(at(12, 20)):
			r.probe.Set(monitor.ProbeSample{Hostname: "b.example.com", Up: true})
		case now.Equal(at(18, 0)):
			r.gw.down.Store(true)
		case now.Equal(at(18, 1)):
			r.gw.down.Store(false)
		}
	}
	r.finish()

	// Probes: every minute until 06:00 (361 runs), then every 5 min (216).
	for _, h := range []string{"a.example.com", "b.example.com"} {
		n, ho := probesOf(r.probe, h)
		if n != 361+216 {
			t.Errorf("%s probed %d times; want %d", h, n, 361+216)
		}
		if want := map[bool]int{true: 216, false: 0}[h == "a.example.com"]; ho != want {
			t.Errorf("%s probed handshake-only %d times; want %d", h, ho, want)
		}
	}
	// The gateway probe: every 10 s, operation or not.
	if n := r.gw.reads.Load(); n != 8641 {
		t.Errorf("gateway read %d times; want 8641", n)
	}
	// The edge: every 5 min; the 03:05 poll ran once the operation ended.
	ats := r.edge.times()
	if len(ats) != 289 {
		t.Errorf("edge polled %d times; want 289", len(ats))
	}
	if !slices.Contains(ats, at(3, 10)) || slices.Contains(ats, at(3, 5)) {
		t.Errorf("the poll due during the operation didn't wait for it: %v", ats)
	}
	if r.edge.closes.Load() != 1 {
		t.Errorf("the shared SSH connection was closed %d times; want once, at the end", r.edge.closes.Load())
	}

	// Events: b down from 12:05 to 12:25, the tunnel down 18:00:10–18:01:10.
	if ev := eventsOf(r.store, monitor.EventHostnameDown); len(ev) != 1 || !ev[0].At.Equal(at(12, 5)) || ev[0].Hop != project.HopApp {
		t.Errorf("hostname.down events %+v; want one at 12:05 for the app hop", ev)
	}
	if ev := eventsOf(r.store, monitor.EventHostnameUp); len(ev) != 1 || !ev[0].At.Equal(at(12, 25)) {
		t.Errorf("hostname.up events %+v; want one at 12:25", ev)
	}
	if ev := eventsOf(r.store, monitor.EventTunnelDown); len(ev) != 1 || !ev[0].At.Equal(at(18, 0).Add(10*time.Second)) {
		t.Errorf("tunnel.down events %+v; want one at 18:00:10", ev)
	}
	if ev := eventsOf(r.store, monitor.EventTunnelUp); len(ev) != 1 || !ev[0].At.Equal(at(18, 1).Add(10*time.Second)) {
		t.Errorf("tunnel.up events %+v; want one at 18:01:10", ev)
	}

	// The store holds the day.
	sum := func(m monitor.Metric, host string) (v float64, n int) {
		for _, p := range r.store.Range(monitor.Series{Metric: m, Hostname: host}, dayStart, dayStart.Add(24*time.Hour), time.Hour) {
			v += p.V * float64(p.N)
			n += p.N
		}
		return
	}
	if v, n := sum(monitor.MetricAvailability, "b.example.com"); n == 0 || v/float64(n) >= 1 {
		t.Errorf("b's availability over the day: %v of %d; want the outage in it", v, n)
	}
	if _, ok := r.store.LatestEdge(); !ok {
		t.Error("no edge sample in the store")
	}
	// The settings were saved to the data directory.
	if s := r.smp.Settings(); s.ProbeInterval != 5*time.Minute || !slices.Equal(s.HandshakeOnly, []string{"a.example.com"}) {
		t.Errorf("settings %+v", s)
	}
}

func TestSamplerSettingsApplyAndPersist(t *testing.T) {
	root, _ := openRoot(t)
	clk := fake.NewClock(dayStart)
	store := monitor.NewHistoryStore(monitor.StoreOptions{Clock: clk, Logf: t.Logf})
	// An event 60 days old survives with 90 days of history, not with 30.
	store.AddEvent(monitor.Event{At: dayStart.Add(-60 * 24 * time.Hour), Kind: monitor.EventApplied})
	cfg := func() (*config.Settings, error) { return testConfig(""), nil }
	smp, err := monitor.NewSampler(monitor.SamplerOptions{Store: store, Config: cfg, SettingsRoot: root, Clock: clk, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	if len(store.Events(time.Time{}, dayStart)) != 1 {
		t.Fatal("the default 90 days dropped the event")
	}
	if err := smp.SetSettings(monitor.Settings{ProbeInterval: 3 * time.Second, HistoryDays: 90}); err == nil {
		t.Error("accepted a probe interval outside the choices")
	}
	s := monitor.Settings{ProbeInterval: 30 * time.Second, EdgePollInterval: 15 * time.Minute, HistoryDays: 30}
	if err := smp.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	if len(store.Events(time.Time{}, dayStart)) != 0 {
		t.Error("30 days of history kept a 60-day-old event")
	}
	// A new sampler (a restart) reads them back.
	again, err := monitor.NewSampler(monitor.SamplerOptions{Store: store, Config: cfg, SettingsRoot: root, Clock: clk, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Settings(); got.ProbeInterval != 30*time.Second || got.EdgePollInterval != 15*time.Minute || got.HistoryDays != 30 {
		t.Errorf("after a restart: %+v", got)
	}
	if again.SettingsError() != nil {
		t.Error(again.SettingsError())
	}
	if err := again.ResetHistory(); err != nil {
		t.Fatal(err)
	}
}

func TestSamplerBadSettingsFileStartsFromDefaults(t *testing.T) {
	root, _ := openRoot(t)
	f, _ := root.Create(monitor.SettingsName)
	f.WriteString(`{"version":1,"probe_interval_s":2}`)
	f.Close()
	var logged []string
	smp, err := monitor.NewSampler(monitor.SamplerOptions{Store: &fake.Store{}, SettingsRoot: root,
		Config: func() (*config.Settings, error) { return nil, errors.New("no") },
		Logf:   func(f string, a ...any) { logged = append(logged, f) }})
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(smp.SettingsError(), monitor.ErrInvalidSettings) || len(logged) != 1 {
		t.Errorf("SettingsError %v, logged %q", smp.SettingsError(), logged)
	}
	if smp.Settings().ProbeInterval != monitor.DefaultProbeInterval {
		t.Error("not the defaults")
	}
	// Saving replaces the bad file.
	if err := smp.SetSettings(monitor.DefaultSettings()); err != nil {
		t.Fatal(err)
	}
	if _, err := monitor.LoadSettings(root); err != nil {
		t.Error(err)
	}
}

func TestSamplerKick(t *testing.T) {
	r := newRig(t, false)
	s := r.smp.Settings()
	s.EdgePollInterval = 0 // only when asked
	if err := r.smp.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	r.start(2) // the edge loop waits for a kick, not the clock
	if n := len(r.edge.times()); n != 0 {
		t.Fatalf("an edge poll set to 'only when asked' ran %d times at start", n)
	}
	r.smp.Kick(monitor.SourceEdge)
	waitFor(t, func() bool { return len(r.edge.times()) == 1 })
	r.settle(2)

	// A second kick within KickMinGap waits for the gap.
	r.smp.Kick(monitor.SourceEdge)
	r.settle(3)
	if n := len(r.edge.times()); n != 1 {
		t.Fatalf("a kick right after a run ran at once (%d polls)", n)
	}
	r.clk.Advance(monitor.KickMinGap)
	waitFor(t, func() bool { return len(r.edge.times()) == 2 })
	r.settle(2)

	// Kicking the probe runs it before its minute is up.
	before, _ := probesOf(r.probe, "a.example.com")
	r.clk.Advance(monitor.KickMinGap)
	r.settle(2)
	r.smp.Kick(monitor.SourceProbe)
	waitFor(t, func() bool { n, _ := probesOf(r.probe, "a.example.com"); return n == before+1 })
	r.smp.Kick("nonsense") // ignored
	r.finish()
}

func TestSamplerSSHChangeEndsMaster(t *testing.T) {
	r := newRig(t, false)
	r.start(3)
	r.cfg.Store(testConfig("", "a.example.com", "b.example.com")) // SSH switched off
	// The probe, once a minute, is the first to read the new config.
	for range 6 {
		r.step(3)
	}
	waitFor(t, func() bool { return r.edge.closes.Load() == 1 })
	polls := len(r.edge.times())
	for range 31 { // past the next 5-minute poll
		r.step(3)
	}
	if n := len(r.edge.times()); n != polls {
		t.Errorf("polled the edge without edge.ssh (%d → %d)", polls, n)
	}
	r.cfg.Store(testConfig("other@vps", "a.example.com")) // on again, and b no longer published
	for range 6 {
		r.step(3)
	}
	waitFor(t, func() bool { return r.edge.closes.Load() == 2 })
	r.finish()
	if r.edge.closes.Load() != 3 {
		t.Errorf("closed %d times; want once more at the end", r.edge.closes.Load())
	}
}

func TestSamplerNotSetUp(t *testing.T) {
	r := newRig(t, false)
	r.cfg.Store(nil)
	bad := errors.New("probe failed")
	r.gw.err.Store(&bad)
	r.start(3)
	for range 12 {
		r.step(3)
	}
	r.finish()
	if len(r.probe.Calls()) != 0 || len(r.edge.times()) != 0 || r.gw.reads.Load() != 0 {
		t.Error("sampled without a configuration")
	}
	if _, ok := r.store.LatestGateway(); ok {
		t.Error("recorded a failed read")
	}
}

func TestSamplerResetHistoryResetsDetector(t *testing.T) {
	skipTestTiming(t)
	r := newRig(t, false)
	r.probe.Set(monitor.ProbeSample{
		Hostname: "a.example.com", Up: false,
		Finding: &project.Finding{Hop: project.HopApp, Status: project.StatusFail, Message: "a.example.com: 502"},
	})
	r.gw.down.Store(true)
	r.start(3)

	// Confirm both ongoing incidents are recorded (2 probe minutes, 2 gateway ticks).
	for range 6 {
		r.step(3)
	}
	if len(eventsOf(r.store, monitor.EventHostnameDown)) != 1 {
		t.Fatalf("before reset: hostname.down = %+v", eventsOf(r.store, monitor.EventHostnameDown))
	}
	if len(eventsOf(r.store, monitor.EventTunnelDown)) != 1 {
		t.Fatalf("before reset: tunnel.down = %+v", eventsOf(r.store, monitor.EventTunnelDown))
	}

	if err := r.smp.ResetHistory(); err != nil {
		t.Fatal(err)
	}
	if ev := r.store.Events(time.Time{}, dayStart.Add(48*time.Hour)); len(ev) != 0 {
		t.Fatalf("events left after ResetHistory: %+v", ev)
	}

	// Ongoing outages must be emitted into the fresh history once debounced again.
	for range 12 {
		r.step(3)
	}
	r.finish()
	if len(eventsOf(r.store, monitor.EventHostnameDown)) != 1 {
		t.Errorf("after reset: hostname.down = %+v, want 1", eventsOf(r.store, monitor.EventHostnameDown))
	}
	if len(eventsOf(r.store, monitor.EventTunnelDown)) != 1 {
		t.Errorf("after reset: tunnel.down = %+v, want 1", eventsOf(r.store, monitor.EventTunnelDown))
	}
}

func TestSamplerKickGatewayInvalidatesAgents(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	clk := fake.NewClock(dayStart)
	store := monitor.NewHistoryStore(monitor.StoreOptions{Clock: clk, Logf: t.Logf})
	hash := strings.Repeat("cd", 32)
	dialer := &fake.Dialer{}
	dialer.Set(45899, fake.Answer{Result: monitor.PathData, Data: render.EdgeAnswer(hash)})
	dialer.Set(45800, fake.Answer{Result: monitor.PathOpen})

	pp := monitor.NewPathProber(monitor.PathProberOptions{
		Dialer:     dialer,
		Clock:      clk,
		AgentPorts: func() []int { return []int{45800} },
		EdgeHash:   func() string { return hash },
	})
	pp.SetTimings(50*time.Millisecond, 50*time.Millisecond)

	smp, err := monitor.NewSampler(monitor.SamplerOptions{
		Store:   store,
		Config:  func() (*config.Settings, error) { return testConfig("", "a.example.com"), nil },
		Gateway: pp,
		Clock:   clk,
		Logf:    t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}

	runCtx, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { smp.Run(runCtx); close(done) }()
	settle := func() {
		t.Helper()
		for !monitor.SamplerSettled(smp, 1) || !clk.BlockUntil(ctx, 1) {
			if ctx.Err() != nil {
				t.Fatal("sampler never settled")
			}
			time.Sleep(time.Millisecond)
		}
	}
	settle()

	agentCalls := func() int {
		n := 0
		for _, c := range dialer.Calls() {
			if c == "gateway:45800" {
				n++
			}
		}
		return n
	}

	// Initial run probed the agent once.
	if got := agentCalls(); got != 1 {
		t.Fatalf("initial agent calls = %d, want 1", got)
	}
	// Normal 10 s tick does NOT re-probe a healthy agent.
	clk.Advance(monitor.PathTunnelInterval)
	settle()
	if got := agentCalls(); got != 1 {
		t.Fatalf("healthy agent re-probed on 10 s tick: calls = %d", got)
	}

	// Kicking SourceGateway invalidates the agent cache so the kicked run re-probes immediately.
	smp.Kick(monitor.SourceGateway)
	settle()
	clk.Advance(monitor.KickMinGap)
	waitFor(t, func() bool { return agentCalls() == 2 })
	settle()

	stop()
	<-done
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(time.Millisecond)
	}
}
