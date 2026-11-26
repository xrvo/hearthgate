package monitor_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
)

var dayStart = time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC)

// testGateway is a status file read at the clock's time, with the tunnel
// up unless down is set.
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
	return monitor.GatewaySample{At: now, Written: now, WG0Up: !g.down.Load(), FirewallLoaded: true,
		HasHandshake: true, HandshakeAge: 30 * time.Second, RxBytes: uint64(g.reads.Load()) * 1000}, nil
}

// testLog counts one request for a.example.com in each Collect's minute.
type testLog struct {
	clk      monitor.Clock
	collects atomic.Int64
	closed   atomic.Bool
}

func (l *testLog) Collect(ctx context.Context, cfg *config.Config) ([]monitor.TrafficSample, error) {
	l.collects.Add(1)
	return []monitor.TrafficSample{{Hostname: "a.example.com", Minute: l.clk.Now().Truncate(time.Minute),
		ByClass: [5]uint64{0, 1}}}, nil
}

func (l *testLog) Close() error { l.closed.Store(true); return nil }

// testEdge is fake.EdgePoll stamped with the clock's time once it holds the
// lock, with a Close like *EdgePoller's.
type testEdge struct {
	fake.EdgePoll
	clk    monitor.Clock
	ats    []time.Time
	closes atomic.Int64
	mu     sync.Mutex
}

func (e *testEdge) Poll(ctx context.Context, cfg *config.Config, paths []string) (monitor.EdgeSample, error) {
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
	cfg   atomic.Pointer[config.Config]
	probe *fake.Probe
	gw    *testGateway
	log   *testLog
	edge  *testEdge
	lock  *monitor.OpLock
	smp   *monitor.Sampler
	done  chan struct{}
	stop  context.CancelFunc
	loops int
}

func testConfig(ssh string, hosts ...string) *config.Config {
	cfg := &config.Config{Traffic: true, SSH: ssh, TLSCA: "letsencrypt", Agents: []config.Agent{{Name: "hub", Listen: 51821}}}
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
	r := &rig{t: t, ctx: ctx, clk: clk, lock: new(monitor.OpLock), done: make(chan struct{}), loops: 4}
	r.store = monitor.NewHistoryStore(monitor.StoreOptions{Clock: clk, Logf: t.Logf})
	r.cfg.Store(testConfig("deploy@vps", "a.example.com", "b.example.com"))
	r.probe = &fake.Probe{Clock: clk}
	r.gw = &testGateway{clk: clk}
	r.log = &testLog{clk: clk}
	r.edge = &testEdge{clk: clk}
	r.edge.Lock = r.lock
	r.edge.Set(monitor.EdgeSample{Installed: true, Load1: 0.5}, nil)
	opts := monitor.SamplerOptions{
		Store: r.store,
		Config: func() (*config.Config, error) {
			if c := r.cfg.Load(); c != nil {
				return c, nil
			}
			return nil, errors.New("not set up")
		},
		Probe: r.probe, Gateway: r.gw, AccessLog: r.log, Edge: r.edge,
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
	r.start(4)

	waiting := 4
	for r.clk.Now().Before(dayStart.Add(24 * time.Hour)) {
		if r.clk.Now().Add(10 * time.Second).Equal(at(3, 5)) {
			// The 03:05 poll will wait for the lock, not for the clock.
			waiting = 3
		}
		r.step(waiting)
		switch now := r.clk.Now(); {
		case now.Equal(at(3, 0)):
			// An operation starts: the edge poll waits for it, the rest go on.
			if !r.lock.TryLock() {
				t.Fatal("the OpLock is held between polls")
			}
		case now.Equal(at(3, 10)):
			r.lock.Unlock()
			waiting = 4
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
	// The status file and the access log: every 10 s, operation or not.
	if n := r.gw.reads.Load(); n != 8641 {
		t.Errorf("status file read %d times; want 8641", n)
	}
	if n := r.log.collects.Load(); n != 8641 {
		t.Errorf("access log read %d times; want 8641", n)
	}
	if !r.log.closed.Load() {
		t.Error("the access log wasn't closed when Run returned")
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
		t.Errorf("the SSH master was closed %d times; want once, at the end", r.edge.closes.Load())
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
	if v, _ := sum(monitor.MetricRequests, "a.example.com"); v < 8000 {
		t.Errorf("a's requests over the day: %v; want about 8640", v)
	}
	if _, ok := r.store.LatestEdge(); !ok {
		t.Error("no edge sample in the store")
	}
	// The settings were saved to web-data.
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
	cfg := func() (*config.Config, error) { return testConfig(""), nil }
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
		Config: func() (*config.Config, error) { return nil, errors.New("no") },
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
	r.start(3) // the edge loop waits for a kick, not the clock
	if n := len(r.edge.times()); n != 0 {
		t.Fatalf("an edge poll set to 'only when asked' ran %d times at start", n)
	}
	r.smp.Kick(monitor.SourceEdge)
	waitFor(t, func() bool { return len(r.edge.times()) == 1 })
	r.settle(3)

	// A second kick within KickMinGap waits for the gap.
	r.smp.Kick(monitor.SourceEdge)
	r.settle(4)
	if n := len(r.edge.times()); n != 1 {
		t.Fatalf("a kick right after a run ran at once (%d polls)", n)
	}
	r.clk.Advance(monitor.KickMinGap)
	waitFor(t, func() bool { return len(r.edge.times()) == 2 })
	r.settle(3)

	// Kicking the probe runs it before its minute is up.
	before, _ := probesOf(r.probe, "a.example.com")
	r.clk.Advance(monitor.KickMinGap)
	r.settle(3)
	r.smp.Kick(monitor.SourceProbe)
	waitFor(t, func() bool { n, _ := probesOf(r.probe, "a.example.com"); return n == before+1 })
	r.smp.Kick("nonsense") // ignored
	r.finish()
}

func TestSamplerSSHChangeEndsMaster(t *testing.T) {
	r := newRig(t, false)
	r.start(4)
	r.cfg.Store(testConfig("", "a.example.com", "b.example.com")) // SSH switched off
	r.step(4)
	waitFor(t, func() bool { return r.edge.closes.Load() == 1 })
	polls := len(r.edge.times())
	for range 31 { // past the next 5-minute poll
		r.step(4)
	}
	if n := len(r.edge.times()); n != polls {
		t.Errorf("polled the edge without edge.ssh (%d → %d)", polls, n)
	}
	r.cfg.Store(testConfig("other@vps", "a.example.com")) // on again, and b no longer published
	r.step(4)
	waitFor(t, func() bool { return r.edge.closes.Load() == 2 })
	r.finish()
	if r.edge.closes.Load() != 3 {
		t.Errorf("closed %d times; want once more at the end", r.edge.closes.Load())
	}
}

func TestSamplerNotSetUp(t *testing.T) {
	r := newRig(t, false)
	r.cfg.Store(nil)
	bad := error(monitor.ErrInvalidStatusFile)
	r.gw.err.Store(&bad)
	r.start(4)
	for range 12 {
		r.step(4)
	}
	r.finish()
	if len(r.probe.Calls()) != 0 || r.log.collects.Load() != 0 || len(r.edge.times()) != 0 {
		t.Error("sampled without a configuration")
	}
	if _, ok := r.store.LatestGateway(); ok {
		t.Error("recorded an invalid status file")
	}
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

// monitoring.traffic gates the access log: off, it is not read and nothing
// is recorded (gaps, not "no requests"); on again, it is read and recorded.
func TestSamplerTrafficOffRecordsNothing(t *testing.T) {
	r := newRig(t, false)
	off := testConfig("deploy@vps", "a.example.com")
	off.Traffic = false
	r.cfg.Store(off)
	r.start(4)
	for range 12 {
		r.step(4)
	}
	if n := r.log.collects.Load(); n != 0 {
		t.Errorf("read the access log %d times with traffic off", n)
	}
	on := testConfig("deploy@vps", "a.example.com")
	r.cfg.Store(on)
	for range 6 {
		r.step(4)
	}
	waitFor(t, func() bool { return r.log.collects.Load() >= 5 })
	r.cfg.Store(off)
	r.step(4)
	n := r.log.collects.Load()
	for range 6 {
		r.step(4)
	}
	if got := r.log.collects.Load(); got != n {
		t.Errorf("read the access log after traffic went off (%d → %d)", n, got)
	}
	r.finish()
}
