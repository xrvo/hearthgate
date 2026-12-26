package monitor_test

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
)

// trafficRig is a store, its clock and the VPS whose counters it is polled for.
type trafficRig struct {
	t      *testing.T
	clock  *fake.Clock
	store  *monitor.HistoryStore
	dir    string
	source string
	boot   time.Time // the VPS's boot
	start  time.Time // its wireguard container's start
	c      [4]uint64 // tunnel rx, tx, interface rx, tx
}

func newTrafficRig(t *testing.T) *trafficRig {
	r := &trafficRig{t: t, clock: fake.NewClock(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)), dir: filepath.Join(t.TempDir(), "metrics"), source: "a"}
	r.boot = r.clock.Now().Add(-100 * time.Hour)
	r.start = r.boot.Add(time.Minute)
	r.c = [4]uint64{1e9, 1e8, 5e9, 5e9}
	r.open()
	return r
}

func (r *trafficRig) open() {
	r.store = monitor.NewHistoryStore(monitor.StoreOptions{Dir: r.dir, Clock: r.clock, HistoryDays: 30, Logf: r.t.Logf})
	if err := r.store.LoadError(); err != nil {
		r.t.Fatal(err)
	}
}

func (r *trafficRig) sample() monitor.EdgeSample {
	now := r.clock.Now()
	return monitor.EdgeSample{At: now, Installed: true, Source: r.source, Uptime: now.Sub(r.boot),
		Containers:     []monitor.EdgeContainer{{Service: "wireguard", Running: true, Started: r.start}},
		HasTunnelBytes: true, TunnelRx: r.c[0], TunnelTx: r.c[1],
		HasNet: true, NetRx: r.c[2], NetTx: r.c[3]}
}

// after lets d pass, in which the counters gain g, and polls.
func (r *trafficRig) after(d time.Duration, g [4]uint64) {
	r.clock.Advance(d)
	for i := range g {
		r.c[i] += g[i]
	}
	r.store.AddEdge(r.sample())
}

// sums are the four series added up over the last days days.
func (r *trafficRig) sums(days int) [4]float64 {
	to := r.clock.Now().Truncate(time.Hour).Add(time.Hour)
	var out [4]float64
	for i, m := range []monitor.Metric{monitor.MetricDataOut, monitor.MetricDataIn, monitor.MetricVPSReceived, monitor.MetricVPSSent} {
		for _, p := range r.store.Range(monitor.Series{Metric: m}, to.Add(-time.Duration(days)*24*time.Hour), to, time.Hour) {
			out[i] += p.V
		}
	}
	return out
}

func (r *trafficRig) want(what string, days int, want [4]float64) {
	r.t.Helper()
	got := r.sums(days)
	for i := range got {
		if math.Abs(got[i]-want[i]) > 1 {
			r.t.Errorf("%s: series %d = %.0f, want %.0f", what, i, got[i], want[i])
		}
	}
}

func TestTrafficCountsWhatTheCountersGain(t *testing.T) {
	r := newTrafficRig(t)
	r.store.AddEdge(r.sample())
	r.want("the first poll says nothing about when", 1, [4]float64{})
	r.after(5*time.Minute, [4]uint64{1000, 200, 1201, 1301})
	r.after(5*time.Minute, [4]uint64{7, 0, 0, 1})
	r.want("two polls", 1, [4]float64{1007, 200, 1201, 1302})

	// Spread over the minutes between the polls.
	now := r.clock.Now()
	for _, p := range r.store.Range(monitor.Series{Metric: monitor.MetricDataOut}, now.Add(-10*time.Minute), now.Add(-5*time.Minute), time.Minute) {
		if p.V != 200 || p.N != 1 {
			t.Errorf("minute %s = %+v, want 200", p.T.Format("15:04"), p)
		}
	}
	if p := r.store.Range(monitor.Series{Metric: monitor.MetricDataOut, Hostname: "x"}, now.Add(-time.Hour), now, time.Hour); p[0].N != 0 {
		t.Error("a hostname has traffic")
	}
}

func TestTrafficRestarts(t *testing.T) {
	r := newTrafficRig(t)
	r.store.AddEdge(r.sample())

	// The container restarted: its counters count from zero, the VPS's go on.
	r.start = r.clock.Now().Add(2 * time.Minute)
	r.c[0], r.c[1] = 0, 0
	r.after(5*time.Minute, [4]uint64{300, 30, 400, 400})
	r.want("container restart", 1, [4]float64{300, 30, 400, 400})

	// More than before the restart, all the same.
	r.start = r.clock.Now().Add(time.Minute)
	r.c[0], r.c[1] = 0, 0
	r.after(5*time.Minute, [4]uint64{1000, 100, 0, 0})
	r.want("container restart, busier", 1, [4]float64{1300, 130, 400, 400})

	// The VPS rebooted.
	r.boot = r.clock.Now().Add(time.Minute)
	r.start = r.boot.Add(time.Minute)
	r.c = [4]uint64{}
	r.after(5*time.Minute, [4]uint64{10, 1, 20, 20})
	r.want("reboot", 1, [4]float64{1310, 131, 420, 420})

	// The tunnel's counters can't be read once, nor the container's start.
	r.clock.Advance(5 * time.Minute)
	s := r.sample()
	s.HasTunnelBytes, s.TunnelRx, s.TunnelTx = false, 0, 0
	r.store.AddEdge(s)
	r.after(5*time.Minute, [4]uint64{5, 5, 5, 5})
	r.clock.Advance(5 * time.Minute)
	s = r.sample()
	s.Containers = nil
	r.store.AddEdge(s)
	r.after(5*time.Minute, [4]uint64{})
	r.want("a poll without readings", 1, [4]float64{1315, 136, 425, 425})
}

func TestTrafficOfAnotherVPSIsNotCounted(t *testing.T) {
	r := newTrafficRig(t)
	r.store.AddEdge(r.sample())
	r.source, r.boot, r.start = "b", r.boot.Add(-1000*time.Hour), r.start.Add(-1000*time.Hour)
	r.after(5*time.Minute, [4]uint64{1e12, 1e12, 1e12, 1e12})
	r.want("another address", 1, [4]float64{})
	r.after(5*time.Minute, [4]uint64{1, 2, 3, 4})
	r.want("and from then on", 1, [4]float64{1, 2, 3, 4})

	// Another machine behind the same name: it booted at another time.
	r.boot = r.boot.Add(500 * time.Hour)
	r.after(5*time.Minute, [4]uint64{0, 0, 1e12, 1e12})
	r.want("another machine", 1, [4]float64{1, 2, 3, 4})
}

func TestTrafficWhileHearthgateWasStopped(t *testing.T) {
	r := newTrafficRig(t)
	r.store.AddEdge(r.sample())
	if err := r.store.Save(); err != nil {
		t.Fatal(err)
	}
	r.clock.Advance(3*24*time.Hour - 5*time.Minute)
	r.open()
	r.after(5*time.Minute, [4]uint64{72000, 7200, 144000, 144000})
	r.want("all of it", 4, [4]float64{72000, 7200, 144000, 144000})
	if got := r.sums(1); got[0] < 23000 || got[0] > 25000 {
		t.Errorf("the last day has %.0f of 72000 over three days", got[0])
	}
	if err := r.store.Save(); err != nil {
		t.Fatal(err)
	}
	r.open()
	r.want("saved", 4, [4]float64{72000, 7200, 144000, 144000})
}

// A month has 31 days and the history can be 30: the traffic stays longer.
func TestTrafficOutlivesAShortHistory(t *testing.T) {
	r := newTrafficRig(t)
	r.store.AddEdge(r.sample())
	r.after(time.Hour, [4]uint64{100, 100, 100, 100})
	r.after(31*24*time.Hour, [4]uint64{})
	r.want("31 days on", 32, [4]float64{100, 100, 100, 100})
	r.after(3*24*time.Hour, [4]uint64{})
	r.want("34 days on", 36, [4]float64{})
}

func TestTrafficHostileCounters(t *testing.T) {
	r := newTrafficRig(t)
	r.c = [4]uint64{}
	r.store.AddEdge(r.sample())
	for range 40 { // the most a counter can say, again and again
		r.start = r.start.Add(time.Second)
		r.c = [4]uint64{1 << 60, 1 << 60, 1 << 60, 1 << 60}
		r.after(time.Second, [4]uint64{})
	}
	r.c = [4]uint64{math.MaxUint64, 0, math.MaxUint64, 0}
	r.after(time.Minute, [4]uint64{})
	for i, v := range r.sums(1) {
		if v < 0 || math.IsInf(v, 0) || math.IsNaN(v) {
			t.Errorf("series %d = %v", i, v)
		}
	}
	if err := r.store.Save(); err != nil {
		t.Fatal(err)
	}
	r.open()
}

// A history saved before there were traffic series loads.
func TestTrafficOlderSnapshot(t *testing.T) {
	r := newTrafficRig(t)
	r.store.AddProbe(monitor.ProbeSample{Hostname: "a.example", At: r.clock.Now(), Up: true})
	if err := r.store.Save(); err != nil {
		t.Fatal(err)
	}
	raw := readGzip(t, filepath.Join(r.dir, monitor.SnapshotName))
	for _, k := range []string{`"traffic"`, `"counts"`} {
		if bytes.Contains(raw, []byte(k)) {
			t.Errorf("a history without traffic has %s", k)
		}
	}
	r.open()
	if _, err := os.Stat(filepath.Join(r.dir, monitor.SnapshotName+".corrupt")); err == nil {
		t.Error("it was refused")
	}
}

func TestTunnelUptimeStartsWithTheFirstSuccess(t *testing.T) {
	r := newTrafficRig(t)
	add := func(st monitor.TunnelStatus) {
		r.clock.Advance(time.Minute)
		r.store.AddGateway(monitor.GatewaySample{At: r.clock.Now(), Status: st})
	}
	ratio := func() (float64, int) {
		p := r.store.Range(monitor.Series{Metric: monitor.MetricTunnelUp}, r.clock.Now().Add(-time.Hour), r.clock.Now().Add(time.Hour), 2*time.Hour)
		return p[0].V, p[0].N
	}
	add(monitor.TunnelDown)
	add(monitor.TunnelDown)
	if _, n := ratio(); n != 0 {
		t.Errorf("the setup counts: %d samples", n)
	}
	add(monitor.TunnelUp)
	add(monitor.TunnelDown)
	if err := r.store.Save(); err != nil {
		t.Fatal(err)
	}
	r.open()
	add(monitor.TunnelDown)
	add(monitor.TunnelUp)
	if v, n := ratio(); v != 0.5 || n != 4 {
		t.Errorf("up = %v of %d, want half of 4", v, n)
	}
}
