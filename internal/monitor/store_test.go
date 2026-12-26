package monitor_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
)

// t0 is on the hour, so hourly steps line up with the slots.
var t0 = time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)

type logs struct {
	mu    sync.Mutex
	lines []string
}

func (l *logs) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logs) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines, "\n")
}

func newStore(t *testing.T, dir string, clk monitor.Clock) (*monitor.HistoryStore, *logs) {
	t.Helper()
	l := &logs{}
	s := monitor.NewHistoryStore(monitor.StoreOptions{Dir: dir, Clock: clk, Logf: l.logf})
	return s, l
}

func near(a, b float64) bool { return math.Abs(a-b) <= 1e-6*math.Max(1, math.Abs(b)) }

func checkPoints(t *testing.T, what string, got []monitor.Point, wantV []float64, wantN []int) {
	t.Helper()
	if len(got) != len(wantN) {
		t.Fatalf("%s: %d points, want %d", what, len(got), len(wantN))
	}
	for i, p := range got {
		if p.N != wantN[i] || !near(p.V, wantV[i]) {
			t.Errorf("%s[%d] at %s: V %g N %d, want V %g N %d", what, i, p.T.Format(time.RFC3339), p.V, p.N, wantV[i], wantN[i])
		}
		if math.IsNaN(p.V) || math.IsInf(p.V, 0) {
			t.Errorf("%s[%d]: V is %g", what, i, p.V)
		}
	}
}

func repeat[T any](v T, n int) []T {
	out := make([]T, n)
	for i := range out {
		out[i] = v
	}
	return out
}

// fillProbes records one probe a minute for the two hours before t0, three
// in four up, each with a 10 ms connect time.
func fillProbes(s *monitor.HistoryStore, host string) {
	for i := range 120 {
		s.AddProbe(monitor.ProbeSample{
			Hostname: host,
			At:       t0.Add(time.Duration(i-120) * time.Minute),
			Up:       i%4 != 3,
			Connect:  10 * time.Millisecond,
		})
	}
}

// TestStoreRollup checks that minute slots add up to the hourly ones, and
// that a step longer than a minute combines the slots as each Metric says.
func TestStoreRollup(t *testing.T) {
	clk := fake.NewClock(t0)
	s, _ := newStore(t, "", clk)
	fillProbes(s, "app.example.com")
	avail := monitor.Series{Metric: monitor.MetricAvailability, Hostname: "app.example.com"}

	got := s.Range(avail, t0.Add(-2*time.Hour), t0, time.Minute)
	wantV := make([]float64, 120)
	for i := range wantV {
		if i%4 != 3 {
			wantV[i] = 1
		}
	}
	checkPoints(t, "minutes", got, wantV, repeat(1, 120))

	checkPoints(t, "hours", s.Range(avail, t0.Add(-2*time.Hour), t0, time.Hour), []float64{0.75, 0.75}, []int{60, 60})
	checkPoints(t, "20 min", s.Range(avail, t0.Add(-40*time.Minute), t0, 20*time.Minute), []float64{0.75, 0.75}, []int{20, 20})
	conn := monitor.Series{Metric: monitor.MetricConnect, Hostname: "app.example.com"}
	checkPoints(t, "connect", s.Range(conn, t0.Add(-2*time.Hour), t0, time.Hour), []float64{0.01, 0.01}, []int{60, 60})

	// Past DetailRetention only the hourly slots answer: the same hourly
	// numbers, and at a minute step the hour lands on the minute it starts
	// in, the rest are gaps.
	clk.Advance(monitor.DetailRetention + time.Hour)
	checkPoints(t, "hours later", s.Range(avail, t0.Add(-2*time.Hour), t0, time.Hour), []float64{0.75, 0.75}, []int{60, 60})
	wantV, wantN := make([]float64, 120), make([]int, 120)
	wantV[0], wantN[0], wantV[60], wantN[60] = 0.75, 60, 0.75, 60
	checkPoints(t, "minutes later", s.Range(avail, t0.Add(-2*time.Hour), t0, time.Minute), wantV, wantN)

	// The other series are combined too: tunnel, edge.
	s2, _ := newStore(t, "", fake.NewClock(t0))
	for i, st := range []monitor.TunnelStatus{monitor.TunnelUp, monitor.TunnelOldFiles, monitor.TunnelUp} {
		s2.AddGateway(monitor.GatewaySample{At: t0.Add(time.Duration(i-3) * time.Minute), Status: st})
	}
	s2.AddGateway(monitor.GatewaySample{At: t0.Add(-30 * time.Second), Status: monitor.TunnelNoInterface})
	whole := func(m monitor.Metric) []monitor.Point {
		return s2.Range(monitor.Series{Metric: m}, t0.Add(-time.Hour), t0, time.Hour)
	}
	// Up and old files count as up; no interface counts as down.
	checkPoints(t, "tunnel up", whole(monitor.MetricTunnelUp), []float64{0.75}, []int{4})

	for i, load := range []float64{1, 3} {
		s2.AddEdge(monitor.EdgeSample{
			At: t0.Add(time.Duration(i-2) * time.Minute), Installed: true, HasLoad: true, Load1: load,
			MemTotal: 100, MemAvailable: uint64(80 - 40*i), DiskTotal: 100, DiskAvailable: 90,
		})
	}
	s2.AddEdge(monitor.EdgeSample{At: t0.Add(-time.Minute), Installed: false})
	checkPoints(t, "load", whole(monitor.MetricEdgeLoad), []float64{2}, []int{2})
	checkPoints(t, "mem", whole(monitor.MetricEdgeMemUsed), []float64{0.6}, []int{2})
	checkPoints(t, "disk", whole(monitor.MetricEdgeDiskUsed), []float64{0.1}, []int{2})
	if got := s2.Range(monitor.Series{Metric: monitor.MetricTunnelUp, Hostname: "app.example.com"}, t0.Add(-time.Hour), t0, time.Hour); got[0].N != 0 {
		t.Errorf("a tunnel series with a hostname has data: %+v", got)
	}
}

// TestStoreRingWrap checks that minute slots expire after DetailRetention,
// hourly slots and events after the history length, and that a slot that
// wrapped never mixes old data into new.
func TestStoreRingWrap(t *testing.T) {
	clk := fake.NewClock(t0)
	s, _ := newStore(t, "", clk)
	host := "app.example.com"
	avail := monitor.Series{Metric: monitor.MetricAvailability, Hostname: host}
	s.AddProbe(monitor.ProbeSample{Hostname: host, At: t0.Add(-time.Minute), Up: true})
	s.AddEvent(monitor.Event{At: t0.Add(-time.Minute), Kind: monitor.EventHostnameDown, Hostname: host})

	// Two days later the same minute of the day holds only the new sample.
	clk.Advance(monitor.DetailRetention)
	s.AddProbe(monitor.ProbeSample{Hostname: host, At: clk.Now().Add(-time.Minute), Up: false})
	checkPoints(t, "new minute", s.Range(avail, clk.Now().Add(-time.Minute), clk.Now(), time.Minute), []float64{0}, []int{1})
	checkPoints(t, "old minute", s.Range(avail, t0.Add(-time.Minute), t0, time.Minute), []float64{0}, []int{0})
	checkPoints(t, "old hour", s.Range(avail, t0.Add(-time.Hour), t0, time.Hour), []float64{1}, []int{1})

	// 30 days: the hour and the event are still there for 90 days of
	// history, and gone as soon as the history is cut to 30.
	clk.Advance(30*24*time.Hour - monitor.DetailRetention + time.Hour)
	s.AddProbe(monitor.ProbeSample{Hostname: host, At: clk.Now(), Up: true})
	if len(s.Events(t0.Add(-time.Hour), clk.Now())) != 1 {
		t.Fatal("event dropped before the history length")
	}
	checkPoints(t, "hour at 30 days", s.Range(avail, t0.Add(-time.Hour), t0, time.Hour), []float64{1}, []int{1})
	s.SetHistoryDays(30)
	checkPoints(t, "hour cut to 30 days", s.Range(avail, t0.Add(-time.Hour), t0, time.Hour), []float64{0}, []int{0})
	if ev := s.Events(t0.Add(-time.Hour), clk.Now()); len(ev) != 0 {
		t.Fatalf("event kept past the history length: %+v", ev)
	}

}

// TestStoreHistoryLength90 checks the default history length on its own
// clock: hours and events last 90 days and no longer.
func TestStoreHistoryLength90(t *testing.T) {
	clk := fake.NewClock(t0)
	s, _ := newStore(t, "", clk)
	host := "app.example.com"
	avail := monitor.Series{Metric: monitor.MetricAvailability, Hostname: host}
	s.AddProbe(monitor.ProbeSample{Hostname: host, At: t0.Add(-time.Minute), Up: true})
	s.AddEvent(monitor.Event{At: t0.Add(-time.Minute), Kind: monitor.EventHostnameUp, Hostname: host})

	clk.Advance(89 * 24 * time.Hour)
	checkPoints(t, "at 89 days", s.Range(avail, t0.Add(-time.Hour), t0, time.Hour), []float64{1}, []int{1})
	clk.Advance(24*time.Hour + time.Hour)
	s.AddProbe(monitor.ProbeSample{Hostname: host, At: clk.Now(), Up: false})
	checkPoints(t, "at 90 days", s.Range(avail, t0.Add(-time.Hour), t0, time.Hour), []float64{0}, []int{0})
	if ev := s.Events(time.Time{}, clk.Now()); len(ev) != 0 {
		t.Fatalf("event kept past 90 days: %+v", ev)
	}
}

// TestStoreQuantiles checks p50 and p95 from the latency histograms of probe
// TLS times, interpolated inside the bucket.
func TestStoreQuantiles(t *testing.T) {
	clk := fake.NewClock(t0)
	s, _ := newStore(t, "", clk)
	host := "app.example.com"
	// Nine at 3 ms (bucket [2, 4) ms) and one at 100 ms (bucket [64, 128) ms).
	for i := range 10 {
		tls := 3 * time.Millisecond
		if i == 9 {
			tls = 100 * time.Millisecond
		}
		s.AddProbe(monitor.ProbeSample{Hostname: host, At: t0.Add(time.Duration(i-10) * time.Minute), Up: true, TLS: tls})
	}
	r := func(m monitor.Metric, h string) []monitor.Point {
		return s.Range(monitor.Series{Metric: m, Hostname: h}, t0.Add(-time.Hour), t0, time.Hour)
	}
	// p50: rank 5 of the 9 in [2, 4) ms: 2 + 2×5/9 ms. p95: rank 9.5, half
	// way into [64, 128) ms.
	checkPoints(t, "tls p50", r(monitor.MetricTLSP50, host), []float64{(2 + 2*5.0/9) / 1000}, []int{10})
	checkPoints(t, "tls p95", r(monitor.MetricTLSP95, host), []float64{0.096}, []int{10})
	checkPoints(t, "tls mean", r(monitor.MetricTLS, host), []float64{0.0127}, []int{10})

	// Half under 1 ms, half in the open last bucket.
	slow := "slow.example.com"
	for i := range 10 {
		tls := 500 * time.Microsecond
		if i >= 5 {
			tls = 20 * time.Second
		}
		s.AddProbe(monitor.ProbeSample{Hostname: slow, At: t0.Add(time.Duration(i-10) * time.Minute), Up: true, TLS: tls})
	}
	checkPoints(t, "tls p50 low", r(monitor.MetricTLSP50, slow), []float64{0.001}, []int{10})
	// The last bucket has no upper bound: it reports its lower one.
	checkPoints(t, "tls p95 open", r(monitor.MetricTLSP95, slow), []float64{16.384}, []int{10})

	// No samples: no quantile, a gap.
	checkPoints(t, "tls p95 empty", r(monitor.MetricTLSP95, "other.example.com"), []float64{0}, []int{0})
}

func TestStoreRangeArguments(t *testing.T) {
	s, _ := newStore(t, "", fake.NewClock(t0))
	sr := monitor.Series{Metric: monitor.MetricTunnelUp}
	for _, c := range []struct {
		name     string
		from, to time.Time
		step     time.Duration
	}{
		{"zero step", t0, t0.Add(time.Hour), 0},
		{"partial minute", t0, t0.Add(time.Hour), 90 * time.Second},
		{"to before from", t0, t0.Add(-time.Hour), time.Minute},
		{"empty", t0, t0, time.Minute},
		{"too many points", t0.Add(-monitor.MaxRangePoints * time.Minute), t0.Add(time.Minute), time.Minute},
	} {
		if got := s.Range(sr, c.from, c.to, c.step); got != nil {
			t.Errorf("%s: %d points, want nil", c.name, len(got))
		}
	}
	if got := s.Range(sr, t0.Add(-90*time.Second), t0, time.Minute); len(got) != 2 || !got[1].T.Equal(t0.Add(-30*time.Second)) {
		t.Errorf("unaligned from: %+v", got)
	}
}

// TestStoreNotifies checks that every write sends its Change bit, and
// Reset sends ChangeAll.
func TestStoreNotifies(t *testing.T) {
	s, _ := newStore(t, "", fake.NewClock(t0))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := s.Watch(ctx)
	for _, w := range []struct {
		want  monitor.Change
		write func()
	}{
		{monitor.ChangeProbe, func() { s.AddProbe(monitor.ProbeSample{Hostname: "a.example.com", At: t0}) }},
		{monitor.ChangeGateway, func() { s.AddGateway(monitor.GatewaySample{At: t0}) }},
		{monitor.ChangeEdge, func() { s.AddEdge(monitor.EdgeSample{At: t0}) }},
		{monitor.ChangeEvents, func() { s.AddEvent(monitor.Event{At: t0, Kind: monitor.EventTunnelUp}) }},
		{monitor.ChangeRequests, func() { s.AddRequests(time.Time{}, t0, []string{"a.example.com"}, nil) }},
		{monitor.ChangeAll, s.Reset},
	} {
		w.write()
		select {
		case got := <-ch:
			if got != w.want {
				t.Errorf("got change %b, want %b", got, w.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no change %b after the write", w.want)
		}
	}
}

func TestStoreLatestAreCopies(t *testing.T) {
	s, _ := newStore(t, "", fake.NewClock(t0))
	if _, ok := s.LatestProbe("a.example.com"); ok {
		t.Fatal("latest probe before any")
	}
	if _, ok := s.LatestGateway(); ok {
		t.Fatal("latest gateway before any")
	}
	if _, ok := s.LatestEdge(); ok {
		t.Fatal("latest edge before any")
	}
	addrs := []string{"192.0.2.1"}
	s.AddProbe(monitor.ProbeSample{Hostname: "a.example.com", At: t0, DNSAddrs: addrs, Finding: &project.Finding{Message: "x"}})
	addrs[0] = "changed"
	p, _ := s.LatestProbe("a.example.com")
	p.Finding.Message = "changed"
	q, _ := s.LatestProbe("a.example.com")
	if q.DNSAddrs[0] != "192.0.2.1" || q.Finding.Message != "x" {
		t.Fatalf("latest probe shares memory: %+v", q)
	}
	s.AddEdge(monitor.EdgeSample{At: t0, Files: map[string]string{"a": "1"}})
	e, _ := s.LatestEdge()
	e.Files["a"] = "2"
	if e2, _ := s.LatestEdge(); e2.Files["a"] != "1" {
		t.Fatal("latest edge shares memory")
	}
}

// fill writes one of each kind of sample and an event.
func fill(s *monitor.HistoryStore) {
	fillProbes(s, "app.example.com")
	s.AddProbe(monitor.ProbeSample{
		Hostname: "app.example.com", At: t0, Up: false, TLS: 5 * time.Millisecond, CertExpiry: t0.Add(60 * 24 * time.Hour),
		DNS: monitor.DNSElsewhere, DNSAddrs: []string{"203.0.113.77"},
		Finding: &project.Finding{Message: "secret-finding-text 203.0.113.77"},
	})
	s.AddGateway(monitor.GatewaySample{At: t0.Add(-time.Minute), Status: monitor.TunnelUp})
	s.AddGateway(monitor.GatewaySample{At: t0, Status: monitor.TunnelDown})
	s.AddEdge(monitor.EdgeSample{At: t0, Installed: true, HasLoad: true, Load1: 0.5, MemTotal: 10, MemAvailable: 5, Files: map[string]string{"caddy/Caddyfile": "abc"}})
	s.AddEvent(monitor.Event{At: t0.Add(-time.Hour), Kind: monitor.EventHostnameDown, Hostname: "app.example.com", Hop: project.HopApp, Message: "502"})
	s.AddEvent(monitor.Event{At: t0, Kind: monitor.EventDNSChanged, Hostname: "app.example.com", Addrs: []string{"198.51.100.1"}})
}

var everySeries = []monitor.Series{
	{Metric: monitor.MetricAvailability, Hostname: "app.example.com"},
	{Metric: monitor.MetricConnect, Hostname: "app.example.com"},
	{Metric: monitor.MetricTLSP95, Hostname: "app.example.com"},
	{Metric: monitor.MetricCertExpiry, Hostname: "app.example.com"},
	{Metric: monitor.MetricTunnelUp},
	{Metric: monitor.MetricEdgeLoad},
	{Metric: monitor.MetricEdgeMemUsed},
}

func readGzip(t *testing.T, path string) []byte {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestStorePersistRoundTrip checks that a saved history reads back the
// same, that the same history saves to the same bytes, and that the file
// holds no addresses or finding text.
func TestStorePersistRoundTrip(t *testing.T) {
	dir := t.TempDir()
	clk := fake.NewClock(t0.Add(time.Minute))
	s, l := newStore(t, dir, clk)
	fill(s)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, monitor.SnapshotName)
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m&0o077 != 0 && runtime.GOOS != "windows" {
		t.Errorf("snapshot mode %v, want no group or other access", m)
	}
	raw := readGzip(t, path)
	for _, leak := range []string{"203.0.113.77", "secret-finding-text", "caddy/Caddyfile"} {
		if bytes.Contains(raw, []byte(leak)) {
			t.Errorf("snapshot holds %q", leak)
		}
	}
	if !bytes.Contains(raw, []byte("198.51.100.1")) {
		t.Error("snapshot lost the event's DNS answer, which the contract keeps")
	}

	back, l2 := newStore(t, dir, clk)
	if err := back.LoadError(); err != nil {
		t.Fatalf("load: %v (log: %s)", err, l2)
	}
	from, to := t0.Add(-3*time.Hour), t0.Add(time.Minute)
	for _, sr := range everySeries {
		for _, step := range []time.Duration{time.Minute, time.Hour} {
			a, b := s.Range(sr, from, to, step), back.Range(sr, from, to, step)
			if fmt.Sprint(a) != fmt.Sprint(b) {
				t.Errorf("%v at %v differs after a round trip:\n%v\n%v", sr, step, a, b)
			}
		}
		n := 0
		for _, p := range back.Range(sr, from, to, time.Hour) {
			n += p.N
		}
		if n == 0 {
			t.Errorf("%v has no data after a round trip", sr)
		}
	}
	if a, b := s.Events(time.Time{}, to), back.Events(time.Time{}, to); fmt.Sprint(a) != fmt.Sprint(b) || len(b) != 2 {
		t.Errorf("events differ after a round trip:\n%+v\n%+v", a, b)
	}
	if _, ok := back.LatestProbe("app.example.com"); ok {
		t.Error("the latest probe was persisted")
	}

	// The tunnel series carries on after a load.
	back.AddGateway(monitor.GatewaySample{At: t0.Add(time.Minute), Status: monitor.TunnelUp})
	checkPoints(t, "tunnel up after load", back.Range(monitor.Series{Metric: monitor.MetricTunnelUp}, t0.Add(time.Minute), t0.Add(2*time.Minute), time.Minute), []float64{1}, []int{1})

	// Determinism: the same history in another directory, same bytes.
	dir2 := t.TempDir()
	s2, _ := newStore(t, dir2, fake.NewClock(t0.Add(time.Minute)))
	fill(s2)
	if err := s2.Save(); err != nil {
		t.Fatal(err)
	}
	b1, _ := os.ReadFile(path)
	b2, _ := os.ReadFile(filepath.Join(dir2, monitor.SnapshotName))
	if !bytes.Equal(b1, b2) {
		t.Error("the same history saved to different bytes")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
	if l.String() != "" {
		t.Errorf("unexpected log: %s", l)
	}
}

// TestStoreRunSaves checks the periodic save and the save on shutdown.
func TestStoreRunSaves(t *testing.T) {
	dir := t.TempDir()
	clk := fake.NewClock(t0)
	s, _ := newStore(t, dir, clk)
	path := filepath.Join(dir, monitor.SnapshotName)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()

	s.AddEvent(monitor.Event{At: t0, Kind: monitor.EventTunnelUp})
	if !clk.BlockUntil(ctx, 1) {
		t.Fatal("Run never waited")
	}
	clk.Advance(monitor.SaveInterval)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no snapshot after SaveInterval")
		}
		time.Sleep(10 * time.Millisecond)
	}

	s.AddEvent(monitor.Event{At: t0.Add(time.Second), Kind: monitor.EventTunnelDown})
	cancel()
	<-done
	back, _ := newStore(t, dir, clk)
	if ev := back.Events(time.Time{}, t0.Add(time.Hour)); len(ev) != 2 {
		t.Fatalf("shutdown save lost events: %+v", ev)
	}
}

func TestStoreResetRemovesSnapshot(t *testing.T) {
	dir := t.TempDir()
	clk := fake.NewClock(t0.Add(time.Minute))
	s, _ := newStore(t, dir, clk)
	fill(s)
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	s.Reset()
	if _, err := os.Stat(filepath.Join(dir, monitor.SnapshotName)); !os.IsNotExist(err) {
		t.Fatalf("snapshot still there after Reset: %v", err)
	}
	for _, sr := range everySeries {
		for _, p := range s.Range(sr, t0.Add(-3*time.Hour), t0.Add(time.Minute), time.Hour) {
			if p.N != 0 {
				t.Fatalf("%v has data after Reset", sr)
			}
		}
	}
	if len(s.Events(time.Time{}, t0.Add(time.Hour))) != 0 {
		t.Fatal("events after Reset")
	}
	if _, ok := s.LatestProbe("app.example.com"); ok {
		t.Fatal("latest probe after Reset")
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, monitor.SnapshotName)); !os.IsNotExist(err) {
		t.Fatal("Save after Reset wrote the emptied history back without a change")
	}
}

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	zw.Write([]byte(s))
	zw.Close()
	return b.Bytes()
}

// TestStoreCorruptSnapshot checks that a snapshot that is damaged, forged
// or inconsistent starts an empty history, says why, and is moved aside;
// and that the store then works.
func TestStoreCorruptSnapshot(t *testing.T) {
	// A real snapshot to damage.
	srcDir := t.TempDir()
	src, _ := newStore(t, srcDir, fake.NewClock(t0.Add(time.Minute)))
	fill(src)
	if err := src.Save(); err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(filepath.Join(srcDir, monitor.SnapshotName))
	if err != nil {
		t.Fatal(err)
	}
	badCRC := bytes.Clone(good)
	badCRC[len(badCRC)-5] ^= 0xff
	long := strings.Repeat("a", 300)
	many := make([]string, 0, 600)
	for i := range 600 {
		many = append(many, fmt.Sprintf(`"h%d.example.com":{"min":{},"hour":{}}`, i))
	}

	for _, c := range []struct {
		name string
		data []byte
	}{
		{"not gzip", []byte("hello")},
		{"empty", nil},
		{"truncated", good[:len(good)/2]},
		{"bad checksum", badCRC},
		{"gzip then junk", append(bytes.Clone(good), "junk"...)},
		{"not json", gz(t, "{")},
		{"json null", gz(t, "null")},
		{"unknown field", gz(t, `{"version":1,"evil":1}`)},
		{"wrong version", gz(t, `{"version":2}`)},
		{"no version", gz(t, `{}`)},
		{"two values", gz(t, `{"version":1}{"version":1}`)},
		{"keys out of order", gz(t, `{"version":1,"gateway":{"min":{"k":[29400000,29399999],"v":[{"n":1},{"n":1}]},"hour":{}}}`)},
		{"duplicate keys", gz(t, `{"version":1,"edge":{"min":{},"hour":{"k":[490000,490000],"v":[{"n":1},{"n":1}]}}}`)},
		{"lengths differ", gz(t, `{"version":1,"gateway":{"min":{"k":[29400000],"v":[]},"hour":{}}}`)},
		{"up over total", gz(t, `{"version":1,"probes":{"a.example.com":{"min":{"k":[29400000],"v":[{"n":1,"u":2,"h":[]}]},"hour":{}}}}`)},
		{"negative sum", gz(t, `{"version":1,"probes":{"a.example.com":{"min":{"k":[29400000],"v":[{"n":1,"cn":1,"c":-1,"h":[]}]},"hour":{}}}}`)},
		{"ratio over one", gz(t, `{"version":1,"edge":{"min":{"k":[29400000],"v":[{"n":1,"mn":1,"m":2}]},"hour":{}}}`)},
		{"count overflow", gz(t, `{"version":1,"gateway":{"min":{"k":[29400000],"v":[{"n":70000}]},"hour":{}}}`)},
		{"number overflow", gz(t, `{"version":1,"probes":{"a.example.com":{"min":{"k":[29400000],"v":[{"n":1,"cn":1,"c":1e999,"h":[]}]},"hour":{}}}}`)},
		{"empty hostname", gz(t, `{"version":1,"probes":{"":{"min":{},"hour":{}}}}`)},
		{"long hostname", gz(t, `{"version":1,"probes":{"`+long+`":{"min":{},"hour":{}}}}`)},
		{"null series", gz(t, `{"version":1,"probes":{"a.example.com":null}}`)},
		{"too many hostnames", gz(t, `{"version":1,"probes":{`+strings.Join(many, ",")+`}}`)},
		{"events out of order", gz(t, `{"version":1,"events":[{"at":"2026-11-20T12:00:00Z","kind":"tunnel.up"},{"at":"2026-11-20T11:00:00Z","kind":"tunnel.up"}]}`)},
		{"event without kind", gz(t, `{"version":1,"events":[{"at":"2026-11-20T12:00:00Z"}]}`)},
		{"event without time", gz(t, `{"version":1,"events":[{"kind":"tunnel.up"}]}`)},
		{"event message too long", gz(t, `{"version":1,"events":[{"at":"2026-11-20T12:00:00Z","kind":"operation","message":"`+strings.Repeat("x", 5000)+`"}]}`)},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, monitor.SnapshotName)
			if err := os.WriteFile(path, c.data, 0o600); err != nil {
				t.Fatal(err)
			}
			clk := fake.NewClock(t0.Add(time.Minute))
			s, l := newStore(t, dir, clk)
			if s.LoadError() == nil {
				t.Fatal("no load error")
			}
			if !strings.Contains(l.String(), "empty history") || !strings.Contains(l.String(), s.LoadError().Error()) {
				t.Errorf("log doesn't say why: %q", l)
			}
			if _, err := os.Stat(path + ".corrupt"); err != nil {
				t.Errorf("not moved aside: %v", err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Errorf("snapshot still in place: %v", err)
			}
			for _, sr := range everySeries {
				for _, p := range s.Range(sr, t0.Add(-3*time.Hour), t0.Add(time.Minute), time.Hour) {
					if p.N != 0 {
						t.Fatalf("%v has data from a corrupt snapshot", sr)
					}
				}
			}
			if ev := s.Events(time.Time{}, t0.Add(time.Hour)); len(ev) != 0 {
				t.Fatalf("events from a corrupt snapshot: %+v", ev)
			}

			// The store works and saves a good snapshot again.
			s.AddProbe(monitor.ProbeSample{Hostname: "a.example.com", At: t0, Up: true})
			if err := s.Save(); err != nil {
				t.Fatal(err)
			}
			back, _ := newStore(t, dir, clk)
			if back.LoadError() != nil {
				t.Fatalf("resaved snapshot doesn't load: %v", back.LoadError())
			}
			checkPoints(t, "resaved", back.Range(monitor.Series{Metric: monitor.MetricAvailability, Hostname: "a.example.com"}, t0, t0.Add(time.Minute), time.Minute), []float64{1}, []int{1})
		})
	}
}

// TestStoreSnapshotFromTheFuture checks that slots and events ahead of the
// clock (it was set back) are dropped on load rather than kept.
func TestStoreSnapshotFromTheFuture(t *testing.T) {
	dir := t.TempDir()
	later := fake.NewClock(t0.Add(7 * 24 * time.Hour))
	s, _ := newStore(t, dir, later)
	s.AddProbe(monitor.ProbeSample{Hostname: "a.example.com", At: later.Now(), Up: true})
	s.AddEvent(monitor.Event{At: later.Now(), Kind: monitor.EventTunnelUp})
	s.AddEvent(monitor.Event{At: t0.Add(-time.Hour), Kind: monitor.EventTunnelDown})
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	back, _ := newStore(t, dir, fake.NewClock(t0))
	if err := back.LoadError(); err != nil {
		t.Fatal(err)
	}
	if ev := back.Events(time.Time{}, t0.Add(30*24*time.Hour)); len(ev) != 1 || ev[0].Kind != monitor.EventTunnelDown {
		t.Errorf("events: %+v", ev)
	}
	avail := monitor.Series{Metric: monitor.MetricAvailability, Hostname: "a.example.com"}
	if p := back.Range(avail, later.Now(), later.Now().Add(time.Hour), time.Hour); p[0].N != 0 {
		t.Errorf("future slot kept: %+v", p)
	}
}

func TestStoreConcurrentUse(t *testing.T) {
	dir := t.TempDir()
	clk := fake.NewClock(t0)
	s, _ := newStore(t, dir, clk)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := s.Watch(ctx)
	go func() {
		for range ch {
		}
	}()
	var wg sync.WaitGroup
	for g := range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				at := t0.Add(-time.Duration(i) * time.Minute)
				switch g {
				case 0:
					s.AddProbe(monitor.ProbeSample{Hostname: "a.example.com", At: at, Up: true, TLS: time.Millisecond})
				case 1:
					s.AddGateway(monitor.GatewaySample{At: at, Status: monitor.TunnelUp})
				case 2:
					s.Range(monitor.Series{Metric: monitor.MetricTLSP95, Hostname: "a.example.com"}, t0.Add(-4*time.Hour), t0, time.Minute)
					s.Events(time.Time{}, t0)
				case 3:
					if i%50 == 0 {
						if err := s.Save(); err != nil {
							t.Error(err)
						}
					}
					s.AddEvent(monitor.Event{At: at, Kind: monitor.EventTunnelUp})
				}
			}
		}()
	}
	wg.Wait()
	if got := s.Range(monitor.Series{Metric: monitor.MetricAvailability, Hostname: "a.example.com"}, t0.Add(-4*time.Hour), t0.Add(time.Hour), 5*time.Hour); got[0].N != 200 {
		t.Errorf("probes counted: %+v", got)
	}
}

// TestStoreAddEventBoundsForReload verifies that AddEvent truncates
// oversized fields (including >8 KiB messages and oversized slices) to
// validEvents' limits so Save + reload never wipes history.json.gz.
func TestStoreAddEventBoundsForReload(t *testing.T) {
	dir := t.TempDir()
	clk := fake.NewClock(t0.Add(time.Minute))
	s, _ := newStore(t, dir, clk)

	manyAddrs := make([]string, 1500)
	for i := range manyAddrs {
		manyAddrs[i] = strings.Repeat("a", 5000)
	}
	manyFiles := make([]string, 1500)
	for i := range manyFiles {
		manyFiles[i] = strings.Repeat("f", 5000)
	}

	// Normal event plus an event exceeding every field limit (including multi-byte UTF-8).
	s.AddEvent(monitor.Event{At: t0.Add(-time.Minute), Kind: monitor.EventTunnelUp, Message: "normal"})
	s.AddEvent(monitor.Event{
		At:        t0,
		Kind:      monitor.EventKind(strings.Repeat("k", 200)),
		Hostname:  strings.Repeat("h", 400),
		Hop:       project.Hop(strings.Repeat("p", 200)),
		Message:   strings.Repeat("é", 5000), // 10,000 bytes (> 8 KiB)
		By:        strings.Repeat("b", 200),
		Operation: strings.Repeat("o", 200),
		Addrs:     manyAddrs,
		Files:     manyFiles,
	})
	// Empty-kind event must be ignored, and zero-time event gets clock.Now().
	s.AddEvent(monitor.Event{At: t0, Kind: ""})
	s.AddEvent(monitor.Event{Kind: monitor.EventTunnelDown, Message: "zero-time"})

	if err := s.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	back, l := newStore(t, dir, clk)
	if err := back.LoadError(); err != nil {
		t.Fatalf("reload wiped snapshot: %v (log: %s)", err, l)
	}
	if _, err := os.Stat(filepath.Join(dir, monitor.SnapshotName+".corrupt")); !os.IsNotExist(err) {
		t.Fatalf("unexpected .corrupt snapshot created: %v", err)
	}
	ev := back.Events(time.Time{}, t0.Add(time.Hour))
	if len(ev) != 3 {
		t.Fatalf("got %d events after reload, want 3: %+v", len(ev), ev)
	}
	if ev[0].Message != "normal" {
		t.Errorf("ev[0] = %+v", ev[0])
	}
	if len(ev[1].Message) > 4096 || !strings.HasSuffix(ev[1].Message, "…") {
		t.Errorf("ev[1].Message len=%d suffix ok=%v", len(ev[1].Message), strings.HasSuffix(ev[1].Message, "…"))
	}
	if len(ev[1].Addrs) != 1024 || len(ev[1].Files) != 1024 {
		t.Errorf("slices not capped: addrs=%d files=%d", len(ev[1].Addrs), len(ev[1].Files))
	}
	if ev[2].At.IsZero() || ev[2].Message != "zero-time" {
		t.Errorf("zero-time event = %+v", ev[2])
	}
}

// TestStoreConfinesSymlinks verifies that a symlinked metrics directory is
// refused on load and save (never reading or writing outside), and a symlinked
// history.json.gz is refused on load and atomically replaced on save without
// touching its target.
func TestStoreConfinesSymlinks(t *testing.T) {
	clk := fake.NewClock(t0.Add(time.Minute))

	// Prepare a real snapshot outside the store's directory.
	outsideDir := t.TempDir()
	seed, _ := newStore(t, outsideDir, clk)
	seed.AddEvent(monitor.Event{At: t0, Kind: monitor.EventTunnelUp, Message: "outside-seed"})
	if err := seed.Save(); err != nil {
		t.Fatal(err)
	}
	outsideSnap := filepath.Join(outsideDir, monitor.SnapshotName)
	outsideBytes, err := os.ReadFile(outsideSnap)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Symlinked metrics directory (with and without trailing slash) is refused.
	parent := t.TempDir()
	linkDir := filepath.Join(parent, "metrics")
	if err := os.Symlink(outsideDir, linkDir); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{linkDir, linkDir + string(os.PathSeparator)} {
		s, l := newStore(t, dir, clk)
		if s.LoadError() == nil {
			t.Errorf("%q: LoadError = nil, want symlink refusal", dir)
		}
		if ev := s.Events(time.Time{}, t0.Add(time.Hour)); len(ev) != 0 {
			t.Errorf("%q: loaded %d events through symlinked dir", dir, len(ev))
		}
		if !strings.Contains(l.String(), "not a directory") {
			t.Errorf("%q: log = %q, want not a directory", dir, l)
		}
		s.AddEvent(monitor.Event{At: t0, Kind: monitor.EventTunnelDown})
		if err := s.Save(); err == nil {
			t.Errorf("%q: Save succeeded through symlinked dir", dir)
		}
	}
	// Outside snapshot must remain completely untouched (not renamed or overwritten).
	if got, err := os.ReadFile(outsideSnap); err != nil || !bytes.Equal(got, outsideBytes) {
		t.Fatalf("outside snapshot modified via symlinked dir: err=%v equal=%v", err, bytes.Equal(got, outsideBytes))
	}

	// Dangling symlink at metrics directory is also refused on Save.
	dangling := filepath.Join(parent, "dangling")
	if err := os.Symlink(filepath.Join(parent, "nonexistent"), dangling); err != nil {
		t.Fatal(err)
	}
	ds, _ := newStore(t, dangling, clk)
	ds.AddEvent(monitor.Event{At: t0, Kind: monitor.EventTunnelDown})
	if err := ds.Save(); err == nil {
		t.Error("Save succeeded through dangling symlink dir")
	}

	// 2. Symlinked history.json.gz inside a real metrics directory.
	realDir := t.TempDir()
	snapLink := filepath.Join(realDir, monitor.SnapshotName)
	if err := os.Symlink(outsideSnap, snapLink); err != nil {
		t.Fatal(err)
	}
	s, _ := newStore(t, realDir, clk)
	if s.LoadError() == nil {
		t.Fatal("symlinked history.json.gz loaded without error")
	}
	if ev := s.Events(time.Time{}, t0.Add(time.Hour)); len(ev) != 0 {
		t.Errorf("loaded %d events through symlinked snapshot", len(ev))
	}
	if got, err := os.ReadFile(outsideSnap); err != nil || !bytes.Equal(got, outsideBytes) {
		t.Fatalf("outside snapshot modified on load: err=%v equal=%v", err, bytes.Equal(got, outsideBytes))
	}

	// Place a fresh symlink at history.json.gz and call Save: must replace the
	// symlink atomically, never write through it to outsideSnap.
	if err := os.Symlink(outsideSnap, snapLink); err != nil {
		t.Fatal(err)
	}
	s.AddEvent(monitor.Event{At: t0, Kind: monitor.EventTunnelDown, Message: "replacement"})
	if err := s.Save(); err != nil {
		t.Fatalf("Save over symlinked snapshot: %v", err)
	}
	info, err := os.Lstat(snapLink)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("snapshot after Save: mode=%v err=%v, want regular file", info, err)
	}
	if got, err := os.ReadFile(outsideSnap); err != nil || !bytes.Equal(got, outsideBytes) {
		t.Fatalf("outside snapshot overwritten through symlink: err=%v equal=%v", err, bytes.Equal(got, outsideBytes))
	}
}

// TestStoreAvailabilityStartsAtFirstSuccess verifies that failed probes
// before a hostname's first success leave no availability data (while
// LatestProbe, latency and certificate expiry still record them), failures
// after the first success count, and the flag survives a snapshot reload
// (including when only hourly slots remain) and clears on Reset.
func TestStoreAvailabilityStartsAtFirstSuccess(t *testing.T) {
	dir := t.TempDir()
	clk := fake.NewClock(t0.Add(10 * time.Minute))
	s, l := newStore(t, dir, clk)
	host := "app.example.com"
	other := "other.example.com"
	avail := monitor.Series{Metric: monitor.MetricAvailability, Hostname: host}
	conn := monitor.Series{Metric: monitor.MetricConnect, Hostname: host}
	tlsSr := monitor.Series{Metric: monitor.MetricTLS, Hostname: host}
	cert := monitor.Series{Metric: monitor.MetricCertExpiry, Hostname: host}
	otherAvail := monitor.Series{Metric: monitor.MetricAvailability, Hostname: other}
	exp := t0.Add(60 * 24 * time.Hour)

	// Setup-time failures: one bare (no connect/TLS/cert) and one that
	// reached the edge (connect, TLS and cert present, HTTP failed).
	s.AddProbe(monitor.ProbeSample{
		Hostname: host, At: t0, Up: false,
		Finding: &project.Finding{Hop: project.HopTunnel, Message: "tunnel down"},
	})
	s.AddProbe(monitor.ProbeSample{
		Hostname: host, At: t0.Add(time.Minute), Up: false,
		Connect: 20 * time.Millisecond, TLS: 50 * time.Millisecond, CertExpiry: exp,
		Finding: &project.Finding{Hop: project.HopApp, Message: "502"},
	})
	s.AddProbe(monitor.ProbeSample{Hostname: other, At: t0, Up: false})

	// No availability points yet, but LatestProbe and latency/cert are kept.
	checkPoints(t, "avail before first up (hour)", s.Range(avail, t0, t0.Add(time.Hour), time.Hour), []float64{0}, []int{0})
	checkPoints(t, "avail before first up (min)", s.Range(avail, t0, t0.Add(2*time.Minute), time.Minute), []float64{0, 0}, []int{0, 0})
	checkPoints(t, "connect before first up", s.Range(conn, t0, t0.Add(time.Hour), time.Hour), []float64{0.02}, []int{1})
	checkPoints(t, "tls before first up", s.Range(tlsSr, t0, t0.Add(time.Hour), time.Hour), []float64{0.05}, []int{1})
	checkPoints(t, "cert before first up", s.Range(cert, t0, t0.Add(time.Hour), time.Hour), []float64{float64(exp.Unix())}, []int{1})
	lp, ok := s.LatestProbe(host)
	if !ok || lp.Up || lp.Finding == nil || lp.Finding.Message != "502" {
		t.Fatalf("LatestProbe before first up = %+v, ok=%v", lp, ok)
	}

	// Reload before first success: snapshot is valid (even with N==0 and
	// ConnN/TLSN/CertN>0) and still ignores failures for availability.
	if err := s.Save(); err != nil {
		t.Fatalf("Save before first up: %v", err)
	}
	s, l = newStore(t, dir, clk)
	if err := s.LoadError(); err != nil {
		t.Fatalf("reload before first up failed: %v (log: %s)", err, l)
	}
	s.AddProbe(monitor.ProbeSample{Hostname: host, At: t0.Add(2 * time.Minute), Up: false, Connect: 40 * time.Millisecond})
	checkPoints(t, "avail after reload still before first up", s.Range(avail, t0, t0.Add(time.Hour), time.Hour), []float64{0}, []int{0})
	checkPoints(t, "connect after reload", s.Range(conn, t0, t0.Add(time.Hour), time.Hour), []float64{0.03}, []int{2})

	// First success counts as 100%; other hostname is unaffected.
	s.AddProbe(monitor.ProbeSample{Hostname: host, At: t0.Add(3 * time.Minute), Up: true, Connect: 30 * time.Millisecond})
	s.AddProbe(monitor.ProbeSample{Hostname: other, At: t0.Add(3 * time.Minute), Up: false})
	checkPoints(t, "avail on first up", s.Range(avail, t0, t0.Add(time.Hour), time.Hour), []float64{1}, []int{1})
	checkPoints(t, "other host still uncounted", s.Range(otherAvail, t0, t0.Add(time.Hour), time.Hour), []float64{0}, []int{0})

	// Failure after first success counts.
	s.AddProbe(monitor.ProbeSample{Hostname: host, At: t0.Add(4 * time.Minute), Up: false})
	checkPoints(t, "avail after failure", s.Range(avail, t0, t0.Add(time.Hour), time.Hour), []float64{0.5}, []int{2})

	// Reload with minute slots still present: failures keep counting.
	if err := s.Save(); err != nil {
		t.Fatalf("Save after first up: %v", err)
	}
	s, l = newStore(t, dir, clk)
	if err := s.LoadError(); err != nil {
		t.Fatalf("reload after first up failed: %v (log: %s)", err, l)
	}
	s.AddProbe(monitor.ProbeSample{Hostname: host, At: t0.Add(5 * time.Minute), Up: false})
	checkPoints(t, "avail failure after reload", s.Range(avail, t0, t0.Add(time.Hour), time.Hour), []float64{1.0 / 3.0}, []int{3})

	// Reload after minute slots expire (only hourly slots remain): failures
	// still count.
	if err := s.Save(); err != nil {
		t.Fatalf("Save before detail expiry: %v", err)
	}
	clk.Advance(monitor.DetailRetention + 2*time.Hour)
	s, l = newStore(t, dir, clk)
	if err := s.LoadError(); err != nil {
		t.Fatalf("reload after detail expiry failed: %v (log: %s)", err, l)
	}
	now := clk.Now()
	s.AddProbe(monitor.ProbeSample{Hostname: host, At: now, Up: false})
	checkPoints(t, "avail failure after detail expiry reload", s.Range(avail, now.Truncate(time.Minute), now.Truncate(time.Minute).Add(time.Minute), time.Minute), []float64{0}, []int{1})

	// Reset clears the per-hostname flag so pre-success failures are ignored again.
	s.Reset()
	s.AddProbe(monitor.ProbeSample{Hostname: host, At: now, Up: false})
	checkPoints(t, "avail after Reset", s.Range(avail, now.Truncate(time.Minute), now.Truncate(time.Minute).Add(time.Minute), time.Minute), []float64{0}, []int{0})
}

// TestStoreRangeSetHistoryDaysRace checks that concurrent Range and
// SetHistoryDays calls do not race on HistoryStore.days.
func TestStoreRangeSetHistoryDaysRace(t *testing.T) {
	clk := fake.NewClock(t0)
	s, _ := newStore(t, "", clk)
	s.AddProbe(monitor.ProbeSample{Hostname: "a.example.com", At: t0.Add(-time.Hour), Up: true})
	sr := monitor.Series{Metric: monitor.MetricAvailability, Hostname: "a.example.com"}

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 200 {
			days := 30
			if i%2 == 0 {
				days = 90
			}
			s.SetHistoryDays(days)
		}
	})
	wg.Go(func() {
		for range 200 {
			s.Range(sr, t0.Add(-2*time.Hour), t0, time.Hour)
		}
	})
	wg.Wait()
}

// TestStoreAddEventRejectsFuture checks that AddEvent drops events further
// ahead of the clock than maxFutureSkew, while keeping events within skew.
func TestStoreAddEventRejectsFuture(t *testing.T) {
	dir := t.TempDir()
	clk := fake.NewClock(t0)
	s, _ := newStore(t, dir, clk)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := s.Watch(ctx)

	s.AddEvent(monitor.Event{At: t0.Add(10 * time.Minute), Kind: monitor.EventTunnelDown, Message: "too far"})
	select {
	case c := <-ch:
		t.Fatalf("future event notified %b", c)
	default:
	}
	if ev := s.Events(time.Time{}, t0.Add(time.Hour)); len(ev) != 0 {
		t.Fatalf("future event stored: %+v", ev)
	}

	s.AddEvent(monitor.Event{At: t0.Add(4 * time.Minute), Kind: monitor.EventTunnelUp, Message: "within skew"})
	if ev := s.Events(time.Time{}, t0.Add(time.Hour)); len(ev) != 1 || ev[0].Message != "within skew" {
		t.Fatalf("within-skew event = %+v", ev)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	back, l := newStore(t, dir, clk)
	if err := back.LoadError(); err != nil {
		t.Fatalf("reload failed: %v (log: %s)", err, l)
	}
	if ev := back.Events(time.Time{}, t0.Add(time.Hour)); len(ev) != 1 || ev[0].Message != "within skew" {
		t.Fatalf("reloaded events = %+v", ev)
	}
}

// Times the store is handed end up in UTC, or as no time when their year
// can't be written, so what holds them can always be saved.
func TestStoreKeepsWritableTimes(t *testing.T) {
	odd := time.Date(2040, 1, 1, 0, 0, 0, 0, time.FixedZone("", 24*3600))
	late := time.Date(9999, 12, 31, 23, 0, 0, 0, time.FixedZone("", -2*3600))
	dir := t.TempDir()
	clk := fake.NewClock(t0)
	s, _ := newStore(t, dir, clk)
	s.AddProbe(monitor.ProbeSample{Hostname: "a.example.com", At: t0, CertExpiry: odd, CertIssued: late})
	s.AddEdge(monitor.EdgeSample{At: t0, Installed: true, Containers: []monitor.EdgeContainer{{Service: "nginx", Started: odd}, {Service: "wireguard", Started: late}}})
	s.AddEvent(monitor.Event{At: t0, Kind: monitor.EventCertRenewed, Expiry: odd})
	s.AddEvent(monitor.Event{At: t0, Kind: monitor.EventCertRenewed, Expiry: late})

	p, _ := s.LatestProbe("a.example.com")
	if p.CertExpiry != odd.UTC() || !p.CertIssued.IsZero() {
		t.Errorf("probe times %v, %v", p.CertExpiry, p.CertIssued)
	}
	e, _ := s.LatestEdge()
	for _, v := range []any{p, e, s.Events(time.Time{}, t0.Add(time.Hour))} {
		if _, err := json.Marshal(v); err != nil {
			t.Error(err)
		}
	}
	if err := s.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	back, _ := newStore(t, dir, clk)
	ev := back.Events(time.Time{}, t0.Add(time.Hour))
	if back.LoadError() != nil || len(ev) != 2 || !ev[0].Expiry.Equal(odd) || !ev[1].Expiry.IsZero() {
		t.Errorf("reloaded %+v, %v", ev, back.LoadError())
	}
}

// Save keeps the file within what loading accepts, whichever limit the
// history is over: the oldest minute detail goes first, then the oldest hours
// and events. The history in memory stays whole.
func TestStoreSaveStaysWithinLimits(t *testing.T) {
	const host = "a.example.com"
	clk := fake.NewClock(t0)
	dir := t.TempDir()
	s, l := newStore(t, dir, clk)
	rng := rand.New(rand.NewPCG(1, 2))
	text := func(n int) string { // doesn't compress well
		b := make([]byte, n)
		for i := range b {
			b[i] = byte('0' + rng.IntN(75))
		}
		return string(b)
	}
	const hours = 24 * 20
	for i := range hours {
		at := t0.Add(-time.Duration(hours-i) * time.Hour)
		for m := range 4 {
			s.AddProbe(monitor.ProbeSample{Hostname: host, At: at.Add(time.Duration(m) * time.Minute), Up: true, TLS: time.Millisecond})
		}
		s.AddGateway(monitor.GatewaySample{At: at, Status: monitor.TunnelUp})
		s.AddEvent(monitor.Event{At: at, Kind: monitor.EventTunnelUp, Message: text(100)})
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, monitor.SnapshotName)
	raw := len(readGzip(t, path))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	file := int(info.Size())
	if l.String() != "" {
		t.Errorf("a history within the limits logged %s", l)
	}

	slots := func(s *monitor.HistoryStore, from, to time.Time, step time.Duration) (n int) {
		for _, p := range s.Range(monitor.Series{Metric: monitor.MetricAvailability, Hostname: host}, from, to, step) {
			if p.N > 0 {
				n++
			}
		}
		return n
	}
	minutes := func(s *monitor.HistoryStore) int { return slots(s, t0.Add(-47*time.Hour), t0, time.Minute) }
	hourly := func(s *monitor.HistoryStore) int {
		return slots(s, t0.Add(-hours*time.Hour), t0.Add(-49*time.Hour), time.Hour)
	}
	events := func(s *monitor.HistoryStore) []monitor.Event { return s.Events(time.Time{}, t0) }
	allMin, allHour := minutes(s), hourly(s)

	const some, all, none = "some", "all", "none"
	is := func(n, whole int, want string) bool {
		return want == some && n > 0 && n < whole || want == all && n == whole || want == none && n == 0
	}
	for _, c := range []struct {
		name                   string
		json, file             int
		minutes, hours, events string
	}{
		{"at the limit", raw, file + 50, all, all, all},
		{"a little over", raw - 1000, file, some, all, all},
		{"half", raw / 2, file, none, some, some},
		{"compressed half", raw, file / 2, none, some, some},
		{"next to nothing", 200, file, none, none, none},
	} {
		s.SetSaveLimits(c.json, c.file)
		s.AddGateway(monitor.GatewaySample{At: t0.Add(-hours * time.Hour), Status: monitor.TunnelUp}) // something to save
		if err := s.Save(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(readGzip(t, path)); n > c.json || int(info.Size()) > c.file {
			t.Errorf("%s: wrote %d bytes, %d of JSON; the limits are %d and %d", c.name, info.Size(), n, c.file, c.json)
		}
		back, _ := newStore(t, dir, clk)
		if err := back.LoadError(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		m, h, ev := minutes(back), hourly(back), events(back)
		if !is(m, allMin, c.minutes) || !is(h, allHour, c.hours) || !is(len(ev), hours, c.events) {
			t.Errorf("%s: kept %d of %d minutes, %d of %d hours, %d of %d events", c.name, m, allMin, h, allHour, len(ev), hours)
		}
		if n := len(ev); n > 0 && !ev[n-1].At.Equal(t0.Add(-time.Hour)) {
			t.Errorf("%s: the newest event went", c.name)
		}
		if minutes(s) != allMin || hourly(s) != allHour || len(events(s)) != hours {
			t.Errorf("%s: the history in memory shrank", c.name)
		}
	}
	if n := strings.Count(l.String(), "without the oldest detail"); n != 1 {
		t.Errorf("logged %d times:\n%s", n, l)
	}
}

// The store takes on no more hostnames than a snapshot may hold, counting
// those it loaded.
func TestStoreSaveKeepsHostnamesWithinLimits(t *testing.T) {
	dir := t.TempDir()
	clk := fake.NewClock(t0)
	for _, name := range []string{"a", "b"} {
		s, _ := newStore(t, dir, clk)
		if err := s.LoadError(); err != nil {
			t.Fatal(err)
		}
		for i := range monitor.MaxStoreHostnames {
			s.AddProbe(monitor.ProbeSample{Hostname: fmt.Sprintf("%s%d.example.com", name, i), At: t0, Up: true})
		}
		if err := s.Save(); err != nil {
			t.Fatal(err)
		}
	}
	if s, _ := newStore(t, dir, clk); s.LoadError() != nil {
		t.Error(s.LoadError())
	}
}
