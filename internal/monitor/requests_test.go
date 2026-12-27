package monitor_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
)

// requestRig is a Hearthgate counting a request log: its store on disk, and
// a sampler that start replaces as a restart does.
type requestRig struct {
	t     *testing.T
	clock *fake.Clock
	log   *logEnv
	dir   string
	on    []string // the hostnames Caddy logs
	store *monitor.HistoryStore
	smp   *monitor.Sampler
}

var bothHosts = []string{"app.test", "blog.test"}

func newRequestRig(t *testing.T) *requestRig {
	r := &requestRig{t: t, clock: fake.NewClock(time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)), dir: filepath.Join(t.TempDir(), "metrics"), on: bothHosts}
	r.log = &logEnv{t: t, path: filepath.Join(t.TempDir(), "requests.log")}
	r.start()
	return r
}

func (r *requestRig) start() {
	r.t.Helper()
	r.store = monitor.NewHistoryStore(monitor.StoreOptions{Dir: r.dir, Clock: r.clock, HistoryDays: 30, Logf: r.t.Logf})
	if err := r.store.LoadError(); err != nil {
		r.t.Fatal(err)
	}
	tail := monitor.NewRequestLogTailer(monitor.RequestLogOptions{Path: r.log.path, Clock: r.clock})
	r.t.Cleanup(func() { tail.Close() })
	smp, err := monitor.NewSampler(monitor.SamplerOptions{Store: r.store, Clock: r.clock, Logf: r.t.Logf,
		Config:   func() (*config.Settings, error) { return &config.Settings{}, nil },
		Requests: tail, Counting: func() []string { return r.on }})
	if err != nil {
		r.t.Fatal(err)
	}
	r.smp = smp
}

// stop saves the history, as Hearthgate does when it ends.
func (r *requestRig) stop() {
	r.t.Helper()
	if err := r.store.Save(); err != nil {
		r.t.Fatal(err)
	}
}

func (r *requestRig) request(host string, status int, size int64, dur float64) {
	r.log.append(line(float64(r.clock.Now().UnixNano())/1e9, host, status, size, dur))
}

// read lets d pass and reads the log.
func (r *requestRig) read(d time.Duration) {
	r.clock.Advance(d)
	monitor.SamplerReadRequests(context.Background(), r.smp)
}

// sum adds up the metric over the last hours, and says how many of the steps
// of an hour have data.
func (r *requestRig) sum(m monitor.Metric, host string, hours int) (v float64, known int) {
	to := r.clock.Now().Truncate(time.Hour).Add(time.Hour)
	for _, p := range r.store.Range(monitor.Series{Metric: m, Hostname: host}, to.Add(-time.Duration(hours)*time.Hour), to, time.Hour) {
		if p.N > 0 {
			v += p.V
			known++
		}
	}
	return v, known
}

func (r *requestRig) want(when string, m monitor.Metric, host string, v float64) {
	r.t.Helper()
	if got, _ := r.sum(m, host, 24); got != v {
		r.t.Errorf("%s: %s of %s = %v, want %v", when, m, host, got, v)
	}
}

func TestRequestsCounted(t *testing.T) {
	r := newRequestRig(t)
	r.read(0)
	r.request("app.test", 200, 100, 0.003)
	r.request("app.test", 404, 10, 0.003)
	r.request("app.test", 502, 0, 0.1)
	r.request("app.test", 101, 5000, 3600)
	r.request("other.test", 200, 100, 0.003)
	r.read(15 * time.Second)
	r.want("one read", monitor.MetricRequests, "app.test", 4)
	r.want("one read", monitor.MetricRequests4xx, "app.test", 1)
	r.want("one read", monitor.MetricRequests5xx, "app.test", 1)
	r.want("one read", monitor.MetricBytesSent, "app.test", 5110)
	if p50, _ := r.sum(monitor.MetricAnswerP50, "app.test", 1); p50 < 0.002 || p50 > 0.004 {
		t.Errorf("median = %v", p50)
	}
	if p95, _ := r.sum(monitor.MetricAnswerP95, "app.test", 1); p95 > 0.128 {
		t.Errorf("a WebSocket counts as a slow answer: 95%% = %v", p95)
	}
	r.want("one read", monitor.MetricRequestsSlow, "app.test", 0)
	r.want("one read", monitor.MetricStatus(404), "app.test", 1)
	r.want("one read", monitor.MetricStatus(502), "app.test", 1)
	r.want("one read", monitor.MetricStatus(500), "app.test", 0)
	// A slow one, an upload and a status without a count of its own.
	r.log.append(strings.Replace(line(float64(r.clock.Now().UnixNano())/1e9, "app.test", 418, 0, 1.5), `"bytes_read":0`, `"bytes_read":7000`, 1))
	r.read(15 * time.Second)
	r.want("two reads", monitor.MetricRequestsSlow, "app.test", 1)
	r.want("two reads", monitor.MetricBytesReceived, "app.test", 7000)
	r.want("two reads", monitor.MetricRequests4xx, "app.test", 2)
	r.want("two reads", monitor.MetricStatus(404), "app.test", 1)
	if v, known := r.sum(monitor.MetricStatus(418), "app.test", 24); v != 0 || known != 0 {
		t.Errorf("a status that isn't counted: %v in %d hours", v, known)
	}
	r.stop()
	r.start()
	r.want("after a restart", monitor.MetricStatus(502), "app.test", 1)
	r.want("after a restart", monitor.MetricBytesReceived, "app.test", 7000)
	// A hostname nobody asked for has none; that is known.
	if v, known := r.sum(monitor.MetricRequests, "blog.test", 24); v != 0 || known != 1 {
		t.Errorf("blog.test: %v in %d known hours, want 0 in 1", v, known)
	}
	if _, known := r.sum(monitor.MetricRequests, "", 24); known != 0 {
		t.Error("a series without a hostname")
	}

	r.clock.Advance(time.Second)
	// Scanners' pages: the second kind only when it fails, and no other mark.
	for mark, status := range map[string]int{"yes": 200, "maybe": 404, "no": 404} {
		r.log.append(strings.Replace(line(float64(r.clock.Now().UnixNano())/1e9, "blog.test", status, 0, 0.01), `"bytes_read":0`, `"bytes_read":0,"scan":"`+mark+`"`, 1))
	}
	r.log.append(strings.Replace(line(float64(r.clock.Now().UnixNano())/1e9, "blog.test", 200, 0, 0.01), `"bytes_read":0`, `"bytes_read":0,"scan":"maybe"`, 1))
	r.read(15 * time.Second)
	r.want("scans", monitor.MetricRequestsScan, "blog.test", 2)
	r.stop()
	r.start()
	r.want("after a restart", monitor.MetricRequestsScan, "blog.test", 2)
}

// What came while Hearthgate was stopped is counted, once.
func TestRequestsAcrossARestart(t *testing.T) {
	r := newRequestRig(t)
	r.read(0)
	r.request("app.test", 200, 1, 0.01)
	r.read(15 * time.Second)
	r.stop()
	r.clock.Advance(2 * time.Hour)
	r.request("app.test", 200, 1, 0.01)
	r.clock.Advance(2 * time.Hour)
	r.start()
	r.read(time.Second)
	r.read(15 * time.Second)
	r.want("after the restart", monitor.MetricRequests, "app.test", 2)
	if _, known := r.sum(monitor.MetricRequests, "app.test", 24); known != 5 {
		t.Errorf("%d known hours, want 5", known)
	}

	// The log was rolled meanwhile: the hours before its first line are gaps.
	r.stop()
	r.clock.Advance(3 * time.Hour)
	if err := os.Remove(r.log.path); err != nil {
		t.Fatal(err)
	}
	r.request("app.test", 200, 1, 0.01)
	r.start()
	r.read(time.Second)
	r.want("after the roll", monitor.MetricRequests, "app.test", 3)
	if _, known := r.sum(monitor.MetricRequests, "app.test", 24); known != 6 {
		t.Errorf("%d known hours after the roll, want 6", known)
	}
}

// While it is off nothing is known, and what an old log holds isn't counted.
func TestRequestsOffAndOn(t *testing.T) {
	r := newRequestRig(t)
	r.on = nil
	r.request("app.test", 200, 1, 0.01)
	r.read(0)
	r.read(3 * time.Hour)
	if v, known := r.sum(monitor.MetricRequests, "app.test", 24); v != 0 || known != 0 {
		t.Errorf("off: %v in %d hours", v, known)
	}
	r.on = bothHosts
	r.clock.Advance(time.Second)
	r.request("app.test", 200, 1, 0.01)
	r.read(time.Second)
	r.want("on", monitor.MetricRequests, "app.test", 1)

	// What came before it was turned off, and as Caddy reloaded, counts.
	r.request("app.test", 200, 1, 0.01)
	r.on = nil
	r.read(time.Second)
	r.request("app.test", 200, 1, 0.01)
	r.read(15 * time.Second)
	r.want("off", monitor.MetricRequests, "app.test", 3)
	r.read(15 * time.Second)
	r.read(3 * time.Hour)
	r.stop()

	// On again, and Hearthgate killed before it saves: the time off stays
	// unknown.
	r.on = bothHosts
	r.read(time.Minute)
	r.start()
	r.read(time.Minute)
	if v, known := r.sum(monitor.MetricRequests, "app.test", 24); v != 3 || known != 2 {
		t.Errorf("%v in %d known hours, want 3 in the 2 it was on in", v, known)
	}
}

// Before a hostname was published, its requests aren't known to be none.
func TestRequestsOfANewHostname(t *testing.T) {
	r := newRequestRig(t)
	r.on = []string{"app.test"}
	r.read(0)
	r.read(3 * time.Hour)
	r.on = bothHosts
	r.read(time.Hour)
	if _, known := r.sum(monitor.MetricRequests, "blog.test", 24); known != 2 {
		t.Errorf("%d known hours, want the 2 since it was published", known)
	}
	if _, known := r.sum(monitor.MetricRequests, "app.test", 24); known != 5 {
		t.Errorf("%d known hours of the other, want 5", known)
	}
}

func TestRequestsReset(t *testing.T) {
	r := newRequestRig(t)
	r.read(0)
	r.request("app.test", 200, 1, 0.01)
	r.read(time.Minute)
	if err := r.smp.ResetHistory(); err != nil {
		t.Fatal(err)
	}
	r.read(15 * time.Second)
	r.want("after the reset", monitor.MetricRequests, "app.test", 0)
	r.start() // without a snapshot, as after a crash
	r.read(15 * time.Second)
	r.want("after the restart", monitor.MetricRequests, "app.test", 0)
}

// A history without requests keeps its old form, and one with impossible
// numbers is refused.
func TestRequestsSnapshot(t *testing.T) {
	r := newRequestRig(t)
	r.store.AddProbe(monitor.ProbeSample{Hostname: "app.test", At: r.clock.Now(), Up: true})
	r.stop()
	path := filepath.Join(r.dir, monitor.SnapshotName)
	if raw := readGzip(t, path); bytes.Contains(raw, []byte("request")) {
		t.Errorf("requests in a history without: %s", raw)
	}
	r.read(0)
	r.request("app.test", 200, 77, 0.01)
	r.read(time.Minute)
	r.stop()
	raw := readGzip(t, path)
	if !bytes.Contains(raw, []byte(`"b":77`)) {
		t.Fatalf("no bytes in %s", raw)
	}
	bad := bytes.ReplaceAll(raw, []byte(`"b":77`), []byte(`"b":9000000000000000000`))
	if err := os.WriteFile(path, gz(t, string(bad)), 0o600); err != nil {
		t.Fatal(err)
	}
	s := monitor.NewHistoryStore(monitor.StoreOptions{Dir: r.dir, Clock: r.clock, Logf: t.Logf})
	if s.LoadError() == nil {
		t.Error("an impossible byte count loaded")
	}
}
