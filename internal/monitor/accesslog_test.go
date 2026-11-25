package monitor_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
)

// logNow is the fake clock's time: a little after the fixtures' minutes.
var logNow = time.Unix(1795583400, 0).UTC()

// minuteA and minuteB are the UTC minutes the S2 lines fall in.
var (
	minuteA = time.Unix(1795583100, 0).UTC() // ts 1795583148.x
	minuteB = time.Unix(1795583160, 0).UTC() // ts 1795583161.x
)

// s2Lines is what S2 recorded: three requests to app.test, one of them the
// probe's (log_skip: no line), so two lines. The second is unfiltered (the
// fields H1's filter deletes are present); they must not matter.
const s2Lines = `{"level":"info","ts":1795583148.2553353,"logger":"http.log.access.log0","msg":"handled request","request":{"proto":"HTTP/1.1","method":"POST","host":"app.test:18443"},"bytes_read":0,"user_id":"","duration":0.0000331,"size":2,"status":200}
{"level":"info","ts":1795583161.754604,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"172.17.0.1","remote_port":"52260","client_ip":"172.17.0.1","proto":"HTTP/1.1","method":"GET","host":"app.test:18444","uri":"/x?token=1","headers":{"Accept":["*/*"],"Cookie":["REDACTED"],"User-Agent":["Mozilla/5.0"]},"tls":{"resumed":false,"version":771,"cipher_suite":49195,"proto":"","server_name":"app.test","ech":false}},"bytes_read":0,"user_id":"","duration":0.0000445,"size":3,"status":200,"resp_headers":{"Content-Type":["text/plain; charset=utf-8"],"Server":["Caddy"],"Alt-Svc":["h3=\":443\"; ma=2592000"]}}
`

func logCfg(hosts ...string) *config.Config {
	c := &config.Config{}
	for _, h := range hosts {
		c.Publish = append(c.Publish, config.Published{Hostname: h})
	}
	return c
}

// line returns one filtered access log line.
func line(ts float64, host string, status int, size int64, dur float64) string {
	return fmt.Sprintf(`{"level":"info","ts":%f,"logger":"http.log.access.log0","msg":"handled request","request":{"proto":"HTTP/2.0","method":"GET","host":%q},"bytes_read":0,"user_id":"","duration":%g,"size":%d,"status":%d}`+"\n",
		ts, host, dur, size, status)
}

type logEnv struct {
	t    *testing.T
	path string
	tail *monitor.AccessLogTailer
	cfg  *config.Config
}

func newLogEnv(t *testing.T, fromStart bool) *logEnv {
	t.Helper()
	e := &logEnv{t: t, path: filepath.Join(t.TempDir(), "access.log"), cfg: logCfg("app.test", "blog.test")}
	e.tail = monitor.NewAccessLogTailer(monitor.AccessLogOptions{
		Path: e.path, Clock: fake.NewClock(logNow), FromStart: fromStart,
	})
	t.Cleanup(func() { e.tail.Close() })
	return e
}

func (e *logEnv) appendTo(path, s string) {
	e.t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		e.t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		e.t.Fatal(err)
	}
}

func (e *logEnv) append(s string) { e.t.Helper(); e.appendTo(e.path, s) }

func (e *logEnv) collect() []monitor.TrafficSample {
	e.t.Helper()
	got, err := e.tail.Collect(context.Background(), e.cfg)
	if err != nil {
		e.t.Fatalf("Collect: %v", err)
	}
	return got
}

// total sums requests per hostname.
func total(s []monitor.TrafficSample) map[string]uint64 {
	m := map[string]uint64{}
	for _, x := range s {
		m[x.Hostname] += x.Requests()
	}
	return m
}

func wantTotal(t *testing.T, got []monitor.TrafficSample, want map[string]uint64) {
	t.Helper()
	g := total(got)
	if len(g) != len(want) {
		t.Fatalf("totals = %v, want %v", g, want)
	}
	for h, n := range want {
		if g[h] != n {
			t.Fatalf("totals = %v, want %v", g, want)
		}
	}
}

func TestAccessLogS2Fixture(t *testing.T) {
	e := newLogEnv(t, true)
	e.append(s2Lines)
	got := e.collect()
	// Two lines for three requests: the probe's is absent, nothing else
	// (addresses, URI, headers) comes out.
	if len(got) != 2 {
		t.Fatalf("got %d samples, want 2: %+v", len(got), got)
	}
	a, b := got[0], got[1]
	if a.Hostname != "app.test" || !a.Minute.Equal(minuteA) || a.ByClass != [5]uint64{0, 1, 0, 0, 0} || a.Bytes != 2 {
		t.Errorf("first sample = %+v", a)
	}
	if b.Hostname != "app.test" || !b.Minute.Equal(minuteB) || b.ByClass != [5]uint64{0, 1, 0, 0, 0} || b.Bytes != 3 {
		t.Errorf("second sample = %+v", b)
	}
	if a.Latency[0] != 1 || a.DurationSum != 33100*time.Nanosecond {
		t.Errorf("latency = %v, sum %v", a.Latency, a.DurationSum)
	}
	if a.Minute.Location() != time.UTC {
		t.Errorf("minute not UTC: %v", a.Minute)
	}
	if again := e.collect(); again != nil {
		t.Errorf("second Collect = %+v, want nil", again)
	}
}

func TestAccessLogCounts(t *testing.T) {
	e := newLogEnv(t, true)
	ts := float64(minuteA.Unix()) + 1.5
	e.append(line(ts, "app.test", 200, 100, 0.0015) +
		line(ts+10, "APP.Test:8443", 404, 50, 0.003) +
		line(ts+20, "app.test", 503, 0, 20) +
		line(ts+30, "app.test", 101, 0, 0) +
		line(ts+40, "blog.test", 302, 7, 0.5) +
		line(ts+60, "app.test", 200, 1, 0.001)) // next minute
	got := e.collect()
	if len(got) != 3 {
		t.Fatalf("got %d samples, want 3: %+v", len(got), got)
	}
	app, blog, next := got[0], got[1], got[2]
	if app.Hostname != "app.test" || app.ByClass != [5]uint64{1, 1, 0, 1, 1} || app.Bytes != 150 {
		t.Errorf("app = %+v", app)
	}
	if want := 1500*time.Microsecond + 3*time.Millisecond + 20*time.Second; app.DurationSum != want {
		t.Errorf("app duration sum = %v, want %v", app.DurationSum, want)
	}
	var lat [monitor.LatencyBuckets]uint64
	lat[0]++                                            // 0
	lat[monitor.LatencyBucket(1500*time.Microsecond)]++ // 1.5 ms
	lat[monitor.LatencyBucket(3*time.Millisecond)]++    // 3 ms
	lat[monitor.LatencyBuckets-1]++                     // 20 s
	if app.Latency != lat {
		t.Errorf("app latency = %v, want %v", app.Latency, lat)
	}
	if blog.Hostname != "blog.test" || !blog.Minute.Equal(minuteA) || blog.ByClass != [5]uint64{0, 0, 1, 0, 0} {
		t.Errorf("blog = %+v", blog)
	}
	if next.Hostname != "app.test" || !next.Minute.Equal(minuteB) || next.Requests() != 1 {
		t.Errorf("next = %+v", next)
	}
}

func TestAccessLogSkipsHostileLines(t *testing.T) {
	e := newLogEnv(t, true)
	ts := float64(minuteA.Unix()) + 1
	good := line(ts, "app.test", 200, 1, 0.01)
	huge := `{"ts":` + fmt.Sprint(ts) + `,"request":{"host":"app.test"},"status":200,"pad":"` + strings.Repeat("x", monitor.AccessLogMaxLine) + `"}` + "\n"
	future := float64(logNow.Add(2 * time.Minute).Unix())
	bad := []string{
		line(ts, "other.test", 200, 1, 0.01),     // unknown host
		line(ts, "app.test.evil", 200, 1, 0.01),  // not exactly published
		line(ts, "app.test:", 200, 1, 0.01),      // empty port isn't stripped
		line(ts, "app.test:80:80", 200, 1, 0.01), // only one port is stripped
		line(ts, "sub.app.test", 200, 1, 0.01),   // subdomain
		line(ts, "app.test", 99, 1, 0.01),        // status out of range
		line(ts, "app.test", 600, 1, 0.01),       //
		line(ts, "app.test", 200, -1, 0.01),      // negative size
		line(ts, "app.test", 200, 1, -0.01),      // negative duration
		line(ts, "app.test", 200, 1, 1e300),      // absurd duration
		line(0, "app.test", 200, 1, 0.01),        // ts 0
		line(-5, "app.test", 200, 1, 0.01),       // ts negative
		line(future, "app.test", 200, 1, 0.01),   // ts in the future
		line(1e300, "app.test", 200, 1, 0.01),    // ts absurd
		huge,                                     // oversized
		"not json\n",                             //
		"[1,2,3]\n",                              //
		"null\n",                                 //
		"\x00\x00\x00\n",                         //
		`{"ts":"1795583101","request":{"host":"app.test"},"status":200}` + "\n", // wrong type
		`{"ts":1795583101,"request":"app.test","status":200}` + "\n",            // wrong type
		`{"ts":1795583101,"request":{"host":"app.test"},"status":200` + "\n",    // truncated
		"\n",
	}
	e.append(good + strings.Join(bad, "") + good)
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 2})
}

func TestAccessLogOversizedAcrossReads(t *testing.T) {
	e := newLogEnv(t, true)
	ts := float64(minuteA.Unix()) + 1
	good := line(ts, "app.test", 200, 1, 0.01)
	// An oversized line arriving in pieces, over several Collects, and one
	// longer than the read buffer.
	e.append(good + `{"ts":1,"pad":"` + strings.Repeat("y", 3000))
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 1})
	e.append(strings.Repeat("y", 3000))
	if got := e.collect(); got != nil {
		t.Fatalf("partial oversized line counted: %+v", got)
	}
	e.append(strings.Repeat("y", 200<<10) + `"}` + "\n" + good)
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 1})
	// A line of exactly the cap is read.
	pad := monitor.AccessLogMaxLine - len(good)
	exact := strings.TrimSuffix(good, "}\n") + `,"p":"` + strings.Repeat("z", pad-6) + `"}` + "\n"
	if len(exact) != monitor.AccessLogMaxLine+1 {
		t.Fatalf("exact line is %d bytes", len(exact)-1)
	}
	e.append(exact)
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 1})
}

func TestAccessLogPartialLineWaits(t *testing.T) {
	e := newLogEnv(t, true)
	l := line(float64(minuteA.Unix())+1, "app.test", 200, 1, 0.01)
	e.append(l[:20])
	if got := e.collect(); got != nil {
		t.Fatalf("partial line counted: %+v", got)
	}
	e.append(l[20:])
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 1})
}

func TestAccessLogRollByRename(t *testing.T) {
	e := newLogEnv(t, true)
	ts := float64(minuteA.Unix()) + 1
	e.append(line(ts, "app.test", 200, 1, 0.01))
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 1})

	// Caddy writes more to the old file, renames it, then starts a new
	// one: both tails are counted, the old file is never opened by name.
	e.append(line(ts, "app.test", 200, 1, 0.01) + line(ts, "blog.test", 200, 1, 0.01))
	rolled := filepath.Join(filepath.Dir(e.path), "access-2026-11-25T05-08-35.546-size.log")
	if err := os.Rename(e.path, rolled); err != nil {
		t.Fatal(err)
	}
	e.append(line(ts, "app.test", 500, 1, 0.01))
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 2, "blog.test": 1})

	// The new file is followed from where it was left.
	e.append(line(ts, "blog.test", 200, 1, 0.01))
	wantTotal(t, e.collect(), map[string]uint64{"blog.test": 1})
	if err := os.Remove(rolled); err != nil {
		t.Fatal(err)
	}
	if got := e.collect(); got != nil {
		t.Fatalf("Collect after the old file went = %+v", got)
	}
}

func TestAccessLogRenamedNewNotYetCreated(t *testing.T) {
	e := newLogEnv(t, true)
	ts := float64(minuteA.Unix()) + 1
	e.append(line(ts, "app.test", 200, 1, 0.01))
	e.collect()
	e.append(line(ts, "app.test", 200, 1, 0.01))
	rolled := e.path + ".old"
	if err := os.Rename(e.path, rolled); err != nil {
		t.Fatal(err)
	}
	// The path is gone between the rename and the new file: the open
	// descriptor still gives the old file's tail.
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 1})
	e.append(line(ts, "blog.test", 200, 1, 0.01))
	wantTotal(t, e.collect(), map[string]uint64{"blog.test": 1})
}

func TestAccessLogPartialLineDroppedAtRoll(t *testing.T) {
	e := newLogEnv(t, true)
	ts := float64(minuteA.Unix()) + 1
	l := line(ts, "app.test", 200, 1, 0.01)
	e.append(l[:30])
	e.collect()
	if err := os.Rename(e.path, e.path+".old"); err != nil {
		t.Fatal(err)
	}
	// The new file's first line must not be glued to the old file's stub.
	e.append(l)
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 1})
}

func TestAccessLogTruncated(t *testing.T) {
	e := newLogEnv(t, true)
	ts := float64(minuteA.Unix()) + 1
	e.append(line(ts, "app.test", 200, 1, 0.01) + line(ts, "app.test", 200, 1, 0.01))
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 2})
	if err := os.Truncate(e.path, 0); err != nil {
		t.Fatal(err)
	}
	e.append(line(ts, "blog.test", 200, 1, 0.01))
	wantTotal(t, e.collect(), map[string]uint64{"blog.test": 1})
}

func TestAccessLogMissingFile(t *testing.T) {
	e := newLogEnv(t, false)
	got, err := e.tail.Collect(context.Background(), e.cfg)
	if got != nil || err != nil {
		t.Fatalf("missing file: %+v, %v", got, err)
	}
	// A file that appears later is new: read from its start even though
	// FromStart is false.
	e.append(line(float64(minuteA.Unix())+1, "app.test", 200, 1, 0.01))
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 1})
}

func TestAccessLogStartsAtEnd(t *testing.T) {
	e := newLogEnv(t, false)
	ts := float64(minuteA.Unix()) + 1
	l := line(ts, "app.test", 200, 1, 0.01)
	e.append(l + l[:25])
	// What was there before the first Collect is history the store
	// already has.
	if got := e.collect(); got != nil {
		t.Fatalf("first Collect = %+v, want nil", got)
	}
	// Starting mid-line, the rest of that line is skipped as malformed.
	e.append(l[25:] + line(ts, "blog.test", 200, 1, 0.01))
	wantTotal(t, e.collect(), map[string]uint64{"blog.test": 1})
}

func TestAccessLogSampleCap(t *testing.T) {
	e := newLogEnv(t, true)
	// More hostname-minutes than one Collect keeps: the rest come next.
	var b strings.Builder
	const n = 5000
	base := logNow.Add(-n * time.Minute).Unix()
	for i := 0; i < n; i++ {
		b.WriteString(line(float64(base+int64(i)*60)+1, "app.test", 200, 1, 0.01))
	}
	e.append(b.String())
	var all, calls int
	for got := e.collect(); got != nil; got = e.collect() {
		calls++
		all += len(got)
		if len(got) > 4096 {
			t.Fatalf("one Collect returned %d samples", len(got))
		}
	}
	if all != n || calls < 2 {
		t.Fatalf("got %d samples in %d calls, want %d in 2 or more", all, calls, n)
	}
}

func TestAccessLogCanceled(t *testing.T) {
	e := newLogEnv(t, true)
	e.append(line(float64(minuteA.Unix())+1, "app.test", 200, 1, 0.01))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.tail.Collect(ctx, e.cfg); err == nil {
		t.Fatal("Collect with a canceled context: no error")
	}
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 1})
}
