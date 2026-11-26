package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
)

// Topics only these tests notify, well clear of the store's and the pages'.
const (
	liveTestA view.Topic = 1 << 30
	liveTestB view.Topic = 1 << 29
)

// liveTestView has region "a", which shows *n when it renders, and region
// "b", which never changes.
func liveTestView(n *atomic.Int64) view.View[*server] {
	return view.View[*server]{Name: "l1-test", Params: []string{"host"}, Regions: []view.Region[*server]{
		{ID: "a", On: liveTestA, Render: func(_ context.Context, _ *server, in view.Input) (template.HTML, error) {
			return template.HTML(fmt.Sprintf("a=%d host=%s", n.Load(), template.HTMLEscapeString(in.Params["host"]))), nil
		}},
		{ID: "b", On: liveTestB, Render: func(context.Context, *server, view.Input) (template.HTML, error) {
			return "b", nil
		}},
	}}
}

// liveServer serves h.s over TLS with the given WriteTimeout.
func liveServer(t *testing.T, h *harness, h2 bool, writeTimeout time.Duration) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(h.s)
	ts.EnableHTTP2 = h2
	ts.Config.WriteTimeout = writeTimeout
	ts.Config.ReadHeaderTimeout = 2 * time.Second
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

type sseFrame struct {
	comment, id, data string
	retry             string
	at                time.Time
}

func (f sseFrame) message(t *testing.T) view.Message {
	t.Helper()
	var m view.Message
	if err := json.Unmarshal([]byte(f.data), &m); err != nil {
		t.Fatalf("data %q: %v", f.data, err)
	}
	return m
}

type sseStream struct {
	resp   *http.Response
	cancel context.CancelFunc
	frames chan sseFrame
	done   chan struct{} // closed when the body ends
}

// openStream GETs path on ts with the session token and parses what comes.
func openStream(t *testing.T, ts *httptest.Server, path, token string) *sseStream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", ts.URL+path, nil)
	if token != "" {
		req.AddCookie(&http.Cookie{Name: cookieName, Value: token})
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	st := &sseStream{resp: resp, cancel: cancel, frames: make(chan sseFrame, 1000), done: make(chan struct{})}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		close(st.done)
		return st
	}
	go func() {
		defer close(st.done)
		defer resp.Body.Close()
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		var f sseFrame
		for sc.Scan() {
			line := sc.Text()
			switch {
			case line == "":
				f.at = time.Now()
				st.frames <- f
				f = sseFrame{}
			case strings.HasPrefix(line, ":"):
				f.comment = strings.TrimSpace(line[1:])
			case strings.HasPrefix(line, "id: "):
				f.id = line[4:]
			case strings.HasPrefix(line, "data: "):
				f.data = line[6:]
			case strings.HasPrefix(line, "retry: "):
				f.retry = line[7:]
			default:
				t.Errorf("unexpected line %q", line)
			}
		}
	}()
	return st
}

// next returns the next frame that isn't a comment, failing after d.
func (st *sseStream) next(t *testing.T, d time.Duration) sseFrame {
	t.Helper()
	timeout := time.After(d)
	for {
		select {
		case f := <-st.frames:
			if f.comment == "" {
				return f
			}
		case <-st.done:
			t.Fatal("the stream ended")
		case <-timeout:
			t.Fatal("no frame in time")
		}
	}
}

// initial reads retry and one message per region, keyed by region.
func (st *sseStream) initial(t *testing.T, regions int) map[string]string {
	t.Helper()
	if f := st.next(t, 2*time.Second); f.retry != "3000" {
		t.Fatalf("first frame %+v, want retry: 3000", f)
	}
	got := map[string]string{}
	for range regions {
		m := st.next(t, 2*time.Second).message(t)
		got[m.Region] = m.HTML
	}
	return got
}

func (st *sseStream) wantEnd(t *testing.T, d time.Duration, what string) {
	t.Helper()
	select {
	case <-st.done:
	case <-time.After(d):
		t.Fatalf("the stream is still open after %s", what)
	}
}

func (st *sseStream) wantOpen(t *testing.T, what string) {
	t.Helper()
	select {
	case <-st.done:
		t.Fatalf("the stream ended after %s", what)
	case <-time.After(200 * time.Millisecond):
	}
}

func (s *server) liveStreams() int {
	s.hub.mu.Lock()
	defer s.hub.mu.Unlock()
	return len(s.hub.subs)
}

func waitStreams(t *testing.T, s *server, n int) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if s.liveStreams() == n {
			return
		}
	}
	t.Fatalf("%d streams open, want %d", s.liveStreams(), n)
}

func newLiveHarness(t *testing.T) (*harness, *atomic.Int64) {
	h := newHarness(t)
	n := new(atomic.Int64)
	h.s.views.Register(liveTestView(n))
	return h, n
}

// Plan B § Verification → SSE: needs a session; the stream starts with
// retry and every region of the view, the strip and tray included.
func TestLiveNeedsASessionAndStartsWithEveryRegion(t *testing.T) {
	h, _ := newLiveHarness(t)
	ts := liveServer(t, h, true, time.Second)
	for _, token := range []string{"", strings.Repeat("A", 43)} {
		if st := openStream(t, ts, "/live?view=l1-test", token); st.resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("cookie %q: %d, want 401", token, st.resp.StatusCode)
		}
	}
	token := h.claim()
	st := openStream(t, ts, "/live?view=l1-test&host=%3Cb%3E&evil=1", token)
	if st.resp.StatusCode != http.StatusOK || st.resp.Header.Get("Content-Type") != "text/event-stream" ||
		st.resp.Header.Get("Cache-Control") != "no-store" || st.resp.Header.Get("Content-Security-Policy") != csp {
		t.Fatalf("%d %v", st.resp.StatusCode, st.resp.Header)
	}
	got := st.initial(t, 4)
	if got["a"] != "a=0 host=&lt;b&gt;" || got["b"] != "b" {
		t.Errorf("regions %q", got)
	}
	if _, ok := got[regionStrip]; !ok {
		t.Errorf("no strip in %q", got)
	}
	if _, ok := got[regionTray]; !ok {
		t.Errorf("no tray in %q", got)
	}

	// A wrapper that hides SetWriteDeadline (here the recorder) is refused.
	if w := h.get("/live?view=l1-test", token); w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "data:") {
		t.Errorf("a writer without deadlines: %d %q", w.Code, w.Body)
	}
	waitStreams(t, h.s, 1)
}

// At most four streams per session; others aren't affected.
func TestLiveCapsStreamsPerSession(t *testing.T) {
	h, _ := newLiveHarness(t)
	ts := liveServer(t, h, true, time.Second)
	a := h.claim()
	b := h.signIn(testPassword)
	var open []*sseStream
	for range liveMaxStreams {
		st := openStream(t, ts, "/live?view=l1-test", a)
		if st.resp.StatusCode != http.StatusOK {
			t.Fatalf("stream %d: %d", len(open)+1, st.resp.StatusCode)
		}
		open = append(open, st)
	}
	if st := openStream(t, ts, "/live?view=l1-test", a); st.resp.StatusCode != http.StatusTooManyRequests {
		t.Errorf("a fifth stream: %d, want 429", st.resp.StatusCode)
	}
	if st := openStream(t, ts, "/live?view=l1-test", b); st.resp.StatusCode != http.StatusOK {
		t.Errorf("another session's stream: %d", st.resp.StatusCode)
	}
	open[0].cancel()
	waitStreams(t, h.s, liveMaxStreams)
	if st := openStream(t, ts, "/live?view=l1-test", a); st.resp.StatusCode != http.StatusOK {
		t.Errorf("after one closed: %d", st.resp.StatusCode)
	}
}

// Streams end on sign-out, on a password change (every other session's),
// on a reset from another process (at the sweep) and at shutdown.
func TestLiveEndsWithTheSession(t *testing.T) {
	h, _ := newLiveHarness(t)
	ts := liveServer(t, h, true, time.Second)
	a := h.claim()
	b := h.signIn(testPassword)
	c := h.signIn(testPassword)
	sa := openStream(t, ts, "/live?view=l1-test", a)
	sb := openStream(t, ts, "/live?view=l1-test", b)
	sc := openStream(t, ts, "/live?view=l1-test", c)
	for _, st := range []*sseStream{sa, sb, sc} {
		st.initial(t, 4)
	}

	wantRedirect(t, h.request("POST", "/logout", c, url.Values{csrfField: {h.csrf(c)}}), "/login")
	sc.wantEnd(t, time.Second, "sign-out")
	sa.wantOpen(t, "another session's sign-out")

	next := "another horse battery"
	w := h.request("POST", "/password", a, url.Values{csrfField: {h.csrf(a)}, "current": {testPassword}, "password": {next}, "confirm": {next}})
	if w.Code >= 400 {
		t.Fatalf("change password: %d", w.Code)
	}
	sb.wantEnd(t, time.Second, "a password change")
	sa.wantOpen(t, "its own password change")
	if st := openStream(t, ts, "/live?view=l1-test", b); st.resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("reconnecting after the change: %d", st.resp.StatusCode)
	}

	// web reset-password, from another process: the file goes; the sweep
	// ends the stream.
	if err := h.s.state.Remove(filePassword); err != nil {
		t.Fatal(err)
	}
	sa.wantOpen(t, "a reset before the sweep")
	h.s.endAll(h.s.sessions.sweep())
	sa.wantEnd(t, time.Second, "a reset and the sweep")
	waitStreams(t, h.s, 0)
}

func TestLiveEndsAtShutdown(t *testing.T) {
	h, _ := newLiveHarness(t)
	ts := liveServer(t, h, true, time.Second)
	st := openStream(t, ts, "/live?view=l1-test", h.claim())
	st.initial(t, 4)
	h.s.Close()
	st.wantEnd(t, time.Second, "Close")
}

// A session that ends between W2's check and the stream's start is caught:
// the stream listens before it checks.
func TestLiveSessionEndingBeforeTheStream(t *testing.T) {
	h, _ := newLiveHarness(t)
	ts := liveServer(t, h, true, time.Second)
	token := h.claim()
	saved := serveLive
	t.Cleanup(func() { serveLive = saved })
	serveLive = func(s *server, w http.ResponseWriter, r *http.Request, lr liveRequest) {
		s.sessions.remove(lr.Session) // signs out after auth, before the stream
		s.ends.End(lr.Session, view.EndLogout)
		saved(s, w, r, lr)
	}
	if st := openStream(t, ts, "/live?view=l1-test", token); st.resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("%d, want 401", st.resp.StatusCode)
	}
}

// At most one push per region per gap, the last value winning; regions
// whose topics didn't change aren't pushed.
func TestLiveCoalescesPushes(t *testing.T) {
	h, n := newLiveHarness(t)
	const gap = 300 * time.Millisecond
	h.s.hub.minGap = gap
	ts := liveServer(t, h, true, time.Second)
	st := openStream(t, ts, "/live?view=l1-test", h.claim())
	st.initial(t, 4)
	start := time.Now()

	for i := 1; i <= 40; i++ {
		n.Store(int64(i))
		topics.Notify(liveTestA)
		time.Sleep(20 * time.Millisecond)
	}
	var pushes []sseFrame
	timeout := time.After(time.Since(start) + 2*gap)
	func() {
		for {
			select {
			case f := <-st.frames:
				if f.comment != "" {
					continue
				}
				m := f.message(t)
				if m.Region != "a" {
					if m.Region == "b" {
						t.Errorf("region b pushed again")
					}
					continue
				}
				pushes = append(pushes, f)
			case <-timeout:
				return
			}
		}
	}()
	elapsed := time.Since(start)
	if max := int(elapsed/gap) + 1; len(pushes) == 0 || len(pushes) > max {
		t.Fatalf("%d pushes in %s, want 1 to %d", len(pushes), elapsed, max)
	}
	for i := 1; i < len(pushes); i++ {
		if d := pushes[i].at.Sub(pushes[i-1].at); d < gap-100*time.Millisecond {
			t.Errorf("push %d came %s after the one before", i, d)
		}
	}
	if last := pushes[len(pushes)-1].message(t).HTML; last != "a=40 host=" {
		t.Errorf("the last push shows %q, want the last value", last)
	}
}

// Plan B § Verification → SSE: a stream outlives WriteTimeout on HTTP/1.1
// and HTTP/2, with heartbeats (scaled down) as its only traffic.
func TestLiveOutlivesWriteTimeout(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2=%v", h2), func(t *testing.T) {
			h, n := newLiveHarness(t)
			h.s.hub.heartbeat = 200 * time.Millisecond
			h.s.hub.minGap = 10 * time.Millisecond
			ts := liveServer(t, h, h2, time.Second)
			st := openStream(t, ts, "/live?view=l1-test", h.claim())
			if want := map[bool]int{false: 1, true: 2}[h2]; st.resp.ProtoMajor != want {
				t.Fatalf("HTTP/%d, want %d", st.resp.ProtoMajor, want)
			}
			st.initial(t, 4)
			beats := 0
			hold := time.After(3 * time.Second)
		wait:
			for {
				select {
				case f := <-st.frames:
					if f.comment == "hb" {
						beats++
					}
				case <-st.done:
					t.Fatalf("cut after %d heartbeats", beats)
				case <-hold:
					break wait
				}
			}
			if beats < 10 {
				t.Errorf("%d heartbeats in 3 s, want one per 200 ms", beats)
			}
			n.Store(7)
			topics.Notify(liveTestA)
			for {
				if m := st.next(t, 2*time.Second).message(t); m.Region == "a" {
					if m.HTML != "a=7 host=" {
						t.Errorf("a = %q", m.HTML)
					}
					break
				}
			}
		})
	}
}

// The handler returns as soon as the client goes, with heartbeats off.
func TestLiveReturnsWhenTheClientCancels(t *testing.T) {
	h, _ := newLiveHarness(t)
	h.s.hub.heartbeat = time.Hour
	ts := liveServer(t, h, true, time.Second)
	st := openStream(t, ts, "/live?view=l1-test", h.claim())
	st.initial(t, 4)
	waitStreams(t, h.s, 1)
	st.cancel()
	waitStreams(t, h.s, 0)
}

// Plan B § Verification → SSE: no fragment from any view holds a key from
// state.json, even after an Apply that pushed the edge; and a region that
// tried would be dropped from the stream.
func TestLiveFragmentsHoldNoKeys(t *testing.T) {
	o := newOpsHarness(t)
	doc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh: deploy@198.51.100.7\n", 1)
	o.pending.set(doc + "  exporter: node-exporter:9100\n")
	o.apply()

	secrets := o.s.liveSecrets()
	if len(secrets) != 3 {
		t.Fatalf("%d keys in the test state.json", len(secrets))
	}
	if _, err := os.Stat(filepath.Join(o.dir, "generated", "state.json")); err != nil {
		t.Fatal(err)
	}
	leaks := func(where, frag string) {
		t.Helper()
		for _, k := range secrets {
			if strings.Contains(frag, k) || strings.Contains(frag, htmlText(k)) || holdsSecret(frag, secrets) {
				t.Errorf("%s holds a key", where)
			}
		}
	}
	csrf := o.csrf(o.token)
	for _, reg := range []*view.Registry[*server]{&views, o.s.views} {
		for _, name := range reg.Names() {
			v, _ := reg.Lookup(name)
			for _, r := range withOps(v).Regions {
				frag, err := r.Render(context.Background(), o.s, view.Input{Params: map[string]string{}, CSRF: csrf})
				if err != nil {
					t.Errorf("%s/%s: %v", name, r.ID, err)
				}
				leaks(name+"/"+r.ID, string(frag))
			}
		}
	}

	key := secrets[0]
	o.s.views.Register(view.View[*server]{Name: "l1-leak", Regions: []view.Region[*server]{
		{ID: "leak", On: liveTestA, Render: func(context.Context, *server, view.Input) (template.HTML, error) {
			return template.HTML("<code>" + template.HTMLEscapeString(key) + "</code>"), nil
		}},
	}})
	ts := liveServer(t, o.harness, true, time.Second)
	for _, name := range []string{"ops", "ops-bar", "l1-leak"} {
		st := openStream(t, ts, "/live?view="+name, o.token)
		if st.resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", name, st.resp.StatusCode)
		}
		v, _ := o.s.views.Lookup(name)
		want := len(withOps(v).Regions)
		if name == "l1-leak" {
			want-- // the leaking region is dropped
		}
		got := st.initial(t, want)
		for id, frag := range got {
			leaks(name+"/"+id+" on the stream", frag)
		}
		if _, ok := got["leak"]; ok {
			t.Error("the leaking region was sent")
		}
		st.cancel()
	}
	const k = "abc+def/ghi="
	if !holdsSecret("<p>abc&#43;def/ghi&#61;</p>", []string{k}) || !holdsSecret("x"+k, []string{k}) || holdsSecret("abc def", []string{k}) {
		t.Error("holdsSecret is wrong")
	}
}

// Plan B step 3: /live takes only the view's declared parameters, and each
// is validated by the view: an undeclared one changes nothing, a bad range
// shows the 24-hour default, and a name that isn't published renders as
// unknown (not another host's data).
func TestLiveParamsAreTheViewsOwn(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false, false)
	ts := liveServer(t, d.harness, true, time.Second)
	regions := func(path string, n int) map[string]string {
		t.Helper()
		st := openStream(t, ts, path, d.token)
		if st.resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", path, st.resp.StatusCode)
		}
		got := st.initial(t, n)
		st.cancel()
		waitStreams(t, d.s, 0)
		return got
	}
	same := func(what string, a, b map[string]string, ids ...string) {
		t.Helper()
		for _, id := range ids {
			if a[id] == "" || a[id] != b[id] {
				t.Errorf("%s: region %s differs or is empty:\n%q\n%q", what, id, a[id], b[id])
			}
		}
	}
	dash := []string{"dash-status", "map", "dash-body"}
	base := regions("/live?view="+dashViewName+"&range=7d", 5)
	same("undeclared param", base, regions("/live?view="+dashViewName+"&range=7d&evil=1", 5), dash...)
	if !strings.Contains(base["dash-body"], "7 days") {
		t.Errorf("range=7d not applied: %q", base["dash-body"])
	}
	def := regions("/live?view="+dashViewName, 5)
	bogus := regions("/live?view="+dashViewName+"&range=bogus", 5)
	same("bad range", def, bogus, dash...)
	if !strings.Contains(bogus["dash-body"], "24 hours") {
		t.Errorf("bad range isn't the default: %q", bogus["dash-body"])
	}

	good := regions("/live?view="+hostViewName+"&name=docs.example.com", 4)
	same("host extra", good, regions("/live?view="+hostViewName+"&name=docs.example.com&evil=1", 4), "host-status", "host-body")
	bad := regions("/live?view="+hostViewName+"&name=%3Cscript%3E.invalid", 4)
	if bad["host-status"] == good["host-status"] || strings.Contains(bad["host-status"]+bad["host-body"], "<script>") {
		t.Errorf("unpublished name: %q", bad["host-status"])
	}
}
