package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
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
	"github.com/xrvo/hearthgate/internal/project"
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

// liveServer serves h.s over TLS with the given WriteTimeout. Its clients have
// the address the harness signs in from.
func liveServer(t *testing.T, h *harness, h2 bool, writeTimeout time.Duration) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = testClient + ":1234"
		h.s.ServeHTTP(w, r)
	}))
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
	markSetUp(t, h.s)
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
	got := st.initial(t, 5)
	if got["a"] != "a=0 host=&lt;b&gt;" || got["b"] != "b" {
		t.Errorf("regions %q", got)
	}
	if _, ok := got[regionControl]; !ok {
		t.Errorf("no control in %q", got)
	}
	if _, ok := got[regionPanel]; !ok {
		t.Errorf("no panel in %q", got)
	}
	if _, ok := got[regionToast]; !ok {
		t.Errorf("no toast in %q", got)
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

// Streams end on sign-out, on a password change (every session's; the
// browser that made it reconnects with its new one),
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
		st.initial(t, 5)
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
	sa.wantEnd(t, time.Second, "its own password change")
	if st := openStream(t, ts, "/live?view=l1-test", a); st.resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("reconnecting with the old token: %d", st.resp.StatusCode)
	}
	sa = openStream(t, ts, "/live?view=l1-test", sessionCookie(w).Value)
	sa.initial(t, 5)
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
	st.initial(t, 5)
	h.s.Close()
	st.wantEnd(t, time.Second, "Close")
}

// A session that ends between the session check and the stream's start is caught:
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
	const gap = 150 * time.Millisecond
	h.s.hub.minGap = gap
	ts := liveServer(t, h, true, time.Second)
	st := openStream(t, ts, "/live?view=l1-test", h.claim())
	st.initial(t, 5)
	start := time.Now()

	const notifies = 20
	for i := 1; i <= notifies; i++ {
		n.Store(int64(i))
		topics.Notify(liveTestA)
		time.Sleep(gap / 10) // spreads the notifies over two gaps
	}
	// Collect until the last value shows, then for one more gap, to catch
	// a push too many.
	var pushes []sseFrame
	timeout := time.After(2 * time.Second)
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
				if m.HTML == fmt.Sprintf("a=%d host=", notifies) {
					timeout = time.After(gap)
				}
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
		if d := pushes[i].at.Sub(pushes[i-1].at); d < gap-gap/3 {
			t.Errorf("push %d came %s after the one before", i, d)
		}
	}
	if last := pushes[len(pushes)-1].message(t).HTML; last != fmt.Sprintf("a=%d host=", notifies) {
		t.Errorf("the last push shows %q, want the last value", last)
	}
}

// Plan B § Verification → SSE: a stream outlives WriteTimeout on HTTP/1.1
// and HTTP/2, with heartbeats (scaled down) as its only traffic. Both
// streams run side by side, for three write timeouts.
func TestLiveOutlivesWriteTimeout(t *testing.T) {
	const writeTimeout = 200 * time.Millisecond
	h, n := newLiveHarness(t)
	h.s.hub.heartbeat = writeTimeout / 5
	h.s.hub.minGap = 10 * time.Millisecond
	token := h.claim()
	streams := map[bool]*sseStream{}
	for _, h2 := range []bool{false, true} {
		st := openStream(t, liveServer(t, h, h2, writeTimeout), "/live?view=l1-test", token)
		if want := map[bool]int{false: 1, true: 2}[h2]; st.resp.ProtoMajor != want {
			t.Fatalf("h2=%v: HTTP/%d, want %d", h2, st.resp.ProtoMajor, want)
		}
		st.initial(t, 5)
		streams[h2] = st
	}
	time.Sleep(3 * writeTimeout) // the elapsed time is what this tests
	for h2, st := range streams {
		beats := 0
	drain:
		for {
			select {
			case f := <-st.frames:
				if f.comment == "hb" {
					beats++
				}
			default:
				break drain
			}
		}
		select {
		case <-st.done:
			t.Fatalf("h2=%v: cut after %d heartbeats", h2, beats)
		default:
		}
		if beats < 10 {
			t.Errorf("h2=%v: %d heartbeats in %s, want one per %s", h2, beats, 3*writeTimeout, writeTimeout/5)
		}
	}
	n.Store(7)
	topics.Notify(liveTestA)
	for h2, st := range streams {
		for {
			if m := st.next(t, 2*time.Second).message(t); m.Region == "a" {
				if m.HTML != "a=7 host=" {
					t.Errorf("h2=%v: a = %q", h2, m.HTML)
				}
				break
			}
		}
	}
}

// The handler returns as soon as the client goes, with heartbeats off.
func TestLiveReturnsWhenTheClientCancels(t *testing.T) {
	h, _ := newLiveHarness(t)
	h.s.hub.heartbeat = time.Hour
	ts := liveServer(t, h, true, time.Second)
	st := openStream(t, ts, "/live?view=l1-test", h.claim())
	st.initial(t, 5)
	waitStreams(t, h.s, 1)
	st.cancel()
	waitStreams(t, h.s, 0)
}

// Plan B § Verification → SSE: no fragment from any view holds a key from
// state.json, even after an Apply that pushed the edge; and a region that
// tried would be dropped from the stream.
func TestLiveFragmentsHoldNoKeys(t *testing.T) {
	o := newOpsHarness(t)
	o.useSend()
	doc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh:\n    user: deploy\n", 1)
	o.pending.set(doc + opsTestAgent)
	o.apply()
	if r := o.run(); r == nil || !r.OK {
		t.Fatalf("apply did not succeed: %+v", r)
	}

	st, err := (&project.Project{Dir: o.dir}).LoadState()
	if err != nil || st == nil {
		t.Fatalf("load state.json: %v", err)
	}
	stateKeys := []string{st.HomePrivate, st.EdgePrivate, st.Preshared}
	secrets := o.s.liveSecrets()
	if len(secrets) < 3 {
		t.Fatalf("%d secret needles, want at least the 3 keys in state.json", len(secrets))
	}
	for _, k := range stateKeys {
		if k == "" || !holdsSecret(k, secrets) {
			t.Fatalf("liveSecrets missed state.json key %q", k)
		}
	}
	if _, err := os.Stat(filepath.Join(o.dir, "state.json")); err != nil {
		t.Fatal(err)
	}
	leaks := func(where, frag string) {
		t.Helper()
		if _, redacted, ok := redactLive(frag, secrets); redacted || !ok {
			t.Errorf("%s holds a secret", where)
		}
		for _, k := range stateKeys {
			if strings.Contains(frag, k) || strings.Contains(frag, htmlText(k)) {
				t.Errorf("%s holds a key", where)
			}
		}
	}
	csrf := o.csrf(o.token)
	render := func(name string, regions []view.Region[*server]) {
		for _, r := range regions {
			frag, err := r.Render(context.Background(), o.s, view.Input{Params: map[string]string{}, CSRF: csrf})
			if err != nil {
				t.Errorf("%s/%s: %v", name, r.ID, err)
			}
			leaks(name+"/"+r.ID, string(frag))
		}
	}
	// The regions withOps adds to every view are the same everywhere:
	// render them once, then each view's own.
	render("every view", withOps(view.View[*server]{}).Regions)
	for _, reg := range []*view.Registry[*server]{&views, o.s.views} {
		for _, name := range reg.Names() {
			v, _ := reg.Lookup(name)
			render(name, v.Regions)
		}
	}

	key := st.HomePrivate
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

// redactLive replaces what looks like a secret inside one piece of text and
// leaves the markup, the escaping and everything else alone. A stored secret
// that is still there afterwards, whole or cut, stops the fragment.
func TestRedactLive(t *testing.T) {
	const (
		zs     = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ="
		stored = "abc+def/ghi+jkl/mno="
		pem    = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA&#43;/\n-----END PRIVATE KEY-----"
		cut    = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA"
	)
	for _, c := range []struct{ name, in, want string }{
		{"plain", `<p title="a &amp; b">it&#39;s &lt;fine&gt;</p>`, ""},
		{"diff placeholder", `<span class="dl same">  PrivateKey = &lt;redacted 0123abcd&gt;</span>`, ""},
		{"no value", `<p>PrivateKey=</p><p>Everything is reachable</p>`, ""},
		{"quoted name", `<p>an authority (&#34;PrivateKey=0123&#34;) isn&#39;t trusted</p>`,
			`<p>an authority (&#34;PrivateKey=&lt;redacted&gt;&#34;) isn&#39;t trusted</p>`},
		{"up to the tag", `<p><span>PrivateKey=x</span>next</p>`, `<p><span>PrivateKey=&lt;redacted&gt;</span>next</p>`},
		{"escaped markup", `<p>PrivateKey=&lt;/p&gt;&amp;x y</p>`, `<p>PrivateKey=&lt;redacted&gt; y</p>`},
		{"attribute", `<a title="PresharedKey = x&#43;y z>" href="/a?b=c&amp;d=e">k</a>`,
			`<a title="PresharedKey = &lt;redacted&gt; z&gt;" href="/a?b=c&amp;d=e">k</a>`},
		{"key", `<pre>PrivateKey = ` + zs + "\nAddress = 10.0.0.1</pre>", "<pre>PrivateKey = &lt;redacted&gt;\nAddress = 10.0.0.1</pre>"},
		{"after a placeholder", `<i>PrivateKey = &lt;redacted 0123abcd&gt;REALKEY</i>`, `<i>PrivateKey = &lt;redacted&gt;</i>`},
		{"JSON lines", `<i>PrivateKey = a\u002bb\nAddress = 1</i>`, `<i>PrivateKey = &lt;redacted&gt;\nAddress = 1</i>`},
		{"JSON field", `<pre>{&#34;preshared_key&#34;: &#34;x y&#34;, &#34;a&#34;: 1}</pre>`, `<pre>{&#34;preshared_key&#34;: &lt;redacted&gt;, &#34;a&#34;: 1}</pre>`},
		{"PEM", "<pre>a\n" + pem + "\nb</pre>", "<pre>a\n&lt;redacted&gt;\nb</pre>"},
		{"truncated PEM", "<pre>" + cut + "</pre><p>MC4</p>", "<pre>&lt;redacted&gt;</pre><p>MC4</p>"},
		{"PEM header and footer apart", "<i>-----BEGIN PRIVATE KEY-----</i>Down<i>-----END PRIVATE KEY-----</i>", ""},
		{"hash", "<p>" + hashScheme + "$1$YWJj$ZGVm.</p>", "<p>&lt;redacted&gt;.</p>"},
		{"stored behind a pattern", "<p>PrivateKey = " + htmlText(stored) + "</p>", "<p>PrivateKey = &lt;redacted&gt;</p>"},
	} {
		want := c.want
		if want == "" {
			want = c.in
		}
		got, redacted, ok := redactLive(c.in, []string{stored})
		if got != want || redacted != (c.want != "") || !ok {
			t.Errorf("%s: %q, redacted %v, ok %v\nwant %q", c.name, got, redacted, ok, want)
		}
	}
	for name, in := range map[string]string{
		"alone":              "<p>" + stored + "</p>",
		"escaped":            "<p>abc&#43;def/ghi&#43;jkl/mno&#61;</p>",
		"in an attribute":    `<p title="` + stored + `">x</p>`,
		"beside a match":     "<p>PrivateKey = x " + stored + "</p>",
		"started by a match": "<p>-----BEGIN PRIVATE KEY-----AAAAAAAAAAAA abc+def/ghi+jkl/mno=-x</p>",
	} {
		if _, _, ok := redactLive(in, []string{stored, "mno=-x"}); ok {
			t.Errorf("%s: would be sent", name)
		}
	}
	if _, _, ok := redactLive("<p>PrivateKey = abc\\nrest-of-it</p>", []string{`abc\nrest-of-it`}); ok {
		t.Error("the rest of a stored secret would be sent")
	}
}

// Plan B step 3: /live takes only the view's declared parameters, and each
// is validated by the view: an undeclared one changes nothing, a bad range
// shows the 24-hour default, and a name that isn't published renders as
// unknown (not another host's data).
func TestLiveParamsAreTheViewsOwn(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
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
	base := regions("/live?view="+dashViewName+"&range=7d", 7)
	same("undeclared param", base, regions("/live?view="+dashViewName+"&range=7d&evil=1", 7), dash...)
	if !strings.Contains(base["dash-body"], "7 days") {
		t.Errorf("range=7d not applied: %q", base["dash-body"])
	}
	def := regions("/live?view="+dashViewName, 7)
	bogus := regions("/live?view="+dashViewName+"&range=bogus", 7)
	same("bad range", def, bogus, dash...)
	if !strings.Contains(bogus["dash-body"], "24 hours") {
		t.Errorf("bad range isn't the default: %q", bogus["dash-body"])
	}

	good := regions("/live?view="+hostViewName+"&name=docs.example.com", 5)
	same("host extra", good, regions("/live?view="+hostViewName+"&name=docs.example.com&evil=1", 5), "host-status", "host-body")
	bad := regions("/live?view="+hostViewName+"&name=%3Cscript%3E.invalid", 5)
	if bad["host-status"] == good["host-status"] || strings.Contains(bad["host-status"]+bad["host-body"], "<script>") {
		t.Errorf("unpublished name: %q", bad["host-status"])
	}
}

// After an out-of-process reset-password, a queued topic push or
// heartbeat tick on an open /live stream closes the stream immediately without
// waiting for sweepLoop and without sending further fragments.
func TestLiveRevokesImmediatelyOnResetPassword(t *testing.T) {
	t.Run("topic push", func(t *testing.T) {
		h, n := newLiveHarness(t)
		h.s.hub.minGap = 10 * time.Millisecond
		h.s.hub.heartbeat = time.Hour
		ts := liveServer(t, h, true, time.Second)
		st := openStream(t, ts, "/live?view=l1-test", h.claim())
		st.initial(t, 5)

		if _, err := h.s.code.reset(); err != nil {
			t.Fatal(err)
		}
		n.Store(99)
		topics.Notify(liveTestA)

		st.wantEnd(t, time.Second, "topic push after reset-password")
		for {
			select {
			case f := <-st.frames:
				if f.comment == "" {
					t.Errorf("sent frame after reset-password: %+v", f)
				}
			default:
				waitStreams(t, h.s, 0)
				return
			}
		}
	})

	t.Run("heartbeat", func(t *testing.T) {
		h, _ := newLiveHarness(t)
		h.s.hub.heartbeat = 50 * time.Millisecond
		ts := liveServer(t, h, true, time.Second)
		st := openStream(t, ts, "/live?view=l1-test", h.claim())
		st.initial(t, 5)

		if _, err := h.s.code.reset(); err != nil {
			t.Fatal(err)
		}
		st.wantEnd(t, time.Second, "heartbeat after reset-password")
		waitStreams(t, h.s, 0)
	})
}

// The SSE secret guard never sends SSH/TLS PEM keys (full, truncated, or
// 76-col lines), password hashes, corrupt state.json keys, URL-escaped keys, or
// PrivateKey= lines: what a pattern matches arrives redacted, and a fragment
// still holding a stored secret doesn't arrive. Normal fragments carrying the
// session's CSRF token do, and so does a finding that names an issuer
// "PrivateKey=…".
func TestLiveSecretGuard(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	token := h.claim()
	csrf := h.csrf(token)

	// Build realistic multi-line PEM blocks for id_ed25519 and tls.key (76-col wrapped).
	sshRaw := make([]byte, 120)
	tlsRaw := make([]byte, 180)
	for i := range sshRaw {
		sshRaw[i] = byte((i*37 + 11) % 251)
	}
	for i := range tlsRaw {
		tlsRaw[i] = byte((i*53 + 29) % 251)
	}
	wrap := func(s string, width int) []string {
		var lines []string
		for i := 0; i < len(s); i += width {
			lines = append(lines, s[i:min(i+width, len(s))])
		}
		return lines
	}
	sshLines := wrap(base64.StdEncoding.EncodeToString(sshRaw), 70)
	sshPEM := "-----BEGIN OPENSSH PRIVATE KEY-----\n" + strings.Join(sshLines, "\n") + "\n-----END OPENSSH PRIVATE KEY-----\n"
	sshTruncated := "-----BEGIN OPENSSH PRIVATE KEY-----\n" + sshLines[0]

	tlsLines := wrap(base64.StdEncoding.EncodeToString(tlsRaw), 76)
	tlsPEM := "-----BEGIN PRIVATE KEY-----\n" + strings.Join(tlsLines, "\n") + "\n-----END PRIVATE KEY-----\n"
	tlsLine76 := tlsLines[0]

	if err := h.s.state.WriteFile(project.SSHKeyFile, []byte(sshPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.s.state.WriteFile(fileTLSKey, []byte(tlsPEM), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write a corrupt state.json in s.dir to verify corrupt-file regex fallback.
	corruptKey := "Corrupt+State/KeyValue1234567890abcdef1234="
	corruptState := `{"home_private_key": "` + corruptKey + `", truncated`
	if err := os.WriteFile(filepath.Join(h.s.dir, project.StateFile), []byte(corruptState), 0o600); err != nil {
		t.Fatal(err)
	}

	// Write edge-applied.json with a distinct WireGuard key to verify edge-file extraction.
	edgeKey := "EdgeAppliedKeyValue+1234567890abcdef123456="
	edgeRec := edgeAppliedRecord{
		EdgeHash: strings.Repeat("a", 64),
		Files:    map[string]string{},
	}
	for _, ef := range edgeFiles {
		edgeRec.Files[ef.Path] = "ok\n"
	}
	edgeRec.Files["wireguard/wg0.conf"] = "[Interface]\nPrivateKey = " + edgeKey + "\n"
	edgeJSON, err := json.Marshal(edgeRec)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.s.state.WriteFile(fileEdgeApplied, edgeJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	pwHashBytes, err := h.s.state.ReadFile(filePassword)
	if err != nil {
		t.Fatal(err)
	}
	pwHash := strings.TrimSpace(string(pwHashBytes))

	// Register a view with one safe CSRF-bearing region plus one region per leak vector.
	const wgKey, jsonKey = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ=", "arbitrary-secret-value-12345678"
	leaks := []struct {
		id   string
		html string
		sent string // what arrives; "" for nothing
	}{
		{"leak-ssh-pem", "<pre>" + template.HTMLEscapeString(sshPEM) + "</pre>", "<pre>&lt;redacted&gt;\n</pre>"},
		{"leak-trunc-pem", "<pre>" + template.HTMLEscapeString(sshTruncated) + "</pre>", "<pre>&lt;redacted&gt;</pre>"},
		{"leak-tls-76", "<code>" + template.HTMLEscapeString(tlsLine76) + "</code>", ""},
		{"leak-pw-hash", "<code>" + template.HTMLEscapeString(pwHash) + "</code>", "<code>&lt;redacted&gt;</code>"},
		{"leak-corrupt-key", "<code>" + template.HTMLEscapeString(corruptKey) + "</code>", ""},
		{"leak-edge-key", "<code>" + template.HTMLEscapeString(edgeKey) + "</code>", ""},
		{"leak-edge-line", "<pre>PrivateKey = " + template.HTMLEscapeString(edgeKey) + "</pre>", "<pre>PrivateKey = &lt;redacted&gt;</pre>"},
		{"leak-url-key", `<a href="/x?k=` + url.QueryEscape(corruptKey) + `">x</a>`, ""},
		{"leak-wg-line", "<pre>PrivateKey = " + wgKey + "</pre>", "<pre>PrivateKey = &lt;redacted&gt;</pre>"},
		{"leak-json-field", `<pre>{"preshared_key": "` + jsonKey + `"}</pre>`, "<pre>{&#34;preshared_key&#34;: &lt;redacted&gt;}</pre>"},
		{"issuer", "<p>" + template.HTMLEscapeString(fmt.Sprintf("an authority browsers don't trust (%q)", "PrivateKey=x")) + "</p>",
			"<p>an authority browsers don&#39;t trust (&#34;PrivateKey=&lt;redacted&gt;&#34;)</p>"},
	}

	regions := []view.Region[*server]{
		{ID: "safe-form", On: liveTestA, Render: func(_ context.Context, _ *server, in view.Input) (template.HTML, error) {
			return template.HTML(`<form><input type="hidden" name="csrf" value="` + template.HTMLEscapeString(in.CSRF) + `"></form>`), nil
		}},
	}
	for _, lk := range leaks {
		body := lk.html
		regions = append(regions, view.Region[*server]{
			ID: lk.id, On: liveTestA, Render: func(context.Context, *server, view.Input) (template.HTML, error) {
				return template.HTML(body), nil
			},
		})
	}
	h.s.views.Register(view.View[*server]{Name: "sr8-guard", Regions: regions})

	secrets := h.s.liveSecrets()
	safeHTML := `<form><input type="hidden" name="csrf" value="` + template.HTMLEscapeString(csrf) + `"></form>`
	if out, redacted, ok := redactLive(safeHTML, secrets); out != safeHTML || redacted || !ok {
		t.Errorf("the CSRF form doesn't pass: %q", out)
	}

	var logged strings.Builder
	h.s.log.SetOutput(&logged)

	// End-to-end over /live: safe-form, the ops control, panel and toast, and
	// the redacted regions arrive; the others are dropped.
	want := 4
	for _, lk := range leaks {
		if lk.sent != "" {
			want++
		}
	}
	ts := liveServer(t, h, true, time.Second)
	st := openStream(t, ts, "/live?view=sr8-guard", token)
	if st.resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", st.resp.StatusCode)
	}
	got := st.initial(t, want)
	if !strings.Contains(got["safe-form"], csrf) {
		t.Errorf("safe-form missing CSRF token: %q", got["safe-form"])
	}
	for _, lk := range leaks {
		if frag := got[lk.id]; frag != lk.sent {
			t.Errorf("region %s on /live: %q, want %q", lk.id, frag, lk.sent)
		}
	}
	for _, key := range append(append([]string{pwHash, corruptKey, edgeKey, wgKey, jsonKey}, sshLines...), tlsLines...) {
		for id, frag := range got {
			if strings.Contains(html.UnescapeString(frag), key) {
				t.Errorf("region %s holds %q", id, key)
			}
		}
	}
	st.cancel()
	waitStreams(t, h.s, 0)

	// Each region is logged once, however often it renders.
	lines := func() string {
		waitStreams(t, h.s, 0)
		return logged.String()
	}
	first := lines()
	if n := strings.Count(first, "region leak-wg-line: sent with text that looks like a key or password hash redacted"); n != 1 {
		t.Errorf("%d lines on the redacted region:\n%s", n, first)
	}
	if n := strings.Count(first, "region leak-edge-key: not updated, because it holds one of Hearthgate's stored secrets"); n != 1 {
		t.Errorf("%d lines on the dropped region:\n%s", n, first)
	}
	again := func() {
		st := openStream(t, ts, "/live?view=sr8-guard", token)
		st.initial(t, want)
		st.cancel()
	}
	again()
	if got := lines(); got != first {
		t.Errorf("logged again:\n%s", got[len(first):])
	}
	h.advance(liveNoteGap)
	token = h.signIn(testPassword)
	again()
	if got := lines(); len(got) != 2*len(first) {
		t.Errorf("after an hour:\n%s", got[len(first):])
	}
}
