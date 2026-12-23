package main

import (
	"context"
	"errors"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
)

// harness is a server over a fresh web-data with an open claim, a clock the
// test moves, its own view registry and a record of the sessions that ended.
type harness struct {
	t    *testing.T
	s    *server
	code string // the setup code, as printed

	mu     sync.Mutex
	clock  time.Time
	ends   []ended
	early  []view.SessionID // ends reported while the session still worked
	served int              // calls to okHandler
}

const testHost = "hg.test"

func newHarness(t *testing.T, pages ...route) *harness {
	t.Helper()
	old := pbkdf2Iterations
	pbkdf2Iterations = 1000
	t.Cleanup(func() { pbkdf2Iterations = old })

	state := testState(t)
	code := &SetupCode{state: state, log: io.Discard}
	text, err := code.atStart()
	if err != nil || text == "" {
		t.Fatalf("atStart: %q, %v", text, err)
	}
	s, err := newServer(Startup{Context: context.Background(), Dir: t.TempDir(), Out: t.TempDir(), State: state, Code: code, Log: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"wireguard", "caddy"} { // the home volumes, as the image makes them
		if err := os.Mkdir(filepath.Join(s.out, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { s.Close() })
	h := &harness{t: t, s: s, code: text, clock: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)}
	s.now = func() time.Time {
		h.mu.Lock()
		defer h.mu.Unlock()
		return h.clock
	}
	s.views = &view.Registry[*server]{}
	s.ends = &view.SessionEnds{}
	s.ends.Listen(func(id view.SessionID, why view.EndReason) {
		alive := s.sessionAlive(id)
		h.mu.Lock()
		defer h.mu.Unlock()
		h.ends = append(h.ends, ended{id, why})
		if alive {
			h.early = append(h.early, id)
		}
	})
	if len(pages) > 0 {
		markSetUp(t, s) // a table of test pages is served as after setup
		for i := range pages {
			if pages[i].h == nil {
				pages[i].h = func(*server, http.ResponseWriter, *http.Request) {
					h.mu.Lock()
					h.served++
					h.mu.Unlock()
				}
			}
		}
		if s.table, err = buildTable(coreRoutes(), pages); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if len(h.early) > 0 {
			t.Errorf("sessions reported ended while still signed in: %v", h.early)
		}
	})
	return h
}

// markSetUp makes s count as set up: an empty hearthgate.yml, unless
// there is one already.
func markSetUp(t *testing.T, s *server) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(s.dir, project.ConfigName), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}

func (h *harness) advance(d time.Duration) {
	h.mu.Lock()
	h.clock = h.clock.Add(d)
	h.mu.Unlock()
}

func (h *harness) ended() []ended {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]ended(nil), h.ends...)
}

func (h *harness) servedCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.served
}

// request sends method path with the session cookie token (if any) and,
// when form is not nil, the form, with this server's Origin.
func (h *harness) request(method, path, token string, form url.Values) *httptest.ResponseRecorder {
	return h.requestFrom("https://"+testHost, method, path, token, form)
}

func (h *harness) requestFrom(origin, method, path, token string, form url.Values) *httptest.ResponseRecorder {
	h.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, "https://"+testHost+path, body)
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if token != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: token})
	}
	w := httptest.NewRecorder()
	h.s.ServeHTTP(w, r)
	return w
}

func (h *harness) get(path, token string) *httptest.ResponseRecorder {
	return h.request("GET", path, token, nil)
}

func sessionCookie(w *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName && c.MaxAge >= 0 {
			return c
		}
	}
	return nil
}

// testClient is the clientKey of httptest's requests.
const testClient = "192.0.2.1"

const testPassword = "correct horse battery"

// claim claims the UI with the harness's code and returns the new session's
// token.
func (h *harness) claim() string {
	h.t.Helper()
	w := h.request("POST", "/claim", "", url.Values{"code": {h.code}, "password": {testPassword}, "confirm": {testPassword}})
	c := sessionCookie(w)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != h.s.homePath() || c == nil { // the wizard until setup is done
		h.t.Fatalf("claim: %d %q %v\n%s", w.Code, w.Header().Get("Location"), c, w.Body)
	}
	return c.Value
}

// signIn signs in with password and returns the session's token.
func (h *harness) signIn(password string) string {
	h.t.Helper()
	w := h.request("POST", "/login", "", url.Values{"password": {password}})
	c := sessionCookie(w)
	if w.Code != http.StatusSeeOther || c == nil {
		h.t.Fatalf("sign in: %d\n%s", w.Code, w.Body)
	}
	return c.Value
}

var csrfInput = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// csrf reads the session's CSRF token from a page's form.
func (h *harness) csrf(token string) string {
	h.t.Helper()
	w := h.get("/password", token)
	m := csrfInput.FindStringSubmatch(w.Body.String())
	if w.Code != http.StatusOK || m == nil {
		h.t.Fatalf("no CSRF field: %d\n%s", w.Code, w.Body)
	}
	return m[1]
}

func wantRedirect(t *testing.T, w *httptest.ResponseRecorder, to string) {
	t.Helper()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != to {
		t.Fatalf("got %d to %q, want 303 to %q\n%s", w.Code, w.Header().Get("Location"), to, w.Body)
	}
}

func wantStatus(t *testing.T, w *httptest.ResponseRecorder, code int) {
	t.Helper()
	if w.Code != code {
		t.Fatalf("got %d, want %d\n%s", w.Code, code, w.Body)
	}
}

func TestNewUIIsWired(t *testing.T) {
	if newUI == nil {
		t.Fatal("newUI is nil")
	}
	ui, err := newUI(Startup{Context: context.Background(), Dir: t.TempDir(), State: testState(t), Log: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ui.(*server); !ok {
		t.Fatalf("newUI made a %T", ui)
	}
	if err := ui.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := newServer(Startup{}); err == nil {
		t.Error("newServer without web-data succeeded")
	}
}

// Plan A § Verification: every route except the allowlist needs a session.
func TestEveryRouteButTheAllowlistNeedsASession(t *testing.T) {
	h := newHarness(t,
		route{"GET", "/hostnames", signedIn, nil},
		route{"POST", "/hostnames", signedIn, nil},
		route{"POST", "/edge/restart", signedInSSH, nil},
	)
	type req struct{ method, path string }
	var reqs []req
	for path, byMethod := range h.s.table {
		for m := range byMethod {
			reqs = append(reqs, req{m, path})
			if m == "GET" {
				reqs = append(reqs, req{"HEAD", path})
			}
		}
	}
	for _, p := range []string{"/nope", "/login/", "/LOGIN", "//login", "/static/", "/static/app.css/", "/static/../login", "/static/x.js"} {
		reqs = append(reqs, req{"GET", p}, req{"POST", p})
	}

	check := func(to string) {
		t.Helper()
		for _, rq := range reqs {
			if h.s.table[rq.path] != nil && publicPaths[rq.path] {
				continue
			}
			for _, token := range []string{"", strings.Repeat("A", 43), "not a token"} {
				w := h.request(rq.method, rq.path, token, url.Values{})
				if rq.path == "/live" {
					if w.Code != http.StatusUnauthorized {
						t.Errorf("%s %s: %d, want 401", rq.method, rq.path, w.Code)
					}
					continue
				}
				if w.Code != http.StatusSeeOther || w.Header().Get("Location") != to {
					t.Errorf("%s %s (cookie %q): %d to %q, want 303 to %s", rq.method, rq.path, token, w.Code, w.Header().Get("Location"), to)
				}
			}
		}
	}
	check("/claim")
	h.claim()
	check("/login")
	if n := h.servedCount(); n != 0 {
		t.Errorf("page handlers ran %d times without a session", n)
	}

	// The public routes are exactly the allowlist, and nothing else may be.
	for path, byMethod := range h.s.table {
		for _, rt := range byMethod {
			if rt.access == public && !publicPaths[path] {
				t.Errorf("%s %s is public", rt.method, path)
			}
		}
	}
	if len(publicPaths) != 3 || !publicPaths["/login"] || !publicPaths["/claim"] || !publicPaths["/static/app.css"] {
		t.Errorf("the allowlist changed: %v", publicPaths)
	}
	ok := func(*server, http.ResponseWriter, *http.Request) {}
	if _, err := buildTable(coreRoutes(), []route{{"GET", "/login", public, ok}}); err == nil {
		t.Error("a page added a public route")
	}
	if _, err := buildTable(append(coreRoutes(), route{"GET", "/open", public, ok}), nil); err == nil {
		t.Error("a public route outside the allowlist was accepted")
	}
	if _, err := buildTable(coreRoutes(), []route{{"GET", "/x", signedIn, ok}, {"GET", "/x", signedIn, ok}}); err == nil {
		t.Error("a route added twice was accepted")
	}
}

func TestAddRouteRejectsMistakes(t *testing.T) {
	pageRoutes.mu.Lock()
	saved := append([]route(nil), pageRoutes.list...)
	pageRoutes.mu.Unlock()
	t.Cleanup(func() {
		pageRoutes.mu.Lock()
		pageRoutes.list = saved
		pageRoutes.mu.Unlock()
	})
	ok := func(*server, http.ResponseWriter, *http.Request) {}
	panics := func(name string, f func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s: no panic", name)
			}
		}()
		f()
	}
	for _, p := range []string{"", "x", "/X", "/a/", "/a//b", "/a/{id}", "/a/*", "/a/../b", "/a b", "/a?b", "/-a", "/a-"} {
		panics("path "+p, func() { addRoute("GET", p, ok) })
	}
	for _, p := range []string{"/login", "/claim", "/logout", "/password", "/live", "/static/x", "/static/app.js"} {
		panics("core path "+p, func() { addRoute("POST", p, ok) })
	}
	panics("method", func() { addRoute("PUT", "/a", ok) })
	panics("no handler", func() { addRoute("GET", "/a", nil) })
	addRoute("GET", "/w2-test/ok", ok)
	panics("twice", func() { addSSHRoute("GET", "/w2-test/ok", ok) })
	if rs := registeredRoutes(); len(rs) != len(saved)+1 || rs[len(rs)-1].access != signedIn {
		t.Errorf("registered: %v", rs)
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := newHarness(t)
	const want = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; " +
		"connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; " +
		"require-trusted-types-for 'script'; trusted-types hg-swap"
	check := func(what string, w *httptest.ResponseRecorder) {
		t.Helper()
		for k, v := range map[string]string{
			"Content-Security-Policy":   want,
			"Strict-Transport-Security": "", // self-signed: see Startup.OwnCert
			"X-Content-Type-Options":    "nosniff",
			"Referrer-Policy":           "same-origin",
			"Cache-Control":             "no-store",
		} {
			if got := w.Header().Get(k); got != v {
				t.Errorf("%s: %s = %q, want %q", what, k, got, v)
			}
		}
	}
	check("claim page", h.get("/claim", ""))
	check("css", h.get("/static/app.css", ""))
	check("redirect", h.get("/", ""))
	check("live without a session", h.get("/live", ""))
	check("cross-site post", h.requestFrom("https://evil.test", "POST", "/login", "", url.Values{}))
	token := h.claim()
	check("home", h.get("/", token))
	check("not found", h.get("/nope", token))
	check("script", h.get("/static/app.js", token))
	if ct := h.get("/static/app.js", token).Header().Get("Content-Type"); ct != "text/javascript; charset=utf-8" {
		t.Errorf("app.js type %q", ct)
	}
	if ct := h.get("/static/app.css", "").Header().Get("Content-Type"); ct != "text/css; charset=utf-8" {
		t.Errorf("app.css type %q", ct)
	}
	h.s.hsts = true // the user's own certificate
	if v := h.get("/claim", "").Header().Get("Strict-Transport-Security"); v != "max-age=31536000" {
		t.Errorf("own certificate: Strict-Transport-Security = %q", v)
	}
}

// inlineProblems finds what the CSP forbids in a template or page:
// inline scripts, style attributes and elements, event handler attributes
// and javascript: URLs. The one script allowed is app.js by its src.
func inlineProblems(src string) []string {
	var out []string
	scripts := regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`).FindAllStringSubmatch(src, -1)
	if n := len(regexp.MustCompile(`(?i)<script\b`).FindAllString(src, -1)); n != len(scripts) {
		out = append(out, "a <script> without its end tag")
	}
	for _, m := range scripts {
		if strings.TrimSpace(m[2]) != "" {
			out = append(out, "an inline <script>")
		}
		if !regexp.MustCompile(`(?i)\ssrc="/static/[a-z0-9.-]+\.js"`).MatchString(m[1]) {
			out = append(out, "a <script> not from /static/: "+m[1])
		}
	}
	for re, what := range map[string]string{
		`(?i)<style\b`:               "a <style> element",
		`(?i)\sstyle\s*=`:            "a style= attribute",
		`(?i)\son[a-z]+\s*=\s*["'{]`: "an event handler attribute",
		`(?i)javascript:`:            "a javascript: URL",
	} {
		if regexp.MustCompile(re).MatchString(src) {
			out = append(out, what)
		}
	}
	return out
}

// The CSP: no inline scripts or style attributes in
// templates. This walks every template in the binary and
// the rendered pages.
func TestTemplatesHaveNoInlineScriptOrStyle(t *testing.T) {
	for _, bad := range []string{
		`<script>alert(1)</script>`,
		`<SCRIPT src="/static/app.js">x()</SCRIPT>`,
		`<script src="https://cdn.example/x.js"></script>`,
		`<script src="/static/app.js">`,
		`<p style="color:red">`,
		`<p class=x STYLE = 'a'>`,
		`<style>p{}</style>`,
		`<button onclick="x()">`,
		`<a href="javascript:x()">`,
	} {
		if len(inlineProblems(bad)) == 0 {
			t.Errorf("the check misses %s", bad)
		}
	}
	if p := inlineProblems(`<link rel="stylesheet" href="/static/app.css"><script src="/static/app.js" defer></script><p>Sign on here</p>`); len(p) > 0 {
		t.Errorf("the check refuses good markup: %v", p)
	}

	n := 0
	err := fs.WalkDir(embedded, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := embedded.ReadFile(p)
		if err != nil {
			return err
		}
		n++
		for _, problem := range inlineProblems(string(data)) {
			t.Errorf("%s: %s", p, problem)
		}
		return nil
	})
	if err != nil || n == 0 {
		t.Fatalf("walked %d templates: %v", n, err)
	}

	h := newHarness(t)
	markSetUp(t, h.s)
	pages := map[string]*httptest.ResponseRecorder{"claim": h.get("/claim", "")}
	token := h.claim()
	pages["signin"] = h.get("/login", "")
	pages["password"] = h.get("/password?changed=1", token)
	pages["home"] = h.get("/", token)
	pages["not found"] = h.get("/nope", token)
	for name, w := range pages {
		if w.Code >= 300 && name != "not found" {
			t.Errorf("%s: %d", name, w.Code)
		}
		for _, problem := range inlineProblems(w.Body.String()) {
			t.Errorf("rendered %s: %s", name, problem)
		}
	}
}

func TestNavigation(t *testing.T) {
	h := newHarness(t)
	w := h.get("/claim", "")
	if strings.Contains(w.Body.String(), "<nav") || strings.Contains(w.Body.String(), "app.js") {
		t.Errorf("the claim page has the navigation or the script:\n%s", w.Body)
	}
	token := h.claim()
	nav := func(body string, want ...string) {
		t.Helper()
		var got []string
		for _, m := range regexp.MustCompile(`<li><a href="([^"]+)"( aria-current="page")?>([^<]+)</a></li>`).FindAllStringSubmatch(body, -1) {
			got = append(got, m[1]+" "+m[3]+m[2])
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("navigation:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	// Before setup, only the wizard and the pages that answer before it.
	nav(h.get("/password", token).Body.String(),
		"/setup Set up", "/settings/backup Backup", "/settings/support Support bundle", `/password Password aria-current="page"`)
	markSetUp(t, h.s)
	body := h.get("/password", token).Body.String()
	nav(body, "/ Dashboard", "/hostnames Hostnames", "/agents Agents", "/edge Edge", "/activity Activity",
		`/settings Settings aria-current="page"`)
	sess, _, _ := h.s.sessions.get(token, testClient, false)
	if !strings.Contains(body, `<form class="signout" method="post" action="/logout"><input type="hidden" name="csrf" value="`+sess.csrf+`">`) {
		t.Errorf("no sign-out form with the session's token:\n%s", body)
	}
	if !strings.Contains(body, `<script src="/static/app.js" defer></script>`) {
		t.Error("a signed-in page doesn't load app.js")
	}
	if a, b := h.get("/password", token).Body.String(), h.get("/password", token).Body.String(); a != b {
		t.Error("the same page rendered differently twice")
	}
}

func testView() view.View[*server] {
	return view.View[*server]{Name: "w2-test", Params: []string{"host", "range"}, Regions: []view.Region[*server]{{
		ID: "r", On: monitor.ChangeProbe,
		Render: func(context.Context, *server, view.Input) (template.HTML, error) { return "", nil },
	}}}
}

func TestLiveMainAttributes(t *testing.T) {
	h := newHarness(t)
	h.s.views.Register(testView())
	token := h.claim()
	if h.s.liveOn("nope", nil) != nil {
		t.Error("liveOn found an unregistered view")
	}
	r := httptest.NewRequest("GET", "/", nil)
	sess, _, _ := h.s.sessions.get(token, testClient, false)
	r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, sess))
	w := httptest.NewRecorder()
	h.s.render(w, r, http.StatusOK, "message", page{Title: "T", Nav: "dashboard",
		Live: h.s.liveOn("w2-test", map[string]string{"range": "24h", "host": `a"b`, "other": "x"}), Data: messageData{}})
	want := `<main id="main" data-live-view="w2-test" data-live-query="host=a%22b&amp;range=24h">`
	if !strings.Contains(w.Body.String(), want) {
		t.Errorf("want %s in\n%s", want, w.Body)
	}
}

func TestLive(t *testing.T) {
	h := newHarness(t)
	h.s.views.Register(testView())
	saved := serveLive
	t.Cleanup(func() { serveLive = saved })

	token := h.claim()

	var got []liveRequest
	var query string
	serveLive = func(s *server, w http.ResponseWriter, r *http.Request, lr liveRequest) {
		got = append(got, lr)
		query = r.URL.RawQuery
	}
	wantStatus(t, h.get("/live?view=w2-test", ""), http.StatusUnauthorized)
	wantStatus(t, h.get("/live?view=nope", token), http.StatusNotFound)
	wantStatus(t, h.get("/live", token), http.StatusNotFound)
	wantStatus(t, h.get("/live?view=W2-TEST", token), http.StatusNotFound)
	wantStatus(t, h.request("POST", "/live?view=w2-test", token, url.Values{csrfField: {h.csrf(token)}}), http.StatusMethodNotAllowed)
	if len(got) != 0 {
		t.Fatalf("the stream ran for a refused request: %v", got)
	}

	writeTestFile(t, filepath.Join(h.s.dir, project.ConfigName), "") // SC10: a test view streams once setup is done
	wantStatus(t, h.get("/live?view=w2-test&host=a.example.com&host=b&evil=1&range=24h&csrf=x", token), http.StatusOK)
	sess, _, _ := h.s.sessions.get(token, testClient, false)
	if len(got) != 1 {
		t.Fatalf("stream calls: %d", len(got))
	}
	lr := got[0]
	if lr.View.Name != "w2-test" || lr.Session != idOf(token) || lr.Input.CSRF != sess.csrf ||
		len(lr.Input.Params) != 2 || lr.Input.Params["host"] != "a.example.com" || lr.Input.Params["range"] != "24h" {
		t.Errorf("live request: %+v", lr)
	}
	if query != "host=a.example.com&range=24h&view=w2-test" {
		t.Errorf("the stream saw the query %q", query)
	}
	if string(lr.Session) == token || strings.Contains(string(lr.Session), token) {
		t.Error("the session id handed to the live layer is the cookie's secret")
	}
}

func TestNotFoundAndMethodNotAllowed(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	token := h.claim()
	wantStatus(t, h.get("/nope", token), http.StatusNotFound)
	w := h.get("/logout", token)
	wantStatus(t, w, http.StatusMethodNotAllowed)
	if w.Header().Get("Allow") != "POST" {
		t.Errorf("Allow: %q", w.Header().Get("Allow"))
	}
	wantStatus(t, h.request("HEAD", "/", token, nil), http.StatusOK)
	wantStatus(t, h.get("/", token), http.StatusOK)
}

// Plan A step 2: SSH-only routes refuse when edge.ssh is unset, whatever
// the page shows.
func TestSSHRoutesRefuseWithoutEdgeSSH(t *testing.T) {
	h := newHarness(t,
		route{"POST", "/edge/restart", signedInSSH, nil},
		route{"GET", "/edge/logs", signedInSSH, nil},
		route{"GET", "/edge", signedIn, nil},
	)
	token := h.claim()
	csrf := h.csrf(token)
	cfgPath := filepath.Join(h.s.dir, "hearthgate.yml")
	write := func(path, content string) {
		t.Helper()
		os.Remove(path)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	try := func(what string, wantOn bool) {
		t.Helper()
		before := h.servedCount()
		post := h.request("POST", "/edge/restart", token, url.Values{csrfField: {csrf}})
		get := h.get("/edge/logs", token)
		for _, w := range []*httptest.ResponseRecorder{post, get} {
			if wantOn && w.Code != http.StatusOK || !wantOn && w.Code != http.StatusConflict {
				t.Errorf("%s: %d\n%s", what, w.Code, w.Body)
			}
		}
		if ran := h.servedCount() - before; wantOn && ran != 2 || !wantOn && ran != 0 {
			t.Errorf("%s: the SSH handlers ran %d times", what, ran)
		}
		if !wantOn && !strings.Contains(post.Body.String(), "SSH access") {
			t.Errorf("%s: the refusal doesn't explain:\n%s", what, post.Body)
		}
		wantStatus(t, h.get("/edge", token), http.StatusOK)
	}
	const base = "edge: {address: 1.2.3.4%s}\npublish: {a.example.com: app:80}\n"
	try("no config", false)
	write(cfgPath, strings.Replace(base, "%s", "", 1))
	try("no edge.ssh", false)
	write(cfgPath, strings.Replace(base, "%s", ", ssh: {user: root, host: 'host -oProxyCommand=x'}", 1))
	try("an invalid edge.ssh", false)
	outside := filepath.Join(t.TempDir(), "elsewhere.yml")
	write(outside, strings.Replace(base, "%s", ", ssh: {user: root}", 1))
	os.Remove(cfgPath)
	if err := os.Symlink(outside, cfgPath); err == nil {
		try("a link out of the data directory", false)
	}
	write(cfgPath, strings.Replace(base, "%s", ", ssh: {user: root}", 1))
	try("edge.ssh set", true)
}

// Public POSTs (/login, /claim) enforce parseTooLarge (413) before their
// handlers run, without tripping login backoff; cross-origin oversized POSTs
// still get 403.
func TestPublicPostBodyCapped(t *testing.T) {
	big := "password=" + strings.Repeat("a", maxBodyBytes+1)
	post := func(h *harness, path, origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "https://"+testHost+path, strings.NewReader(big))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		r.RemoteAddr = "198.51.100.77:1234"
		w := httptest.NewRecorder()
		h.s.ServeHTTP(w, r)
		return w
	}

	// Claim open: /claim rejects >1 MiB with 413 and doesn't touch backoff.
	hClaim := newHarness(t)
	wantStatus(t, post(hClaim, "/claim", "https://"+testHost), http.StatusRequestEntityTooLarge)
	wantStatus(t, post(hClaim, "/claim", "https://evil.example"), http.StatusForbidden)
	if len(hClaim.s.limit.clients) != 0 {
		t.Errorf("oversized /claim tripped backoff: %v", hClaim.s.limit.clients)
	}

	// Claimed: /login rejects >1 MiB with 413 and doesn't penalize backoff.
	hLogin := newHarness(t)
	hLogin.claim()
	for i := 0; i < freeFailures+2; i++ {
		wantStatus(t, post(hLogin, "/login", "https://"+testHost), http.StatusRequestEntityTooLarge)
	}
	wantStatus(t, post(hLogin, "/login", "https://evil.example"), http.StatusForbidden)
	if len(hLogin.s.limit.clients) != 0 {
		t.Errorf("oversized /login tripped backoff: %v", hLogin.s.limit.clients)
	}
}

// sameOrigin normalizes default :443 on IPv4/host/IPv6, rejects duplicate
// Origin headers, and rejects paths/queries/fragments/userinfo/empty ports.
func TestSameOriginEdgeCases(t *testing.T) {
	req := func(host string, origins ...string) *http.Request {
		r := httptest.NewRequest("POST", "https://"+testHost+"/login", nil)
		r.Host = host
		for _, o := range origins {
			r.Header.Add("Origin", o)
		}
		return r
	}
	for name, r := range map[string]*http.Request{
		"exact port":          req("hg.local:8484", "https://hg.local:8484"),
		"case-insensitive":    req("HG.Local:8484", "HTTPS://hg.local:8484"),
		"host explicit 443":   req("hg.local:443", "https://hg.local"),
		"origin explicit 443": req("hg.local", "https://hg.local:443"),
		"both explicit 443":   req("hg.local:443", "https://hg.local:443"),
		"ipv6 explicit 443":   req("[::1]:443", "https://[::1]"),
		"ipv6 custom port":    req("[::1]:8484", "https://[::1]:8484"),
	} {
		if !sameOrigin(r) {
			t.Errorf("%s: sameOrigin = false, want true", name)
		}
	}
	for name, r := range map[string]*http.Request{
		"missing origin":   req("hg.local:8484"),
		"duplicate origin": req("hg.local:8484", "https://hg.local:8484", "https://evil.example"),
		"http scheme":      req("hg.local:8484", "http://hg.local:8484"),
		"wrong port":       req("hg.local:8484", "https://hg.local:443"),
		"ipv6 wrong port":  req("[::1]:8484", "https://[::1]:443"),
		"trailing slash":   req("hg.local:8484", "https://hg.local:8484/"),
		"query":            req("hg.local:8484", "https://hg.local:8484?x=1"),
		"empty query":      req("hg.local:8484", "https://hg.local:8484?"),
		"fragment":         req("hg.local:8484", "https://hg.local:8484#"),
		"userinfo":         req("hg.local:8484", "https://u@hg.local:8484"),
		"empty port":       req("hg.local", "https://hg.local:"),
		"null origin":      req("hg.local:8484", "null"),
		"empty host":       req("", "https://hg.local:8484"),
	} {
		if sameOrigin(r) {
			t.Errorf("%s: sameOrigin = true, want false", name)
		}
	}
}
