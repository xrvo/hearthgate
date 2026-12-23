package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
)

func TestPBKDF2(t *testing.T) {
	if pbkdf2Iterations != 600_000 {
		t.Fatalf("pbkdf2Iterations = %d, want 600000", pbkdf2Iterations)
	}
	old := pbkdf2Iterations
	pbkdf2Iterations = 1000
	defer func() { pbkdf2Iterations = old }()

	a, err := hashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := hashPassword("correct horse battery")
	if !hashFormat.Match(a) || !strings.HasPrefix(string(a), "pbkdf2-sha256$1000$") {
		t.Errorf("hash %q", a)
	}
	if bytes.Equal(a, b) {
		t.Error("two hashes of one password are the same: no salt")
	}
	if !checkPassword(a, "correct horse battery") || !checkPassword(b, "correct horse battery") {
		t.Error("the round trip fails")
	}
	if checkPassword(a, "correct horse batterY") || checkPassword(a, "") {
		t.Error("a wrong password matches")
	}
	fields := strings.Split(strings.TrimSuffix(string(a), "\n"), "$")
	for name, bad := range map[string]string{
		"empty":           "",
		"other count":     strings.Replace(string(a), "$1000$", "$1001$", 1),
		"zero count":      strings.Replace(string(a), "$1000$", "$0$", 1),
		"huge count":      strings.Replace(string(a), "$1000$", "$999999999$", 1),
		"other scheme":    strings.Replace(string(a), "pbkdf2-sha256", "pbkdf2-sha1", 1),
		"short key":       strings.Join(fields[:3], "$") + "$" + fields[3][:40] + "\n",
		"trailing junk":   string(a) + "x",
		"two lines":       string(a) + string(a),
		"no key":          strings.Join(fields[:3], "$") + "\n",
		"padded base64":   strings.Join(fields[:3], "$") + "$" + fields[3] + "=\n",
		"leading space":   " " + string(a),
		"plain password":  "correct horse battery",
		"plain and dolls": "pbkdf2-sha256$1000$$\n",
	} {
		if checkPassword([]byte(bad), "correct horse battery") {
			t.Errorf("%s: %q matches", name, bad)
		}
	}
}

func TestPasswordRules(t *testing.T) {
	for _, c := range []struct {
		pw, again string
		ok        bool
	}{
		{"elevenchars", "elevenchars", false},
		{"twelve chars", "twelve chars", true},
		{"twelve chars", "twelve chars ", false},
		{"ünïcödé pässwörd", "ünïcödé pässwörd", true},
		{"\xff\xfe invalid utf8 here", "\xff\xfe invalid utf8 here", false},
		{strings.Repeat("x", 1025), strings.Repeat("x", 1025), false},
		{strings.Repeat("x", 1024), strings.Repeat("x", 1024), true},
	} {
		if got := passwordProblem(c.pw, c.again) == ""; got != c.ok {
			t.Errorf("%q/%q: ok = %v", c.pw, c.again, got)
		}
	}
}

// Plan A § Verification: the claim code is single-use.
func TestClaim(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	wantRedirect(t, h.get("/login", ""), "/claim")
	wantStatus(t, h.get("/claim", ""), http.StatusOK)

	form := func(code, pw, again string) url.Values {
		return url.Values{"code": {code}, "password": {pw}, "confirm": {again}}
	}
	for name, f := range map[string]url.Values{
		"short":    form(h.code, "short", "short"),
		"mismatch": form(h.code, testPassword, testPassword+"x"),
	} {
		w := h.request("POST", "/claim", "", f)
		wantStatus(t, w, http.StatusBadRequest)
		if sessionCookie(w) != nil || !h.s.code.Open() {
			t.Fatalf("%s: the claim went ahead", name)
		}
	}
	wantStatus(t, h.request("POST", "/claim", "", form("AAAA-AAAA-AAAA-AAAA", testPassword, testPassword)), http.StatusForbidden)
	if !h.s.code.Open() {
		t.Fatal("a wrong code closed the claim")
	}
	if _, set := h.s.readPassword(); set {
		t.Fatal("a wrong code saved a password")
	}

	token := h.claim()
	if h.s.code.Open() {
		t.Error("the code still works after the claim")
	}
	info, err := h.s.state.Stat(filePassword)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the password file: %v, %v", info, err)
	}
	stored, _ := h.s.readPassword()
	if !checkPassword(stored, testPassword) {
		t.Error("the saved hash doesn't match the password")
	}
	if text, err := h.s.code.atStart(); text != "" || err != nil {
		t.Errorf("W1 sees the UI as unclaimed after the claim: %q, %v", text, err)
	}
	wantStatus(t, h.get("/", token), http.StatusOK)

	// The code works once: the claim is closed to everyone.
	wantRedirect(t, h.request("POST", "/claim", "", form(h.code, "another password!", "another password!")), "/login")
	wantRedirect(t, h.get("/claim", ""), "/login")
	wantRedirect(t, h.get("/claim", token), "/")
	stored2, _ := h.s.readPassword()
	if !bytes.Equal(stored, stored2) {
		t.Error("a second claim changed the password")
	}
}

// The right setup code claims the UI however many wrong passwords and codes
// came before it, from its own address or others.
func TestClaimHasNoBackoff(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	h.claim()
	tripGlobal(h)
	for i := 0; i < freeFailures+8; i++ {
		h.s.limit.fail(bucket{key: testClient}, h.s.now())
	}
	text, err := (&SetupCode{state: h.s.state, log: io.Discard}).reset()
	if err != nil {
		t.Fatal(err)
	}
	h.code = text
	wrong := url.Values{"code": {"AAAA-AAAA-AAAA-AAAA"}, "password": {testPassword}, "confirm": {testPassword}}
	for i := 0; i < globalFreeFailures+5; i++ {
		wantStatus(t, h.request("POST", "/claim", "", wrong), http.StatusForbidden)
	}
	if !h.s.code.Open() {
		t.Fatal("wrong codes closed the claim")
	}
	h.claim()
}

// Two claims with the right code at once: one gets the UI, the other is sent
// to sign in, and the winner's password is the one saved.
func TestClaimOneWinner(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	pws := []string{"the first password", "the second password", "the third password"}
	won := make([]bool, len(pws))
	var wg sync.WaitGroup
	for i, pw := range pws {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := h.request("POST", "/claim", "", url.Values{"code": {h.code}, "password": {pw}, "confirm": {pw}})
			won[i] = sessionCookie(w) != nil
			if to := w.Header().Get("Location"); w.Code != http.StatusSeeOther || won[i] != (to == "/") || !won[i] && to != "/login" {
				t.Errorf("claim %d: %d to %q, signed in: %v", i, w.Code, to, won[i])
			}
		}()
	}
	wg.Wait()
	winners := 0
	stored, _ := h.s.readPassword()
	for i, pw := range pws {
		if won[i] {
			winners++
		}
		if checkPassword(stored, pw) != won[i] {
			t.Errorf("claim %d: signed in %v, but its password saved is %v", i, won[i], !won[i])
		}
	}
	if winners != 1 {
		t.Errorf("%d claims won, want 1", winners)
	}
}

func TestBackoffSchedule(t *testing.T) {
	var b backoff
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	var waits []time.Duration
	for i := 0; i < 12; i++ {
		b.fail(now)
		waits = append(waits, b.wait(now))
		now = now.Add(b.wait(now))
	}
	want := []time.Duration{0, 0, 0, 1, 2, 4, 8, 16, 32, 60, 60, 60}
	for i := range want {
		if waits[i] != want[i]*time.Second {
			t.Fatalf("waits %v, want %v (seconds)", waits, want)
		}
	}
	b.fail(now.Add(forgetAfter + time.Second))
	if b.failures != 1 {
		t.Errorf("failures not forgotten after a quiet spell: %d", b.failures)
	}
	b.succeed()
	if b.failures != 0 || b.wait(now) != 0 {
		t.Error("success didn't reset")
	}
}

func TestSignIn(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	claimed := h.claim()
	wantStatus(t, h.get("/login", ""), http.StatusOK)
	wantRedirect(t, h.get("/login", claimed), "/")

	w := h.request("POST", "/login", "", url.Values{"password": {"wrong password!"}})
	wantStatus(t, w, http.StatusForbidden)
	if sessionCookie(w) != nil {
		t.Fatal("a wrong password got a session")
	}

	w = h.request("POST", "/login", "", url.Values{"password": {testPassword}})
	wantRedirect(t, w, "/")
	c := sessionCookie(w)
	if c == nil || c.Name != "__Host-hg" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode ||
		c.Path != "/" || c.Domain != "" || !tokenFormat.MatchString(c.Value) || c.Value == claimed {
		t.Fatalf("cookie %+v", c)
	}
	wantStatus(t, h.get("/", c.Value), http.StatusOK)
	wantStatus(t, h.get("/", claimed), http.StatusOK)

	// Signing in again from a signed-in browser ends its old session.
	w = h.request("POST", "/login", c.Value, url.Values{"password": {testPassword}})
	wantRedirect(t, w, "/")
	wantRedirect(t, h.get("/", c.Value), "/login")
	if e := h.ended(); len(e) != 1 || e[0] != (ended{idOf(c.Value), view.EndLogout}) {
		t.Errorf("ended %v", e)
	}
}

func TestSignInBackoff(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	h.claim()
	wrong := url.Values{"password": {"wrong password!"}}
	for i := 0; i < freeFailures+1; i++ {
		wantStatus(t, h.request("POST", "/login", "", wrong), http.StatusForbidden)
	}
	w := h.request("POST", "/login", "", url.Values{"password": {testPassword}})
	wantStatus(t, w, http.StatusTooManyRequests)
	if sessionCookie(w) != nil {
		t.Fatal("signed in during the wait")
	}
	h.advance(time.Second)
	h.signIn(testPassword)

	// Success forgets the failures: three more are free again.
	for i := 0; i < freeFailures; i++ {
		wantStatus(t, h.request("POST", "/login", "", wrong), http.StatusForbidden)
	}
	h.signIn(testPassword)
}

// Plan A § Verification: CSRF and Origin rejections.
func TestCSRFAndOrigin(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	token := h.claim()
	other := h.signIn(testPassword)
	csrf, otherCSRF := h.csrf(token), h.csrf(other)
	if csrf == otherCSRF {
		t.Fatal("two sessions share a CSRF token")
	}
	// Change the first character, whatever it is ("x"+csrf[1:] was the
	// real token whenever it started with x, 1 run in 64).
	wrong := "x" + csrf[1:]
	if csrf[0] == 'x' {
		wrong = "y" + csrf[1:]
	}
	for name, w := range map[string]func() int{
		"no token":           func() int { return h.request("POST", "/logout", token, url.Values{}).Code },
		"wrong token":        func() int { return h.request("POST", "/logout", token, url.Values{csrfField: {wrong}}).Code },
		"another's token":    func() int { return h.request("POST", "/logout", token, url.Values{csrfField: {otherCSRF}}).Code },
		"token in the query": func() int { return h.request("POST", "/logout?csrf="+url.QueryEscape(csrf), token, url.Values{}).Code },
		"another site": func() int {
			return h.requestFrom("https://evil.test", "POST", "/logout", token, url.Values{csrfField: {csrf}}).Code
		},
		"plain http origin": func() int {
			return h.requestFrom("http://"+testHost, "POST", "/logout", token, url.Values{csrfField: {csrf}}).Code
		},
		"no origin":   func() int { return h.requestFrom("", "POST", "/logout", token, url.Values{csrfField: {csrf}}).Code },
		"null origin": func() int { return h.requestFrom("null", "POST", "/logout", token, url.Values{csrfField: {csrf}}).Code },
		"sign-in, cross-site": func() int {
			return h.requestFrom("https://evil.test", "POST", "/login", "", url.Values{"password": {testPassword}}).Code
		},
		"claim, no origin": func() int { return h.requestFrom("", "POST", "/claim", "", url.Values{"code": {h.code}}).Code },
	} {
		if code := w(); code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, code)
		}
	}
	if len(h.ended()) != 0 {
		t.Fatalf("a refused request ended a session: %v", h.ended())
	}

	// Sign-out, done right, ends exactly this session.
	w := h.request("POST", "/logout", token, url.Values{csrfField: {csrf}})
	wantRedirect(t, w, "/login")
	if c := w.Result().Cookies(); len(c) != 1 || c[0].Name != cookieName || c[0].MaxAge >= 0 {
		t.Errorf("sign-out didn't clear the cookie: %v", c)
	}
	if e := h.ended(); len(e) != 1 || e[0] != (ended{idOf(token), view.EndLogout}) {
		t.Errorf("ended %v", e)
	}
	wantRedirect(t, h.get("/", token), "/login")
	wantStatus(t, h.get("/", other), http.StatusOK)
}

func TestChangePassword(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	a := h.claim()
	b := h.signIn(testPassword)
	csrf := h.csrf(a)
	const next = "a brand new password"
	change := func(current, pw, again string) int {
		return h.request("POST", "/password", a, url.Values{csrfField: {csrf}, "current": {current}, "password": {pw}, "confirm": {again}}).Code
	}
	if c := change("wrong password!", next, next); c != http.StatusForbidden {
		t.Errorf("wrong current password: %d", c)
	}
	if c := change(testPassword, "short", "short"); c != http.StatusBadRequest {
		t.Errorf("short: %d", c)
	}
	if c := change(testPassword, next, next+"!"); c != http.StatusBadRequest {
		t.Errorf("mismatch: %d", c)
	}
	if len(h.ended()) != 0 {
		t.Fatalf("a refused change ended sessions: %v", h.ended())
	}
	wantStatus(t, h.get("/", b), http.StatusOK)

	w := h.request("POST", "/password", a, url.Values{csrfField: {csrf}, "current": {testPassword}, "password": {next}, "confirm": {next}})
	wantRedirect(t, w, "/password?changed=1")
	want := []ended{{idOf(a), view.EndPasswordChanged}, {idOf(b), view.EndPasswordChanged}}
	if e := h.ended(); len(e) != 2 || !slices.Contains(e, want[0]) || !slices.Contains(e, want[1]) {
		t.Errorf("ended %v, want both old sessions", e)
	}
	// The browser that changed it goes on signed in, under new tokens.
	c := sessionCookie(w)
	if c == nil || !tokenFormat.MatchString(c.Value) || c.Value == a || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie %+v", c)
	}
	wantRedirect(t, h.get("/", a), "/login")
	a = c.Value
	if h.csrf(a) == csrf {
		t.Error("the CSRF token didn't change")
	}
	stored, _ := h.s.readPassword()
	if d := cookieNamed(w, deviceCookieName); d == nil {
		t.Error("no new device cookie")
	} else if _, ok := deviceID(stored, d.Value, h.s.now()); !ok {
		t.Error("the new device cookie isn't known under the new password")
	}
	if body := h.get("/password?changed=1", a).Body.String(); !strings.Contains(body, "Other sessions were signed out") {
		t.Errorf("no confirmation:\n%s", body)
	}
	wantStatus(t, h.get("/", a), http.StatusOK)
	wantRedirect(t, h.get("/", b), "/login")
	wantStatus(t, h.request("POST", "/login", "", url.Values{"password": {testPassword}}), http.StatusForbidden)
	h.signIn(next)
}

// A password change doesn't restart the 12 hours of the session that made it.
func TestChangePasswordKeepsSessionAge(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	tok := h.claim()
	for i := 0; i < 11*2; i++ {
		h.advance(30 * time.Minute)
		wantStatus(t, h.get("/", tok), http.StatusOK)
	}
	const next = "a brand new password"
	w := h.request("POST", "/password", tok, url.Values{csrfField: {h.csrf(tok)}, "current": {testPassword}, "password": {next}, "confirm": {next}})
	wantRedirect(t, w, "/password?changed=1")
	tok = sessionCookie(w).Value
	h.advance(59 * time.Minute)
	wantStatus(t, h.get("/", tok), http.StatusOK)
	h.advance(time.Minute)
	wantRedirect(t, h.get("/", tok), "/login")
}

// A session answers only to the address that signed in. From another one its
// cookie is no session: nothing is done, and the real session is unchanged.
func TestSessionBoundToClient(t *testing.T) {
	h := newHarness(t, route{"GET", "/", signedIn, nil}, route{"POST", "/thing", signedIn, nil})
	h.s.views.Register(testView())
	saved := serveLive
	t.Cleanup(func() { serveLive = saved })
	serveLive = func(*server, http.ResponseWriter, *http.Request, liveRequest) {}

	const home, away = "[2001:db8:1:2::10]:5000", "[2001:db8:1:3::10]:5000"
	h.claim()
	tok := sessionCookie(h.postFrom(home, testPassword, nil))
	if tok == nil {
		t.Fatal("no session")
	}
	id := idOf(tok.Value)
	sess, _, _ := h.s.sessions.get(tok.Value, "2001:db8:1:2::/64", false)
	form := url.Values{csrfField: {sess.csrf}}

	// Another address in the same /64 is the same client.
	wantStatus(t, h.from("[2001:db8:1:2:ffff::9]:1", "GET", "/", nil, tok), http.StatusOK)
	n := h.servedCount()
	h.advance(30 * time.Minute)
	for _, addr := range []string{away, "192.0.2.50:5000"} {
		for _, r := range []struct{ method, path string }{{"GET", "/"}, {"POST", "/thing"}, {"POST", "/logout"}, {"POST", "/password"}, {"GET", "/nowhere"}} {
			f := form
			if r.method == "GET" {
				f = nil
			}
			w := h.from(addr, r.method, r.path, f, tok)
			wantRedirect(t, w, "/login")
			if cookieNamed(w, cookieName) != nil {
				t.Errorf("%s %s touched the session cookie", r.method, r.path)
			}
		}
		wantStatus(t, h.from(addr, "GET", "/live?view=w2-test", nil, tok), http.StatusUnauthorized)
		wantStatus(t, h.from(addr, "GET", "/login", nil, tok), http.StatusOK) // the form, not the way home
		// Signing in there starts another session and leaves this one.
		w := h.from(addr, "POST", "/login", url.Values{"password": {testPassword}}, tok)
		wantRedirect(t, w, "/")
		wantStatus(t, h.from(addr, "GET", "/", nil, sessionCookie(w)), http.StatusOK)
	}
	if got := h.servedCount() - n; got != 2 { // the two sessions signed in there
		t.Errorf("%d pages served, want 2", got)
	}
	if e := h.ended(); len(e) != 0 || !h.s.sessionAlive(id) {
		t.Fatalf("a request from another address ended sessions: %v", e)
	}
	wantStatus(t, h.from(home, "GET", "/live?view=w2-test", nil, tok), http.StatusOK)
	// None of that was activity: the idle hour runs from the last request
	// from home.
	h.advance(30 * time.Minute)
	wantRedirect(t, h.from(home, "GET", "/", nil, tok), "/login")
	if e := h.ended(); len(e) != 1 || e[0] != (ended{id, view.EndExpired}) {
		t.Errorf("ended %v", e)
	}
}

// `web reset-password` runs in another process: it removes the password and
// opens the claim. Every session ends with it.
func TestResetPasswordEndsSessions(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	a := h.claim()
	b := h.signIn(testPassword)
	other := &SetupCode{state: h.s.state, log: io.Discard} // reset-password's process
	text, err := other.reset()
	if err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, h.get("/", a), "/claim")
	h.s.endAll(h.s.sessions.sweep()) // b makes no request: the sweep finds it
	e := h.ended()
	if len(e) != 2 || e[0].why != view.EndPasswordChanged || e[1] != (ended{idOf(b), view.EndPasswordChanged}) {
		t.Errorf("ended %v", e)
	}
	h.code = text
	h.claim()
	wantRedirect(t, h.get("/", b), "/login")
}

// Plan A § Verification: session timeouts, 1 h idle and 12 h absolute.
func TestSessionTimeouts(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	h.s.views.Register(testView())
	saved := serveLive
	t.Cleanup(func() { serveLive = saved })
	serveLive = func(*server, http.ResponseWriter, *http.Request, liveRequest) {}

	idle := h.claim()
	h.advance(59 * time.Minute)
	wantStatus(t, h.get("/", idle), http.StatusOK)
	h.advance(59 * time.Minute)
	wantStatus(t, h.get("/", idle), http.StatusOK)
	h.advance(sessionIdle)
	wantRedirect(t, h.get("/", idle), "/login")
	if e := h.ended(); len(e) != 1 || e[0] != (ended{idOf(idle), view.EndExpired}) {
		t.Fatalf("ended %v", e)
	}

	// A live stream is not activity.
	streaming := h.signIn(testPassword)
	h.advance(50 * time.Minute)
	wantStatus(t, h.get("/live?view=w2-test", streaming), http.StatusOK)
	h.advance(10 * time.Minute)
	wantStatus(t, h.get("/live?view=w2-test", streaming), http.StatusUnauthorized)

	// Activity doesn't stretch a session past 12 hours.
	busy := h.signIn(testPassword)
	for i := 0; i < 23; i++ {
		h.advance(30 * time.Minute)
		wantStatus(t, h.get("/", busy), http.StatusOK)
	}
	h.advance(30 * time.Minute)
	wantRedirect(t, h.get("/", busy), "/login")

	// The sweep ends a session that makes no requests.
	quiet := h.signIn(testPassword)
	kept := h.signIn(testPassword)
	h.advance(sessionIdle - time.Minute)
	wantStatus(t, h.get("/", kept), http.StatusOK)
	h.advance(time.Minute)
	n := len(h.ended())
	h.s.endAll(h.s.sessions.sweep())
	if e := h.ended()[n:]; len(e) != 1 || e[0] != (ended{idOf(quiet), view.EndExpired}) {
		t.Errorf("the sweep ended %v", e)
	}
	if !h.s.sessionAlive(idOf(kept)) || h.s.sessionAlive(idOf(quiet)) {
		t.Error("sessionAlive disagrees with the sweep")
	}
}

// ---------------------------------------------------------------------------
// Per-client backoff with a global ceiling

// postFrom posts a sign-in from the remote address addr.
func (h *harness) postFrom(addr, pw string, hdr map[string]string) *httptest.ResponseRecorder {
	h.t.Helper()
	r := httptest.NewRequest("POST", "https://"+testHost+"/login", strings.NewReader(url.Values{"password": {pw}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://"+testHost)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	r.RemoteAddr = addr
	w := httptest.NewRecorder()
	h.s.ServeHTTP(w, r)
	return w
}

func TestBackoffPerClient(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	h.claim()
	const a, b = "198.51.100.1:5000", "198.51.100.2:5000"
	// Spoofed forwarding headers change nothing.
	spoof := map[string]string{"X-Forwarded-For": "203.0.113.9", "X-Real-IP": "203.0.113.9"}
	for i := 0; i < freeFailures+1; i++ {
		wantStatus(t, h.postFrom(a, "wrong password!", spoof), http.StatusForbidden)
	}
	// A is held, with the same schedule as before (1 s, then 2 s).
	w := h.postFrom(a, testPassword, nil)
	wantStatus(t, w, http.StatusTooManyRequests)
	if w.Header().Get("Retry-After") != "1" {
		t.Errorf("Retry-After %q", w.Header().Get("Retry-After"))
	}
	// A new port is the same client; B is not delayed at all.
	wantStatus(t, h.postFrom("198.51.100.1:6000", testPassword, spoof), http.StatusTooManyRequests)
	wantRedirect(t, h.postFrom(b, testPassword, nil), "/")
	// B's success cleared only B: A is still waiting.
	wantStatus(t, h.postFrom(a, testPassword, nil), http.StatusTooManyRequests)
	h.advance(time.Second)
	wantStatus(t, h.postFrom(a, "wrong password!", nil), http.StatusForbidden)
	w = h.postFrom(a, testPassword, nil)
	wantStatus(t, w, http.StatusTooManyRequests)
	if w.Header().Get("Retry-After") != "2" {
		t.Errorf("A's wait didn't double: %q", w.Header().Get("Retry-After"))
	}
	h.advance(2 * time.Second)
	wantRedirect(t, h.postFrom(a, testPassword, nil), "/")
	if len(h.s.limit.clients) != 0 {
		t.Errorf("entries left after both signed in: %d", len(h.s.limit.clients))
	}
}

// from sends method path from the remote address addr with cookies and, when
// form is not nil, the form.
func (h *harness) from(addr, method, path string, form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	h.t.Helper()
	r := httptest.NewRequest(method, "https://"+testHost+path, strings.NewReader(form.Encode()))
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.Header.Set("Origin", "https://"+testHost)
	for _, c := range cookies {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	r.RemoteAddr = addr
	w := httptest.NewRecorder()
	h.s.ServeHTTP(w, r)
	return w
}

// cookieNamed returns the cookie w sets under name, cleared or not.
func cookieNamed(w *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range w.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// tripGlobal has other addresses guess wrong until the global wait is at its
// longest.
func tripGlobal(h *harness) {
	h.t.Helper()
	for i := 0; i < globalFreeFailures+8; i++ {
		h.advance(h.s.limit.global.wait(h.s.now()))
		wantStatus(h.t, h.postFrom(fmt.Sprintf("10.9.%d.1:1", i), "wrong password!", nil), http.StatusForbidden)
	}
}

// A browser that has signed in keeps a backoff of its own: other clients'
// wrong passwords don't hold it, and its own don't hold them.
func TestKnownDeviceBackoff(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	h.claim()
	right, wrong := url.Values{"password": {testPassword}}, url.Values{"password": {"wrong password!"}}
	const home, away = "192.0.2.20:1", "192.0.2.30:1"
	w := h.from(home, "POST", "/login", right)
	dev := cookieNamed(w, deviceCookieName)
	if dev == nil || dev.Name != "__Host-hg-device" || !dev.Secure || !dev.HttpOnly || dev.SameSite != http.SameSiteStrictMode ||
		dev.Path != "/" || dev.Domain != "" || dev.MaxAge != 90*24*3600 {
		t.Fatalf("device cookie %+v", dev)
	}
	other := cookieNamed(h.from(home, "POST", "/login", right), deviceCookieName)
	// It is no sign-in.
	wantRedirect(t, h.from(home, "GET", "/", nil, dev), "/login")

	tripGlobal(h)
	wantStatus(t, h.from(home, "POST", "/login", right), http.StatusTooManyRequests)
	wantRedirect(t, h.from(home, "POST", "/login", right, dev), "/")
	wantRedirect(t, h.from(away, "POST", "/login", right, dev), "/") // wherever it is

	// Its own wrong guesses hold it, at any address, and nobody else.
	global := h.s.limit.global
	for i := 0; i < freeFailures+1; i++ {
		wantStatus(t, h.from(home, "POST", "/login", wrong, dev), http.StatusForbidden)
	}
	w = h.from(away, "POST", "/login", right, dev)
	wantStatus(t, w, http.StatusTooManyRequests)
	if got := w.Header().Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After %q", got)
	}
	wantRedirect(t, h.from(home, "POST", "/login", right, other), "/")
	if h.s.limit.global != global {
		t.Errorf("a known device moved the global backoff: %+v, was %+v", h.s.limit.global, global)
	}
	h.advance(time.Second)
	wantStatus(t, h.from(home, "POST", "/login", wrong, dev), http.StatusForbidden)
	if got := h.from(home, "POST", "/login", right, dev).Header().Get("Retry-After"); got != "2" {
		t.Errorf("the device's wait didn't double: Retry-After %q", got)
	}
	h.advance(2 * time.Second)

	// Changing the password uses the same bucket.
	w = h.from(home, "POST", "/login", right, dev)
	wantRedirect(t, w, "/")
	tok := sessionCookie(w)
	csrf := csrfInput.FindStringSubmatch(h.from(home, "GET", "/password", nil, tok).Body.String())[1]
	const next = "a brand new password"
	change := url.Values{csrfField: {csrf}, "current": {testPassword}, "password": {next}, "confirm": {next}}
	h.s.limit.global.until = h.s.now().Add(maxWait)
	wantStatus(t, h.from(home, "POST", "/password", change, tok), http.StatusTooManyRequests)
	w = h.from(home, "POST", "/password", change, tok, dev)
	wantRedirect(t, w, "/password?changed=1")

	// Under the new password only the browser that changed it is known.
	right.Set("password", next)
	wantStatus(t, h.from(home, "POST", "/login", right, dev), http.StatusTooManyRequests)
	wantRedirect(t, h.from(home, "POST", "/login", right, cookieNamed(w, deviceCookieName)), "/")
}

func TestDeviceID(t *testing.T) {
	old := pbkdf2Iterations
	pbkdf2Iterations = 1000
	defer func() { pbkdf2Iterations = old }()
	stored, _ := hashPassword(testPassword)
	again, _ := hashPassword(testPassword)
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	v := newDevice(stored, now)
	p := strings.Split(v, ".")
	id, ok := deviceID(stored, v, now.Add(deviceMax-time.Second))
	if !ok || id != p[0] {
		t.Fatalf("a fresh device: %q, %v", id, ok)
	}
	if v2 := newDevice(stored, now); strings.HasPrefix(v2, p[0]) {
		t.Error("two devices share an ID")
	}
	later := strconv.FormatInt(now.Add(2*deviceMax).Unix(), 10)
	otherID := strings.Repeat("A", 22)
	flip := "A"
	if p[2][0] == 'A' {
		flip = "B"
	}
	for name, c := range map[string]struct {
		stored []byte
		value  string
		now    time.Time
	}{
		"expired":            {stored, v, now.Add(deviceMax)},
		"another hash":       {again, v, now},
		"no hash":            {nil, p[0] + "." + p[1] + "." + deviceMAC(nil, p[0], p[1]), now},
		"not a hash":         {[]byte("x"), p[0] + "." + p[1] + "." + deviceMAC([]byte("x"), p[0], p[1]), now},
		"another ID":         {stored, otherID + "." + p[1] + "." + p[2], now},
		"a later expiry":     {stored, p[0] + "." + later + "." + p[2], now},
		"another MAC":        {stored, p[0] + "." + p[1] + "." + flip + p[2][1:], now},
		"no MAC":             {stored, p[0] + "." + p[1] + ".", now},
		"more after it":      {stored, v + "A", now},
		"a line after it":    {stored, v + "\n", now},
		"a longer ID":        {stored, "A" + p[0] + "." + p[1] + "." + deviceMAC(stored, "A"+p[0], p[1]), now},
		"a signed expiry":    {stored, p[0] + ".+" + p[1] + "." + deviceMAC(stored, p[0], "+"+p[1]), now},
		"empty":              {stored, "", now},
		"far longer than it": {stored, strings.Repeat(v, 100), now},
	} {
		if id, ok := deviceID(c.stored, c.value, c.now); ok || id != "" {
			t.Errorf("%s: known as %q", name, id)
		}
	}
}

func TestClientKey(t *testing.T) {
	for addr, want := range map[string]string{
		"192.0.2.7:1":                   "192.0.2.7",
		"[::ffff:192.0.2.7]:1":          "192.0.2.7",
		"[2001:db8:1:2:3:4:5:6]:9":      "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff::1%eth0]:9": "2001:db8:1:2::/64",
		"@":                             "@",
	} {
		if got := clientKey(&http.Request{RemoteAddr: addr}); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
}

func TestBackoffGlobalCeiling(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	h.claim()
	addr := func(i int) string { return fmt.Sprintf("10.%d.%d.1:1", i/250, i%250) }
	// Each source fails once (still free for itself); the global count trips
	// only after globalFreeFailures of them.
	for i := 0; i < globalFreeFailures; i++ {
		wantStatus(t, h.postFrom(addr(i), "wrong password!", nil), http.StatusForbidden)
	}
	// Nobody is held yet: a fresh source signs in...
	wantRedirect(t, h.postFrom(addr(999), testPassword, nil), "/")
	// ...but one more failure trips the ceiling, for every source.
	wantStatus(t, h.postFrom(addr(100), "wrong password!", nil), http.StatusForbidden)
	w := h.postFrom(addr(101), testPassword, nil)
	wantStatus(t, w, http.StatusTooManyRequests)
	if w.Header().Get("Retry-After") != "1" {
		t.Errorf("Retry-After %q", w.Header().Get("Retry-After"))
	}
	// From here on the whole server is limited as one: its
	// wait doubles to a minute and stays there however many sources fail.
	for i := 0; i < 12; i++ {
		h.advance(h.s.limit.global.wait(h.s.now()))
		wantStatus(t, h.postFrom(addr(200+i), "wrong password!", nil), http.StatusForbidden)
	}
	if d := h.s.limit.global.wait(h.s.now()); d != maxWait {
		t.Errorf("global wait %v, want %v", d, maxWait)
	}
}

func TestLimiterBounded(t *testing.T) {
	var l limiter
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < maxClients+500; i++ {
		l.fail(bucket{key: fmt.Sprintf("c%d", i)}, now.Add(time.Duration(i)*time.Millisecond))
		if len(l.clients) > maxClients {
			t.Fatalf("%d entries", len(l.clients))
		}
	}
	has := func(key string) bool { return l.clients[bucket{key: key}] != nil }
	// The oldest went first; the newest are kept.
	if has("c0") || has("c499") || !has("c500") || !has(fmt.Sprintf("c%d", maxClients+499)) {
		t.Error("eviction didn't drop the oldest first")
	}
	// Forgotten entries go before live ones.
	later := now.Add(time.Hour)
	l.fail(bucket{key: "fresh"}, later)
	if len(l.clients) != 1 || !has("fresh") {
		t.Errorf("stale entries kept: %d", len(l.clients))
	}
}

// An out-of-process reset-password (creating fileSetupCode and removing
// filePassword) invalidates sessions immediately, redirects /login to /claim
// even if a stale password file is present, and prevents replacePassword from
// resurrecting the revoked session or recreating filePassword.
func TestResetPasswordPreventsSplitBrainAndResurrection(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	tok := h.claim()
	sessID := idOf(tok)

	// Simulate reset-password running out-of-process while a session is active.
	if _, err := h.s.code.reset(); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.s.passwordStamp(); ok {
		t.Fatal("passwordStamp ok while claim is open")
	}

	// replacePassword for the old session must refuse without invoking write.
	wrote := false
	_, gone, err := h.s.sessions.replacePassword(sessID, func() error {
		wrote = true
		return nil
	})
	if err != errSessionEnded {
		t.Fatalf("replacePassword err = %v, want errSessionEnded", err)
	}
	if wrote {
		t.Fatal("replacePassword ran write after reset-password")
	}
	if len(gone) != 1 || gone[0] != (ended{sessID, view.EndPasswordChanged}) {
		t.Errorf("gone = %v, want [%v]", gone, ended{sessID, view.EndPasswordChanged})
	}
	if _, set := h.s.readPassword(); set {
		t.Fatal("filePassword recreated after reset-password")
	}

	// Even if a stale filePassword exists beside fileSetupCode, passwordStamp,
	// GET /login and POST /login treat the claim as open.
	hash, err := hashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.s.savePassword(hash); err != nil {
		t.Fatal(err)
	}
	if _, ok := h.s.passwordStamp(); ok {
		t.Fatal("passwordStamp ok with both fileSetupCode and filePassword present")
	}
	wantRedirect(t, h.get("/login", ""), "/claim")
	wantRedirect(t, h.request("POST", "/login", "", url.Values{"password": {testPassword}}), "/claim")
}

// checkPassword rejects inputs longer than maxPasswordBytes without
// running PBKDF2, and sessionStore stays bounded at maxSessions.
func TestOversizedPasswordAndSessionCap(t *testing.T) {
	old := pbkdf2Iterations
	pbkdf2Iterations = 1000
	defer func() { pbkdf2Iterations = old }()

	hash, err := hashPassword(testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if checkPassword(hash, strings.Repeat("x", maxPasswordBytes+1)) {
		t.Fatal("checkPassword matched oversized password")
	}

	h := newHarness(t)
	markSetUp(t, h.s)
	first := h.claim()
	for i := 0; i < maxSessions+5; i++ {
		h.advance(time.Second)
		_ = h.signIn(testPassword)
		if got := len(h.s.sessions.m); got > maxSessions {
			t.Fatalf("sessions = %d, want <= %d", got, maxSessions)
		}
	}
	if h.s.sessionAlive(idOf(first)) {
		t.Error("oldest session survived past maxSessions cap")
	}
}

// HEAD/GET /static/* (such as app.js's 60 s session probe on a 5th tab
// past liveMaxStreams) must not extend the idle session timeout.
func TestStaticRequestsDoNotExtendIdleTimeout(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	tok := h.claim()

	h.advance(40 * time.Minute)
	wantStatus(t, h.request("HEAD", "/static/app.js", tok, nil), http.StatusOK)
	wantStatus(t, h.get("/static/app.js", tok), http.StatusOK)

	h.advance(25 * time.Minute) // 65 min since last non-static activity > 1h idle
	wantRedirect(t, h.get("/", tok), "/login")

	// By contrast, a normal page request at 40m keeps the session alive.
	tok2 := h.signIn(testPassword)
	h.advance(40 * time.Minute)
	wantStatus(t, h.get("/", tok2), http.StatusOK)
	h.advance(25 * time.Minute)
	wantStatus(t, h.get("/", tok2), http.StatusOK)
}

// replacePassword preserves EndExpired (rather than EndPasswordChanged)
// when keep timed out before the write ran.
func TestReplacePasswordPreservesEndExpiredReason(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	tok := h.claim()
	sessID := idOf(tok)

	h.advance(sessionIdle + time.Second)
	wrote := false
	_, gone, err := h.s.sessions.replacePassword(sessID, func() error {
		wrote = true
		return nil
	})
	if err != errSessionEnded || wrote {
		t.Fatalf("replacePassword = (%v, %v), wrote=%v", gone, err, wrote)
	}
	if len(gone) != 1 || gone[0] != (ended{sessID, view.EndExpired}) {
		t.Fatalf("gone = %v, want [%v]", gone, ended{sessID, view.EndExpired})
	}
}

// If reset-password opens a new setup code while claim is running, claim
// undoes its password write, preserves reset-password's setup code, and
// redirects to /claim without signing the caller in.
func TestClaimSplitBrainWithConcurrentResetPassword(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s)
	// Simulate out-of-process `hearthgate reset-password` creating a new
	// fileSetupCode while claim is saving (do not call h.s.code.reset()
	// directly because s.code.Use holds s.code.mu in-process).
	resetCode := []byte(hashCode("NEWRESETCODE1234") + "\n")
	origStamp := h.s.sessions.stamp
	injected := false
	h.s.sessions.stamp = func() ([32]byte, bool) {
		if !injected {
			injected = true
			if err := writeFileAtomic(h.s.state, fileSetupCode, resetCode, 0o600); err != nil {
				t.Errorf("concurrent reset write: %v", err)
			}
		}
		return origStamp()
	}

	w := h.request("POST", "/claim", "", url.Values{
		"code":     {h.code},
		"password": {testPassword},
		"confirm":  {testPassword},
	})
	wantRedirect(t, w, "/claim")
	if _, set := h.s.readPassword(); set {
		t.Error("split-brain filePassword survived concurrent reset-password")
	}
	if !h.s.claimOpen() {
		t.Error("claim closed after concurrent reset-password")
	}
	gotCode, err := h.s.state.ReadFile(fileSetupCode)
	if err != nil || !bytes.Equal(gotCode, resetCode) {
		t.Errorf("reset-password's setup code was clobbered")
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName && c.Value != "" {
			t.Errorf("unexpected session cookie set on split-brain claim")
		}
	}
}

// Before setup is done, /password highlights its own setup-nav item;
// after setup it highlights Settings.
func TestPasswordNavHighlight(t *testing.T) {
	h := newHarness(t)
	tok := h.claim()
	pre := h.get("/password", tok)
	wantStatus(t, pre, http.StatusOK)
	if !strings.Contains(pre.Body.String(), `<a href="/password" aria-current="page">Password</a>`) {
		t.Errorf("pre-setup /password didn't highlight Password nav")
	}

	markSetUp(t, h.s)
	post := h.get("/password", tok)
	wantStatus(t, post, http.StatusOK)
	if !strings.Contains(post.Body.String(), `<a href="/settings" aria-current="page">Settings</a>`) {
		t.Errorf("post-setup /password didn't highlight Settings nav")
	}
}
