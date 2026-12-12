package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// feedServer is a release feed that answers body and counts requests.
type feedServer struct {
	hits atomic.Int64
	body atomic.Value // string
	srv  *httptest.Server
}

func newFeed(t *testing.T, body string) *feedServer {
	f := &feedServer{}
	f.body.Store(body)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.hits.Add(1)
		io.WriteString(w, f.body.Load().(string))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// countingTransport counts every request the client would send, and sends none.
type countingTransport struct{ n atomic.Int64 }

func (c *countingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	c.n.Add(1)
	return nil, fmt.Errorf("no request may be made")
}

// upClock is the update check's own clock, so days can pass without
// ending the harness's session.
type upClock struct{ ns atomic.Int64 }

func (c *upClock) now() time.Time          { return time.Unix(0, c.ns.Load()).UTC() }
func (c *upClock) advance(d time.Duration) { c.ns.Add(int64(d)) }

// updateHarness is a signed-in harness whose update check runs version,
// asks feed and reads the time from the returned clock.
func updateHarness(t *testing.T, version, feed string) (*harness, string, *upClock) {
	h := newHarness(t)
	markSetUp(t, h.s) // UX3
	clk := &upClock{}
	clk.ns.Store(time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC).UnixNano())
	u := h.s.updates
	u.version, u.feed, u.now = version, feed, clk.now
	return h, h.claim(), clk
}

func (h *harness) postUpdates(token, v string) {
	h.t.Helper()
	w := h.request("POST", "/settings/updates", token, url.Values{"csrf": {h.csrf(token)}, "check": {v}})
	wantRedirect(h.t, w, "/settings?msg=updates-"+v)
}

func TestUpdateCheckOffMakesNoRequest(t *testing.T) {
	h, token, clk := updateHarness(t, "v0.1.0", "https://feed.invalid/latest")
	var tr countingTransport
	h.s.updates.client = &http.Client{Transport: &tr}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { h.s.updates.run(ctx); close(done) }()
	for range 3 {
		h.s.updates.tick(ctx)
		h.get("/", token)
		h.get("/settings", token)
		clk.advance(25 * time.Hour)
	}
	if _, err := h.s.state.Stat(updateFile); err == nil {
		t.Errorf("%s written without a choice", updateFile)
	}
	cancel()
	<-done
	if n := tr.n.Load(); n != 0 {
		t.Errorf("%d requests with the check off", n)
	}
	body := h.get("/settings", token).Body.String()
	wantAll(t, "settings", body, "Turn the update check on", `action="/settings/updates"`)
	if strings.Contains(body, "Latest release") {
		t.Error("a latest release shown with the check off")
	}

	// Off saved explicitly stays off after a restart.
	h.postUpdates(token, "off")
	u := newUpdateCheck(h.s.state, "v0.1.0", time.Now, t.Logf)
	u.client = &http.Client{Transport: &tr}
	u.tick(context.Background())
	if u.enabled || tr.n.Load() != 0 {
		t.Errorf("off didn't stay off: enabled %v, %d requests", u.enabled, tr.n.Load())
	}
}

func TestUpdateCheckOnShowsNewerRelease(t *testing.T) {
	feed := newFeed(t, `{"tag_name":"v0.2.0","name":"<script>alert(1)</script> Spring","html_url":"https://evil.example/"}`)
	h, token, clk := updateHarness(t, "v0.1.0", feed.srv.URL)
	h.postUpdates(token, "on")
	b, err := fs.ReadFile(h.s.state.FS(), updateFile)
	var set updateSetting
	if err != nil || json.Unmarshal(b, &set) != nil || !set.Enabled {
		t.Fatalf("%s: %q, %v", updateFile, b, err)
	}

	ctx := context.Background()
	h.s.updates.tick(ctx)
	if feed.hits.Load() != 1 {
		t.Fatalf("%d requests after turning it on, want 1", feed.hits.Load())
	}
	for _, path := range []string{"/", "/settings"} {
		body := h.get(path, token).Body.String()
		wantAll(t, path, body, "Hearthgate v0.2.0", "&lt;script&gt;alert(1)&lt;/script&gt; Spring", "this is v0.1.0",
			`href="https://github.com/xrvo/hearthgate/releases/tag/v0.2.0"`)
		if strings.Contains(body, "<script>alert") || strings.Contains(body, "evil.example") {
			t.Errorf("%s: the feed's text reached the page unescaped or its link was used", path)
		}
	}

	// Daily: no second request within the day, one after it.
	clk.advance(23 * time.Hour)
	h.s.updates.tick(ctx)
	if feed.hits.Load() != 1 {
		t.Errorf("%d requests within a day", feed.hits.Load())
	}
	clk.advance(2 * time.Hour)
	feed.body.Store(`{"tag_name":"v0.1.0"}`)
	h.s.updates.tick(ctx)
	if feed.hits.Load() != 2 {
		t.Errorf("%d requests after a day, want 2", feed.hits.Load())
	}
	if body := h.get("/", token).Body.String(); strings.Contains(body, "is out;") {
		t.Error("a notice for a release that isn't newer")
	}
	wantAll(t, "settings", h.get("/settings", token).Body.String(), "nothing newer")

	// A restart keeps the choice; off hides the notice and saves off.
	if u := newUpdateCheck(h.s.state, "v0.1.0", time.Now, t.Logf); !u.enabled {
		t.Error("on wasn't kept")
	}
	feed.body.Store(`{"tag_name":"v9.0.0"}`)
	clk.advance(25 * time.Hour)
	h.s.updates.tick(ctx)
	h.postUpdates(token, "off")
	if body := h.get("/", token).Body.String(); strings.Contains(body, "v9.0.0") {
		t.Error("the notice stayed after turning the check off")
	}
	if u := newUpdateCheck(h.s.state, "v0.1.0", time.Now, t.Logf); u.enabled {
		t.Error("off wasn't saved")
	}
}

func TestUpdateCheckRunsWhenTurnedOn(t *testing.T) {
	feed := newFeed(t, `{"tag_name":"v0.2.0"}`)
	h, token, _ := updateHarness(t, "v0.1.0", feed.srv.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go h.s.updates.run(ctx)
	h.postUpdates(token, "on")
	deadline := time.Now().Add(5 * time.Second)
	for h.s.updates.view().Latest == "" && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if v := h.s.updates.view(); !v.Newer || feed.hits.Load() != 1 {
		t.Errorf("the loop didn't check once when turned on: %+v, %d requests", v, feed.hits.Load())
	}
}

func TestUpdateCheckRefusesBadFeeds(t *testing.T) {
	long := strings.Repeat("x", updateMaxBody)
	for name, body := range map[string]string{
		"too large":    `{"tag_name":"v9.0.0","body":"` + long + `"}`,
		"not json":     `<html>`,
		"hostile tag":  `{"tag_name":"v9.0.0\"><script>"}`,
		"path tag":     `{"tag_name":"../../v9.0.0"}`,
		"no tag":       `{"name":"v9.0.0"}`,
		"build suffix": `{"tag_name":"v9.0.0+evil"}`,
	} {
		t.Run(name, func(t *testing.T) {
			feed := newFeed(t, body)
			h, token, clk := updateHarness(t, "v0.1.0", feed.srv.URL)
			h.postUpdates(token, "on")
			h.s.updates.tick(context.Background())
			v := h.s.updates.view()
			if v.Latest != "" || v.Newer || v.Problem == "" {
				t.Errorf("accepted: %+v", v)
			}
			wantAll(t, "settings", h.get("/settings", token).Body.String(), "The last check failed")
			// A failed check is retried after an hour, not at once.
			h.s.updates.tick(context.Background())
			clk.advance(updateRetry)
			h.s.updates.tick(context.Background())
			if feed.hits.Load() != 2 {
				t.Errorf("%d requests, want 2 (one retry an hour later)", feed.hits.Load())
			}
		})
	}
}

func TestUpdateCheckRefusesOtherValues(t *testing.T) {
	h, token, _ := updateHarness(t, "v0.1.0", "https://feed.invalid/latest")
	for _, v := range []string{"", "yes", "ON"} {
		w := h.request("POST", "/settings/updates", token, url.Values{"csrf": {h.csrf(token)}, "check": {v}})
		wantStatus(t, w, http.StatusUnprocessableEntity)
	}
	if h.s.updates.view().On {
		t.Error("turned on by a value other than on")
	}
}

func TestReleaseNameIsCut(t *testing.T) {
	got := cleanReleaseName("  a\tb\x00‮  " + strings.Repeat("é", 200))
	if !strings.HasPrefix(got, "a b ") || !strings.HasSuffix(got, "…") || len([]rune(got)) != updateMaxName+1 {
		t.Errorf("cleanReleaseName: %q (%d runes)", got, len([]rune(got)))
	}
	if strings.ContainsAny(got, "\x00\t‮") {
		t.Errorf("control characters kept: %q", got)
	}
}

func TestVersionOrder(t *testing.T) {
	order := []string{"0.0.9", "v0.1.0-rc.1", "0.1.0-rc.2", "0.1.0-rc.10", "0.1.0-rc.x", "v0.1.0", "0.1.1", "0.2.0", "v1.0.0"}
	for i, a := range order {
		va, ok := parseVersion(a)
		if !ok {
			t.Fatalf("%s doesn't parse", a)
		}
		for j, b := range order {
			vb, _ := parseVersion(b)
			if got := va.newerThan(vb); got != (i > j) {
				t.Errorf("%s newer than %s: %v", a, b, got)
			}
		}
	}
	for _, bad := range []string{"dev", "", "v1.2", "1.2.3.4", "v1.2.3+meta", "v1.2.3-", "1.2.3 ", "v01234567.0.0"} {
		if _, ok := parseVersion(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestUpdateCheckDevBuildShowsNoNotice(t *testing.T) {
	feed := newFeed(t, `{"tag_name":"v0.2.0"}`)
	h, token, _ := updateHarness(t, "dev", feed.srv.URL)
	h.postUpdates(token, "on")
	h.s.updates.tick(context.Background())
	if body := h.get("/", token).Body.String(); strings.Contains(body, "is out;") {
		t.Error("a dev build was told to update")
	}
	wantAll(t, "settings", h.get("/settings", token).Body.String(), "v0.2.0", "this build has no version to compare")
}

// TestUpdateCheckRedirectPinning verifies SEC-32: CheckRedirect refuses
// cross-host HTTPS redirects, HTTP downgrades, and chains of 3+ redirects,
// while allowing bounded same-host HTTPS redirects.
func TestUpdateCheckRedirectPinning(t *testing.T) {
	var otherHits atomic.Int64
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits.Add(1)
		io.WriteString(w, `{"tag_name":"v9.9.9"}`)
	}))
	t.Cleanup(other.Close)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cross-host":
			http.Redirect(w, r, other.URL+"/latest", http.StatusFound)
		case "/downgrade":
			http.Redirect(w, r, "http://"+r.Host+"/final", http.StatusFound)
		case "/hop1":
			http.Redirect(w, r, "/hop2", http.StatusFound)
		case "/hop2":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/too-many":
			http.Redirect(w, r, "/hop1", http.StatusFound)
		case "/final":
			io.WriteString(w, `{"tag_name":"v0.2.0"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	newClient := func(path string) *updateCheck {
		u := newUpdateCheck(testState(t), "v0.1.0", time.Now, t.Logf)
		u.feed = srv.URL + path
		// Trust the test server's cert while keeping MinVersion, DialContext, and CheckRedirect.
		tr := u.client.Transport.(*http.Transport)
		tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		tr.TLSClientConfig.MinVersion = tls.VersionTLS12
		return u
	}

	// Same-host HTTPS redirect chain (2 hops < 3) succeeds.
	tag, _, err := newClient("/hop1").fetch(context.Background())
	if err != nil || tag != "v0.2.0" {
		t.Fatalf("same-host HTTPS redirect: tag=%q err=%v, want v0.2.0", tag, err)
	}

	// 3rd redirect on same host is refused.
	if _, _, err := newClient("/too-many").fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "redirect refused") {
		t.Errorf("3 redirects: got %v, want redirect refused", err)
	}

	// Cross-host HTTPS redirect is refused and never hits the other server.
	if _, _, err := newClient("/cross-host").fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "redirect refused") {
		t.Errorf("cross-host redirect: got %v, want redirect refused", err)
	}
	if n := otherHits.Load(); n != 0 {
		t.Errorf("other host received %d hits, want 0", n)
	}

	// HTTP downgrade redirect is refused.
	if _, _, err := newClient("/downgrade").fetch(context.Background()); err == nil || !strings.Contains(err.Error(), "redirect refused") {
		t.Errorf("HTTP downgrade redirect: got %v, want redirect refused", err)
	}
}

// TestUpdateCheckDefaultTransportBlocksDisallowedIPs verifies SEC-32: the
// default update-check transport enforces TLS 1.2+ and config.ValidEndpointIP
// when targeting updateFeedURL, blocking loopback, link-local, and internal
// subnets before any TCP connection is opened.
func TestUpdateCheckDefaultTransportBlocksDisallowedIPs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	port := fmt.Sprintf("%d", ln.Addr().(*net.TCPAddr).Port)

	u := newUpdateCheck(testState(t), "v0.1.0", time.Now, t.Logf)
	tr, ok := u.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("client Transport is %T, want *http.Transport", u.client.Transport)
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("TLSClientConfig.MinVersion = %v, want TLS 1.2", tr.TLSClientConfig)
	}
	for _, addr := range []string{"127.0.0.1", "169.254.169.254", "10.210.1.3"} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := tr.DialContext(ctx, "tcp", net.JoinHostPort(addr, port))
		cancel()
		if conn != nil {
			conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("DialContext(%s): got %v, want not allowed", addr, err)
		}
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("loopback listener accepted %d connections, want 0", n)
	}
}

// TestUpdateCheckRefusesSymlinkAndOversizedSetting verifies SEC-34: a symlinked
// or oversized update-check.json is never followed and keeps the check off.
func TestUpdateCheckRefusesSymlinkAndOversizedSetting(t *testing.T) {
	state := testState(t)
	outside := filepath.Join(t.TempDir(), "enabled.json")
	if err := os.WriteFile(outside, []byte(`{"enabled":true}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(state.Name(), updateFile)); err != nil {
		t.Fatal(err)
	}
	var logged []string
	u := newUpdateCheck(state, "v0.1.0", time.Now, func(format string, args ...any) {
		logged = append(logged, fmt.Sprintf(format, args...))
	})
	if u.enabled {
		t.Fatal("symlinked update-check.json enabled the update check")
	}
	if len(logged) == 0 || !strings.Contains(logged[0], "not a regular file") {
		t.Errorf("log = %v, want regular-file refusal", logged)
	}

	// Oversized regular file also stays off.
	state2 := testState(t)
	big := `{"enabled":true}` + strings.Repeat(" ", updateFileMax)
	if err := state2.WriteFile(updateFile, []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	logged = nil
	u2 := newUpdateCheck(state2, "v0.1.0", time.Now, func(format string, args ...any) {
		logged = append(logged, fmt.Sprintf(format, args...))
	})
	if u2.enabled {
		t.Fatal("oversized update-check.json enabled the update check")
	}
	if len(logged) == 0 || !strings.Contains(logged[0], "larger than") {
		t.Errorf("log = %v, want size refusal", logged)
	}
}
