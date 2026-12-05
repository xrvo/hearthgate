package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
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
