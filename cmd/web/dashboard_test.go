package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
)

// Ticket P5: the dashboard and the hostname page render from a fake store
// for each prototype scenario, with the range control scoping what is below
// it.

const dashTestConfig = `edge:
  address: 203.0.113.5
  ssh:
    user: ubuntu
    dir: hearthgate
publish:
  docs.example.com: paperless:8000
  photos.example.com: immich:2283
  vault.example.com: vaultwarden:80
agents:
  beszel:
    target: beszel-agent:45876
    port: 45876
`

type dashHarness struct {
	*harness
	token, csrfToken string
	store            *fake.Store
	control          *fake.Control
	now              time.Time
}

// newDashHarness is a signed-in harness whose project holds dashTestConfig
// (as the web UI's own file, so it can be edited) and whose store is filled
// with the prototype scenario sc and, when series, with history.
func newDashHarness(t *testing.T, sc fake.MapScenario, series bool) *dashHarness {
	t.Helper()
	h := newHarness(t)
	d := &dashHarness{harness: h, now: h.clock}
	if err := os.WriteFile(filepath.Join(h.s.dir, "hearthgate.yml"), []byte(dashTestConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := h.s.state.WriteFile(lastWriteName, []byte(hashOf([]byte(dashTestConfig))), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.ParseSettings([]byte(dashTestConfig)); err != nil {
		t.Fatal(err)
	}
	d.store = &fake.Store{}
	sc.Fill(d.store, d.now)
	if series {
		fillSeries(d.store, d.now)
	}
	d.control = &fake.Control{Store: d.store}
	h.s.store, h.s.control = d.store, d.control
	h.s.views.Register(dashboardView())
	h.s.views.Register(hostnameView())
	d.token = h.claim()
	d.csrfToken = h.csrf(d.token)
	return d
}

// fillSeries stores 30 days of history: hourly points, and 15-minute ones for
// the last two days, with an outage three hours ago.
func fillSeries(st *fake.Store, now time.Time) {
	hosts := []string{"docs.example.com", "photos.example.com", "vault.example.com"}
	out := map[monitor.Series][]monitor.Point{}
	add := func(m monitor.Metric, host string, t time.Time, v float64) {
		s := monitor.Series{Metric: m, Hostname: host}
		out[s] = append(out[s], monitor.Point{T: t, V: v, N: 1})
	}
	emit := func(t time.Time) {
		down := !t.Before(now.Add(-3*time.Hour)) && t.Before(now.Add(-3*time.Hour+30*time.Minute))
		for i, h := range hosts {
			up := 1.0
			if down {
				up = 0
			}
			add(monitor.MetricAvailability, h, t, up)
			rt := 0.038 + 0.003*float64(i)
			add(monitor.MetricTLS, h, t, rt)
			add(monitor.MetricTLSP50, h, t, rt)
			add(monitor.MetricTLSP95, h, t, rt*1.6)
		}
	}
	for t := now.Add(-30 * 24 * time.Hour).Truncate(time.Hour); t.Before(now); t = t.Add(time.Hour) {
		emit(t)
	}
	for t := now.Add(-48 * time.Hour).Truncate(15 * time.Minute); t.Before(now); t = t.Add(15 * time.Minute) {
		if t.Minute() != 0 {
			emit(t)
		}
	}
	for s, p := range out {
		st.SetSeries(s, p)
	}
	st.AddEvent(monitor.Event{At: now.Add(-3 * time.Hour), Kind: monitor.EventHostnameDown, Hostname: "docs.example.com", Message: "gone"})
	st.AddEvent(monitor.Event{At: now.Add(-2 * time.Hour), Kind: monitor.EventHostnameUp, Hostname: "docs.example.com"})
	st.AddEvent(monitor.Event{At: now.Add(-time.Hour), Kind: monitor.EventCertRenewed, Hostname: "vault.example.com", Expiry: now.Add(90 * 24 * time.Hour)})
}

func scenarioNamed(t *testing.T, name string) fake.MapScenario {
	t.Helper()
	for _, sc := range fake.MapScenarios() {
		if sc.Name == name {
			return sc
		}
	}
	t.Fatalf("no scenario %s", name)
	return fake.MapScenario{}
}

func (d *dashHarness) page(path string) string {
	d.t.Helper()
	w := d.get(path, d.token)
	wantStatus(d.t, w, 200)
	body := w.Body.String()
	if p := inlineProblems(body); len(p) > 0 {
		d.t.Errorf("%s: CSP: %v", path, p)
	}
	return body
}

func wantAll(t *testing.T, what, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("%s: no %q in\n%s", what, w, body)
		}
	}
}

func TestDashboardScenarios(t *testing.T) {
	skipTestTiming(t)
	want := map[string][]string{
		"healthy":       {"Everything is reachable", "3 hostnames answering through 203.0.113.5"},
		"tunnel-down":   {"The tunnel isn’t working", "Try this: "},
		"app-down":      {"docs.example.com’s app isn’t working", "app not answering (502)"},
		"dns-elsewhere": {"DNS for vault.example.com needs a look", "DNS points elsewhere"},
		"cert-expiring": {"vault.example.com’s certificate needs a look", "certificate not renewing"},
		"edge-stopped":  {"The edge isn’t working", "Containers stopped"},
	}
	for _, sc := range fake.MapScenarios() {
		for _, rg := range rangeSpecs {
			t.Run(sc.Name+"/"+rg.Key, func(t *testing.T) {
				d := newDashHarness(t, sc, true)
				body := d.page("/?range=" + rg.Key)
				wantAll(t, sc.Name, body, want[sc.Name]...)
				wantAll(t, sc.Name, body,
					`<noscript><meta http-equiv="refresh" content="60"></noscript>`,
					`id="map" data-live`, `id="dash-status"`, `id="dash-body"`,
					`data-live-view="dashboard"`, `data-live-query="range=`+rg.Key+`"`,
					`href="/?range=`+rg.Key+`" aria-current="page"`,
					"Reachable through the edge · "+rg.Label,
					`href="/hostname?name=docs.example.com"`, `href="/hostname?name=vault.example.com"`,
					`data-chart="strip"`, "Published hostnames", "Activity", "docs.example.com stopped answering",
					"Round trip through the edge",
				)
			})
		}
	}
}

// Traffic stats were removed (plan C decision 12): no request tiles,
// column, chart or table, and nothing says they are off.
func TestDashboardHasNoTraffic(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), true)
	body := d.page("/")
	for _, gone := range []string{"Requests", "requests", "Traffic statistics", "stats off", "Data to visitors", "5xx", `data-chart="line"`, "Show as a table"} {
		if strings.Contains(body, gone) {
			t.Errorf("the dashboard still shows %q", gone)
		}
	}
}

// TestDashboardRangeScopes: the range changes the figures under it, not only
// the label.
func TestDashboardRangeScopes(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), true)
	// The round-trip sparkline: the same values, laid out over each range.
	tile := regexp.MustCompile(`(?s)<span class="lbl">Round trip through the edge</span>.*?<span class="sparkwrap">(.*?)</span>`)
	var seen []string
	for _, rg := range rangeSpecs {
		body := d.page("/?range=" + rg.Key)
		m := tile.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("%s: no round-trip tile in\n%s", rg.Key, body)
		}
		wantAll(t, rg.Key, body, "Availability · "+rg.Short)
		seen = append(seen, m[1])
	}
	if seen[0] == seen[1] || seen[1] == seen[2] {
		t.Error("the round-trip sparkline is the same for two ranges: the range doesn't scope the figures")
	}
	// An unknown range is the default, not an error.
	wantAll(t, "bad range", d.page("/?range=bogus"), `href="/?range=24h" aria-current="page"`)
}

func TestDashboardOutageAndAvailability(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), true)
	body := d.page("/")
	// Half an hour of all three hostnames down shows as less than perfect
	// availability, never a rounded-up 100%.
	if strings.Contains(body, `class="herov">100%`) {
		t.Error("availability rounds an outage up to 100%")
	}
}

func TestDashboardWithoutStoreOrConfig(t *testing.T) {
	h := newHarness(t)
	token := h.claim()
	wantRedirect(t, h.get("/", token), "/setup") // UX3: the wizard first
	markSetUp(t, h.s)                            // a hearthgate.yml that can't be read
	body := h.get("/", token).Body.String()
	wantAll(t, "bare", body, "No configuration yet", `id="map" data-live`)
	if strings.Contains(body, "isn't part of this build") {
		t.Error("still the placeholder")
	}
	w := h.get("/hostname?name=a.example.com", token)
	wantStatus(t, w, 404)
}

func TestDashboardWaitingAndStalled(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
	d.store.Reset()
	wantAll(t, "waiting", d.page("/"), "Waiting for the first samples")
	d = newDashHarness(t, scenarioNamed(t, "healthy"), false)
	d.advance(30 * time.Minute)
	wantAll(t, "stalled", d.page("/"), "No recent samples", "The monitor may have stopped")
}

func TestDashboardStaleFilesBanner(t *testing.T) {
	e := newEdgeHarness(t, false)
	e.s.store = nil // pages read through noStore
	body := e.get("/", e.token).Body.String()
	wantAll(t, "banner", body, "edge files changed.", `href="/edge"`, "Show the edge files")
}

func TestDashboardLiveRegions(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "tunnel-down"), true)
	v, ok := d.s.views.Lookup(dashViewName)
	if !ok || len(v.Params) != 1 || v.Params[0] != "range" {
		t.Fatalf("view %+v", v)
	}
	for _, id := range []string{"dash-status", "map", "dash-body"} {
		r, ok := v.Region(id)
		if !ok {
			t.Fatalf("no region %s", id)
		}
		html, err := r.Render(context.Background(), d.s, view.Input{Params: map[string]string{"range": "7d"}, CSRF: d.csrfToken})
		if err != nil || len(html) == 0 {
			t.Fatalf("%s: %v %q", id, err, html)
		}
		if p := inlineProblems(string(html)); len(p) > 0 {
			t.Errorf("%s: %v", id, p)
		}
	}
	r, _ := v.Region("dash-body")
	html, _ := r.Render(context.Background(), d.s, view.Input{Params: map[string]string{"range": "nonsense"}})
	wantAll(t, "bad live range", string(html), "Reachable through the edge · 24 hours")
	r, _ = v.Region("map")
	html, _ = r.Render(context.Background(), d.s, view.Input{})
	wantAll(t, "live map", string(html), "The tunnel is the first broken hop.")

	hv, ok := d.s.views.Lookup(hostViewName)
	if !ok {
		t.Fatal("no hostname view")
	}
	for _, r := range hv.Regions {
		for _, name := range []string{"docs.example.com", "nope.example.com", ""} {
			html, err := r.Render(context.Background(), d.s, view.Input{Params: map[string]string{"name": name, "range": "30d"}})
			if err != nil {
				t.Errorf("%s %q: %v", r.ID, name, err)
			}
			if name == "docs.example.com" && len(html) == 0 {
				t.Errorf("%s renders nothing", r.ID)
			}
		}
	}
}

func TestPostMethodNeedsCSRF(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
	w := d.request("POST", "/hostname/method", d.token, url.Values{"hostname": {"docs.example.com"}, "method": {"tls"}})
	if w.Code == 303 {
		t.Error("changed the probe method without a CSRF token")
	}
}

func TestRoundTripNinetyFivePercentIsTheWorstStepP95(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), true)
	at := d.now.UTC().Truncate(15 * time.Minute).Add(-2 * time.Hour)
	d.store.SetSeries(monitor.Series{Metric: monitor.MetricTLSP95, Hostname: "docs.example.com"}, []monitor.Point{{T: at, V: 0.5, N: 1}})
	want := "95% under " + ms(0.5)
	wantAll(t, "dashboard", d.page("/"), want)
	wantAll(t, "hostname", d.page("/hostname?name=docs.example.com"), want)
}

func TestCertificateDaysRoundDownAndExpiredShows(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for expiry, want := range map[time.Time]int{
		now.Add(-time.Hour):          -1,
		now.Add(-3 * 24 * time.Hour): -3,
		now.Add(5 * time.Hour):       0,
		now.Add(40 * 24 * time.Hour): 40,
	} {
		if got := certDays(expiry, now); got != want {
			t.Errorf("certDays(%v) = %d, want %d", expiry.Sub(now), got, want)
		}
	}
	d := newDashHarness(t, scenarioNamed(t, "healthy"), true)
	d.store.AddProbe(monitor.ProbeSample{Hostname: "docs.example.com", At: d.now, Up: true, CertExpiry: d.now.Add(-time.Hour)})
	body := d.page("/hostname?name=docs.example.com")
	wantAll(t, "hostname", body, "expired")
	if strings.Contains(body, "-1 day") {
		t.Error("a negative day count")
	}
	wantAll(t, "dashboard", d.page("/"), "expired")
}

// TestCertificateWarnFollowsLifetime: a healthy short-lived certificate (Caddy's
// own, 12 hours) doesn't warn; one past a sixth of its lifetime does, on the
// hostname page and the Dashboard.
func TestCertificateWarnFollowsLifetime(t *testing.T) {
	for _, c := range []struct {
		name         string
		issued, left time.Duration
		warn         bool
	}{
		{"12 hours, 6 left", -6 * time.Hour, 6 * time.Hour, false},
		{"12 hours, 1 left", -11 * time.Hour, time.Hour, true},
	} {
		d := newDashHarness(t, scenarioNamed(t, "healthy"), true)
		d.store.AddProbe(monitor.ProbeSample{Hostname: "docs.example.com", At: d.now, Up: true,
			CertIssued: d.now.Add(c.issued), CertExpiry: d.now.Add(c.left)})
		for page, body := range map[string]string{"hostname": d.page("/hostname?name=docs.example.com"), "dashboard": d.page("/")} {
			if got := strings.Contains(body, "t-warn"); got != c.warn {
				t.Errorf("%s: %s page warns = %v, want %v", c.name, page, got, c.warn)
			}
		}
	}
}

func TestHostnameMethodSaveErrorIsNotEchoed(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
	d.control.Err = errors.New("open /srv/web-data/settings.json.tmp4242: permission denied")
	w := d.request("POST", "/hostname/method", d.token, url.Values{"hostname": {"docs.example.com"}, "method": {"tls"}, csrfField: {d.csrfToken}})
	if strings.Contains(w.Body.String(), "web-data") || strings.Contains(w.Body.String(), "tmp4242") {
		t.Errorf("the error text reached the page: %s", w.Body.String())
	}
}

func TestStaleEdgeCountIsCachedAndFollowsTheFiles(t *testing.T) {
	e := newEdgeHarness(t, false)
	cfg, _ := e.s.dashConfig()
	n := e.s.staleEdgeCount(cfg)
	if n == 0 {
		t.Fatal("the harness has no stale files")
	}
	staleCountMu.Lock()
	c, ok := staleCountCache[e.s.dir]
	staleCountMu.Unlock()
	if !ok || c.n != n || c.sig == "" {
		t.Fatalf("not cached: %+v", c)
	}
	if again := e.s.staleEdgeCount(cfg); again != n {
		t.Errorf("cached count %d, then %d", n, again)
	}
	// Marking the files copied changes the record, which drops the cache at once.
	bundle, err := e.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}
	e.s.markEdgeCopied(bundle, bundle.Paths(), markedByUser)
	if got := e.s.staleEdgeCount(cfg); got != 0 {
		t.Errorf("after marking copied: %d stale", got)
	}
}
