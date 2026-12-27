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
	"github.com/xrvo/hearthgate/internal/project"
)

// The dashboard and the hostname page render from a fake store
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
				wantNone(t, sc.Name, body, "docs.example.com stopped answering", "See all") // that is Activity's
				wantAll(t, sc.Name, body,
					`<noscript><meta http-equiv="refresh" content="60"></noscript>`,
					`id="map" data-live`, `id="dash-status"`, `id="dash-body"`, `id="dash-tunnel" class="wresult" data-live`,
					`data-live-view="dashboard"`, `data-live-query="range=`+rg.Key+`"`,
					`href="/?range=`+rg.Key+`" aria-current="page"`,
					"Reachable through the edge · "+rg.Label,
					`href="/hostname?name=docs.example.com"`, `href="/hostname?name=vault.example.com"`,
					`data-chart="strip"`, "Published hostnames",
					"Round trip through the edge",
				)
			})
		}
	}
}

// Requests aren't counted: no request tiles, column or chart, and nothing says
// they are off. The harness has SSH, so the VPS's graphs are there.
func TestDashboardHasNoRequests(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), true)
	body := d.page("/")
	for _, gone := range []string{"Requests", "requests", "Traffic statistics", "stats off", "5xx", "Time to answer"} {
		if strings.Contains(body, gone) {
			t.Errorf("the dashboard still shows %q", gone)
		}
	}
	if n := strings.Count(body, `data-chart="line"`); n != 6 {
		t.Errorf("%d graphs, want the round trip and the VPS's five", n)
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
	wantRedirect(t, h.get("/", token), "/setup") // the wizard first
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

func TestDashboardStaleFilesShownInTopBarControl(t *testing.T) {
	e := newEdgeHarness(t, false)
	e.s.store = nil // pages read through noStore
	body := e.get("/", e.token).Body.String()
	// The stale-files banner moved into the amber top-bar control and panel.
	wantAll(t, "control and panel", body, `class="sync sync-copy"`, "files to copy", `href="/edge/bundle"`, `href="/edge"`)
	if strings.Contains(body, "Show the edge files") {
		t.Error("removed dashboard stale-files banner still present")
	}
}

func TestDashboardLiveRegions(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "tunnel-down"), true)
	v, ok := d.s.views.Lookup(dashViewName)
	if !ok || len(v.Params) != 1 || v.Params[0] != "range" {
		t.Fatalf("view %+v", v)
	}
	for _, id := range []string{"dash-tunnel", "dash-status", "map", "dash-body"} {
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
	if r, ok := v.Region("dash-tunnel"); !ok || !r.On.Has(monitor.ChangeGateway) || !r.On.Has(monitor.ChangeEdge) || !r.On.Has(view.TopicProgress) {
		t.Errorf("dash-tunnel topics = %v", r.On)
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

// An Apply sending edge files over SSH opens an "edge updating" window
// from start until the first gateway sample taken after Apply ends (capped at
// 60 s). While open, TunnelOldFiles and AgentNotOnEdge show neutral "Updating
// the edge" / "updating" with no warning banner; copy-by-hand (no SSH) keeps
// the warning.
func TestDashboardEdgeUpdatingWindow(t *testing.T) {
	sshDoc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh:\n    user: deploy\n", 1)

	setup := func(t *testing.T, doc string, withSend bool) (*opsHarness, *fake.Store) {
		t.Helper()
		o := newOpsHarness(t)
		o.s.views.Register(dashboardView())
		o.s.views.Register(edgeLiveView())
		st := &fake.Store{}
		o.s.store, o.s.control = st, &fake.Control{Store: st}
		o.s.edgeSSH = func() bool { return withSend }
		setUpRendered(t, o.s, doc)
		if err := os.WriteFile(filepath.Join(o.dir, project.ConfigName), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		now := o.s.now()
		st.AddProbe(monitor.ProbeSample{Hostname: "photos.example.net", At: now, Up: true, TLS: 20 * time.Millisecond})
		st.AddEdge(monitor.EdgeSample{At: now, Installed: true, Containers: []monitor.EdgeContainer{
			{Service: "nginx", Running: true}, {Service: "wireguard", Running: true},
		}})
		st.AddGateway(monitor.GatewaySample{
			At: now, Status: monitor.TunnelOldFiles, AgentsAt: now,
			Agents: []monitor.AgentPort{
				{PathProbe: monitor.PathProbe{Port: 45800, At: now}, Status: monitor.AgentUp},
				{PathProbe: monitor.PathProbe{Port: 45801, At: now}, Status: monitor.AgentNotOnEdge},
			},
		})
		return o, st
	}

	t.Run("SSH apply neutralises while running and until next gateway sample", func(t *testing.T) {
		o, st := setup(t, sshDoc, true)
		entered := make(chan struct{})
		release := make(chan struct{})
		o.s.ops.apply.sendEdge = func(ctx context.Context, _ *opsState, pd *pending, p project.Progress) (bool, error) {
			close(entered)
			<-release
			return true, nil
		}
		updatedDoc := sshDoc + opsTestAgent
		o.pending.set(updatedDoc)
		if err := os.WriteFile(filepath.Join(o.dir, project.ConfigName), []byte(updatedDoc), 0o600); err != nil {
			t.Fatal(err)
		}
		pd, err := o.s.ops.compute()
		if err != nil {
			t.Fatal(err)
		}
		w := o.request("POST", "/apply", o.token, url.Values{csrfField: {o.csrf(o.token)}, "hash": {pd.hash}})
		wantRedirect(t, w, "/")
		<-entered

		// While SSH Apply is running: neutral "Updating the edge", no Warning, no tunnel banner.
		body := o.get("/", o.token).Body.String()
		wantAll(t, "running dash", body, "Updating the edge", "updating")
		for _, bad := range []string{"needs a look", "The edge runs older files.", "up, older edge files", "not on the edge"} {
			if strings.Contains(body, bad) {
				t.Errorf("dashboard shows %q while edge is updating", bad)
			}
		}
		if tv := o.s.tunnelView(o.csrf(o.token)); tv != nil {
			t.Errorf("tunnelView while updating = %+v, want nil", tv)
		}

		// Finish Apply: window stays open before any post-Apply gateway sample arrives.
		close(release)
		o.s.ops.wg.Wait()
		body = o.get("/", o.token).Body.String()
		wantAll(t, "post-apply before probe", body, "Updating the edge")
		if strings.Contains(body, "The edge runs older files.") || strings.Contains(body, "needs a look") {
			t.Errorf("warning returned before post-apply gateway sample")
		}

		// A fresh gateway sample taken after Apply ended closes the window.
		o.advance(5 * time.Second)
		after := o.s.now()
		st.AddGateway(monitor.GatewaySample{
			At: after, Status: monitor.TunnelOldFiles, AgentsAt: after,
			Agents: []monitor.AgentPort{
				{PathProbe: monitor.PathProbe{Port: 45800, At: after}, Status: monitor.AgentUp},
				{PathProbe: monitor.PathProbe{Port: 45801, At: after}, Status: monitor.AgentNotOnEdge},
			},
		})
		body = o.get("/", o.token).Body.String()
		wantAll(t, "after post-apply sample", body, "The edge needs a look", "The edge runs older files.", "up, older edge files")
		if strings.Contains(body, "Updating the edge") {
			t.Error("still says Updating the edge after post-apply gateway sample")
		}
	})

	t.Run("safety cap closes window after 60s without a gateway sample", func(t *testing.T) {
		o, _ := setup(t, sshDoc, true)
		o.useSend()
		updatedDoc := sshDoc + opsTestAgent
		o.pending.set(updatedDoc)
		o.apply()
		if !o.s.edgeUpdating() {
			t.Fatal("window not open right after SSH apply")
		}
		o.advance(59 * time.Second)
		if !o.s.edgeUpdating() {
			t.Fatal("window closed before 60 s")
		}
		o.advance(1 * time.Second)
		if o.s.edgeUpdating() {
			t.Fatal("window still open at 60 s safety cap")
		}
	})

	t.Run("failed SSH apply closes window immediately", func(t *testing.T) {
		o, _ := setup(t, sshDoc, true)
		o.useSend()
		o.sendErr = errors.New("ssh: connection refused")
		o.pending.set(sshDoc + opsTestAgent)
		o.apply()
		if o.s.edgeUpdating() {
			t.Fatal("window stayed open after failed SSH apply")
		}
	})

	t.Run("copy-by-hand (no SSH) keeps the warning", func(t *testing.T) {
		o, _ := setup(t, opsTestConfig, false)
		updatedDoc := opsTestConfig + opsTestAgent
		o.pending.set(updatedDoc)
		if err := os.WriteFile(filepath.Join(o.dir, project.ConfigName), []byte(updatedDoc), 0o600); err != nil {
			t.Fatal(err)
		}
		o.apply()
		if o.s.edgeUpdating() {
			t.Fatal("edgeUpdating opened without SSH")
		}
		body := o.get("/", o.token).Body.String()
		wantAll(t, "manual apply", body, "The edge needs a look", "The edge runs older files.")
		if strings.Contains(body, "Updating the edge") {
			t.Error("manual apply showed Updating the edge")
		}
	})
}

// TestAvailabilityWeightedBySamples: availability averages count probes, not
// steps: a step of three probes weighs three times one of a single probe.
func TestAvailabilityWeightedBySamples(t *testing.T) {
	t0 := time.Unix(0, 0)
	if v, ok := average([]monitor.Point{{T: t0, V: 1, N: 3}, {T: t0, V: 0, N: 1}, {T: t0}}); !ok || v != 0.75 {
		t.Errorf("average = %v, %v; want 0.75", v, ok)
	}
	if _, ok := average([]monitor.Point{{T: t0}}); ok {
		t.Error("average of no data has a value")
	}
	m := mean([][]monitor.Point{{{T: t0, V: 1, N: 3}, {T: t0}}, {{T: t0, V: 0, N: 1}, {T: t0}}})
	if len(m) != 2 || m[0].V != 0.75 || m[0].N != 4 || m[1].N != 0 {
		t.Errorf("mean = %+v", m)
	}
}
