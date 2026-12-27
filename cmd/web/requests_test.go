package main

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
)

const requestLogText = `"filename": "/logs/requests.log"`

// The switch writes caddy.json at once, leaves nothing to apply, and waits
// for Apply when other changes do.
func TestRequestSwitch(t *testing.T) {
	w := setUpHarness(t)
	ctl := &fake.Control{Store: &fake.Store{}}
	w.s.control = ctl
	const route = "/settings/monitoring/requests"
	set := func(on string) string {
		t.Helper()
		r := w.post(route, url.Values{"on": {on}})
		if r.Code != 303 {
			t.Fatalf("on=%s: %d\n%s", on, r.Code, r.Body)
		}
		return strings.TrimPrefix(r.Header().Get("Location"), "/settings/monitoring?msg=")
	}
	page := func() string { t.Helper(); return w.get("/settings/monitoring", w.token).Body.String() }

	// Without the volume it can't be turned on.
	w.s.logsDir = filepath.Join(t.TempDir(), "caddy-logs")
	wantContains(t, "no volume", page(), "from an older version")
	if r := w.post(route, url.Values{"on": {"yes"}}); r.Code != 409 || strings.Contains(w.caddyJSON(), requestLogText) {
		t.Errorf("without the volume: %d", r.Code)
	}

	if err := os.Mkdir(w.s.logsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if msg := set("no"); msg != "count-off" { // renders the volume's logs, as an Apply would
		t.Errorf("off when off: %s", msg)
	}
	p := w.s.ops.project()
	cfg, err := readConfig(w.s.dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := p.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	plan, err := p.Prepare(t.Context(), cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.ApplyPlan(plan, nil, false, nil); err != nil {
		t.Fatal(err)
	}

	wantContains(t, "off", page(), `name="on" value="yes">Count requests per hostname`)
	if msg := set("yes"); msg != "count-on" || !strings.Contains(w.caddyJSON(), requestLogText) {
		t.Errorf("on: %s\n%s", msg, w.caddyJSON())
	}
	wantContains(t, "on", page(), "<strong>On.</strong>", `name="on" value="no"`)
	if k := ctl.Kicks(); len(k) == 0 || k[len(k)-1] != monitor.SourceRequests {
		t.Errorf("kicks = %v", k)
	}
	if plan, err = p.Prepare(t.Context(), cfg, st); err != nil {
		t.Fatal(err)
	}
	if ch, err := p.Compare(plan.Files, nil); err != nil || len(ch) != 0 {
		t.Errorf("waiting for Apply after the switch: %v, %v", ch, err)
	}
	if msg := set("no"); msg != "count-off" || strings.Contains(w.caddyJSON(), "requests") {
		t.Errorf("off: %s\n%s", msg, w.caddyJSON())
	}

	// caddy.json isn't what the settings render: Apply will write it.
	path := filepath.Join(w.s.out, "caddy", "caddy.json")
	if err := os.WriteFile(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if msg := set("yes"); msg != "count-on-later" || w.caddyJSON() != "{}\n" {
		t.Errorf("with changes waiting: %s\n%s", msg, w.caddyJSON())
	}
	wantContains(t, "waiting", page(), "On from the next Apply.")

	// The other way round: it is on in caddy.json, and other changes wait.
	set("no")
	if _, err := p.ApplyPlan(plan, nil, false, nil); err != nil {
		t.Fatal(err)
	}
	set("yes")
	edited := strings.Replace(w.caddyJSON(), "reverse_proxy", "reverse_proxy ", 1)
	if err := os.WriteFile(path, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	if msg := set("no"); msg != "count-off-later" || w.caddyJSON() != edited {
		t.Errorf("off with changes waiting: %s", msg)
	}
	wantContains(t, "waiting to stop", page(), "Off from the next Apply.", `value="yes"`)

	for _, bad := range []string{"", "1", "YES"} {
		if r := w.post(route, url.Values{"on": {bad}}); r.Code != 422 {
			t.Errorf("on=%q: %d", bad, r.Code)
		}
	}
	if !w.s.opLock.TryLock() {
		t.Fatal("the switch kept the lock")
	}
	defer w.s.opLock.Unlock()
	if r := w.post(route, url.Values{"on": {"no"}}); r.Code != 409 {
		t.Errorf("during an operation: %d", r.Code)
	}
}

// fillRequests gives host an hour of requests, one step of them failing.
func fillRequests(st *fake.Store, host string, now time.Time) {
	at := now.Truncate(15 * time.Minute)
	for m, vs := range map[monitor.Metric][]float64{
		monitor.MetricRequests:      {1200, 0, 34, 0},
		monitor.MetricRequests4xx:   {20, 0, 0, 0},
		monitor.MetricRequests5xx:   {3, 0, 0, 0},
		monitor.MetricBytesSent:     {5e6, 0, 1e6, 0},
		monitor.MetricBytesReceived: {0, 0, 4e6, 0},
		monitor.MetricRequestsSlow:  {14, 0, 0, 0},
		monitor.MetricRequestsScan:  {6, 0, 0, 0},
		monitor.MetricStatus(404):   {12, 0, 0, 0},
		monitor.MetricStatus(401):   {5, 0, 0, 0},
		monitor.MetricStatus(502):   {3, 0, 0, 0},
	} {
		var p []monitor.Point
		for i, v := range vs {
			p = append(p, monitor.Point{T: at.Add(time.Duration(i-3) * 15 * time.Minute), V: v, N: 60})
		}
		st.SetSeries(monitor.Series{Metric: m, Hostname: host}, p)
	}
	for m, v := range map[monitor.Metric]float64{monitor.MetricAnswerP50: 0.02, monitor.MetricAnswerP95: 0.3} {
		st.SetSeries(monitor.Series{Metric: m, Hostname: host}, []monitor.Point{{T: at.Add(-45 * time.Minute), V: v, N: 1200}})
	}
}

func TestRequestsOnThePages(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), true)
	d.s.logsDir = t.TempDir()
	const host = "/hostname?name=photos.example.com"

	// On, and nothing read yet.
	if err := os.WriteFile(filepath.Join(d.s.dir, project.CaddyRequestsFile), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "before the first", d.page(host), "Counting starts with the next Apply.")
	wantAll(t, "before the first", d.page("/"), `<span role="columnheader">Requests</span>`)

	fillRequests(d.store, "photos.example.com", d.now)
	wantAll(t, "hostname", d.page(host), ">1,234<", ">23<", "3 failed (5xx) · 20 refused or not found (4xx)",
		">20 ms<", "95% under 300 ms", ">6 MB<", "counted since",
		">4 MB<", ">14<", "took over a second · 1% of all",
		`<td class="mono" data-label="Status">404</td><td data-label="Usually means">No such page.</td><td data-label="Requests">12</td>`,
		"6 asked for pages that only scanners look for",
		`data-label="Status">Other</td>`, `data-label="Requests">3</td></tr>
</tbody>`)
	wantAll(t, "dashboard", d.page("/"), `hgrid hreq hrow`, "1,234 · ", "3 failed", "Requests to photos.example.com",
		"to all hostnames", "Time to answer", "20 refused or not found (4xx)")
	fillRequests(d.store, "docs.example.com", d.now)
	wantAll(t, "two hostnames", d.page("/"), `<strong class="tv">2,468</strong>`, `<strong class="tv">46</strong>`)
	d.store.SetSeries(monitor.Series{Metric: monitor.MetricRequests, Hostname: "docs.example.com"}, nil)

	// Off: the numbers stay while they are in the range.
	if err := os.Remove(filepath.Join(d.s.dir, project.CaddyRequestsFile)); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "off again", d.page(host), ">1,234<")
	if body := d.page("/hostname?name=docs.example.com"); strings.Contains(body, "Requests") {
		t.Error("a hostname without numbers has the section while it is off")
	}
}
