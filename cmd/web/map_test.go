package main

import (
	"html/template"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
)

// Ticket V2: the map partial renders every prototype scenario: each hop's
// state, the first broken hop named with its hint, stale numbers greyed.

func renderMap(t *testing.T, m monitor.MapState) string {
	t.Helper()
	tmpl, err := template.New("").Funcs(templateFuncs).ParseFS(embedded, "templates/partials/*.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := tmpl.ExecuteTemplate(&b, "map", m); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestMapPartialScenarios(t *testing.T) {
	skipTestTiming(t)
	now := time.Date(2026, 11, 25, 14, 30, 20, 0, time.UTC)
	want := map[string][]string{
		"healthy": {
			`class="link s-ok status-good"`, "41 ms round trip", `<span class="val">up <span class="age"`, // CM2: the tunnel link reads the 45899 probe, not a handshake
			`data-stale-after="30"`,
			"Running · up 6 d 4 h", `href="/hostnames/docs.example.com"`, "gateway:45876",
		},
		"tunnel-down": {
			"The tunnel is the first broken hop.", "Try this: if the home stack is not running",
			"<code>docker compose ps</code>",
			`class="link s-bad status-critical first"`, `class="xm"`, "tunnel down",
		},
		"app-down": {
			"docs.example.com’s app is the first broken hop.", "Try this: check that paperless (port 8000) is running",
			"app not answering (502)", `app s-bad status-critical first`,
		},
		"dns-elsewhere": {"DNS for vault.example.com needs a look.", "DNS points elsewhere", "point its DNS record at 203.0.113.5"},
		"cert-expiring": {"vault.example.com’s certificate needs a look.", "1 certificate not renewing", "certificate not renewing"},
		"edge-stopped": {
			"The edge is the first broken hop.", "containers are not running: nginx, wireguard", "Try this: start the edge stack", "Containers stopped",
			`mnode edge s-bad status-critical first`, "no connection",
		},
	}
	for _, sc := range monitor.MapScenarios() {
		t.Run(sc.Name, func(t *testing.T) {
			st := &fake.Store{}
			sc.Fill(st, now)
			m := monitor.NewMapState(st, monitor.MapInput{
				Config: sc.Config, Settings: monitor.DefaultSettings(), Now: now,
				HostnameHref: func(h string) string { return "/hostnames/" + h },
			})
			html := renderMap(t, m)
			for _, w := range want[sc.Name] {
				if !strings.Contains(html, strings.ReplaceAll(w, "’", "&rsquo;")) && !strings.Contains(html, w) {
					t.Errorf("no %q in\n%s", w, html)
				}
			}
			if len(want[sc.Name]) == 0 {
				t.Errorf("no expectations for %s", sc.Name)
			}
			if sc.Name == "healthy" && (strings.Contains(html, "map-notice") || strings.Contains(html, " stale")) {
				t.Errorf("healthy map has a notice or a stale value:\n%s", html)
			}
			if p := inlineProblems(html); len(p) > 0 {
				t.Errorf("CSP: %v", p)
			}
			for _, hop := range []string{"Visitors", "203.0.113.5", "WireGuard", "Home gateway", "docs.example.com", "beszel"} {
				if !strings.Contains(html, hop) {
					t.Errorf("no %s on the map", hop)
				}
			}
		})
	}
}

func TestMapPartialGreysStaleNumbers(t *testing.T) {
	now := time.Date(2026, 11, 25, 14, 30, 20, 0, time.UTC)
	st := &fake.Store{}
	sc := monitor.MapScenarios()[0]
	sc.Fill(st, now)
	m := monitor.NewMapState(st, monitor.MapInput{Config: sc.Config, Settings: monitor.DefaultSettings(), Now: now.Add(20 * time.Minute)})
	html := renderMap(t, m)
	for _, w := range []string{
		`<span class="val stale">38 ms round trip <span class="age stale"`,
		`class="link s-unknown status-none"`,
		"No recent samples",
		"The tunnel was last probed", // CM2; CX6: a sentence of its own
	} {
		if !strings.Contains(html, w) {
			t.Errorf("no %q in\n%s", w, html)
		}
	}
	if strings.Contains(html, "status-good") {
		t.Error("a stalled sampler looks healthy somewhere")
	}

	empty := renderMap(t, monitor.NewMapState(&fake.Store{}, monitor.MapInput{Now: now}))
	for _, w := range []string{"Waiting for the first samples", "No hostnames published yet", "None yet", "gateway:&lt;port&gt;"} {
		if !strings.Contains(empty, w) {
			t.Errorf("empty map: no %q in\n%s", w, empty)
		}
	}
}
