package main

import (
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
)

func TestHostnamePageScenarios(t *testing.T) {
	skipTestTiming(t)
	type want struct {
		host   string
		has    []string
		hasNot []string
	}
	cases := map[string]want{
		"healthy": {"photos.example.com", []string{"Answering", "resolves to 203.0.113.5", "accepts the connection", "home answers", "HTTP 200 from immich:2283"},
			[]string{"hop s-bad", "not checked"}},
		"tunnel-down":   {"photos.example.com", []string{"hop s-bad status-critical", "not checked"}, nil},
		"app-down":      {"docs.example.com", []string{"hop s-bad status-critical", "check that paperless"}, []string{"not checked"}},
		"dns-elsewhere": {"vault.example.com", []string{"hop s-warn status-warning", "point its DNS record at 203.0.113.5"}, []string{"hop s-bad"}},
		"cert-expiring": {"vault.example.com", []string{"hop s-warn status-warning"}, nil},
		"edge-stopped":  {"photos.example.com", []string{"not checked", "hop s-bad status-critical"}, nil},
	}
	for _, sc := range fake.MapScenarios() {
		for _, rg := range rangeSpecs {
			t.Run(sc.Name+"/"+rg.Key, func(t *testing.T) {
				c := cases[sc.Name]
				d := newDashHarness(t, sc, true)
				body := d.page("/hostname?name=" + c.host + "&range=" + rg.Key)
				wantAll(t, sc.Name, body, c.has...)
				for _, n := range c.hasNot {
					if strings.Contains(body, n) {
						t.Errorf("%s: unexpected %q", sc.Name, n)
					}
				}
				wantAll(t, sc.Name, body,
					"How a visitor reaches it, right now", "Reachable through the edge · "+rg.Label,
					`data-live-view="hostname"`, `data-live-query="name=`+c.host+`&amp;range=`+rg.Key+`"`,
					`aria-current="page"`, `<noscript><meta http-equiv="refresh"`,
					"Round trip through the edge", "Certificate", "How to check it", "Stop publishing it",
					`data-chart="strip"`, `data-chart="line"`,
				)
				if strings.Contains(body, "Server errors") || strings.Contains(body, "Requests") {
					t.Errorf("%s: the page still shows request counts", sc.Name)
				}
			})
		}
	}
}

func TestHostnameStopPublishingForm(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), true)
	body := d.page("/hostname?name=photos.example.com")
	f, err := d.s.configEdit().load()
	if err != nil || f.Hash == "" {
		t.Fatalf("config: %v", err)
	}
	wantAll(t, "form", body,
		`<form method="post" action="/hostnames/remove">`,
		`name="config-hash" value="`+f.Hash+`"`,
		`name="csrf" value="`+d.csrfToken+`"`,
		`name="hostname" value="photos.example.com"`,
		`name="back" value="/"`,
		"Stop publishing photos.example.com",
	)
	// A file changed outside the UI can't be edited: the button is off.
	if err := d.s.state.WriteFile(lastWriteName, []byte("0"), 0o600); err != nil {
		t.Fatal(err)
	}
	body = d.page("/hostname?name=photos.example.com")
	if strings.Contains(body, `action="/hostnames/remove"`) || !strings.Contains(body, "disabled>Stop publishing") {
		t.Errorf("a file changed outside still offers Stop publishing:\n%s", body)
	}
}

func TestHostnameUnknown(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
	for _, p := range []string{"/hostname?name=nope.example.com", "/hostname", "/hostname?name=%3Cscript%3E"} {
		w := d.get(p, d.token)
		wantStatus(t, w, 404)
		if strings.Contains(w.Body.String(), "<script>") {
			t.Errorf("%s: unescaped name", p)
		}
	}
}

func TestHostnameProbeMethod(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
	post := func(host, method string) int {
		return d.request("POST", "/hostname/method", d.token, url.Values{"hostname": {host}, "method": {method}, "csrf": {d.csrfToken}}).Code
	}
	if c := post("photos.example.com", "tls"); c != 303 {
		t.Fatalf("status %d", c)
	}
	if got := d.control.Settings().HandshakeOnly; !slices.Equal(got, []string{"photos.example.com"}) {
		t.Errorf("handshake only: %v", got)
	}
	body := d.page("/hostname?name=photos.example.com")
	wantAll(t, "tls", body, `value="tls" aria-pressed="true"`, "not checked: TLS-only probe")
	if c := post("photos.example.com", "http"); c != 303 || len(d.control.Settings().HandshakeOnly) != 0 {
		t.Errorf("back to HTTPS: %d %v", c, d.control.Settings().HandshakeOnly)
	}
	if c := post("nope.example.com", "tls"); c != 404 {
		t.Errorf("unknown hostname: %d", c)
	}
	if c := post("photos.example.com", "ftp"); c != 404 {
		t.Errorf("unknown method: %d", c)
	}
}

// SC4: mixed-case ?name= is canonicalized to cfg's lowercase hostname for
// HandshakeOnly, links, forms, live query and /hostname/method redirects.
func TestHostnameMixedCaseCanonicalized(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
	w := d.request("POST", "/hostname/method", d.token, url.Values{
		"hostname": {"PHOTOS.EXAMPLE.COM"},
		"method":   {"tls"},
		"csrf":     {d.csrfToken},
	})
	wantRedirect(t, w, "/hostname?name=photos.example.com&msg=method")

	body := d.page("/hostname?name=PHOTOS.EXAMPLE.COM")
	wantAll(t, "canonical", body,
		`value="tls" aria-pressed="true"`,
		`name="hostname" value="photos.example.com"`,
		`href="/hostname?name=photos.example.com&amp;range=7d"`,
		`data-live-query="name=photos.example.com&amp;range=24h"`,
		`Stop publishing photos.example.com`,
	)
	if strings.Contains(body, "PHOTOS.EXAMPLE.COM") {
		t.Errorf("mixed-case query leaked into rendered page")
	}
}

// SC4: hopRows marks DNS as MapWarn (with clear text) for DNSMissing and
// DNSElsewhere even when p.Up is false (e.g. a certificate failure).
func TestHopRowsDNSWarnWhenDown(t *testing.T) {
	cfg := &config.Settings{
		Edge:    config.EdgeSettings{Address: "203.0.113.5"},
		Publish: []config.Published{{Hostname: "photos.example.com", Target: config.Target{Host: "immich", Port: 2283}}},
	}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

	missing := hopRows(cfg, monitor.ProbeSample{
		Hostname: "photos.example.com",
		At:       now,
		Up:       false,
		DNS:      monitor.DNSMissing,
		Finding:  &project.Finding{Hop: project.HopCertificate, Status: project.StatusFail, Message: "no certificate"},
	}, true, false, false)
	if missing[0].State != monitor.MapWarn || !strings.Contains(missing[0].Sub, "no DNS record") {
		t.Errorf("DNSMissing when down: rows[0] = %+v, want MapWarn", missing[0])
	}
	if missing[3].State != monitor.MapBad {
		t.Errorf("cert hop = %+v, want MapBad", missing[3])
	}

	elsewhere := hopRows(cfg, monitor.ProbeSample{
		Hostname: "photos.example.com",
		At:       now,
		Up:       false,
		DNS:      monitor.DNSElsewhere,
		DNSAddrs: []string{"198.51.100.99"},
		Finding:  &project.Finding{Hop: project.HopCertificate, Status: project.StatusFail, Message: "no certificate"},
	}, true, false, false)
	if elsewhere[0].State != monitor.MapWarn || !strings.Contains(elsewhere[0].Sub, "198.51.100.99") {
		t.Errorf("DNSElsewhere when down: rows[0] = %+v, want MapWarn with address", elsewhere[0])
	}
}
