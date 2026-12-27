package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/monitor"
)

func TestZoneOf(t *testing.T) {
	for value, want := range map[string]string{
		"Europe/Berlin": "Europe/Berlin", "America/Argentina/Buenos_Aires": "America/Argentina/Buenos_Aires",
		"Asia/Calcutta": "Asia/Calcutta", "Etc/GMT+5": "Etc/GMT+5", "UTC": "UTC",
		"": "UTC", "Local": "UTC", "undefined": "UTC", "Mars/Base": "UTC", "../../etc/passwd": "UTC", "/etc/localtime": "UTC",
		"Europe/../Europe/Berlin": "UTC", "Europe//Berlin": "UTC", "<b>": "UTC", strings.Repeat("a", 500): "UTC",
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Cookie", zoneCookie+"="+value)
		if got := zoneOf(r).String(); got != want {
			t.Errorf("%q: %s, want %s", value, got, want)
		}
	}
	if got := zoneOf(httptest.NewRequest("GET", "/", nil)); got != time.UTC {
		t.Errorf("no cookie: %v", got)
	}
}

// inZone is d.page from a browser in zone.
func (d *dashHarness) inZone(path, zone string) string {
	d.t.Helper()
	r := httptest.NewRequest("GET", "https://"+testHost+path, nil)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: d.token})
	r.AddCookie(&http.Cookie{Name: zoneCookie, Value: zone})
	w := httptest.NewRecorder()
	d.s.ServeHTTP(w, r)
	wantStatus(d.t, w, http.StatusOK)
	return w.Body.String()
}

func TestPagesUseTheBrowsersZone(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), true) // 1 Mar 2026 12:00 UTC
	const kolkata = "Asia/Kolkata"                            // 5:30 ahead
	at := time.Date(2026, 2, 28, 20, 0, 0, 0, time.UTC)
	d.store.AddEvent(monitor.Event{At: at, Kind: monitor.EventTunnelDown})

	utc, there := d.page("/activity"), d.inZone("/activity", kolkata)
	wantAll(t, "UTC", utc, "Times are UTC.", "Saturday 28 February", ">20:00<")
	wantAll(t, "Kolkata", there, "browser’s time zone, Asia/Kolkata.", "Sunday 1 March", ">01:30<")
	wantNone(t, "Kolkata", there, ">20:00<", "Saturday 28 February")
	// A day's link holds that zone's day.
	wantAll(t, "the day", d.inZone("/activity?day=2026-03-01", kolkata), "Showing Sunday 1 March only", "The tunnel is down")
	wantNone(t, "the day in UTC", d.page("/activity?day=2026-03-01"), "The tunnel is down")

	// The charts, on the page and pushed to it. A step starts at 11:45 UTC.
	loc, err := time.LoadLocation(kolkata)
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, "the hostname in UTC", d.page("/hostname?name=docs.example.com"), "11:45")
	wantAll(t, "the hostname", d.inZone("/hostname?name=docs.example.com", kolkata), "17:15")
	for name, v := range map[string]view.View[*server]{"host-body": hostnameView(), "dash-body": dashboardView()} {
		reg, ok := v.Region(name)
		if !ok {
			t.Fatal(name)
		}
		params := map[string]string{"name": "docs.example.com"}
		html, err := reg.Render(context.Background(), d.s, view.Input{Params: params, Zone: loc})
		if err != nil {
			t.Fatal(err)
		}
		wantAll(t, name, string(html), "1 Mar 17:")
		if html, err = reg.Render(context.Background(), d.s, view.Input{Params: params}); err != nil {
			t.Fatal(err)
		}
		wantNone(t, name+" without a zone", string(html), "1 Mar 17:")
	}
	wantAll(t, "Settings", d.inZone("/settings", kolkata), "Signed in 1 Mar 2026, 17:30;")
	wantAll(t, "Settings in UTC", d.page("/settings"), "Signed in 1 Mar 2026, 12:00 UTC;")
}

// A day with 23 or 25 hours is still one cell of the strip.
func TestActivityStripOverAClockChange(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	first := time.Date(2026, 3, 10, 0, 0, 0, 0, loc) // the clocks change on 29 March
	html := string(activityStrip([]monitor.Event{
		{At: time.Date(2026, 3, 29, 23, 30, 0, 0, loc), Kind: monitor.EventTunnelDown},
		{At: time.Date(2026, 3, 30, 0, 30, 0, 0, loc), Kind: monitor.EventCertNotRenewing},
	}, first))
	wantAll(t, "the strip", html, "29 Mar: 1 outage (1 event)", "30 Mar: a certificate wasn&#39;t renewing (1 event)")
	if strings.Contains(html, "2026 0") || strings.Contains(html, "2026 1") {
		t.Error("the table shows a time of day for whole days")
	}
}
