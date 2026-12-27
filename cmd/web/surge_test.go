package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

func TestSurgeNotice(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
	const notice = `action="/requests/surge/dismiss"`
	wantNone(t, "nothing", d.page("/"), notice)

	at := d.now.Add(-2 * time.Hour)
	add := func(kind monitor.EventKind, host string, at time.Time, n, usual int) {
		d.store.AddEvent(monitor.Event{At: at, Kind: kind, Hostname: host, Count: n, Usual: usual})
	}
	add(monitor.EventManyRefused, "docs.example.com", at.Add(-time.Hour), 240, 12)
	add(monitor.EventManyMissing, "photos.example.com", at, 1300, 0)
	add(monitor.EventManyRefused, "old.example.com", at, 999, 1)                                 // not published
	add(monitor.EventManyRefused, "vault.example.com", d.now.Add(-surgeShown-time.Hour), 888, 1) // long over
	// It went on after the event, and got worse.
	d.store.SetSeries(monitor.Series{Metric: monitor.MetricStatus(401), Hostname: "docs.example.com"},
		[]monitor.Point{{T: at.Truncate(time.Hour), V: 5000, N: 60}})
	fillRequests(d.store, "docs.example.com", d.now)
	body := d.page("/")
	wantAll(t, "the Dashboard", body, notice, "docs.example.com refused ", "Its usual busiest hour has 12.", "guessing passwords",
		"photos.example.com was asked for 1,300 missing pages in an hour", "Usually there are none.", `href="/hostname?name=docs.example.com#hr-t"`)
	wantNone(t, "the Dashboard", body, "old.example.com refused", "888")
	wantAll(t, "the hostname", d.page("/hostname?name=docs.example.com"), "docs.example.com refused ", "two-factor sign-in")
	wantAll(t, "Activity", d.page("/activity"), "docs.example.com refused far more requests than usual", "240 in an hour.")

	// Dismissing hides what was shown, not what comes next.
	_, seen, _ := strings.Cut(body, `name="seen" value="`)
	seen, _, _ = strings.Cut(seen, `"`)
	post := func(v url.Values) int {
		return d.request("POST", "/requests/surge/dismiss", d.token, v).Code
	}
	if c := post(url.Values{"seen": {seen}}); c != http.StatusForbidden {
		t.Errorf("without a CSRF token: %d", c)
	}
	if c := post(url.Values{"csrf": {d.csrfToken}, "seen": {"x"}}); c != http.StatusBadRequest {
		t.Errorf("without a time: %d", c)
	}
	wantAll(t, "still there", d.page("/"), notice)
	if c := post(url.Values{"csrf": {d.csrfToken}, "seen": {seen}, "range": {"7d"}}); c != http.StatusSeeOther {
		t.Errorf("dismiss: %d", c)
	}
	wantNone(t, "dismissed", d.page("/"), notice)
	wantAll(t, "the hostname, dismissed", d.page("/hostname?name=docs.example.com"), "docs.example.com refused ")
	add(monitor.EventManyRefused, "vault.example.com", d.now.Add(-time.Minute), 70, 2)
	body = d.page("/")
	wantAll(t, "another", body, "vault.example.com refused 70 requests")
	wantNone(t, "another", body, "docs.example.com refused")
	// A time ahead of the clock can't hide what is to come.
	post(url.Values{"csrf": {d.csrfToken}, "seen": {d.now.Add(1000 * time.Hour).Format(time.RFC3339Nano)}})
	if got := d.s.surgeSeen(); got.After(d.now) {
		t.Errorf("seen = %v", got)
	}
	for _, f := range backupFiles {
		if f.Name == surgeFile {
			t.Error("in backups")
		}
	}
}
