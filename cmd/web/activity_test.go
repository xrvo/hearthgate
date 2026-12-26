package main

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
)

// p6 is an adopted harness with a fake store and control wired in.
func p6(t *testing.T) (*configHarness, *fake.Store, *fake.Control) {
	t.Helper()
	c := p3(t)
	st := &fake.Store{}
	ctl := &fake.Control{Store: st}
	c.s.store, c.s.control = st, ctl
	return c, st, ctl
}

func TestActivityShowsEventsByDayWithFilters(t *testing.T) {
	c, st, _ := p6(t)
	now := c.s.now() // 1 Mar 2026 12:00 UTC
	st.AddEvent(monitor.Event{At: now.Add(-time.Hour), Kind: monitor.EventHostnameDown, Hostname: "photos.example.net", Hop: project.HopTunnel, Message: "<b>no handshake</b>"})
	st.AddEvent(monitor.Event{At: now.Add(-2 * time.Hour), Kind: monitor.EventApplied, Message: "Added docs"})
	st.AddEvent(monitor.Event{At: now.AddDate(0, 0, -3), Kind: monitor.EventCertRenewed, Hostname: "photos.example.net", Expiry: now.AddDate(0, 3, 0)})
	st.AddEvent(monitor.Event{At: now.AddDate(0, 0, -40), Kind: monitor.EventTunnelDown})

	body := c.body("/activity")
	wantContains(t, "/activity", body, "Sunday 1 March", "Thursday 26 February", "photos.example.net is unreachable",
		"Failed at the tunnel. &lt;b&gt;no handshake&lt;/b&gt;", "A change to hearthgate.yml was applied", "Certificate renewed",
		`data-chart="strip"`, `aria-current="page">Everything`)
	if strings.Contains(body, "<b>no handshake") || strings.Contains(body, "The tunnel is down") {
		t.Errorf("unescaped message, or an event older than 30 days\n%s", body)
	}

	body = c.body("/activity?filter=problems")
	wantContains(t, "problems", body, "is unreachable", `aria-current="page">Problems`)
	if strings.Contains(body, "was applied") || strings.Contains(body, "Certificate renewed") {
		t.Errorf("problems filter shows other events\n%s", body)
	}
	if body = c.body("/activity?filter=certificates"); strings.Contains(body, "is unreachable") || !strings.Contains(body, "Certificate renewed") {
		t.Errorf("certificates filter\n%s", body)
	}
	if body = c.body("/activity?filter=operations"); !strings.Contains(body, "Nothing in this view") {
		t.Errorf("operations filter\n%s", body)
	}
	body = c.body("/activity?day=2026-03-01")
	if !strings.Contains(body, "Showing Sunday 1 March only") || strings.Contains(body, "Certificate renewed") {
		t.Errorf("day filter\n%s", body)
	}
	c.body("/activity?day=garbage&filter=nonsense")

	// The open page follows, with its filter.
	st.AddEvent(monitor.Event{At: now, Kind: monitor.EventHostnameUp, Hostname: "photos.example.net"})
	list, _ := activityLiveView().Region("activity-body")
	html, err := list.Render(context.Background(), c.s, view.Input{Params: map[string]string{"filter": "problems"}})
	if err != nil {
		t.Fatal(err)
	}
	wantContains(t, "the live list", string(html), "is reachable again", `aria-current="page">Problems`)
	if strings.Contains(string(html), "was applied") {
		t.Error("the live list lost its filter")
	}
}

func TestActivityWithoutAStore(t *testing.T) {
	c := p3(t)
	wantContains(t, "/activity", c.body("/activity"), "Monitoring isn't running")
}

func TestMonitoringSettingsApplyAtOnce(t *testing.T) {
	c, _, ctl := p6(t)
	wantContains(t, "page", c.body("/settings/monitoring"), `name="probe" value="1m" checked`, `name="history" value="90" checked`,
		`name="edge" value="5m" checked`)
	wantRedirect(t, c.post("/settings/monitoring/save", url.Values{"probe": {"30s"}, "edge": {"manual"}, "history": {"30"}}), "/settings/monitoring?msg=saved")
	got := ctl.Settings()
	if got.ProbeInterval != 30*time.Second || got.EdgePollInterval != 0 || got.HistoryDays != 30 {
		t.Fatalf("settings = %+v", got)
	}
	wantContains(t, "page", c.body("/settings/monitoring"), `name="probe" value="30s" checked`, `name="edge" value="manual" checked`)
	wantStatus(t, c.post("/settings/monitoring/save", url.Values{"probe": {"7s"}, "edge": {"5m"}, "history": {"30"}}), 422)
	if ctl.Settings().ProbeInterval != 30*time.Second {
		t.Fatal("a refused save changed the settings")
	}
}

// Counting requests from an access log was removed: Settings → Monitoring
// has no toggle for it, and its route is gone.
func TestMonitoringHasNoRequestToggle(t *testing.T) {
	c, _, _ := p6(t)
	if w := c.send("/settings/monitoring/traffic", "traffic", "on"); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /settings/monitoring/traffic: %d", w.Code)
	}
	if body := c.body("/settings/monitoring"); strings.Contains(body, "equests") || strings.Contains(body, `value="traffic"`) {
		t.Errorf("the page still mentions requests:\n%s", body)
	}
}

func TestMonitoringAllowance(t *testing.T) {
	c, _, ctl := p6(t)
	const route, saved = "/settings/monitoring/allowance", "/settings/monitoring?msg=traffic"
	form := func(amount, unit, counts, day string) url.Values {
		return url.Values{"amount": {amount}, "unit": {unit}, "counts": {counts}, "day": {day}}
	}
	wantContains(t, "page", c.body("/settings/monitoring"), "monthly traffic allowance", "isn’t set up", `name="counts" value="sent" checked`, `name="day" value="1"`)
	wantRedirect(t, c.post(route, form(" 1,5 ", "TB", "both", "14")), saved)
	if got := ctl.Settings(); got.TrafficAllowance != 1.5e12 || !got.TrafficBoth || got.TrafficDay != 14 {
		t.Fatalf("settings = %+v", got)
	}
	wantContains(t, "page", c.body("/settings/monitoring"), `name="amount" value="1.5"`, `<option value="TB" selected>`, `name="counts" value="both" checked`, `value="14"`)
	for _, bad := range []url.Values{
		form("-1", "TB", "sent", "1"), form("1e3", "TB", "sent", "1"), form("0", "GB", "sent", "1"), form("<b>", "TB", "sent", "1"),
		form("1", "PB", "sent", "1"), form("1", "TB", "all", "1"), form("1", "TB", "sent", "29"), form("1", "TB", "sent", "0"), form("1", "TB", "sent", ""),
	} {
		wantStatus(t, c.post(route, bad), 422)
	}
	// The other form leaves the allowance alone, and the other way round.
	wantRedirect(t, c.post("/settings/monitoring/save", url.Values{"probe": {"30s"}, "edge": {"15m"}, "history": {"30"}}), "/settings/monitoring?msg=saved")
	if got := ctl.Settings(); got.TrafficAllowance != 1.5e12 || got.TrafficDay != 14 {
		t.Fatalf("saving the sampling changed the allowance: %+v", got)
	}
	wantRedirect(t, c.post(route, form("", "GB", "sent", "1")), saved)
	if got := ctl.Settings(); got.TrafficAllowance != 0 || got.ProbeInterval != 30*time.Second || got.HistoryDays != 30 {
		t.Fatalf("settings = %+v", got)
	}
}

func TestMonitoringResetAsksFirst(t *testing.T) {
	c, st, _ := p6(t)
	wantContains(t, "confirm", c.body("/settings/monitoring/reset"), "Reset the history?", `name="confirm" value="yes"`)
	wantRedirect(t, c.post("/settings/monitoring/reset", url.Values{}), "/settings/monitoring/reset")
	if st.Resets() != 0 {
		t.Fatal("reset without confirmation")
	}
	wantRedirect(t, c.post("/settings/monitoring/reset", url.Values{"confirm": {"yes"}}), "/settings/monitoring?msg=reset")
	if st.Resets() != 1 {
		t.Fatal("history not reset")
	}
}

func TestMonitoringPagesWithoutASampler(t *testing.T) {
	c := p3(t)
	wantContains(t, "page", c.body("/settings/monitoring"), "Monitoring isn't running")
	wantStatus(t, c.post("/settings/monitoring/save", url.Values{}), 503)
	wantStatus(t, c.post("/settings/monitoring/reset", url.Values{"confirm": {"yes"}}), 503)
}
