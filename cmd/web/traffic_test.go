package main

import (
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

func TestAllowanceForm(t *testing.T) {
	for _, c := range []struct {
		num, unit string
		want      uint64
		ok        bool
	}{
		{"", "TB", 0, true}, {"20", "TB", 20e12, true}, {"1.5", "TB", 1.5e12, true}, {"0,25", "TB", 250e9, true}, {"500", "GB", 500e9, true},
		{"999999.999", "TB", 999999999e9, true}, {"0", "TB", 0, false}, {"1.2345", "TB", 0, false}, {".5", "TB", 0, false}, {"1", "", 0, false},
	} {
		got, ok := parseAllowance(c.num, c.unit)
		if got != c.want || ok != c.ok {
			t.Errorf("parse %q %q = %d %v", c.num, c.unit, got, ok)
		}
		if !ok || got == 0 {
			continue
		}
		if back, ok := parseAllowance(formatAllowance(got)); !ok || back != got {
			t.Errorf("%d comes back as %d", got, back)
		}
	}
}

func TestAllowanceSince(t *testing.T) {
	at := func(s string) time.Time {
		d, err := time.Parse("2006-01-02 15:04", s)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	for _, c := range []struct {
		now  string
		day  int
		want string
	}{
		{"2026-12-26 10:00", 0, "2026-12-01 00:00"}, {"2026-12-26 10:00", 28, "2026-11-28 00:00"},
		{"2026-12-28 00:00", 28, "2026-12-28 00:00"}, {"2027-01-03 10:00", 15, "2026-12-15 00:00"}, {"2027-03-01 00:00", 28, "2027-02-28 00:00"},
	} {
		if got := allowanceSince(at(c.now), c.day); !got.Equal(at(c.want)) {
			t.Errorf("%s, day %d = %s, want %s", c.now, c.day, got, c.want)
		}
	}
	// The zone home runs in doesn't move it.
	zone := time.FixedZone("x", -10*3600)
	if got := allowanceSince(at("2026-12-01 03:00").In(zone), 1); !got.Equal(at("2026-12-01 00:00")) {
		t.Errorf("in another zone = %s", got)
	}
}

// useHistory gives e the real store, with n polls five minutes apart up to
// now in which a tenth of a GB went to visitors and a hundredth came from
// them each time, and twice both through the VPS.
func (e *edgeHarness) useHistory(t *testing.T, n int) *monitor.HistoryStore {
	st := monitor.NewHistoryStore(monitor.StoreOptions{Clock: storeClock{e}, Logf: t.Logf})
	now := e.s.now()
	start := now.Add(-time.Duration(n-1) * 5 * time.Minute)
	boot := start.Add(-time.Hour)
	for i := range n {
		at := start.Add(time.Duration(i) * 5 * time.Minute)
		k := uint64(i)
		st.AddEdge(monitor.EdgeSample{At: at, Installed: true, Uptime: at.Sub(boot),
			HasTunnelBytes: true, TunnelRx: k * 100e6, TunnelTx: k * 10e6, HasNet: true, NetRx: k * 110e6, NetTx: k * 110e6,
			MemTotal: 1e9, MemAvailable: 4e8, DiskTotal: 1e10, DiskAvailable: 7e9})
		st.AddGateway(monitor.GatewaySample{At: at, Status: monitor.TunnelUp})
	}
	e.s.store = st
	return st
}

// storeClock is the harness's time as the store's clock.
type storeClock struct{ e *edgeHarness }

func (c storeClock) Now() time.Time { return c.e.s.now() }
func (c storeClock) NewTimer(d time.Duration) monitor.Timer {
	return monitor.SystemClock.NewTimer(d)
}

func TestTrafficOnTheDashboard(t *testing.T) {
	e, _ := newMonHarness(t, true)
	dash := func() string { return e.get("/", e.token).Body.String() }
	wantAll(t, "no reading", dash(), "Data through the tunnel", noTraffic)
	if strings.Contains(dash(), "monthly allowance") {
		t.Error("an allowance nobody set")
	}

	e.useHistory(t, 11)
	wantAll(t, "tile", dash(), "Data through the tunnel", `<span class="tv">1.1 GB</span>`, "1 GB to visitors · 100 MB from them · counted since 1 Mar")
	wantAll(t, "graphs", dash(), "Link between home and the VPS", "if the tunnel drops, every site does", "Data to visitors", "The VPS’s memory", "60% at most", "The VPS’s disk", "The VPS’s load", "data-keep-scroll")

	set := e.s.control.Settings()
	set.TrafficAllowance = 2e9
	if err := e.s.control.SetSettings(set); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "sent", dash(), "The VPS’s monthly allowance", `<span class="tv">55%</span>`, "1.1 GB of 2 GB sent since 1 Mar", `data-chart="meter"`)
	set.TrafficBoth = true
	if err := e.s.control.SetSettings(set); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "both", dash(), `<span class="tv">110%</span>`, "Used up: 2.2 GB of 2 GB sent and received since 1 Mar")
}

func TestTrafficNeedsSSH(t *testing.T) {
	e, _ := newMonHarness(t, false)
	e.useHistory(t, 5)
	if body := e.get("/", e.token).Body.String(); strings.Contains(body, "Data through the tunnel") {
		t.Error("the Dashboard has traffic without SSH")
	} else if strings.Contains(body, `data-chart="line"`) || !strings.Contains(body, "Link between home and the VPS") {
		t.Error("the Dashboard without SSH or counting: want the tunnel's tile and no graphs")
	}
	body := e.page("")
	wantAll(t, "edge", body, "Link between home and the VPS · 24 hours", "With SSH access, this also shows", "no outages")
	if strings.Contains(body, "Data to visitors") {
		t.Error("the Edge page has traffic without SSH")
	}
}

func TestEdgeHistory(t *testing.T) {
	e, _ := newMonHarness(t, true)
	wantAll(t, "empty", e.page(""), `id="edge-history"`, "no checks in this range yet", noTraffic, "no reading in this range yet")
	e.useHistory(t, 11)
	for _, rg := range rangeSpecs {
		body := e.page("?range=" + rg.Key)
		wantAll(t, rg.Key, body, `href="/edge?range=`+rg.Key+`#history" aria-current="page"`, "Link between home and the VPS · "+rg.Label,
			"Data to visitors", `<strong class="tv">1 GB</strong>`, "in "+rg.Label+", drawn per "+perStep(rg.Step), "Data from visitors", `<strong class="tv">100 MB</strong>`,
			`<strong class="tv">60%</strong>`, `<strong class="tv">30%</strong>`, "The VPS as a whole sent 1.1 GB and received 1.1 GB.", `range=`+rg.Key)
	}
	wantAll(t, "region", e.region("edge-history"), "Data to visitors", "100% connected")
	if s := e.page("?range=" + "%22%3E%3Cscript%3E"); strings.Contains(s, "<script>") {
		t.Error("the range reaches the page")
	}
}

func TestOutages(t *testing.T) {
	e, _ := newMonHarness(t, false)
	now := e.s.now()
	st := monitor.NewHistoryStore(monitor.StoreOptions{Clock: storeClock{e}, Logf: t.Logf})
	e.s.store = st
	const a, b = "photos.example.net", "b.example.net"
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	probe := func(host string, d time.Duration, up bool) {
		st.AddProbe(monitor.ProbeSample{Hostname: host, At: ago(d), Up: up})
	}
	ev := func(k monitor.EventKind, host string, d time.Duration) {
		st.AddEvent(monitor.Event{At: ago(d), Kind: k, Hostname: host})
	}
	const down, up = monitor.EventHostnameDown, monitor.EventHostnameUp
	all := func(host string) string {
		return outageText(hostOutages(st, st.Events(ago(historyWindow), now.Add(time.Minute)), host, now))
	}

	ev(down, a, 30*time.Hour) // while it was being set up
	ev(up, a, 29*time.Hour)
	probe(a, 29*time.Hour, true)
	if got := all(a); got != "no outages" {
		t.Errorf("the setup = %q", got)
	}
	ev(down, a, 20*time.Hour)
	ev(up, a, 19*time.Hour)
	if got := all(a); got != "1 outage of 1 hour" {
		t.Errorf("one = %q", got)
	}
	ev(down, a, 3*time.Hour)
	ev(up, a, 3*time.Hour-20*time.Minute)
	if got := all(a); got != "2 outages, the longest 1 hour, 1 hour in all" {
		t.Errorf("two = %q", got)
	}
	ev(down, a, 10*time.Minute)
	probe(a, time.Minute, false)
	if got := all(a); !strings.HasPrefix(got, "3 outages") || !strings.HasSuffix(got, "one going on now") {
		t.Errorf("open = %q", got)
	}

	// Unpublished while down, published again, and up since: no event says so.
	probe(b, 40*time.Hour, true)
	ev(down, b, 30*time.Hour)
	probe(b, 5*time.Hour, true)
	probe(b, 0, true)
	got := hostOutages(st, st.Events(ago(historyWindow), now), b, now)
	if len(got) != 1 || got[0].Open || got[0].To.Sub(got[0].From) > 26*time.Hour {
		t.Errorf("republished = %+v", got)
	}

	// First reachable just after the setup, whose failed checks made no event:
	// "reachable again" ends no outage. After good checks it does.
	const c, d = "c.example.net", "d.example.net"
	probe(c, 2*time.Hour+time.Minute, false)
	probe(c, 2*time.Hour, true)
	ev(up, c, 2*time.Hour)
	if got := all(c); got != "no outages" {
		t.Errorf("first reachable = %q", got)
	}
	probe(d, 40*time.Hour, true)
	probe(d, 30*time.Hour, false)
	ev(up, d, 2*time.Hour)
	if got := hostOutages(st, st.Events(ago(historyWindow), now), d, now); len(got) != 1 || !got[0].To.Equal(ago(2*time.Hour)) || got[0].From.Before(ago(41*time.Hour)) {
		t.Errorf("start no longer in the history = %+v", got)
	}
	// The tunnel's too: first up two hours ago, then down for half an hour.
	gate := func(d time.Duration, up bool) {
		g := monitor.GatewaySample{At: ago(d)}
		if up {
			g.Status = monitor.TunnelUp
		}
		st.AddGateway(g)
	}
	gate(3*time.Hour, false)
	gate(2*time.Hour, true)
	ev(monitor.EventTunnelUp, "", 2*time.Hour)
	if got := tunnelOutages(st, now); len(got) != 0 {
		t.Errorf("the tunnel's setup = %+v", got)
	}
	ev(monitor.EventTunnelDown, "", time.Hour)
	ev(monitor.EventTunnelUp, "", 30*time.Minute)
	if got := outageText(tunnelOutages(st, now)); got != "1 outage of 30 minutes" {
		t.Errorf("tunnel = %q", got)
	}

	// Hostnames down together are one outage.
	m := merge([]outage{{From: ago(5 * time.Hour), To: ago(4 * time.Hour)}, {From: ago(5*time.Hour - time.Minute), To: ago(3 * time.Hour)}, {From: ago(time.Hour), To: now, Open: true}})
	if len(m) != 2 || !m[0].To.Equal(ago(3*time.Hour)) || !m[1].Open {
		t.Errorf("merged = %+v", m)
	}
	if c := clip(m, ago(2*time.Hour), now); len(c) != 1 {
		t.Errorf("clipped = %+v", c)
	}
	// Down since before the history starts.
	if o := pairOutages([]monitor.Event{{At: ago(time.Hour), Kind: up, Hostname: a}}, down, up, a, ago(9*time.Hour), now); len(o) != 1 || !o[0].From.Equal(ago(9*time.Hour)) {
		t.Errorf("start unknown = %+v", o)
	}
}
