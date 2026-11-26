// Ticket P5: the Dashboard (plan B step 6, Decisions B10, B11). GET / shows
// the status sentence, the map, availability with its strip, tiles for
// requests, round trip, server errors and data out, the hostname table, the
// requests chart and recent activity. One range control (24 h / 7 d / 30 d,
// ?range=) scopes everything below it.
//
// The page is live (L1): the status, the map and the body are regions of the
// "dashboard" view, rendered from the same templates as the page. Without JS
// a <noscript> meta refresh reloads the page every minute.
package main

import (
	"context"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/web/chart"
)

const (
	dashViewName   = "dashboard"
	dashPage       = "dashboard/index"
	dashRefreshSec = 60
)

func init() {
	addRoute("GET", "/", (*server).dashboardPage)
	views.Register(dashboardView())
}

// dashStore are the changes that move the whole dashboard.
const dashStore = monitor.ChangeProbe | monitor.ChangeGateway | monitor.ChangeEdge | monitor.ChangeTraffic

func dashboardView() view.View[*server] {
	region := func(id string, on view.Topic, part string, data func(*server, view.Input) any) view.Region[*server] {
		return view.Region[*server]{ID: id, On: on,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				return s.fragment(dashPage, part, data(s, in))
			}}
	}
	return view.View[*server]{Name: dashViewName, Params: []string{"range"}, Regions: []view.Region[*server]{
		region("dash-status", dashStore|view.TopicPending, "dash-status", func(s *server, in view.Input) any {
			cfg, why := s.dashConfig()
			return s.dashStatus(parseRange(in.Params["range"]), cfg, why)
		}),
		region("map", dashStore, "map", func(s *server, in view.Input) any {
			cfg, _ := s.dashConfig()
			return s.dashMap(cfg)
		}),
		region("dash-body", dashStore|monitor.ChangeEvents, "dash-body", func(s *server, in view.Input) any {
			cfg, _ := s.dashConfig()
			return s.dashBody(parseRange(in.Params["range"]), cfg)
		}),
	}}
}

// fragment renders the template part of the page template page, the same one
// the page itself uses for that piece.
func (s *server) fragment(page, part string, data any) (template.HTML, error) {
	t := s.pages[page]
	if t == nil {
		return "", errNoTemplate(page)
	}
	var b strings.Builder
	if err := t.ExecuteTemplate(&b, part, data); err != nil {
		return "", err
	}
	return template.HTML(b.String()), nil
}

type errNoTemplate string

func (e errNoTemplate) Error() string { return "no page template " + string(e) }

// dashData is the page.
type dashData struct {
	Range  rangeSpec
	Ranges []rangeLink
	Status dashStatusData
	Map    monitor.MapState
	Body   dashBodyData
}

// dashStatusData is the status sentence and the notes under it.
type dashStatusData struct {
	State      monitor.MapStatus
	Title, Sub string
	Setup      bool   // no hearthgate.yml yet: link to the wizard (P2)
	ConfigErr  string // why hearthgate.yml can't be read, or ""
	StaleFiles int    // edge files changed since they were copied (SSH off)
}

// dashBodyData is everything under the range control.
type dashBodyData struct {
	Range      rangeSpec
	Hero       dashHero
	Tiles      []dashTile
	TrafficOn  bool
	Hosts      []dashHost
	NoHosts    bool
	Traffic    dashTraffic
	Events     []dashEvent
	HostsTitle string
}

type dashHero struct {
	Value, Sub string
	HasData    bool
	Strip      template.HTML
}

type dashTile struct {
	Label, Value, Sub, Delta string
	Spark                    template.HTML
	Off                      bool
}

type dashHost struct {
	Name, Target, Href string
	State              monitor.MapStatus
	Short              string
	HasData            bool
	Strip, RTT, Req    template.HTML
	AvailTxt, RTTTxt   string
	ReqTxt             string
	CertTxt            string
	CertWarn           bool
}

type dashTraffic struct {
	Sub   string
	Chart template.HTML
	Table []dashTrafficRow
}

type dashTrafficRow struct{ When, Req, Err, Bytes string }

func (s *server) dashboardPage(w http.ResponseWriter, r *http.Request) {
	rg := parseRange(r.URL.Query().Get("range"))
	cfg, why := s.dashConfig() // read once for the whole render
	d := dashData{
		Range: rg, Ranges: rangeLinks(rg),
		Status: s.dashStatus(rg, cfg, why), Map: s.dashMap(cfg), Body: s.dashBody(rg, cfg),
	}
	s.render(w, r, http.StatusOK, dashPage, page{
		Title: "Dashboard", Nav: "dashboard", Data: d,
		Live: s.liveOn(dashViewName, map[string]string{"range": rg.Key}),
	})
}

// config reads hearthgate.yml; cfg is nil with a reason when it can't.
func (s *server) dashConfig() (*config.Config, string) {
	cfg, err := readConfig(s.dir)
	if err != nil {
		return nil, edgeConfigError(err)
	}
	return cfg, ""
}

func (s *server) hostHref(h string) string { return "/hostname?name=" + url.QueryEscape(h) }

// dashMap is the map partial's data (V2): the latest samples, hostnames
// linking to their pages.
func (s *server) dashMap(cfg *config.Config) monitor.MapState {
	return monitor.NewMapState(s.reader(), monitor.MapInput{
		Config: cfg, Settings: s.monitorSettings(), Now: s.now(),
		Traffic:      cfg != nil && monitoringTraffic(cfg),
		HostnameHref: s.hostHref,
	})
}

func (s *server) dashStatus(rg rangeSpec, cfg *config.Config, why string) dashStatusData {
	m := s.dashMap(cfg)
	d := dashStatusData{ConfigErr: why}
	published := 0
	if cfg != nil {
		published = len(cfg.Publish)
	}
	var latest time.Time
	for _, a := range m.Apps {
		if p, ok := s.reader().LatestProbe(a.Hostname); ok && p.At.After(latest) {
			latest = p.At
		}
	}
	switch {
	case cfg == nil:
		d.State, d.Title, d.Sub = monitor.MapUnknown, "No configuration yet", "Finish the setup, and the dashboard fills in."
		d.Setup = s.setupNeeded()
	case published == 0:
		d.State, d.Title, d.Sub = monitor.MapOff, "Nothing is published yet", "Publish a hostname under Hostnames and its path shows here."
	case m.Waiting:
		d.State, d.Title, d.Sub = monitor.MapUnknown, "Waiting for the first samples", "Hearthgate probes every hostname from home; the first results take about a minute."
	case m.Stalled:
		d.State, d.Title, d.Sub = monitor.MapWarn, "No recent samples", "The numbers on this page are old. The monitor may have stopped."
	case m.Broken != nil:
		d.State, d.Title, d.Sub = monitor.MapBad, m.Broken.Where+" isn’t working", m.Broken.Message
	case m.Warning != nil:
		d.State, d.Title, d.Sub = monitor.MapWarn, m.Warning.Where+" needs a look", m.Warning.Message
	default:
		d.State, d.Title = monitor.MapOK, "Everything is reachable"
		d.Sub = plural(published, "hostname") + " answering through " + cfg.EdgeAddress
		if !latest.IsZero() {
			d.Sub += " · probed " + agoSince(s.now(), latest)
		}
	}
	// P4: the stale-files banner. Without SSH the user copies the edge files
	// themselves, so a changed file waits on them.
	d.StaleFiles = s.staleEdgeCount(cfg)
	return d
}

func (s *server) dashBody(rg rangeSpec, cfg *config.Config) dashBodyData {
	now := s.now()
	r := s.reader()
	w := newWindow(r, rg, now)
	d := dashBodyData{Range: rg, NoHosts: cfg == nil || len(cfg.Publish) == 0}
	d.TrafficOn = cfg != nil && monitoringTraffic(cfg)
	d.HostsTitle = rg.Label

	var hosts []string
	if cfg != nil {
		for _, p := range cfg.Publish {
			hosts = append(hosts, p.Hostname)
		}
	}
	m := s.dashMap(cfg)
	apps := map[string]monitor.MapApp{}
	for _, a := range m.Apps {
		apps[a.Hostname] = a
	}

	var avail, rtt [][]monitor.Point
	for _, h := range hosts {
		avail = append(avail, w.pts(monitor.MetricAvailability, h))
		rtt = append(rtt, w.pts(monitor.MetricTLS, h))
	}
	var p95s [][]monitor.Point
	for _, h := range hosts {
		p95s = append(p95s, w.pts(monitor.MetricTLSP95, h))
	}
	availAll, rttAll := mean(avail), medianOf(rtt)
	if availAll == nil {
		availAll = w.pts(monitor.MetricAvailability, "")
	}
	if rttAll == nil {
		rttAll = w.pts(monitor.MetricTLS, "")
	}
	req, errs, bytes := w.pts(monitor.MetricRequests, ""), w.pts(monitor.MetricRequests5xx, ""), w.pts(monitor.MetricBytesOut, "")

	// Availability, the one large figure.
	d.Hero.Strip = strip("Reachable through the edge, last "+rg.Label, rg, availAll, chart.Size{Width: 600, Height: 36})
	if v, ok := average(availAll); ok {
		d.Hero.Value, d.Hero.HasData = percent(v), true
	} else {
		d.Hero.Value = "–"
	}
	d.Hero.Sub = plural(len(hosts), "hostname") + ", probed from home through the edge"

	// Tiles.
	step := rg.Step
	reqSum, reqOK := total(req)
	errSum, _ := total(errs)
	byteSum, _ := total(bytes)
	off := func(label string) dashTile { return dashTile{Label: label, Off: true} }
	var tiles []dashTile
	if d.TrafficOn {
		t := dashTile{Label: "Requests", Value: compact(reqSum), Sub: "in the last " + rg.Label,
			Spark: spark("Requests", chart.UnitCount, step, req)}
		if !reqOK {
			t.Value, t.Sub = "–", "no requests counted yet"
		} else if prev, ok := s.prevRequests(w); ok && prev > 0 {
			ch := (reqSum/prev - 1) * 100
			arrow := "▲ "
			if ch < 0 {
				arrow, ch = "▼ ", -ch
			}
			t.Delta = arrow + formatPct0(ch) + " on the " + rg.Prev
		}
		tiles = append(tiles, t)
	} else {
		tiles = append(tiles, off("Requests"))
	}
	rt := dashTile{Label: "Round trip through the edge", Value: "–", Sub: "no probes in this range yet",
		Spark: spark("Round trip", chart.UnitSeconds, step, rttAll)}
	p95All := maxCombine(p95s)
	if p95All == nil {
		p95All = w.pts(monitor.MetricTLSP95, "")
	}
	if vs := values(rttAll); len(vs) > 0 {
		rt.Value, rt.Sub = ms(quantile(vs, 0.5)), "median"
		// "95% under" is the worst step's own 95th percentile, not a
		// percentile of per-step averages, which would average spikes away.
		if p := values(p95All); len(p) > 0 {
			rt.Sub += " · 95% under " + ms(maxOf(p))
		}
	}
	tiles = append(tiles, rt)
	if d.TrafficOn {
		e := dashTile{Label: "Server errors (5xx)", Value: "–", Sub: "no requests counted yet", Spark: spark("Server errors", chart.UnitCount, step, errs)}
		if reqOK {
			e.Value, e.Sub = errShare(errSum, reqSum), count(errSum)+" of "+compact(reqSum)+" requests"
		}
		tiles = append(tiles, e,
			dashTile{Label: "Data to visitors", Value: chart.Format(byteSum, chart.UnitBytes), Sub: "through the tunnel, in the last " + rg.Label,
				Spark: spark("Data out", chart.UnitBytes, step, bytes)})
	} else {
		tiles = append(tiles, off("Server errors (5xx)"), off("Data to visitors"))
	}
	d.Tiles = tiles

	// The hostname table.
	for i, h := range hosts {
		row := dashHost{Name: h, Href: s.hostHref(h), State: monitor.MapUnknown, Short: "Waiting for the first probe"}
		if cfg != nil {
			row.Target = cfg.Publish[i].Target.String()
		}
		if a, ok := apps[h]; ok {
			row.State = a.State
			switch a.State {
			case monitor.MapOK:
				row.Short = "Answering"
			case monitor.MapUnknown:
				row.Short = "No recent probe"
				if a.Value.Text == "waiting for the first probe" {
					row.Short = "Waiting for the first probe"
				}
			default:
				row.Short = capital(a.Value.Text)
			}
		}
		_, haveAvail := average(avail[i])
		row.HasData = haveAvail
		if haveAvail {
			v, _ := average(avail[i])
			row.Strip = strip("Availability of "+h, rg, avail[i], chart.Size{Width: 240, Height: 20})
			row.AvailTxt = percent(v) + " reachable"
			row.RTT = spark("Round trip of "+h, chart.UnitSeconds, step, rtt[i])
			if vs := values(rtt[i]); len(vs) > 0 {
				row.RTTTxt = ms(quantile(vs, 0.5)) + " median"
			}
			if d.TrafficOn {
				hr := w.pts(monitor.MetricRequests, h)
				row.Req = spark("Requests of "+h, chart.UnitCount, step, hr)
				sum, _ := total(hr)
				row.ReqTxt = compact(sum) + " in " + rg.Short
			} else {
				row.ReqTxt = "stats off"
			}
		}
		if p, ok := r.LatestProbe(h); ok && !p.CertExpiry.IsZero() {
			days := certDays(p.CertExpiry, now)
			row.CertTxt, row.CertWarn = daysLeft(days), days < 14
		}
		d.Hosts = append(d.Hosts, row)
	}

	// Requests through the edge.
	if d.TrafficOn {
		per := perWord(rg.Step)
		d.Traffic.Sub = compact(reqSum) + " requests in the last " + rg.Label + ", counted by Caddy at home"
		d.Traffic.Chart = chart.Line(chartSeries("Requests per "+per, chart.UnitCount, step, req), chart.LineOptions{
			Size: chart.Size{Width: 1000, Height: 240}, Title: "Requests through the edge, last " + rg.Label, Area: true,
			Errors: ptr(chartSeries("Server errors (5xx)", chart.UnitCount, step, errs)),
			Bands:  outages(availAll, step, "Unreachable"),
		})
		d.Traffic.Table = trafficTable(rg, req, errs, bytes)
	} else {
		d.Traffic.Sub = "Counted by Caddy at home, when traffic statistics are on"
	}

	// Recent activity.
	evs := r.Events(now.AddDate(0, 0, -90), now.Add(time.Minute))
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].At.After(evs[j].At) })
	for _, e := range evs {
		if len(d.Events) == 6 {
			break
		}
		d.Events = append(d.Events, eventView(e, now))
	}
	return d
}

func ptr[T any](v T) *T { return &v }

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func formatPct0(v float64) string { return chart.Format(v, chart.UnitCount) + "%" }

// certDays is the whole days until expiry, rounded down, so a certificate
// that expired an hour ago is -1, not 0.
func certDays(expiry, now time.Time) int {
	return int(math.Floor(expiry.Sub(now).Hours() / 24))
}

// maxCombine combines several hostnames' series step by step by their
// maximum: the worst of those with data.
func maxCombine(per [][]monitor.Point) []monitor.Point {
	return combine(per, maxOf)
}

func maxOf(vs []float64) float64 {
	m := 0.0
	for i, v := range vs {
		if i == 0 || v > m {
			m = v
		}
	}
	return m
}

// prevRequests is the request total of the window before w, when there is
// something honest to compare with: the whole window lies within the history
// kept, and its oldest step has data (so the install is older than it).
func (s *server) prevRequests(w window) (float64, bool) {
	keep := time.Duration(s.monitorSettings().HistoryDays) * 24 * time.Hour
	start := w.from.Add(-time.Duration(w.rg.N) * w.rg.Step)
	if w.now.Sub(start) > keep {
		return 0, false
	}
	prev := w.before(monitor.MetricRequests, "")
	if len(prev) == 0 || prev[0].N == 0 {
		return 0, false
	}
	return total(prev)
}

func daysLeft(days int) string {
	if days < 0 {
		return "expired"
	}
	return plural(days, "day") + " left"
}

// errShare is errors out of requests as a percentage.
func errShare(errs, reqs float64) string {
	if reqs <= 0 || errs <= 0 {
		return "0%"
	}
	p := errs / reqs * 100
	if p < 1 {
		return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", p), "0"), ".") + "%"
	}
	return fmt.Sprintf("%.1f%%", p)
}

func perWord(step time.Duration) string {
	switch {
	case step < time.Hour:
		return plural(int(step/time.Minute), "minute")
	case step == time.Hour:
		return "hour"
	}
	return plural(int(step/time.Hour), "hour")
}

// trafficTable is the requests table: hours for 24 h, days for 7 d and 30 d,
// newest first.
func trafficTable(rg rangeSpec, req, errs, bytes []monitor.Point) []dashTrafficRow {
	per := time.Hour
	if rg.Key != "24h" {
		per = 24 * time.Hour
	}
	// Rows sit on the UTC hour or day grid (the days Activity uses), not on
	// blocks counted from the window's start. The first and the last row may
	// hold only part of their hour or day.
	var rows []dashTrafficRow
	for i := 0; i < len(req); {
		start := req[i].T.UTC().Truncate(per)
		var rq, er, by float64
		var any bool
		j := i
		for ; j < len(req) && req[j].T.UTC().Truncate(per).Equal(start); j++ {
			if req[j].N > 0 {
				rq, any = rq+req[j].V, true
			}
			if j < len(errs) && errs[j].N > 0 {
				er += errs[j].V
			}
			if j < len(bytes) && bytes[j].N > 0 {
				by += bytes[j].V
			}
		}
		i = j
		if !any {
			continue
		}
		when := start.Format("2 Jan")
		if per == time.Hour {
			when = start.Format("2 Jan 15:00")
		}
		rows = append(rows, dashTrafficRow{when, count(rq), count(er), chart.Format(by, chart.UnitBytes)})
	}
	for i, j := 0, len(rows)-1; i < j; i, j = i+1, j-1 {
		rows[i], rows[j] = rows[j], rows[i]
	}
	return rows
}

// dashEvent is a line of recent activity.
type dashEvent struct {
	Kind        string // ok, warn, bad, info, change: the icon
	Title, Body string
	When        string
}

func eventView(e monitor.Event, now time.Time) dashEvent {
	v := dashEvent{Kind: "info", When: agoSince(now, e.At), Body: e.Message}
	host := e.Hostname
	switch e.Kind {
	case monitor.EventHostnameDown:
		v.Kind, v.Title = "bad", host+" stopped answering"
	case monitor.EventHostnameUp:
		v.Kind, v.Title = "ok", host+" is answering again"
	case monitor.EventTunnelDown:
		v.Kind, v.Title = "bad", "Home lost the tunnel"
	case monitor.EventTunnelUp:
		v.Kind, v.Title = "ok", "The tunnel is back up"
	case monitor.EventCertRenewed:
		v.Kind, v.Title = "ok", host+"’s certificate renewed"
		if !e.Expiry.IsZero() {
			v.Body = "Now valid until " + e.Expiry.Format("2 Jan 2006") + "."
		}
	case monitor.EventCertNotRenewing:
		v.Kind, v.Title = "warn", host+"’s certificate isn’t renewing"
		if !e.Expiry.IsZero() {
			v.Body = "It expires on " + e.Expiry.Format("2 Jan 2006") + "."
		}
	case monitor.EventDNSChanged:
		v.Kind, v.Title = "warn", "DNS for "+host+" changed"
		if len(e.Addrs) > 0 {
			v.Body = "It now resolves to " + strings.Join(e.Addrs, ", ") + "."
		} else {
			v.Body = "It no longer resolves."
		}
	case monitor.EventEdgeFilesChanged:
		v.Kind, v.Title = "change", plural(len(e.Files), "edge file")+" changed"
		v.Body = strings.Join(e.Files, ", ")
	case monitor.EventEdgeFilesCopied, monitor.EventEdgeFilesSeen:
		v.Kind, v.Title = "ok", plural(len(e.Files), "edge file")+" in place on the VPS"
		v.Body = strings.Join(e.Files, ", ")
	case monitor.EventOperation:
		v.Kind, v.Title = "bad", capital(e.Operation)+" failed"
		if e.OK {
			v.Kind, v.Title = "ok", capital(e.Operation)+" finished"
		}
	case monitor.EventApplied:
		v.Kind, v.Title = "change", "A change was applied"
	default:
		v.Title = string(e.Kind)
	}
	return v
}
