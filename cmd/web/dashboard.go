// The Dashboard: GET / shows the status sentence, the map, availability with
// its strip, the tiles (the tunnel, round trip and, with SSH, the data that went
// through), the graphs (dashgraphs.go), the hostname table and recent activity. One
// range control (24 h / 7 d / 30 d, ?range=) scopes everything below it.
//
// The page is live: the status, the map and the body are regions of the
// "dashboard" view, rendered from the same templates as the page. Without JS
// a <noscript> meta refresh reloads the page every minute.
package main

import (
	"context"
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
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/web/chart"
)

const (
	dashViewName = "dashboard"
	dashPage     = "dashboard/index"
)

func init() {
	addRoute("GET", "/", (*server).dashboardPage)
	views.Register(dashboardView())
}

// dashStore are the changes that move the whole dashboard.
const dashStore = monitor.ChangeProbe | monitor.ChangeGateway | monitor.ChangeEdge

func dashboardView() view.View[*server] {
	region := func(id string, on view.Topic, part string, data func(*server, view.Input) any) view.Region[*server] {
		return view.Region[*server]{ID: id, On: on,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				return s.fragment(dashPage, part, data(s, in))
			}}
	}
	return view.View[*server]{Name: dashViewName, Params: []string{"range"}, Regions: []view.Region[*server]{
		region("dash-caa", dashStore|view.TopicPending, "dash-caa", func(s *server, in view.Input) any {
			cfg, _ := s.dashConfig()
			return s.lockView(cfg, in.CSRF, parseRange(in.Params["range"]).Key)
		}),
		{ID: "dash-tunnel", On: monitor.ChangeGateway | monitor.ChangeEdge | view.TopicProgress,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				return s.partial("tunnel-status", s.tunnelView(in.CSRF))
			}},
		region("dash-status", dashStore|view.TopicPending|view.TopicProgress, "dash-status", func(s *server, in view.Input) any {
			cfg, why := s.dashConfig()
			return s.dashStatus(cfg, why)
		}),
		region("map", dashStore|view.TopicProgress, "map", func(s *server, in view.Input) any {
			cfg, _ := s.dashConfig()
			return s.dashMap(cfg)
		}),
		region("dash-body", dashStore|monitor.ChangeEvents|monitor.ChangeRequests, "dash-body", func(s *server, in view.Input) any {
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
	Lock   lockView
	Ranges []rangeLink
	Status dashStatusData
	Map    monitor.MapState
	Body   dashBodyData
}

// dashStatusData is the status sentence and the notes under it.
type dashStatusData struct {
	State      monitor.MapStatus
	Title, Sub string
	Setup      bool   // no hearthgate.yml yet: link to the wizard
	ConfigErr  string // why hearthgate.yml can't be read, or ""
}

// dashBodyData is everything under the range control.
type dashBodyData struct {
	Range   rangeSpec
	Hero    dashHero
	Tiles   []dashTile
	Graphs  []histChart // dashgraphs.go
	Hosts   []dashHost
	Counted bool // the table has the Requests column
	NoHosts bool
	Events  []dashEvent
}

type dashHero struct {
	Value, Sub string
	Outages    string // "2 outages, …"; "" without data
	Strip      template.HTML
}

type dashTile struct {
	Label, Value, Sub string
	Spark             template.HTML
}

type dashHost struct {
	Name, Target, Href string
	State              monitor.MapStatus
	Short              string
	HasData            bool
	Strip, RTT         template.HTML
	AvailTxt, RTTTxt   string
	CertTxt            string
	CertWarn           bool
	Requests           requestCell
}

func (s *server) dashboardPage(w http.ResponseWriter, r *http.Request) {
	rg := parseRange(r.URL.Query().Get("range"))
	cfg, why := s.dashConfig() // read once for the whole render
	d := dashData{
		Lock:   s.lockView(cfg, mustSession(r).csrf, rg.Key),
		Ranges: rangeLinks(rg),
		Status: s.dashStatus(cfg, why), Map: s.dashMap(cfg), Body: s.dashBody(rg, cfg),
	}
	s.render(w, r, http.StatusOK, dashPage, page{
		Title: "Dashboard", Nav: "dashboard", Data: d,
		Live: s.liveOn(dashViewName, map[string]string{"range": rg.Key}),
	})
}

// config reads hearthgate.yml; cfg is nil with a reason when it can't.
func (s *server) dashConfig() (*config.Settings, string) {
	cfg, err := readConfig(s.dir)
	if err != nil {
		return nil, edgeConfigError(err)
	}
	return cfg, ""
}

func (s *server) hostHref(h string) string { return "/hostname?name=" + url.QueryEscape(h) }

// dashMap is the map partial's data: the latest samples, hostnames linking
// to their pages.
// Before setup is done it is neutral: no samples, "Not set up yet".
func (s *server) dashMap(cfg *config.Settings) monitor.MapState {
	return s.dashMapWith(cfg, s.setupDone() && s.edgeUpdating())
}

func (s *server) dashMapWith(cfg *config.Settings, updating bool) monitor.MapState {
	var r monitor.Reader = s.reader()
	done := s.setupDone()
	if !done {
		r = nopReader{}
	}
	m := monitor.NewMapState(r, monitor.MapInput{
		Config: cfg, Settings: s.monitorSettings(), Now: s.now(),
		HostnameHref: s.hostHref, EdgeUpdating: done && updating,
	})
	if !done {
		m.Caption = "Not set up yet"
	}
	return m
}

func (s *server) dashStatus(cfg *config.Settings, why string) dashStatusData {
	updating := s.setupDone() && s.edgeUpdating()
	m := s.dashMapWith(cfg, updating)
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
	case !s.setupDone(): // neutral, with the way to the wizard
		d.State, d.Title, d.Sub = monitor.MapUnknown, "Not set up yet", "Finish the setup, and the dashboard fills in."
		d.Setup = true
	case cfg == nil:
		d.State, d.Title, d.Sub = monitor.MapUnknown, "No configuration yet", "hearthgate.yml can't be read."
		d.Setup = s.setupNeeded()
	case published == 0:
		d.State, d.Title, d.Sub = monitor.MapOff, "Nothing is published yet", "Publish a hostname under Hostnames and its path shows here."
	case m.Waiting:
		d.State, d.Title, d.Sub = monitor.MapUnknown, "Waiting for the first samples", "Hearthgate probes every hostname from home; the first results take about a minute."
	case m.Stalled:
		d.State, d.Title, d.Sub = monitor.MapWarn, "No recent samples", "The numbers on this page are old. The monitor may have stopped."
	case m.Broken != nil:
		d.State, d.Title, d.Sub = monitor.MapBad, m.Broken.Where+" isn’t working", m.Broken.Message+s.noticeCause(cfg, m.Broken)
	case m.Warning != nil:
		d.State, d.Title, d.Sub = monitor.MapWarn, m.Warning.Where+" needs a look", m.Warning.Message+s.noticeCause(cfg, m.Warning)
	case updating:
		d.State, d.Title, d.Sub = monitor.MapUnknown, "Updating the edge", "Hearthgate is updating the edge and waiting for the next probe."
	default:
		d.State, d.Title = monitor.MapOK, "Everything is reachable"
		d.Sub = plural(published, "hostname") + " answering through " + cfg.Edge.Address
		if !latest.IsZero() {
			d.Sub += " · probed " + agoSince(s.now(), latest)
		}
	}
	return d
}

// noticeCause is Caddy's reason, after a space, when the notice is a
// hostname's certificate (or its gateway answer) and Caddy's TLS log has one.
func (s *server) noticeCause(cfg *config.Settings, n *monitor.MapNotice) string {
	if n.Hostname == "" || (n.Hop != project.HopCertificate && n.Hop != project.HopGateway) {
		return ""
	}
	if text, _, ok := s.certCause(cfg, n.Hostname); ok {
		return " " + text
	}
	return ""
}

func (s *server) dashBody(rg rangeSpec, cfg *config.Settings) dashBodyData {
	now := s.now()
	r := s.reader()
	w := newWindow(r, rg, now)
	d := dashBodyData{Range: rg, NoHosts: cfg == nil || len(cfg.Publish) == 0}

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

	// Availability, the one large figure.
	d.Hero.Strip = strip("Reachable through the edge, last "+rg.Label, rg, availAll, chart.Size{Width: 600, Height: 36})
	if v, ok := average(availAll); ok {
		d.Hero.Value = percent(v)
	} else {
		d.Hero.Value = "–"
	}
	d.Hero.Sub = plural(len(hosts), "hostname") + ", probed from home through the edge"
	evs := r.Events(now.Add(-historyWindow), now.Add(time.Minute))
	if d.Hero.Value != "–" {
		var outs []outage
		for _, h := range hosts {
			outs = append(outs, hostOutages(r, evs, h, now)...)
		}
		d.Hero.Outages = capital(outageText(clip(merge(outs), w.from, now)))
	}

	// The tiles: round trip, and what went through the VPS.
	step := rg.Step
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
	d.Tiles = append([]dashTile{tunnelTile(w, r, now), rt}, s.trafficTiles(w, cfg, now)...)

	var nums []requestNumbers
	for _, h := range hosts {
		nums = append(nums, w.requests(h))
	}
	counts := s.requestCells(w, cfg, nums)
	d.Counted = counts != nil
	d.Graphs = requestGraphs(w, hosts, nums)
	if ssh := cfg != nil && cfg.Edge.SSH != nil; ssh || d.Graphs != nil {
		trip := histChart{Label: rt.Label, Value: rt.Value, Sub: rt.Sub, Chart: w.line("Round trip", chart.UnitSeconds, rttAll, graphSize)}
		d.Graphs = append(d.Graphs, trip)
		if ssh {
			d.Graphs = append(d.Graphs, edgeGraphs(w)...)
		}
	}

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
		}
		if p, ok := r.LatestProbe(h); ok && !p.CertExpiry.IsZero() {
			days := certDays(p.CertExpiry, now)
			row.CertTxt, row.CertWarn = daysLeft(days), project.CertificateLate(p.CertIssued, p.CertExpiry, now)
		}
		if d.Counted {
			row.Requests = counts[i]
		}
		d.Hosts = append(d.Hosts, row)
	}

	// Recent activity.
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].At.After(evs[j].At) })
	for _, e := range evs {
		if len(d.Events) == 6 {
			break
		}
		d.Events = append(d.Events, eventView(e, now))
	}
	return d
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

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

func daysLeft(days int) string {
	if days < 0 {
		return "expired"
	}
	return plural(days, "day") + " left"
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
