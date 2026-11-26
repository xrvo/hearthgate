// Ticket P5: the hostname page (plan B step 6). GET /hostname?name=<hostname>
// shows how a visitor reaches that hostname right now, hop by hop, then its
// availability, round trip and requests over the range (?range=24h|7d|30d),
// its certificate, how it is probed, and "Stop publishing it".
//
// Stopping is P3's: the form posts to POST /hostnames/remove, which saves the
// change to hearthgate.yml for Review and Apply. The probe method is a
// monitoring setting (web-data), changed here with POST /hostname/method.
package main

import (
	"context"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/web/chart"
)

const (
	hostViewName = "hostname"
	hostPage     = "hostname/index"
)

func init() {
	addRoute("GET", "/hostname", (*server).hostnamePage)
	addRoute("POST", "/hostname/method", (*server).hostnameMethod)
	views.Register(hostnameView())
}

func hostnameView() view.View[*server] {
	region := func(id string, on view.Topic, part string, data func(*server, string, rangeSpec) any) view.Region[*server] {
		return view.Region[*server]{ID: id, On: on,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				return s.fragment(hostPage, part, data(s, in.Params["name"], parseRange(in.Params["range"])))
			}}
	}
	return view.View[*server]{Name: hostViewName, Params: []string{"name", "range"}, Regions: []view.Region[*server]{
		region("host-status", dashStore, "host-status", func(s *server, name string, rg rangeSpec) any {
			cfg, _ := s.dashConfig()
			return s.hostStatus(name, cfg)
		}),
		region("host-body", dashStore, "host-body", func(s *server, name string, rg rangeSpec) any {
			cfg, _ := s.dashConfig()
			return s.hostBody(name, rg, cfg)
		}),
	}}
}

// hostData is the page.
type hostData struct {
	Name   string
	Range  rangeSpec
	Ranges []rangeLink
	Status hostStatusData
	Body   hostBodyData
	CSRF   string
	Method hostMethod
	Remove hostRemove
	Msg    string
}

type hostStatusData struct {
	Name, Target string
	Known        bool // the hostname is published
	State        monitor.MapStatus
	Short        string
	Hops         []hostHop
	Note         string
}

type hostHop struct {
	Label string
	State monitor.MapStatus
	Sub   string
	Hints []string
}

type hostBodyData struct {
	Known     bool
	Range     rangeSpec
	Avail     string
	Strip     template.HTML
	Tiles     []hostTile
	TrafficOn bool
	Requests  template.HTML
	RTT       template.HTML
}

type hostTile struct {
	Label, Value, Sub string
	Warn              bool
}

type hostMethod struct {
	HandshakeOnly bool
	Can           bool
}

// hostRemove is "Stop publishing it": P3's form, with the file's hash.
type hostRemove struct {
	File *configFile
	Can  bool
	Why  string // when it can't
}

var hostMessages = map[string]string{
	"method": "The way this hostname is checked was changed.",
}

func (s *server) hostnamePage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name := q.Get("name")
	rg := parseRange(q.Get("range"))
	cfg, _ := s.dashConfig()
	d := hostData{Name: name, Range: rg, CSRF: mustSession(r).csrf, Msg: hostMessages[q.Get("msg")]}
	d.Ranges = rangeLinks(rg)
	d.Status, d.Body = s.hostStatus(name, cfg), s.hostBody(name, rg, cfg)
	if !d.Status.Known {
		s.render(w, r, http.StatusNotFound, hostPage, page{Title: "Hostname", Nav: "hostnames", Data: d})
		return
	}
	d.Method = hostMethod{HandshakeOnly: slices.Contains(s.monitorSettings().HandshakeOnly, name), Can: s.control != nil}
	d.Remove = s.hostRemove(cfg)
	s.render(w, r, http.StatusOK, hostPage, page{
		Title: name, Nav: "hostnames", Data: d,
		Live: s.liveOn(hostViewName, map[string]string{"name": name, "range": rg.Key}),
	})
}

func (s *server) hostRemove(cfg *config.Config) hostRemove {
	f, err := s.configEdit().load()
	switch {
	case err != nil:
		return hostRemove{Why: "hearthgate.yml can’t be read, so nothing can be saved to it."}
	case !f.Editable() || f.Missing():
		return hostRemove{File: f, Why: "hearthgate.yml isn’t managed by the web UI right now. See Settings → hearthgate.yml."}
	}
	return hostRemove{File: f, Can: true}
}

// hostnameMethod switches a hostname between the HTTPS request and the TLS
// handshake alone (monitor.Settings.HandshakeOnly), which applies at once.
func (s *server) hostnameMethod(w http.ResponseWriter, r *http.Request) {
	name, method := r.PostFormValue("hostname"), r.PostFormValue("method")
	cfg, _ := s.dashConfig()
	if s.control == nil {
		s.message(w, r, http.StatusConflict, "Monitoring isn’t running", "The probe method is a monitoring setting, and monitoring hasn’t started.")
		return
	}
	if cfg == nil || hostEntry(cfg, name) < 0 || (method != "http" && method != "tls") {
		s.message(w, r, http.StatusNotFound, "No such hostname", "That hostname isn’t published, so there is nothing to change.")
		return
	}
	err := s.control.Update(func(set *monitor.Settings) error {
		set.HandshakeOnly = slices.DeleteFunc(slices.Clone(set.HandshakeOnly), func(h string) bool { return strings.EqualFold(h, name) })
		if method == "tls" {
			set.HandshakeOnly = append(set.HandshakeOnly, strings.ToLower(name))
		}
		return nil
	})
	if err != nil {
		s.log.Printf("probe method: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The setting wasn’t saved", "Hearthgate couldn’t write its monitoring settings to its data folder.")
		return
	}
	s.control.Kick(monitor.SourceProbe)
	http.Redirect(w, r, "/hostname?name="+url.QueryEscape(name)+"&msg=method", http.StatusSeeOther)
}

func hostEntry(cfg *config.Config, name string) int {
	for i, p := range cfg.Publish {
		if strings.EqualFold(p.Hostname, name) {
			return i
		}
	}
	return -1
}

// hostStatus is the status region: the pill and the hop checklist, from the
// latest probe.
func (s *server) hostStatus(name string, cfg *config.Config) hostStatusData {
	d := hostStatusData{Name: name}
	if cfg == nil || hostEntry(cfg, name) < 0 {
		return d
	}
	d.Name = cfg.Publish[hostEntry(cfg, name)].Hostname
	d.Known, d.Target = true, cfg.Publish[hostEntry(cfg, name)].Target.String()
	now := s.now()
	set := s.monitorSettings()
	for _, a := range s.dashMap(cfg).Apps {
		if a.Hostname == d.Name {
			d.State = a.State
			switch a.State {
			case monitor.MapOK:
				d.Short = "Answering"
			case monitor.MapUnknown:
				d.Short = "No recent probe"
			default:
				d.Short = capital(a.Value.Text)
			}
		}
	}
	p, ok := s.reader().LatestProbe(d.Name)
	handshake := slices.Contains(set.HandshakeOnly, d.Name) || (ok && p.HandshakeOnly)
	d.Hops = hopRows(cfg, p, ok, set.Stale(monitor.SourceProbe, p.At, now), handshake)
	how := "then one HEAD / request"
	if handshake {
		how = "and nothing more (a TLS-only probe)"
	}
	d.Note = "Probed from home every " + spanText(set.Cadence(monitor.SourceProbe)) + ", the way a visitor arrives: a DNS lookup, a TLS handshake with " +
		cfg.EdgeAddress + ":" + strconv.Itoa(cfg.HTTPSPort) + " for this hostname, " + how + ". The first hop that fails is where to look."
	if ok {
		d.Note += " Last probe " + agoSince(now, p.At) + "."
	}
	return d
}

func spanText(d time.Duration) string {
	switch {
	case d < time.Minute:
		return plural(int(d/time.Second), "second")
	case d == time.Minute:
		return "minute"
	}
	return plural(int(d/time.Minute), "minute")
}

// hopRows is the checklist: the hops in path order, with the first failure
// where the probe stopped and the hops after it not checked.
func hopRows(cfg *config.Config, p monitor.ProbeSample, have, stale, handshake bool) []hostHop {
	rows := []hostHop{
		{Label: "DNS"},
		{Label: "Edge, port " + strconv.Itoa(cfg.HTTPSPort)},
		{Label: "Tunnel"},
		{Label: "Gateway and certificate"},
		{Label: "App"},
	}
	if !have || stale {
		sub := "no recent probe"
		if !have {
			sub = "waiting for the first probe"
		}
		for i := range rows {
			rows[i].State, rows[i].Sub = monitor.MapUnknown, sub
		}
		return rows
	}
	for i := range rows {
		rows[i].State = monitor.MapOK
	}
	switch {
	case p.DNS == monitor.DNSEdge && len(p.DNSAddrs) > 0:
		rows[0].Sub = "resolves to " + strings.Join(p.DNSAddrs, ", ")
	case p.DNS == monitor.DNSEdge:
		rows[0].Sub = "resolves to the edge"
	default:
		rows[0].Sub = "not compared with the edge"
	}
	rows[1].Sub = "accepts the connection"
	if p.Connect > 0 {
		rows[1].Sub += " in " + ms(p.Connect.Seconds())
	}
	rows[2].Sub = "home answers"
	rows[3].Sub = "answers"
	if !p.CertExpiry.IsZero() {
		rows[3].Sub = "trusted certificate, " + daysLeft(certDays(p.CertExpiry, p.At))
	}
	switch {
	case handshake:
		rows[4].State, rows[4].Sub = monitor.MapOff, "not checked: TLS-only probe"
	case p.HTTPStatus > 0:
		rows[4].Sub = "HTTP " + strconv.Itoa(p.HTTPStatus)
		if i := hostEntry(cfg, p.Hostname); i >= 0 {
			rows[4].Sub += " from " + cfg.Publish[i].Target.String()
		}
	default:
		rows[4].Sub = "answers"
	}

	rowOf := func(h project.Hop) int {
		switch h {
		case project.HopDNS:
			return 0
		case project.HopEdge:
			return 1
		case project.HopTunnel:
			return 2
		case project.HopGateway, project.HopCertificate:
			return 3
		}
		return 4
	}
	f := p.Finding
	switch {
	case !p.Up:
		i := 4
		msg := "not answering"
		var hints []string
		if f != nil {
			i, msg, hints = rowOf(f.Hop), f.Message, f.Hints
		}
		rows[i].State, rows[i].Sub, rows[i].Hints = monitor.MapBad, msg, hints
		for j := i + 1; j < len(rows); j++ {
			rows[j].State, rows[j].Sub = monitor.MapOff, "not checked"
		}
	case f != nil && (f.Status == project.StatusWarn || f.Status == project.StatusFail):
		i := rowOf(f.Hop)
		rows[i].State, rows[i].Sub, rows[i].Hints = monitor.MapWarn, f.Message, f.Hints
	}
	return rows
}

// hostBody is the body region: availability, the tiles and the charts.
func (s *server) hostBody(name string, rg rangeSpec, cfg *config.Config) hostBodyData {
	d := hostBodyData{Range: rg}
	i := -1
	if cfg != nil {
		i = hostEntry(cfg, name)
	}
	if i < 0 {
		return d
	}
	name = cfg.Publish[i].Hostname
	d.Known = true
	d.TrafficOn = monitoringTraffic(cfg)
	now := s.now()
	r := s.reader()
	w := newWindow(r, rg, now)
	step := rg.Step

	avail := w.pts(monitor.MetricAvailability, name)
	p50, p95 := w.pts(monitor.MetricTLSP50, name), w.pts(monitor.MetricTLSP95, name)
	req, errs := w.pts(monitor.MetricRequests, name), w.pts(monitor.MetricRequests5xx, name)

	d.Avail = "–"
	if v, ok := average(avail); ok {
		d.Avail = percent(v)
	}
	d.Strip = strip("Reachable through the edge, last "+rg.Label, rg, avail, chart.Size{Width: 600, Height: 36})

	rt := hostTile{Label: "Round trip", Value: "–", Sub: "no probes in this range yet"}
	if vs := values(p50); len(vs) > 0 {
		rt.Value, rt.Sub = ms(quantile(vs, 0.5)), "median"
		if p := values(p95); len(p) > 0 {
			rt.Sub += " · 95% under " + ms(maxOf(p)) // the worst step's own 95th percentile
		}
	}
	reqT := hostTile{Label: "Requests", Value: "Off", Sub: "traffic statistics are off"}
	errT := hostTile{Label: "Server errors (5xx)", Value: "Off", Sub: "traffic statistics are off"}
	if d.TrafficOn {
		reqSum, ok := total(req)
		errSum, _ := total(errs)
		reqT.Value, reqT.Sub = compact(reqSum), "in the last "+rg.Label
		errT.Value, errT.Sub = errShare(errSum, reqSum), count(errSum)+" requests"
		if !ok {
			reqT.Value, reqT.Sub = "–", "no requests counted yet"
			errT.Value, errT.Sub = "–", "no requests counted yet"
		}
	}
	cert := hostTile{Label: "Certificate", Value: "–", Sub: "not seen yet"}
	if p, ok := r.LatestProbe(name); ok && !p.CertExpiry.IsZero() {
		days := certDays(p.CertExpiry, now)
		cert.Value, cert.Warn = plural(days, "day"), days < 14
		cert.Sub = caLabel(cfg.TLSCA) + " · Caddy renews it with 30 days left"
		switch {
		case days < 0:
			cert.Value, cert.Sub = "expired", "and not renewed: docker compose logs caddy"
		case cert.Warn:
			cert.Sub = "left, and not renewed: docker compose logs caddy"
		}
	}
	d.Tiles = []hostTile{rt, reqT, errT, cert}

	bands := outages(avail, step, "Not answering")
	if d.TrafficOn {
		d.Requests = chart.Line(chartSeries("Requests", chart.UnitCount, step, req), chart.LineOptions{
			Size: chart.Size{Width: 1000, Height: 200}, Title: "Requests to " + name + ", last " + rg.Label, Area: true,
			Errors: ptr(chartSeries("Server errors (5xx)", chart.UnitCount, step, errs)), Bands: bands,
		})
	}
	d.RTT = chart.Line(chartSeries("Round trip", chart.UnitSeconds, step, p50), chart.LineOptions{
		Size: chart.Size{Width: 1000, Height: 200}, Title: "Round trip through the edge to " + name + ", last " + rg.Label,
	})
	return d
}

func caLabel(ca string) string {
	for _, o := range caOptions {
		if o.Value == ca {
			return o.Label
		}
	}
	return "Let’s Encrypt"
}
