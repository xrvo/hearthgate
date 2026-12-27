// The hostname page: GET /hostname?name=<hostname> shows how a visitor
// reaches that hostname right now, hop by hop, then its availability and
// round trip over the range (?range=24h|7d|30d), its certificate, how it is
// probed, who may get its certificate (caa.go), and "Stop publishing it".
//
// Stopping posts to POST /hostnames/remove, which saves the change to
// hearthgate.yml for Review and Apply. The probe method is a monitoring
// setting in Hearthgate's data volume, changed here with POST /hostname/method.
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
	region := func(id string, on view.Topic, part string, data func(*server, string, rangeSpec, time.Time) any) view.Region[*server] {
		return view.Region[*server]{ID: id, On: on,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				return s.fragment(hostPage, part, data(s, in.Params["name"], parseRange(in.Params["range"]), s.nowIn(in.Zone)))
			}}
	}
	return view.View[*server]{Name: hostViewName, Params: []string{"name", "range"}, Regions: []view.Region[*server]{
		region("host-status", dashStore, "host-status", func(s *server, name string, rg rangeSpec, now time.Time) any {
			cfg, _ := s.dashConfig()
			return s.hostStatus(name, cfg, now)
		}),
		region("host-body", dashStore|monitor.ChangeEvents|monitor.ChangeRequests, "host-body", func(s *server, name string, rg rangeSpec, now time.Time) any {
			cfg, _ := s.dashConfig()
			return s.hostBody(name, rg, cfg, now)
		}),
	}}
}

// hostData is the page.
type hostData struct {
	Name   string
	Ranges []rangeLink
	Status hostStatusData
	Body   hostBodyData
	CSRF   string
	Method hostMethod
	Remove hostRemove
	Retry  hostRetry // "Try again now" for a failing certificate
	CAA    hostCAA   // who may get its certificate, by DNS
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
	More  string // Go's own words for a TLS failure, folded under More
}

// splitExact takes TLSFailure's last hint, Go's own words for the error, out
// of hints, for the row's More.
func splitExact(hints []string) ([]string, string) {
	if n := len(hints); n > 0 && strings.HasPrefix(hints[n-1], project.ExactErrorHint) {
		return hints[:n-1], sentence(hints[n-1])
	}
	return hints, ""
}

type hostBodyData struct {
	Range rangeSpec
	Avail string
	Strip template.HTML
	Tiles []hostTile
	RTT   template.HTML
	// RTTPhone is RTT for a narrow window.
	RTTPhone template.HTML
	Requests *hostRequests // nil: not counted
}

type hostTile struct {
	Label, Value, Sub string
	Warn              bool
}

type hostMethod struct {
	HandshakeOnly bool
	Can           bool
}

// hostRemove is "Stop publishing it": the removal form with the file's hash.
type hostRemove struct {
	File *configFile
	Can  bool
	Why  string // when it can't
}

var hostMessages = map[string]string{
	"method":        "The way this hostname is checked was changed.",
	"retry":         "Caddy is asking for the certificate again; the answer usually comes within seconds.",
	"account":       "Saved. The record below uses it until Caddy’s log says which account it uses.",
	"retry-pending": "Saved for later: caddy.json has changes waiting for Apply, and Caddy asks again when Apply writes them.",
}

func (s *server) hostnamePage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name := q.Get("name")
	rg := parseRange(q.Get("range"))
	cfg, _ := s.dashConfig()
	d := hostData{Name: name, CSRF: mustSession(r).csrf, Msg: hostMessages[q.Get("msg")]}
	d.Ranges = rangeLinks(rg)
	d.Status, d.Body = s.hostStatus(name, cfg, s.nowFor(r)), s.hostBody(name, rg, cfg, s.nowFor(r))
	if !d.Status.Known {
		s.render(w, r, http.StatusNotFound, hostPage, page{Title: "Hostname", Nav: "hostnames", Data: d})
		return
	}
	name = d.Status.Name
	d.Name = name
	d.Method = hostMethod{HandshakeOnly: slices.Contains(s.monitorSettings().HandshakeOnly, name), Can: s.control != nil}
	d.Remove = s.hostRemove()
	d.Retry = s.hostRetry(cfg, name, s.nowFor(r))
	d.CAA = s.hostCAA(r.Context(), cfg, name, mustSession(r).csrf)
	s.render(w, r, http.StatusOK, hostPage, page{
		Title: name, Nav: "hostnames", Data: d,
		Live: s.liveOn(hostViewName, map[string]string{"name": name, "range": rg.Key}),
	})
}

func (s *server) hostRemove() hostRemove {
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
	idx := -1
	if cfg != nil {
		idx = hostEntry(cfg, name)
	}
	if idx < 0 || (method != "http" && method != "tls") {
		s.message(w, r, http.StatusNotFound, "No such hostname", "That hostname isn’t published, so there is nothing to change.")
		return
	}
	canon := cfg.Publish[idx].Hostname
	err := s.control.Update(func(set *monitor.Settings) error {
		set.HandshakeOnly = slices.DeleteFunc(slices.Clone(set.HandshakeOnly), func(h string) bool { return strings.EqualFold(h, canon) })
		if method == "tls" {
			set.HandshakeOnly = append(set.HandshakeOnly, strings.ToLower(canon))
		}
		return nil
	})
	if err != nil {
		s.log.Printf("probe method: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The setting wasn’t saved", "Hearthgate couldn’t write its monitoring settings to its data folder.")
		return
	}
	s.control.Kick(monitor.SourceProbe)
	http.Redirect(w, r, "/hostname?name="+url.QueryEscape(canon)+"&msg=method", http.StatusSeeOther)
}

func hostEntry(cfg *config.Settings, name string) int {
	for i, p := range cfg.Publish {
		if strings.EqualFold(p.Hostname, name) {
			return i
		}
	}
	return -1
}

// hostStatus is the status region: the pill and the hop checklist, from the
// latest probe.
func (s *server) hostStatus(name string, cfg *config.Settings, now time.Time) hostStatusData {
	d := hostStatusData{Name: name}
	if cfg == nil || hostEntry(cfg, name) < 0 {
		return d
	}
	d.Name = cfg.Publish[hostEntry(cfg, name)].Hostname
	d.Known, d.Target = true, cfg.Publish[hostEntry(cfg, name)].Target.String()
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
	// Where the certificate fails, Caddy's own reason first.
	if row := &d.Hops[3]; row.State == monitor.MapBad || row.State == monitor.MapWarn {
		if text, raw, ok := s.certCause(cfg, d.Name, now); ok {
			row.Hints = append([]string{text}, row.Hints...)
			row.More = strings.TrimSpace(raw + " " + row.More)
		}
	}
	how := "then one HEAD / request"
	if handshake {
		how = "and nothing more (a TLS-only probe)"
	}
	d.Note = "Probed from home every " + spanText(set.Cadence(monitor.SourceProbe)) + ", the way a visitor arrives: a DNS lookup, a TLS handshake with " +
		cfg.Edge.Address + ":" + strconv.Itoa(config.PublicHTTPSPort) + " for this hostname, " + how + ". The first hop that fails is where to look."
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
func hopRows(cfg *config.Settings, p monitor.ProbeSample, have, stale, handshake bool) []hostHop {
	rows := []hostHop{
		{Label: "DNS"},
		{Label: "Edge, port " + strconv.Itoa(config.PublicHTTPSPort)},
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
	case p.DNS == monitor.DNSMissing:
		rows[0].State, rows[0].Sub = monitor.MapWarn, "no DNS record found"
	case p.DNS == monitor.DNSElsewhere && len(p.DNSAddrs) > 0:
		rows[0].State, rows[0].Sub = monitor.MapWarn, "resolves to "+strings.Join(p.DNSAddrs, ", ")+" instead of the edge"
	case p.DNS == monitor.DNSElsewhere:
		rows[0].State, rows[0].Sub = monitor.MapWarn, "does not point to the edge"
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
		left, _ := certLeft(p, p.At)
		kind := "trusted"
		if cfg != nil && cfg.TLS.CA == config.CAInternal {
			kind = "self-signed"
		} else if cfg != nil && cfg.TLS.CA == config.CALetsEncryptStaging {
			kind = "practice"
		}
		rows[3].Sub = kind + " certificate, " + left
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
		rows[i].State, rows[i].Sub = monitor.MapBad, msg
		rows[i].Hints, rows[i].More = splitExact(hints)
		for j := i + 1; j < len(rows); j++ {
			rows[j].State, rows[j].Sub = monitor.MapOff, "not checked"
		}
	case f != nil && (f.Status == project.StatusWarn || f.Status == project.StatusFail):
		i := rowOf(f.Hop)
		rows[i].State, rows[i].Sub = monitor.MapWarn, f.Message
		rows[i].Hints, rows[i].More = splitExact(f.Hints)
	}
	return rows
}

// hostBody is the body region: availability, the tiles and the charts.
func (s *server) hostBody(name string, rg rangeSpec, cfg *config.Settings, now time.Time) hostBodyData {
	d := hostBodyData{Range: rg}
	i := -1
	if cfg != nil {
		i = hostEntry(cfg, name)
	}
	if i < 0 {
		return d
	}
	name = cfg.Publish[i].Hostname
	r := s.reader()
	w := newWindow(r, rg, now)
	step := rg.Step

	avail := w.pts(monitor.MetricAvailability, name)
	p50, p95 := w.pts(monitor.MetricTLSP50, name), w.pts(monitor.MetricTLSP95, name)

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
	cert := hostTile{Label: "Certificate", Value: "–", Sub: "not seen yet"}
	if p, ok := r.LatestProbe(name); ok && !p.CertExpiry.IsZero() {
		left := p.CertExpiry.Sub(now)
		cert.Value, cert.Warn = project.CertificateLeft(left), project.CertificateLate(p.CertIssued, p.CertExpiry, now)
		cert.Sub = caLabel(cfg.TLS.CA) + " · Caddy renews it with a third of its lifetime left"
		switch {
		case left <= 0:
			cert.Value, cert.Sub = "expired", "and not renewed: `docker compose logs caddy`"
		case cert.Warn:
			cert.Sub = "left, and not renewed: `docker compose logs caddy`"
		}
	}
	out := hostTile{Label: "Outages", Value: "–", Sub: "no probes in this range yet"}
	if d.Avail != "–" {
		all := clip(hostOutages(r, r.Events(now.Add(-historyWindow), now.Add(time.Minute)), name, now), w.from, now)
		longest, sum := spans(all)
		out.Value, out.Sub = strconv.Itoa(len(all)), "none in the last "+rg.Label
		switch {
		case len(all) == 1:
			out.Sub = "for " + shortSpan(longest)
		case len(all) > 1:
			out.Sub = "the longest " + shortSpan(longest) + " · " + shortSpan(sum) + " in all"
		}
		if len(all) > 0 && all[len(all)-1].Open {
			out.Warn = true
			out.Sub += " · going on now"
		}
	}
	d.Tiles = []hostTile{rt, out, cert}

	// A chart's text scales with it, so a phone gets one drawn for its width.
	line := func(size chart.Size) template.HTML {
		return chart.Line(chartSeries("Round trip", chart.UnitSeconds, step, p50), chart.LineOptions{
			Size: size, Title: "Round trip through the edge to " + name + ", last " + rg.Label})
	}
	d.RTT, d.RTTPhone = line(chart.Size{Width: 1000, Height: 200}), line(chart.Size{Width: 340, Height: 200})
	d.Requests = s.hostRequests(w, cfg, name)
	return d
}

// caLabel is in settings.go, with the options it names.
