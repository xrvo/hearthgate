package monitor

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

// The path map: what the dashboard's centrepiece shows, built from the store's
// latest samples only. cmd/web's "map" partial renders a MapState; it does no
// arithmetic of its own, so the page and the live layer render the same thing.
//
// Every number carries its age (MapValue) and counts as stale, and turns
// grey, when it is older than StaleAfter of its source's cadence. A node or
// link whose data is stale shows MapUnknown, never MapOK: a stalled sampler
// must never look healthy.

// MapStatus is the state of one node, link or chip on the map. The values
// are CSS class suffixes (s-ok, s-bad, ...) in cmd/web/static/app.css.
type MapStatus string

const (
	MapOK      MapStatus = "ok"      // working
	MapWarn    MapStatus = "warn"    // working, but something will cause trouble
	MapBad     MapStatus = "bad"     // broken now
	MapOff     MapStatus = "off"     // not in use: no agents, nothing published, the visitors node
	MapUnknown MapStatus = "unknown" // no sample yet, or the latest one is stale
)

// Word is the status in words, shown beside its icon (status is never
// colour alone).
func (s MapStatus) Word() string {
	switch s {
	case MapOK:
		return "working"
	case MapWarn:
		return "warning"
	case MapBad:
		return "broken"
	case MapOff:
		return "not in use"
	}
	return "no recent data"
}

// Class is the status class the charts use too (internal/web/chart's
// ClassGood ... ClassNone): status-good, status-warning, status-critical,
// or status-none for off and unknown. The partial adds s-<status> beside it
// to tell off from unknown.
func (s MapStatus) Class() string {
	switch s {
	case MapOK:
		return "status-good"
	case MapWarn:
		return "status-warning"
	case MapBad:
		return "status-critical"
	}
	return "status-none"
}

// rank orders statuses for "the worst of": bad over warn over unknown over ok
// over off.
func (s MapStatus) rank() int {
	switch s {
	case MapBad:
		return 4
	case MapWarn:
		return 3
	case MapUnknown:
		return 2
	case MapOK:
		return 1
	}
	return 0
}

func worst(ss ...MapStatus) MapStatus {
	w := MapOff
	for _, s := range ss {
		if s.rank() > w.rank() {
			w = s
		}
	}
	return w
}

// MapState is the whole map at one moment.
type MapState struct {
	// Caption says where the map's states come from, or that they are old.
	Caption string
	// Waiting is set when no source has recorded anything yet; Stalled when
	// some have, but no probe of a hostname or of the tunnel is fresh (the
	// sampler has stopped).
	Waiting, Stalled bool

	Visitors MapNode // where the public path starts: nothing measured, always off
	EdgeLink MapLink // visitors → edge: the public HTTPS port
	Edge     MapNode // the VPS: containers (SSH) or the probe's view of it
	Tunnel   MapLink // edge ↔ home: WireGuard, from Hearthgate's probe of gateway:45899
	Home     MapNode // the home gateway: certificates
	AppLink  MapLink // home → apps
	Apps     []MapApp
	// AgentLink is home pulling from the agents on the edge; Agents are
	// in config order (by name).
	AgentLink MapLink
	Agents    []MapAgent

	// Broken names the first broken hop on the path, in project.Hops()
	// order, with the check's message and first hint; nil when nothing is
	// broken. Warning is the first warning (DNS elsewhere, a certificate
	// not renewing, a stalled watcher); the partial shows it only when
	// nothing is broken.
	Broken  *MapNotice
	Warning *MapNotice
}

// MapNode is a box on the map.
type MapNode struct {
	State MapStatus
	First bool   // this is where Broken is
	Title string // "203.0.113.5", "Home gateway"
	Line  string // one line under the title: "Running · up 6 d 4 h"
	Chips []MapChip
	Value MapValue // how old the node's data is ("checked 2 min ago")
}

// MapLink is an arrow between two nodes.
type MapLink struct {
	State MapStatus
	First bool     // this is where Broken is: the partial draws a cross on it
	Label string   // above the arrow: "443/tcp", "WireGuard"
	Value MapValue // below it: "41 ms round trip", "up"
}

// MapChip is a small labelled status inside a node.
type MapChip struct {
	State MapStatus
	Label string
}

// MapApp is one published hostname, at the end of the path.
type MapApp struct {
	Hostname string
	Target   string // "paperless:8000"
	State    MapStatus
	First    bool
	Value    MapValue // "38 ms", or what is wrong: "app not answering (502)"
	// Href is the hostname's page, from MapInput.HostnameHref; "" draws no
	// link.
	Href string
}

// MapAgent is one agent on the edge, as the gateway's port probe sees it.
type MapAgent struct {
	Name   string
	Target string
	Port   int // its Listen port on the home gateway
	State  MapStatus
	Value  MapValue
}

// MapNotice is the sentence under the map's title.
type MapNotice struct {
	State    MapStatus // MapBad for Broken, MapWarn for Warning
	Hop      project.Hop
	Hostname string // "" for a setup-wide hop (edge, tunnel)
	Where    string // the hop in words: "The tunnel", "docs.example.com's app"
	Message  string // the check's message
	Hint     string // the check's first hint; may be ""
}

// MapValue is a number (or short text) with its age. Text is shown as is;
// when Since is set, the partial puts the age after it in an element that
// app.js keeps ticking (view.AttrSince) and greys once it is older than
// StaleAfter (view.AttrStaleAfter).
type MapValue struct {
	Text       string
	Since      time.Time     // what the age counts from; zero for no age
	Age        string        // the age at render time: "12 s ago"
	StaleAfter time.Duration // the age past which the value is stale
	Stale      bool          // already stale at render time: the partial adds the stale class
}

// HasAge reports whether the value carries an age.
func (v MapValue) HasAge() bool { return !v.Since.IsZero() }

// SinceAttr is Since for view.AttrSince: RFC 3339, UTC.
func (v MapValue) SinceAttr() string { return v.Since.UTC().Format(time.RFC3339) }

// StaleAfterAttr is StaleAfter in whole seconds, rounded up, for
// view.AttrStaleAfter.
func (v MapValue) StaleAfterAttr() int64 {
	return int64((v.StaleAfter + time.Second - 1) / time.Second)
}

// MapInput is what NewMapState needs besides the store.
type MapInput struct {
	Config   *config.Settings
	Settings Settings  // the cadences that decide staleness (Settings.Cadence); s.control.Settings() in cmd/web
	Now      time.Time // from the Clock
	// HostnameHref returns the page for a hostname, or nil for no links.
	HostnameHref func(hostname string) string
	// EdgeUpdating is true while an SSH Apply is pushing new edge files and
	// before a gateway probe has run since it ended: TunnelOldFiles and
	// AgentNotOnEdge are shown as neutral "updating" rather than warnings.
	EdgeUpdating bool
}

// NewMapState builds the map from r's latest samples at in.Now.
func NewMapState(r Reader, in MapInput) MapState {
	b := &mapBuilder{r: r, in: in, cfg: in.Config, now: in.Now}
	if b.cfg == nil {
		b.cfg = &config.Settings{}
	}
	// Sampler cadences: an edge poll that runs only when asked counts as
	// EdgeAskedCadence, so it is still greyed eventually.
	b.probeEvery = in.Settings.Cadence(SourceProbe)
	b.edgeEvery = in.Settings.Cadence(SourceEdge)
	b.gwEvery = in.Settings.Cadence(SourceGateway)
	return b.build()
}

type mapBuilder struct {
	r                              Reader
	in                             MapInput
	cfg                            *config.Settings
	now                            time.Time
	probeEvery, edgeEvery, gwEvery time.Duration

	probes   []hostProbe
	gw       GatewaySample
	gwOK     bool
	gwFresh  bool
	edge     EdgeSample
	edgeOK   bool
	problems []mapProblem
}

type hostProbe struct {
	pub   config.Published
	s     ProbeSample
	ok    bool // there is a sample
	fresh bool
}

type mapProblem struct {
	state MapStatus
	hop   project.Hop
	host  string
	msg   string
	hint  string
}

func (b *mapBuilder) build() MapState {
	for _, p := range b.cfg.Publish {
		s, ok := b.r.LatestProbe(p.Hostname)
		b.probes = append(b.probes, hostProbe{pub: p, s: s, ok: ok, fresh: ok && !Stale(s.At, b.now, b.probeEvery)})
	}
	b.gw, b.gwOK = b.r.LatestGateway()
	b.gwFresh = b.gwOK && !Stale(b.gw.At, b.now, b.gwEvery)
	if b.cfg.Edge.SSH != nil {
		b.edge, b.edgeOK = b.r.LatestEdge()
	}

	var m MapState
	m.Visitors = b.visitors()
	m.EdgeLink = b.edgeLink()
	m.Edge = b.edgeNode(m.EdgeLink)
	m.Tunnel = b.tunnel()
	m.Home = b.home()
	m.Apps = b.apps()
	m.AppLink = b.appLink()
	m.Agents, m.AgentLink = b.agents()
	m.Broken, m.Warning = b.notices()
	b.markFirst(&m)

	// The edge poll runs every few minutes at most, so it alone can't tell
	// a stalled sampler from a running one: the probes decide.
	anyData, anyFresh := b.gwOK || b.edgeOK, b.gwFresh
	for _, p := range b.probes {
		anyData, anyFresh = anyData || p.ok, anyFresh || p.fresh
	}
	switch {
	case !anyData:
		m.Waiting = true
		m.Caption = "Waiting for the first samples"
	case !anyFresh:
		m.Stalled = true
		m.Caption = "No recent samples: the numbers below are old"
	case m.Broken != nil:
		m.Caption = "Live · the first broken hop is marked"
	default:
		m.Caption = "Live · from home’s probes"
	}
	return m
}

func (b *mapBuilder) edgeFresh() bool {
	return b.edgeOK && !Stale(b.edge.At, b.now, b.edgeEvery)
}

// value is a reading taken at at from a source that runs every cadence.
func (b *mapBuilder) value(text string, at time.Time, cadence time.Duration) MapValue {
	if at.IsZero() {
		return MapValue{Text: text}
	}
	after := max(StaleAfter*cadence, 0)
	return MapValue{
		Text:       text,
		Since:      at,
		Age:        agoText(b.now.Sub(at)),
		StaleAfter: after,
		Stale:      b.now.After(at.Add(StaleAfter * cadence)),
	}
}

func (b *mapBuilder) problem(state MapStatus, f project.Finding) {
	p := mapProblem{state: state, hop: f.Hop, host: f.Hostname, msg: f.Message}
	if len(f.Hints) > 0 {
		p.hint = f.Hints[0]
	}
	b.problems = append(b.problems, p)
}

// visitors is where the public path starts. Nothing is measured there: it
// shows as not in use.
func (b *mapBuilder) visitors() MapNode {
	return MapNode{Title: "Visitors", State: MapOff}
}

// edgeLink is the public HTTPS port, as the probes see it.
func (b *mapBuilder) edgeLink() MapLink {
	l := MapLink{Label: fmt.Sprintf("%d/tcp", config.PublicHTTPSPort)}
	if len(b.probes) == 0 {
		l.State, l.Value = MapOff, MapValue{Text: "nothing published"}
		return l
	}
	var refused *hostProbe
	var tls []time.Duration
	var newest, newestTLS time.Time
	connected := false
	var latest *hostProbe // the newest sample, fresh or not
	for i := range b.probes {
		p := &b.probes[i]
		if p.ok && (latest == nil || p.s.At.After(latest.s.At)) {
			latest = p
		}
		if !p.fresh {
			continue
		}
		switch {
		case !p.s.Up && p.s.Finding != nil && p.s.Finding.Hop == project.HopEdge:
			if refused == nil || p.s.At.After(refused.s.At) {
				refused = p
			}
		case p.s.Connect > 0 || p.s.Up:
			connected = true
			if p.s.At.After(newest) {
				newest = p.s.At
			}
			if p.s.TLS > 0 {
				tls = append(tls, p.s.TLS)
				if p.s.At.After(newestTLS) {
					newestTLS = p.s.At
				}
			}
		}
	}
	switch {
	case refused != nil && !connected:
		l.State = MapBad
		l.Value = b.value("no connection", refused.s.At, b.probeEvery)
		b.problem(MapBad, *refused.s.Finding)
	case len(tls) > 0:
		l.State = MapOK
		l.Value = b.value(msText(median(tls))+" round trip", newestTLS, b.probeEvery)
	case connected:
		l.State = MapOK
		l.Value = b.value("connects", newest, b.probeEvery)
	case latest != nil:
		// Only stale samples: show the last one, greyed.
		l.State = MapUnknown
		text := "no connection"
		if latest.s.TLS > 0 {
			text = msText(latest.s.TLS) + " round trip"
		} else if latest.s.Connect > 0 || latest.s.Up {
			text = "connects"
		}
		l.Value = b.value(text, latest.s.At, b.probeEvery)
	default:
		l.State, l.Value = MapUnknown, MapValue{Text: "waiting for the first probe"}
	}
	return l
}

// edgeNode is the VPS: its containers when SSH is set up, else what the
// public port says.
func (b *mapBuilder) edgeNode(link MapLink) MapNode {
	n := MapNode{Title: b.cfg.Edge.Address}
	portState := link.State
	if portState == MapOff {
		portState = MapUnknown
	}
	if b.cfg.Edge.SSH == nil {
		switch link.State {
		case MapBad:
			n.Line = fmt.Sprintf("Refuses connections on %d", config.PublicHTTPSPort)
		case MapOK:
			n.Line = fmt.Sprintf("Answers on %d", config.PublicHTTPSPort)
		default:
			n.Line = "Not probed lately"
		}
		n.Chips = []MapChip{{State: MapOff, Label: "containers need SSH"}}
		n.State = portState
		n.Value = link.Value
		return n
	}
	if !b.edgeOK {
		n.State, n.Line = worst(MapUnknown, portState), "Not polled yet"
		return n
	}
	e := b.edge
	fresh := b.edgeFresh()
	n.Value = b.value("checked", e.At, b.edgeEvery)
	polled := MapOK
	if !e.Installed {
		polled, n.Line = MapBad, "Edge stack not installed"
		if fresh {
			b.problems = append(b.problems, mapProblem{state: MapBad, hop: project.HopEdge,
				msg:  fmt.Sprintf("the edge stack is not installed in %s on the VPS", b.cfg.SSHDir()),
				hint: "install it from the Edge page"})
		}
	} else {
		var stopped []string
		var up time.Time
		for _, c := range e.Containers {
			st := MapOK
			if !c.Running {
				st = MapBad
				stopped = append(stopped, c.Service)
			} else if !c.Started.IsZero() && (up.IsZero() || c.Started.Before(up)) {
				up = c.Started
			}
			if !fresh {
				st = MapUnknown
			}
			n.Chips = append(n.Chips, MapChip{State: st, Label: c.Service})
		}
		switch {
		case len(e.Containers) == 0:
			polled, n.Line = MapBad, "No containers running"
			stopped = []string{"every container"}
		case len(stopped) == len(e.Containers):
			polled, n.Line = MapBad, "Containers stopped"
		case len(stopped) > 0:
			polled, n.Line = MapBad, strings.Join(stopped, ", ")+" stopped"
		case !up.IsZero():
			n.Line = "Running · up " + spanText(b.now.Sub(up))
		default:
			n.Line = "Running"
		}
		if len(stopped) > 0 && fresh {
			b.problems = append(b.problems, mapProblem{state: MapBad, hop: project.HopEdge,
				msg:  "the edge's containers are not running: " + strings.Join(stopped, ", "),
				hint: "start the edge stack from the Edge page"})
		}
	}
	if !fresh {
		polled = MapUnknown
	}
	n.State = worst(polled, portState)
	return n
}

// tunnel is WireGuard between the edge and home, from Hearthgate's probe of
// gateway:45899.
func (b *mapBuilder) tunnel() MapLink {
	l := MapLink{Label: "WireGuard"}
	if !b.gwOK {
		l.State, l.Value = MapUnknown, MapValue{Text: "not probed yet"}
		return l
	}
	g := b.gw
	value := func(text string) MapValue { return b.value(text, g.At, b.gwEvery) }
	var problem *mapProblem
	switch g.Status {
	case TunnelUp:
		l.State, l.Value = MapOK, value("up")
	case TunnelOldFiles:
		if b.in.EdgeUpdating {
			l.State, l.Value = MapUnknown, value("updating")
		} else {
			l.State, l.Value = MapWarn, value("up, older edge files")
			problem = &mapProblem{state: MapWarn, hop: project.HopEdge,
				msg:  "the edge answers through the tunnel, but not with the files Hearthgate last generated",
				hint: "copy or install the edge files the Edge page shows"}
		}
	case TunnelDown, TunnelNoInterface:
		l.State, l.Value = MapBad, value("down")
		hint := ""
		if h := project.TunnelHints(b.cfg); len(h) > 0 {
			hint = h[0]
		}
		if g.Status == TunnelNoInterface {
			l.Value = value("no tunnel interface at home")
			hint = "check home WireGuard's log: docker compose logs --tail 50 wireguard"
		}
		problem = &mapProblem{state: MapBad, hop: project.HopTunnel,
			msg: "the tunnel between the edge and home is down: " + TunnelWhy(g.Status), hint: hint}
	default:
		l.State, l.Value = MapUnknown, value("can't probe")
		problem = &mapProblem{state: MapWarn, hop: project.HopTunnel,
			msg:  "Hearthgate can't probe " + config.GatewayAlias + ", so the tunnel's state is unknown",
			hint: "check that home WireGuard is running: docker compose ps"}
	}
	if !b.gwFresh {
		l.State = MapUnknown
		l.Value.Stale = true
		b.problems = append(b.problems, mapProblem{state: MapWarn, hop: project.HopTunnel,
			msg:  "the tunnel was last probed " + spanText(b.now.Sub(g.At)) + " ago, so its state is unknown",
			hint: "check that Hearthgate's monitoring runs: docker compose logs hearthgate"})
		return l
	}
	if problem != nil {
		b.problems = append(b.problems, *problem)
	}
	return l
}

// home is the gateway: the certificates Caddy serves.
func (b *mapBuilder) home() MapNode {
	n := MapNode{Title: "Home gateway"}
	if b.gwOK {
		n.Value = b.value("probed", b.gw.At, b.gwEvery)
		if !b.gwFresh {
			n.Value.Stale = true
		}
	}

	var certs, notRenewing, invalid, fresh int
	noAnswer := false
	for _, p := range b.probes {
		if !p.fresh {
			continue
		}
		fresh++
		f := p.s.Finding
		switch {
		case f != nil && f.Hop == project.HopCertificate && p.s.Up:
			notRenewing++
		case f != nil && f.Hop == project.HopCertificate:
			invalid++
		case !p.s.CertExpiry.IsZero():
			certs++
		}
		if !p.s.Up && f != nil && f.Hop == project.HopGateway {
			noAnswer = true
		}
	}
	cert := MapChip{State: MapUnknown, Label: "certificates"}
	switch {
	case invalid > 0:
		cert = MapChip{State: MapBad, Label: plural(invalid, "certificate") + " not valid"}
	case notRenewing > 0:
		cert = MapChip{State: MapWarn, Label: plural(notRenewing, "certificate") + " not renewing"}
	case certs > 0:
		cert = MapChip{State: MapOK, Label: plural(certs, "certificate")}
	case fresh > 0:
		cert = MapChip{State: MapUnknown, Label: "no certificate seen"}
	}
	n.Chips = []MapChip{cert}

	gwState := MapUnknown
	switch {
	case noAnswer:
		gwState, n.Line = MapBad, "No TLS answer through the tunnel"
	case b.gwFresh:
		gwState, n.Line = MapOK, "Caddy ends TLS here"
	case b.gwOK:
		n.Line = "Last probe is old"
	default:
		n.Line = "Not probed yet"
	}
	n.State = worst(gwState, cert.State)
	return n
}

// apps is each published hostname's latest probe.
func (b *mapBuilder) apps() []MapApp {
	var out []MapApp
	for _, p := range b.probes {
		a := MapApp{Hostname: p.pub.Hostname, Target: p.pub.Target.String()}
		if b.in.HostnameHref != nil {
			a.Href = b.in.HostnameHref(p.pub.Hostname)
		}
		if !p.ok {
			a.State, a.Value = MapUnknown, MapValue{Text: "waiting for the first probe"}
			out = append(out, a)
			continue
		}
		s := p.s
		f := s.Finding
		healthy := f == nil || f.Status == project.StatusOK || f.Status == project.StatusSkip
		var text string
		switch {
		case s.Up && healthy:
			a.State = MapOK
			switch {
			case s.TLS > 0:
				text = msText(s.TLS)
			default:
				text = "answers"
			}
		case s.Up:
			a.State, text = MapWarn, shortFinding(s)
		default:
			a.State, text = MapBad, shortFinding(s)
		}
		a.Value = b.value(text, s.At, b.probeEvery)
		if !p.fresh {
			a.State = MapUnknown
		} else if f != nil && !healthy {
			b.problem(a.State, *f)
		}
		out = append(out, a)
	}
	return out
}

func (b *mapBuilder) appLink() MapLink {
	if len(b.probes) == 0 {
		return MapLink{State: MapOff}
	}
	fresh := false
	for _, p := range b.probes {
		if p.fresh && p.s.Up {
			return MapLink{State: MapOK}
		}
		fresh = fresh || p.fresh
	}
	if fresh {
		return MapLink{State: MapOff} // nothing gets this far right now
	}
	return MapLink{State: MapUnknown}
}

// agents matches the probes of the agents' ports to the configured agents.
func (b *mapBuilder) agents() ([]MapAgent, MapLink) {
	l := MapLink{Label: "home pulls"}
	if len(b.cfg.Agents) == 0 {
		l.State, l.Value = MapOff, MapValue{Text: "no agents yet"}
		return nil, l
	}
	probes := map[int]AgentPort{}
	at := time.Time{}
	if b.gwOK {
		at = b.gw.AgentsAt
		for _, p := range b.gw.Agents {
			probes[p.Port] = p
		}
	}
	var out []MapAgent
	var states []MapStatus
	answering, failing, updating := 0, 0, 0
	for _, ag := range b.cfg.Agents {
		a := MapAgent{Name: ag.Name, Target: ag.Target.String(), Port: ag.Port}
		p, seen := probes[ag.Port]
		fresh := b.gwFresh && seen && !Stale(p.At, b.now, AgentProbeInterval)
		var problem string
		switch {
		case !seen || p.Status == AgentUnknown:
			a.State, a.Value = MapUnknown, MapValue{Text: "not probed yet"}
			if seen && !p.At.IsZero() {
				a.Value = b.value("can't probe", p.At, AgentProbeInterval)
			}
		case p.Status == AgentUp:
			a.State, a.Value = MapOK, b.value("answering", p.At, AgentProbeInterval)
			answering++
		case p.Status == AgentNoTunnel:
			a.State, a.Value = MapUnknown, b.value("no tunnel", p.At, AgentProbeInterval)
		case p.Status == AgentNotOnEdge:
			if b.in.EdgeUpdating {
				a.State, a.Value = MapUnknown, b.value("updating", p.At, AgentProbeInterval)
				updating++
			} else {
				a.State, a.Value = MapWarn, b.value("not on the edge", p.At, AgentProbeInterval)
				failing++
				problem = fmt.Sprintf("edge nginx has no server for agent %s on port %d", ag.Name, ag.Port)
			}
		default: // AgentDown
			a.State, a.Value = MapBad, b.value("not answering", p.At, AgentProbeInterval)
			failing++
			problem = fmt.Sprintf("agent %s does not answer from home on port %d", ag.Name, ag.Port)
		}
		if !fresh && a.Value.HasAge() {
			a.State = MapUnknown
			a.Value.Stale = true
		}
		if fresh && problem != "" {
			hint := fmt.Sprintf("check that %s is running on the edge, next to the edge stack", a.Target)
			if p.Status == AgentNotOnEdge {
				hint = "copy or install the edge files the Edge page shows"
			}
			b.problems = append(b.problems, mapProblem{state: MapWarn, hop: project.HopNone, msg: problem, hint: hint})
		}
		states = append(states, a.State)
		out = append(out, a)
	}
	fresh := b.gwFresh && !at.IsZero() && !Stale(at, b.now, AgentProbeInterval)
	l.State = worst(states...)
	switch {
	case l.State == MapUnknown && updating > 0 && fresh:
		l.Value = b.value("updating", at, AgentProbeInterval)
	case l.State == MapUnknown:
		l.Value = MapValue{Text: "not probed lately"}
		if !at.IsZero() {
			l.Value = b.value("probed", at, AgentProbeInterval)
		}
	case failing > 0:
		l.Value = b.value(fmt.Sprintf("%d not answering", failing), at, AgentProbeInterval)
	default:
		l.Value = b.value(plural(answering, "agent")+" answering", at, AgentProbeInterval)
	}
	if !fresh && l.Value.HasAge() {
		l.Value.Stale = true
	}
	return out, l
}

// notices picks the first broken hop and the first warning, in path order;
// a setup-wide problem comes before a hostname's at the same hop.
func (b *mapBuilder) notices() (broken, warning *MapNotice) {
	order := map[project.Hop]int{}
	for i, h := range project.Hops() {
		order[h] = i
	}
	idx := func(h project.Hop) int {
		if i, ok := order[h]; ok {
			return i
		}
		return len(order)
	}
	sort.SliceStable(b.problems, func(i, j int) bool {
		pi, pj := b.problems[i], b.problems[j]
		if idx(pi.hop) != idx(pj.hop) {
			return idx(pi.hop) < idx(pj.hop)
		}
		return pi.host < pj.host
	})
	for _, p := range b.problems {
		n := &MapNotice{State: p.state, Hop: p.hop, Hostname: p.host, Where: hopWhere(p.hop, p.host), Message: noticeSentence(p.msg), Hint: p.hint}
		switch {
		case p.state == MapBad && broken == nil:
			broken = n
		case p.state == MapWarn && warning == nil:
			warning = n
		}
	}
	return broken, warning
}

// markFirst puts Broken's mark on its node or link.
func (b *mapBuilder) markFirst(m *MapState) {
	if m.Broken == nil {
		return
	}
	switch m.Broken.Hop {
	case project.HopEdge:
		m.Edge.First = true
		m.EdgeLink.First = m.EdgeLink.State == MapBad
	case project.HopTunnel:
		m.Tunnel.First = true
	case project.HopGateway:
		m.Home.First = true
	default:
		for i := range m.Apps {
			if m.Apps[i].Hostname == m.Broken.Hostname {
				m.Apps[i].First = true
			}
		}
	}
}

// noticeSentence makes a check's message a sentence of its own, since the
// notice puts it after "The tunnel is the first broken hop.": a
// leading lower-case word is capitalised, unless it is a name such as a
// hostname or "ssh", and a full stop ends it.
func noticeSentence(msg string) string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return msg
	}
	word, _, _ := strings.Cut(msg, " ")
	if isPlainWord(word) && !noticeNames[word] {
		msg = strings.ToUpper(msg[:1]) + msg[1:]
	}
	if !strings.HasSuffix(msg, ".") && !strings.HasSuffix(msg, "?") && !strings.HasSuffix(msg, "!") {
		msg += "."
	}
	return msg
}

// noticeNames are leading words that stay lower-case.
var noticeNames = map[string]bool{"ssh": true, "wg0": true, "nginx": true, "docker": true}

// isPlainWord reports whether w is an ordinary lower-case word: ASCII
// letters, possibly ending in "'s" or "’s", and no dot, colon or digit.
func isPlainWord(w string) bool {
	w = strings.TrimSuffix(strings.TrimSuffix(w, "'s"), "’s")
	if w == "" {
		return false
	}
	for _, r := range w {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}

func hopWhere(h project.Hop, host string) string {
	switch h {
	case project.HopDNS:
		return "DNS for " + host
	case project.HopEdge:
		return "The edge"
	case project.HopTunnel:
		return "The tunnel"
	case project.HopGateway:
		if host != "" {
			return "The home gateway, for " + host
		}
		return "The home gateway"
	case project.HopCertificate:
		return host + "’s certificate"
	case project.HopApp:
		return host + "’s app"
	}
	if host != "" {
		return host
	}
	return "An agent"
}

// shortFinding is what an app box says is wrong, in a few words.
func shortFinding(s ProbeSample) string {
	f := s.Finding
	if f == nil {
		return "not answering"
	}
	switch f.Hop {
	case project.HopDNS:
		switch s.DNS {
		case DNSElsewhere:
			return "DNS points elsewhere"
		case DNSMissing:
			return "no DNS record"
		}
		return "DNS problem"
	case project.HopEdge:
		return "edge refuses"
	case project.HopTunnel:
		return "tunnel down"
	case project.HopGateway:
		return "no answer from home"
	case project.HopCertificate:
		if s.Up {
			return "certificate not renewing"
		}
		return "certificate not valid"
	case project.HopApp:
		switch s.HTTPStatus {
		case 502:
			return "app not answering (502)"
		case 504:
			return "app timed out (504)"
		}
		return "app not answering"
	}
	return "problem"
}

func median(ds []time.Duration) time.Duration {
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

// msText is a probe time: "41 ms", "1.2 s".
func msText(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return "under 1 ms"
	case d < 10*time.Second:
		if d >= time.Second {
			return fmt.Sprintf("%.1f s", d.Seconds())
		}
		return fmt.Sprintf("%d ms", d.Round(time.Millisecond)/time.Millisecond)
	}
	return fmt.Sprintf("%d s", d.Round(time.Second)/time.Second)
}

// agoText is an age: "just now", "12 s ago", "4 min ago", "3 h ago",
// "2 d ago".
func agoText(d time.Duration) string {
	switch {
	case d < time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%d s ago", d/time.Second)
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", d/time.Minute)
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", d/time.Hour)
	}
	return fmt.Sprintf("%d d ago", d/(24*time.Hour))
}

// spanText is a duration in two units: "45 s", "4 min 12 s", "3 h 5 min",
// "6 d 4 h".
func spanText(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", d/time.Second)
	case d < time.Hour:
		return fmt.Sprintf("%d min %d s", d/time.Minute, d%time.Minute/time.Second)
	case d < 24*time.Hour:
		return fmt.Sprintf("%d h %d min", d/time.Hour, d%time.Hour/time.Minute)
	}
	return fmt.Sprintf("%d d %d h", d/(24*time.Hour), d%(24*time.Hour)/time.Hour)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}
