// What the Edge page shows of monitoring.
//
// "What Hearthgate sees from home" works without SSH: four tiles from the
// public probe, the gateway's status and the edge files' marks. With SSH the
// Remote control panel gains the edge poll's containers (state, uptime,
// restarts, image against home), the VPS's load, memory and disk, and logs
// with Follow. History, between the two, is in traffic.go.
//
// Everything is a region of the "edge" live view: edge-home, edge-history, edge-vps and
// edge-follow (and edge-ssh, the SSH setup's test result), rendered from templates/partials/edge-monitoring.tmpl (shared
// by every page, because a page file can't fill another page's slots).
// Ages carry data-since and data-stale-after from the monitoring settings
// (monitor.Stale).
//
// Follow is not a stream held open to the VPS. It is a loop that, every
// followEvery, takes the operation lock (never waiting: it skips a round
// while an operation or the edge poll runs), reads the last lines through
// the logs step on its own SSH client, and tells the live layer
// (view.TopicEdgeLog). The page shows the latest lines, each cleaned and cut
// by edgeText and the whole capped. Plain form posts start and stop it; it
// also stops when the session that started it ends, after followMax, when
// SSH is turned off, on an error, and with the server.
package main

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/web/chart"
)

const edgeLiveName = "edge"

func init() {
	addSSHRoute("POST", "/edge/follow", (*server).edgeFollowPost)
	addRoute("POST", "/edge/follow/stop", (*server).edgeFollowStopPost)
	views.Register(edgeLiveView())
}

// livePart is a region the page draws from its own data: template part, with
// what data picks of it.
func livePart(id, part string, data func(edgeView) any) view.Region[*server] {
	return view.Region[*server]{ID: id, On: monitor.ChangeGateway | monitor.ChangeEdge | view.TopicPending | view.TopicProgress,
		Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
			cfg, err := readConfig(s.dir)
			if err != nil {
				return "", nil
			}
			d := data(s.edgeData(cfg, url.Values{}, in.CSRF)) // no file is open, so no key is in it
			if d == nil {
				return "", nil
			}
			return s.fragment("edge/index", part, d)
		}}
}

func edgeLiveView() view.View[*server] {
	whole := func(v edgeView) any { return v }
	parts := []view.Region[*server]{
		livePart("edge-needs", "edge-needs", whole),
		livePart("edge-notices", "edge-notices", whole),
		livePart("edge-state", "edge-state", whole),
		livePart("edge-logs", "edge-logs", whole),
		livePart("edge-files", "edge-files", whole),
	}
	for i := range edgeFiles {
		parts = append(parts, livePart(fmt.Sprintf("edge-file-%d", i), "edge-file", func(v edgeView) any {
			if i >= len(v.Files) {
				return nil
			}
			return v.Files[i]
		}))
	}
	region := func(id string, on view.Topic, part string, data func(m *edgeMon) any) view.Region[*server] {
		return view.Region[*server]{ID: id, On: on,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				cfg, err := readConfig(s.dir)
				if err != nil {
					return "", nil
				}
				d := data(s.edgeMon(cfg, in.CSRF))
				if d == nil {
					return "", nil
				}
				return s.partial(part, d)
			}}
	}
	return view.View[*server]{Name: edgeLiveName, Regions: append(parts, []view.Region[*server]{
		{ID: "edge-history", On: monitor.ChangeProbe | monitor.ChangeEdge | monitor.ChangeEvents,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				cfg, err := readConfig(s.dir)
				if err != nil {
					return "", nil
				}
				return s.partial("edge-history", s.edgeHistoryBody(cfg, parseRange(in.Params["range"]), s.nowIn(in.Zone)))
			}},
		{ID: "edge-tunnel", On: monitor.ChangeGateway | monitor.ChangeEdge | view.TopicProgress,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				return s.partial("tunnel-status", s.tunnelView(in.CSRF))
			}},
		region("edge-home", monitor.ChangeProbe|monitor.ChangeGateway|monitor.ChangeEdge|view.TopicPending|view.TopicProgress, "edge-home",
			func(m *edgeMon) any { return m.Home }),
		region("edge-vps", monitor.ChangeEdge, "edge-vps",
			func(m *edgeMon) any {
				if m.VPS == nil {
					return nil
				}
				return m.VPS
			}),
		region("edge-follow", view.TopicEdgeLog, "edge-follow",
			func(m *edgeMon) any {
				if m.Follow == nil {
					return nil
				}
				return m.Follow
			}),
		// The SSH setup's test result and Turn on, following the test.
		{ID: "edge-ssh", On: view.TopicProgress | view.TopicPending,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				return s.edgeSSHResult(in)
			}},
	}...), Params: []string{"setup", "user", "host", "port", "range"}}
}

// edgeSSHResult renders the edge-ssh region: the SSH setup as the page
// showed it (its setup, user, host and port), while SSH access is off.
func (s *server) edgeSSHResult(in view.Input) (template.HTML, error) {
	cfg, err := readConfig(s.dir)
	t := s.pages["edge/index"]
	if err != nil || cfg.Edge.SSH != nil || t == nil {
		return "", nil
	}
	q := url.Values{}
	for k, v := range in.Params {
		q.Set(k, v)
	}
	v := edgeView{CSRF: in.CSRF, Busy: s.ops.running(), Setup: s.setupView(cfg, q)}
	if !v.Setup.Open {
		return "", nil
	}
	var b strings.Builder
	if err := t.ExecuteTemplate(&b, "edge-ssh-result", v); err != nil {
		return "", err
	}
	return template.HTML(b.String()), nil
}

// ---------------------------------------------------------------------------
// Data

// edgeMon is what the Edge page's monitoring slots show.
type edgeMon struct {
	Home   *monHome
	VPS    *monVPS     // with SSH
	Follow *followView // with SSH
}

type monHome struct{ Tiles []monTile }

// monTile is one tile of "What Hearthgate sees from home".
type monTile struct {
	Label, Value, Sub, Dot, Src string
	Spark                       template.HTML
	Age                         monAge
}

// monAge is a number's age, for app.js to keep ticking (data-since).
type monAge struct {
	Has        bool
	Text       string
	Since      string // RFC 3339
	StaleAfter int    // seconds
	Stale      bool
}

func (s *server) monAge(at time.Time, cadence time.Duration) monAge {
	if at.IsZero() {
		return monAge{}
	}
	return monAge{Has: true, Text: agoSince(s.now(), at), Since: at.UTC().Format(time.RFC3339),
		StaleAfter: int(monitor.StaleAfter * cadence / time.Second), Stale: monitor.Stale(at, s.now(), cadence)}
}

// edgePollCadence is how often the edge is polled; "only when asked" uses
// monitor.EdgeAskedCadence so it agrees with the rest of monitoring.
func edgePollCadence(st monitor.Settings) time.Duration {
	return st.Cadence(monitor.SourceEdge)
}

// shortSpan writes d as "42 s", "7 minutes", "3 hours".
func shortSpan(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d s", max(0, int(d/time.Second)))
	}
	return spanWords(d)
}

func (s *server) edgeMon(cfg *config.Settings, csrf string) *edgeMon {
	m := &edgeMon{}
	bundle, err := s.readEdgeFiles()
	if err != nil {
		bundle = nil
	}
	m.Home = s.monHome(cfg, bundle)
	if cfg.Edge.SSH != nil {
		m.VPS = s.monVPS(cfg)
		m.Follow = s.follow().view(s, csrf)
	}
	return m
}

// monHome is the four tiles; bundle is nil without edge files.
func (s *server) monHome(cfg *config.Settings, bundle render.Files) *monHome {
	now := s.now()
	st := s.monitorSettings()
	rd := s.reader()
	rg := rangeSpecs[0]
	w := newWindow(rd, rg, now)
	h := &monHome{}

	// The public HTTPS port, probed from home.
	port := monTile{Label: "Public HTTPS port", Dot: "d-off", Src: "Probed from home"}
	addr := fmt.Sprintf("%s:%d", cfg.Edge.Address, config.PublicHTTPSPort)
	var newest time.Time
	var fresh, connected int
	var connect, rtt []float64
	var perHost [][]monitor.Point
	for _, p := range cfg.Publish {
		perHost = append(perHost, w.pts(monitor.MetricConnect, p.Hostname))
		smp, ok := rd.LatestProbe(p.Hostname)
		if !ok {
			continue
		}
		if smp.At.After(newest) {
			newest = smp.At
		}
		if monitor.Stale(smp.At, now, st.Cadence(monitor.SourceProbe)) {
			continue
		}
		fresh++
		if smp.Connect > 0 {
			connected++
			connect = append(connect, smp.Connect.Seconds())
			if smp.TLS > 0 {
				rtt = append(rtt, smp.TLS.Seconds())
			}
		}
	}
	switch {
	case len(cfg.Publish) == 0:
		port.Value, port.Sub = "Nothing to probe", addr+" · publish a hostname and it is probed"
	case newest.IsZero():
		port.Value, port.Sub = "Not probed yet", addr+" · the first probe takes about a minute"
	case fresh == 0:
		port.Value, port.Sub = "No recent probe", addr+" · the last answer is old"
	case connected == 0:
		port.Value, port.Dot, port.Sub = "Not answering", "d-bad", addr+" · connections fail"
	default:
		port.Value, port.Dot = "Answering", "d-ok"
		port.Sub = addr + " · " + ms(quantile(connect, 0.5)) + " to connect"
		if len(rtt) > 0 {
			port.Sub += ", " + ms(quantile(rtt, 0.5)) + " round trip"
		}
	}
	if m := mean(perHost); m != nil {
		port.Spark = spark("Time to connect", chart.UnitSeconds, rg.Step, m)
	}
	port.Age = s.monAge(newest, st.Cadence(monitor.SourceProbe))
	h.Tiles = append(h.Tiles, port)

	// The tunnel and the agents, from Hearthgate's probes on mgmt.
	updating := s.edgeUpdating()
	gw, haveGW := rd.LatestGateway()
	gwFresh := haveGW && !monitor.Stale(gw.At, now, monitor.GatewayStatusInterval)
	tun := monTile{Label: "Tunnel", Dot: "d-off", Src: "Probed from home every 10 s"}
	switch {
	case !haveGW:
		tun.Value, tun.Sub = "Not probed yet", "Hearthgate probes the tunnel every 10 s"
	case !gwFresh:
		tun.Value, tun.Sub = "Last probe is old", "Hearthgate's monitoring may have stopped"
	default:
		switch gw.Status {
		case monitor.TunnelUp:
			tun.Value, tun.Dot, tun.Sub = "Connected", "d-ok", "the edge runs the files Hearthgate generated"
		case monitor.TunnelOldFiles:
			if updating {
				tun.Value, tun.Dot, tun.Sub = "Updating", "d-off", "applying the new edge files"
			} else {
				tun.Value, tun.Dot, tun.Sub = "Connected", "d-warn", "the edge runs older files"
			}
		case monitor.TunnelDown, monitor.TunnelNoInterface:
			tun.Value, tun.Dot, tun.Sub = "Down", "d-bad", monitor.TunnelWhy(gw.Status)+" · endpoint "+cfg.Endpoint()
		default:
			tun.Value, tun.Sub = "Can't probe", "Hearthgate can't reach home WireGuard"
		}
	}
	if haveGW {
		tun.Age = s.monAge(gw.At, monitor.GatewayStatusInterval)
	}
	h.Tiles = append(h.Tiles, tun)

	// The agents' ports.
	ag := monTile{Label: "Agents", Dot: "d-off", Src: "Probed from home every 30 s"}
	agFresh := gwFresh && !gw.AgentsAt.IsZero() && !monitor.Stale(gw.AgentsAt, now, monitor.AgentProbeInterval)
	switch {
	case len(cfg.Agents) == 0:
		ag.Value, ag.Sub = "None", "Add one on the Agents page"
	case !haveGW || gw.AgentsAt.IsZero():
		ag.Value, ag.Sub = "Not probed yet", plural(len(cfg.Agents), "agent")+" configured"
	case !agFresh:
		ag.Value, ag.Sub = "Last probe is old", "Hearthgate's monitoring may have stopped"
	default:
		status := map[int]monitor.AgentStatus{}
		for _, p := range gw.Agents {
			status[p.Port] = p.Status
		}
		n, pendingEdge := 0, 0
		var names []string
		for _, a := range cfg.Agents {
			switch status[a.Port] {
			case monitor.AgentUp:
				n++
			case monitor.AgentNotOnEdge:
				pendingEdge++
			}
			names = append(names, fmt.Sprintf("%s on :%d", a.Name, a.Port))
		}
		ag.Value = fmt.Sprintf("%d of %d answering", n, len(cfg.Agents))
		ag.Dot = "d-ok"
		if n < len(cfg.Agents) {
			if updating && n+pendingEdge == len(cfg.Agents) {
				ag.Value, ag.Dot = "Updating", "d-off"
			} else {
				ag.Dot = "d-bad"
			}
		}
		ag.Sub = strings.Join(names, " · ")
	}
	if haveGW && !gw.AgentsAt.IsZero() && len(cfg.Agents) > 0 {
		ag.Age = s.monAge(gw.AgentsAt, monitor.AgentProbeInterval)
	}
	h.Tiles = append(h.Tiles, ag)

	// The edge files, as far as Hearthgate can tell.
	ef := monTile{Label: "Edge files", Dot: "d-off", Src: "You mark them copied; some it detects"}
	if cfg.Edge.SSH != nil {
		ef.Src = "Compared over SSH with every poll"
	}
	var stale, drift []string
	other := false
	if bundle != nil {
		stale, drift, other = s.edgeStale(bundle), s.edgeDrift(bundle), s.otherHearthgate(bundle) != ""
	}
	switch {
	case bundle == nil:
		ef.Value, ef.Sub = "Not generated", "Finish the setup or apply the pending changes"
	case other:
		ef.Value, ef.Dot, ef.Sub = "Not from here", "d-bad", "another Hearthgate installed its own"
	case len(drift) > 0:
		ef.Value, ef.Dot, ef.Sub = filesDiffer(len(drift)), "d-warn", "changed on the VPS since Hearthgate installed them"
	case len(stale) > 0:
		ef.Value, ef.Dot = plural(len(stale), "file")+" changed", "d-warn"
		ef.Sub = "waiting to be copied to the VPS"
		if cfg.Edge.SSH != nil {
			ef.Sub = "Hearthgate can install them now"
		}
	default:
		ef.Value, ef.Dot, ef.Sub = "Copied", "d-ok", "as far as Hearthgate can tell"
		if cfg.Edge.SSH != nil {
			ef.Value, ef.Sub = "Match home", "nothing waits to be installed"
		}
	}
	h.Tiles = append(h.Tiles, ef)
	return h
}

// monVPS is the edge poll as the Remote control panel shows it.
type monVPS struct {
	Empty      string // why there is nothing to show
	Age        monAge
	Containers []monContainer
	Load       monLoad
	Meters     []monMeter
}

type monContainer struct {
	Name, What, Dot, State, Since, Restarts, Image string
	ImgPill, ImgText                               string
}

type monLoad struct {
	Value, Sub string
	Spark      template.HTML
}

type monMeter struct {
	Label, Value, Sub string
	Meter             template.HTML
}

var containerWhat = map[string]string{"wireguard": "the tunnel and its firewall", "nginx": "passes 443 and 80 through, relays the agents"}

func (s *server) monVPS(cfg *config.Settings) *monVPS {
	now := s.now()
	st := s.monitorSettings()
	v := &monVPS{}
	e, ok := s.reader().LatestEdge()
	if !ok {
		v.Empty = "Not polled yet. Hearthgate polls the edge every few minutes, and right after each operation."
		return v
	}
	v.Age = s.monAge(e.At, st.Cadence(monitor.SourceEdge))
	if !e.Installed {
		v.Empty = "The edge directory " + edgeDirShown(cfg.SSHDir()) + " has no compose.yml yet: install the edge files first."
		return v
	}
	stale := v.Age.Stale
	want := map[string]string{}
	if img, err := project.EdgeImages(); err == nil {
		want["wireguard"], want["nginx"] = img.WireGuard, img.Nginx
	}
	byName := map[string]monitor.EdgeContainer{}
	for _, c := range e.Containers {
		byName[c.Service] = c
	}
	for _, name := range project.EdgeServices {
		row := monContainer{Name: name, What: containerWhat[name], Dot: "d-off", State: "Not created", Since: "not on the VPS", Restarts: "no restart count"}
		if c, ok := byName[name]; ok {
			row.Restarts = fmt.Sprintf("restarts %d", c.Restarts)
			row.Image = c.Image
			switch {
			case stale:
				row.Dot, row.State, row.Since = "d-off", "Last poll is old", "was stopped"
				if c.Running {
					row.Since = "was running"
				}
			case c.Running:
				row.Dot, row.State, row.Since = "d-ok", "Running", "up"
				if !c.Started.IsZero() {
					row.Since = "up " + shortSpan(now.Sub(c.Started))
				}
			default:
				row.Dot, row.State, row.Since = "d-bad", "Stopped", "not running"
			}
			switch {
			case c.Image == "" || want[name] == "":
				row.ImgPill, row.ImgText = "p-off", "unknown"
			case c.Image == want[name]:
				row.ImgPill, row.ImgText = "p-ok", "matches home"
			default:
				row.ImgPill, row.ImgText = "p-info", "differs from home"
			}
			if stale {
				row.ImgPill = "p-off"
			}
		}
		v.Containers = append(v.Containers, row)
	}

	rg := rangeSpecs[0]
	w := newWindow(s.reader(), rg, now)
	v.Load = monLoad{Value: chart.Format(e.Load1, chart.UnitLoad),
		Sub:   "1-minute average · 5 min " + chart.Format(e.Load5, chart.UnitLoad) + " · 15 min " + chart.Format(e.Load15, chart.UnitLoad),
		Spark: spark("Load", chart.UnitLoad, rg.Step, w.pts(monitor.MetricEdgeLoad, ""))}
	if !e.HasLoad {
		v.Load.Value, v.Load.Sub = chart.Format(math.NaN(), chart.UnitLoad), "no reading"
	}
	size := chart.Size{Width: 360, Height: 8} // the label and value are the page's
	meter := func(label string, total, avail uint64, sub string) monMeter {
		if total == 0 {
			return monMeter{Label: label, Value: chart.Format(math.NaN(), chart.UnitBytes), Sub: "no reading", Meter: chart.Meter(label, 0, 1, chart.UnitBytes, chart.StatusNone, size)}
		}
		used := total - min(avail, total)
		ms := meterStatus(float64(used) / float64(total))
		if stale {
			ms = chart.StatusNone
		}
		return monMeter{Label: label, Value: chart.Format(float64(used), chart.UnitBytes) + " of " + chart.Format(float64(total), chart.UnitBytes), Sub: sub, Meter: chart.Meter(label, float64(used), float64(total), chart.UnitBytes, ms, size)}
	}
	v.Meters = []monMeter{
		meter("Memory", e.MemTotal, e.MemAvailable, "in use, Docker included"),
		meter("Disk", e.DiskTotal, e.DiskAvailable, "the filesystem "+edgeDirShown(cfg.SSHDir())+" is on"),
	}
	return v
}

func meterStatus(ratio float64) chart.Status {
	switch {
	case ratio >= 0.95:
		return chart.StatusCritical
	case ratio >= 0.85:
		return chart.StatusWarning
	}
	return chart.StatusGood
}

// ---------------------------------------------------------------------------
// Follow

// Follow's limits.
const (
	followMaxLines = 200    // lines shown
	followMaxRunes = 40_000 // runes shown in all
	followMax      = 10 * time.Minute
)

// followRound is the longest one SSH read may take; a VPS that stalls after
// connect would otherwise hold the operation lock. Tests shorten it.
var followRound = 30 * time.Second

// followEvery is the time between two reads of the logs; tests shorten it.
var followEvery = monitor.Scaled(5 * time.Second)

var (
	errFollowSession = errors.New("the session that started it ended")
	errFollowStopped = errors.New("stopped")
	errFollowTimeout = errors.New("limit reached")
	errFollowBusy    = errors.New("an operation is running")
)

// followRun is one Follow, from its start until it stops. Its lines stay
// shown after it stops.
type followRun struct {
	service string
	owner   view.SessionID // the session that started it
	cancel  context.CancelCauseFunc

	mu      sync.Mutex
	active  bool
	at      time.Time // the last successful read
	lines   []string
	dropped int
	why     string // why it stopped
}

// followState is a server's Follow: at most one run.
type followState struct {
	mu  sync.Mutex
	cur *followRun
	wg  sync.WaitGroup // running loops, for tests
}

func (s *server) follow() *followState {
	return part(s, &s.parts.follow, func() *followState { return &followState{} })
}

// start starts a run on service for session, replacing the session's own
// run. It reports false, starting nothing, while another session's run is
// active.
func (f *followState) start(s *server, service string, session view.SessionID) bool {
	ctx, stopTimer := context.WithTimeoutCause(s.ctx, followMax, errFollowTimeout)
	ctx, cancel := context.WithCancelCause(ctx)
	run := &followRun{service: service, owner: session, cancel: cancel, active: true}
	stopListen := s.ends.Listen(func(id view.SessionID, _ view.EndReason) {
		if id == session {
			cancel(errFollowSession)
		}
	})
	// Listen first, then check: a session that ends in between is caught by
	// the listener (live.go's serveStream does the same).
	if !s.sessionAlive(session) {
		cancel(errFollowSession)
	}
	f.mu.Lock()
	if f.cur != nil {
		f.cur.mu.Lock()
		other := f.cur.active && f.cur.owner != session
		f.cur.mu.Unlock()
		if other {
			f.mu.Unlock()
			stopListen()
			stopTimer()
			cancel(errFollowStopped)
			return false
		}
		f.cur.cancel(errFollowStopped)
	}
	f.cur = run
	f.wg.Add(1)
	f.mu.Unlock()
	topics.Notify(view.TopicEdgeLog)
	loop := func() {
		defer f.wg.Done()
		defer stopListen()
		defer stopTimer()
		s.followLoop(ctx, run)
	}
	if !s.goBG(loop) {
		go loop() // Close has begun: s.ctx has ended, so the loop ends at once
	}
	return true
}

// stop ends the run if session started it; it reports false while another
// session's run is active.
func (f *followState) stop(session view.SessionID) bool {
	f.mu.Lock()
	cur := f.cur
	f.mu.Unlock()
	if cur == nil {
		return true
	}
	cur.mu.Lock()
	other := cur.active && cur.owner != session
	cur.mu.Unlock()
	if other {
		return false
	}
	cur.cancel(errFollowStopped)
	return true
}

// reset stops any active run and clears its lines (on backup restore).
func (f *followState) reset() {
	f.mu.Lock()
	cur := f.cur
	f.cur = nil
	f.mu.Unlock()
	if cur != nil {
		cur.cancel(errFollowStopped)
	}
	topics.Notify(view.TopicEdgeLog)
}

func (s *server) followLoop(ctx context.Context, run *followRun) {
	var failure string
	t := time.NewTimer(0)
	defer t.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-t.C:
		}
		run.mu.Lock()
		owner := run.owner
		run.mu.Unlock()
		if !s.sessionAlive(owner) {
			run.cancel(errFollowSession)
			break loop
		}
		logs, err := s.followRead(ctx, run.service)
		if ctx.Err() != nil {
			// Cut short: the lines are partial, so they aren't stored.
			break loop
		}
		switch {
		case errors.Is(err, errFollowBusy):
		case err != nil:
			if ctx.Err() == nil {
				failure = "Following stopped: " + sentence(edgeText(err.Error()))
			}
			break loop
		default:
			run.mu.Lock()
			run.lines, run.dropped, run.at = capFollow(logs.Lines), logs.Dropped, s.now()
			run.mu.Unlock()
			topics.Notify(view.TopicEdgeLog)
		}
		t.Reset(followEvery)
	}
	run.mu.Lock()
	run.active = false
	switch {
	case failure != "":
		run.why = failure
	case errors.Is(context.Cause(ctx), errFollowSession):
		run.why = "Following stopped when you signed out."
	case errors.Is(context.Cause(ctx), errFollowTimeout):
		run.why = fmt.Sprintf("Following stopped after %d minutes. Start it again to keep reading.", int(followMax/time.Minute))
	default:
		run.why = "Following stopped."
	}
	run.mu.Unlock()
	topics.Notify(view.TopicEdgeLog)
}

// followRead reads the last lines of service's log once, as the log operation
// does, on its own SSH client. It never waits for the operation lock: while
// an operation or the edge poll holds it, the round is skipped.
func (s *server) followRead(ctx context.Context, service string) (*edgeLogs, error) {
	cfg, err := s.sshConfig()
	if err != nil {
		return nil, err
	}
	if !s.opLock.TryLock() {
		return nil, errFollowBusy
	}
	defer s.opLock.Unlock()
	ctx, cancel := context.WithTimeout(ctx, followRound)
	defer cancel()
	c := s.client(cfg)
	logs := &edgeLogs{Service: service, At: s.now()}
	var mu sync.Mutex
	capture := project.Progress(func(e project.Event) {
		if e.Kind == project.EventLog && e.Edge {
			mu.Lock()
			logs.add(e.Text)
			mu.Unlock()
		}
	})
	err = s.edge().steps.logs(ctx, c, cfg, service, edgeLogTail, capture)
	mu.Lock()
	defer mu.Unlock()
	if err != nil {
		return nil, err
	}
	return logs, nil
}

// capFollow keeps the last followMaxLines lines, and no more than
// followMaxRunes runes in all.
func capFollow(lines []string) []string {
	if len(lines) > followMaxLines {
		lines = lines[len(lines)-followMaxLines:]
	}
	total, keep := 0, 0
	for i := len(lines) - 1; i >= 0; i-- {
		n := utf8.RuneCountInString(lines[i]) + 1
		if total+n > followMaxRunes {
			break
		}
		total, keep = total+n, keep+1
	}
	return append([]string(nil), lines[len(lines)-keep:]...)
}

// followView is the Follow region's data.
type followView struct {
	CSRF    string
	Active  bool
	Service string
	Age     monAge
	Lines   []string
	Dropped int
	Note    string
	Limit   string
	Other   bool // another session owns the running Follow: no buttons
}

func (f *followState) view(s *server, csrf string) *followView {
	v := &followView{CSRF: csrf, Limit: fmt.Sprintf("%d minutes", int(followMax/time.Minute))}
	f.mu.Lock()
	cur := f.cur
	f.mu.Unlock()
	if cur == nil {
		return v
	}
	cur.mu.Lock()
	defer cur.mu.Unlock()
	if cur.active && csrf != "" {
		// The region is rendered per session; its CSRF token names it.
		st := s.sessions
		st.mu.Lock()
		for id, p := range st.m {
			if p.csrf == csrf {
				v.Other = cur.owner != id
				break
			}
		}
		st.mu.Unlock()
	}
	v.Active, v.Service, v.Lines, v.Dropped, v.Note = cur.active, cur.service, append([]string(nil), cur.lines...), cur.dropped, cur.why
	v.Age = s.monAge(cur.at, 3*followEvery)
	return v
}

func (s *server) edgeFollowPost(w http.ResponseWriter, r *http.Request) {
	service := r.PostFormValue("service")
	if !slices.Contains(project.EdgeServices, service) {
		http.Redirect(w, r, "/edge?msg=no-service", http.StatusSeeOther)
		return
	}
	if !s.follow().start(s, service, mustSession(r).id) {
		http.Redirect(w, r, "/edge?msg=follow-other", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/edge#follow", http.StatusSeeOther)
}

func (s *server) edgeFollowStopPost(w http.ResponseWriter, r *http.Request) {
	if !s.follow().stop(mustSession(r).id) {
		http.Redirect(w, r, "/edge?msg=follow-other", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/edge#follow", http.StatusSeeOther)
}
