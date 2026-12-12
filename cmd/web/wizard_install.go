// The wizard's last step, Install the edge.
//
// Over SSH ("recommended"): the user names the SSH user, authorises
// Hearthgate's own deploy key and tests the connection, which pins the host
// key on first contact (edge_ssh.go), then "Install the edge" turns edge.ssh on and pushes the
// files as an operation. Or by hand: the files, the commands and a download,
// as on the Edge page. There is no "I've installed it" button on either path:
// the page watches from home, through the sampler, for the edge answering on
// 443, then the tunnel answering from home, then the hostname's certificate,
// and moves on by itself.
//
// While the page is open (and for a while after) a goroutine kicks the
// sampler's probe and gateway sources every few seconds, so the answers come
// as soon as they can, not on the 60 s cadence.
package main

import (
	"context"
	"errors"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
)

var (
	// wizKickEvery is how often the watch asks the sampler for fresh
	// probe and gateway samples (the sampler holds each to one run per 5 s).
	wizKickEvery = monitor.Scaled(5 * time.Second)
	// wizWatchWindow is how long the watch keeps kicking after the install
	// step was opened, or "Keep watching" pressed.
	wizWatchWindow = monitor.Scaled(15 * time.Minute)
	// wizTunnelGrace is how long the edge may answer without home having
	// connected before the page says the path from home is the problem.
	wizTunnelGrace = 2 * time.Minute
	// wizCertGrace is how long the tunnel may be up without the hostname
	// answering with a certificate.
	wizCertGrace = 3 * time.Minute
)

// markedByWatch is edge-copied.json's "by" for files the wizard saw working
// after a manual install.
const markedByWatch = "watch"

// ---------------------------------------------------------------------------
// What the install step shows

// wizInstall is the install step's part of the page.
type wizInstall struct {
	How string // "ssh" or "manual"
	// Gen is where Generate stands: "running", "failed" or "done". GenText
	// says why it failed; GenFresh is set when the page was opened while it
	// ran, so that "done" can offer to continue.
	Gen, GenText string
	GenFresh     bool

	HTTPSPort int
	Dir       string
	SSHPort   int
	DirErrs   []string
	PortErrs  []string
	Busy      bool

	User   string
	SSH    *setupView // SSH setup state, for this config
	SSHOn  bool
	Target string // edge.ssh, when on

	Cmds  edgeCommands
	Files []edgeFile

	Watch wizWatch
}

// wizWatch is the checklist and what it adds up to.
type wizWatch struct {
	Items  []wizItem
	Done   bool
	Failed bool
	Hints  []string
	Body   string // what "Hearthgate is running" says
	// Fresh is whether the samples behind Done were taken after the last
	// Generate finished, so they show its files at work.
	Fresh bool
}

// wizItem is one line of the checklist. State is ok, warn, run, wait or fail.
type wizItem struct{ ID, Label, Sub, State string }

// wizardInstallPage builds the install step for the page and for its live
// regions. It returns an error when there is nothing to install: the wizard
// is closed, or still at the draft.
func (s *server) wizardInstallPage(csrf, how, user string, gen bool) (*wizPage, error) {
	ph, err := s.wizardPhase()
	if err != nil {
		return nil, err
	}
	if ph != phaseInstall && ph != phaseGenerate && !s.wizard().isCompleted() {
		return nil, errWizardClosed
	}
	f, err := s.configEdit().load()
	if err != nil {
		return nil, err
	}
	if f.Cfg == nil {
		return nil, errors.New("hearthgate.yml doesn't parse: " + errText(f.Err))
	}
	cfg := f.Cfg
	if how != "manual" {
		how = "ssh"
	}
	dir, sshPort := s.wizard().installOptions(cfg)
	in := &wizInstall{
		How: how, GenFresh: gen, HTTPSPort: config.PublicHTTPSPort,
		Dir: dir, SSHPort: sshPort, Busy: s.ops.running(),
		SSHOn: cfg.Edge.SSH != nil, Target: cfg.SSHTarget(), Cmds: manualCommands(dir, nil), Files: edgeFiles, // an install needs only up -d
	}
	pg := &wizPage{
		CSRF: csrf, Step: "install", Steps: wizStepViews(stepInstall, false), File: f, Install: in,
		MapFoot: "Both WireGuard keys were made at home. The edge’s key travels inside its bundle; home’s never leaves this server. The edge never receives your hostnames or this config.",
	}
	switch {
	case ph == phaseInstall:
		in.Gen = "done"
	case s.ops.lastGenerate().Running:
		in.Gen = "running"
	default:
		in.Gen, in.GenText = "failed", s.ops.lastGenerate().Text
	}
	if ph == phaseInstall {
		in.Watch = s.wizard().watch(cfg, how == "ssh")
		q := url.Values{"setup": {"1"}}
		if user == "" && s.edge().getTest() == nil {
			user = "ubuntu" // the field's first value, so the command names it too
		}
		if user != "" {
			q.Set("user", user)
		}
		if sshPort != 0 {
			q.Set("port", strconv.Itoa(sshPort))
		}
		in.SSH = s.setupView(cfg, q)
		in.User = in.SSH.User
		if in.User == "" {
			in.User = strings.TrimSpace(user)
		}
		if in.User == "" {
			in.User = "ubuntu"
		}
	}
	pg.Map = s.wizardMap(cfg)
	return pg, nil
}

var errWizardClosed = errors.New("the setup isn't open")

func errText(err error) string {
	if err == nil {
		return "unknown error"
	}
	return err.Error()
}

// renderWizardInstall writes the install step (or Generate's retry page).
func (s *server) renderWizardInstall(w http.ResponseWriter, r *http.Request, status int, ph wizPhase, csrf, how, user string, note *wizNote, errs fieldErrors) {
	gen := ph == phaseGenerate
	pg, err := s.wizardInstallPage(csrf, how, user, gen)
	if err != nil {
		s.log.Printf("setup: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The setup can't show this step", sentence(err.Error()))
		return
	}
	pg.Note, pg.Errs = note, errs
	if pg.Install.Gen == "done" && !pg.Install.Watch.Done {
		s.wizard().ensureWatch() // it only watches while someone looks
	} else if pg.Install.Gen == "done" {
		s.wizard().complete()
	}
	pg.Install.DirErrs = errs.For("edge.ssh.dir")
	pg.Install.PortErrs = errs.For("edge.ssh.port")
	pg.Top = errs.Except("edge.ssh.dir", "edge.ssh.port")
	s.renderWizard(w, r, status, pg, s.liveOn("setup", map[string]string{"how": pg.Install.How, "gen": genParam(gen)}))
}

func genParam(gen bool) string {
	if gen {
		return "1"
	}
	return ""
}

// wizardPartial renders one of the page's named templates to HTML.
func (s *server) wizardPartial(name string, data any) (template.HTML, error) {
	t := s.pages["wizard/index"]
	if t == nil {
		return "", errors.New("no wizard templates")
	}
	var b strings.Builder
	if err := t.ExecuteTemplate(&b, name, data); err != nil {
		return "", err
	}
	return template.HTML(b.String()), nil
}

// wizardLiveView is the install step's live view: the Generate status, the
// SSH state, the checklist and the map, each following what changes.
func wizardLiveView() view.View[*server] {
	store := monitor.ChangeProbe | monitor.ChangeGateway | monitor.ChangeEdge
	region := func(id, tmpl string, on view.Topic) view.Region[*server] {
		return view.Region[*server]{ID: id, On: on,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				pg, err := s.wizardInstallPage(in.CSRF, in.Params["how"], "", in.Params["gen"] == "1")
				if err != nil {
					return "", nil // closed: nothing to show
				}
				return s.wizardPartial(tmpl, pg)
			}}
	}
	return view.View[*server]{Name: "setup", Params: []string{"how", "gen"}, Regions: []view.Region[*server]{
		region("setup-status", "wizard-status", view.TopicProgress|view.TopicPending),
		region("setup-ssh", "wizard-ssh", view.TopicProgress|view.TopicPending),
		region("setup-watch", "wizard-watch", store|view.TopicProgress),
		region("setup-map", "wizard-map", store|view.TopicProgress),
	}}
}

// generateNote is how the last Generate operation stands.
type generateNote struct {
	Running bool
	Text    string
}

// lastGenerate reports the current operation when it is Generate.
func (o *opsState) lastGenerate() generateNote {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cur == nil || o.cur.Kind != "generate" {
		return generateNote{}
	}
	return generateNote{Running: o.cur.Ended.IsZero(), Text: o.cur.Result.Text}
}

// ---------------------------------------------------------------------------
// The SSH path

// wizardInstallRedirect is the install step's page with its query.
func wizardInstallRedirect(how string, extra ...string) string {
	q := url.Values{}
	if how != "" {
		q.Set("how", how)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		q.Set(extra[i], extra[i+1])
	}
	return withQuery(stepPath(stepInstall), q)
}

// setupSSHKey makes Hearthgate's own SSH key, which the user then authorises
// on the VPS.
func (s *server) setupSSHKey(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	if _, err := s.ensureDeployKey(); err != nil {
		s.log.Printf("setup: making the deploy key: %v", err)
		http.Redirect(w, r, wizardInstallRedirect("ssh", "msg", "key"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, wizardInstallRedirect("ssh"), http.StatusSeeOther)
}

// setupSSHTest saves the Advanced fields, then tests the connection as the
// user named: an operation against a copy of known_hosts.
func (s *server) setupSSHTest(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	f, err := s.wizardSaveOptions(r)
	if !s.wizardOptionsDone(w, r, f, err) {
		return
	}
	user := strings.TrimSpace(r.PostFormValue("user"))
	cfg, _ := readConfig(s.dir)
	dir, port := s.wizard().installOptions(cfg)
	cand, err := s.candidate(user, r.PostFormValue("ssh-host"), port, dir)
	if err != nil || cand.Edge.SSH == nil {
		http.Redirect(w, r, wizardInstallRedirect("ssh", "msg", "bad-user", "user", user), http.StatusSeeOther)
		return
	}
	if _, err := s.ensureDeployKey(); err != nil {
		http.Redirect(w, r, wizardInstallRedirect("ssh", "msg", "key"), http.StatusSeeOther)
		return
	}
	s.startEdgeOpTo(w, r, s.sshTestSpec(cand), wizardInstallRedirect("ssh", "user", user))
}

// setupSSHTrust saves the host key the test saw when it differs from the
// pinned one ("It matches: trust it").
func (s *server) setupSSHTrust(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	switch err := s.trustTest(r.PostFormValue("test")); {
	case errors.Is(err, errNoPassedTest):
		http.Redirect(w, r, wizardInstallRedirect("ssh", "msg", "test-first"), http.StatusSeeOther)
	case errors.Is(err, errStaleTest):
		s.message(w, r, http.StatusConflict, "Nothing was trusted", "The host key you were shown is not the one from the latest connection test. Go back, compare the key shown now, and trust it if it matches.")
	case err != nil:
		s.log.Printf("setup: saving the host key: %v", err)
		s.message(w, r, http.StatusInternalServerError, "Not saved", "The host key couldn't be saved in known_hosts.")
	default:
		http.Redirect(w, r, wizardInstallRedirect("ssh", "msg", "trusted"), http.StatusSeeOther)
	}
}

// setupSSHCancel forgets the test ("It doesn't match"): nothing was saved.
func (s *server) setupSSHCancel(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	s.edge().setTest(nil)
	http.Redirect(w, r, wizardInstallRedirect("ssh", "msg", "mismatch"), http.StatusSeeOther)
}

// setupSSHDeploy turns SSH access on, only after a passed and trusted test of
// this very target, and installs the edge files. confirm=replace answers
// the install's question about files in the edge directory Hearthgate didn't
// put there.
func (s *server) setupSSHDeploy(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	cfg, err := readConfig(s.dir)
	if err != nil {
		s.message(w, r, http.StatusConflict, "Nothing was installed", edgeConfigError(err))
		return
	}
	es := s.edge()
	if cfg.Edge.SSH == nil {
		t := es.getTest()
		if !t.ready(s.now()) {
			http.Redirect(w, r, wizardInstallRedirect("ssh", "msg", "test-first"), http.StatusSeeOther)
			return
		}
		if err := s.setEdgeSSH(&config.SSHSettings{Host: t.Host, Port: t.Port, User: t.User, Dir: t.Dir}); err != nil {
			s.log.Printf("setup: writing edge.ssh: %v", err)
			s.message(w, r, http.StatusInternalServerError, "SSH access is still off", sentence("hearthgate.yml couldn't be written: "+err.Error()))
			return
		}
		es.setTest(nil)
	}
	s.wizard().ensureWatch()
	s.startEdgeOpTo(w, r, s.installSpec(false, r.PostFormValue("confirm") == "replace", "/setup/ssh/deploy"), wizardInstallRedirect("ssh"))
}

// setupWatch is "Keep watching": the watch starts over.
func (s *server) setupWatch(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	wz := s.wizard()
	wz.mu.Lock()
	wz.edgeSince, wz.tunnelSince = time.Time{}, time.Time{}
	wz.mu.Unlock()
	wz.ensureWatch()
	how := "ssh"
	if r.PostFormValue("how") == "manual" {
		how = "manual"
	}
	http.Redirect(w, r, wizardInstallRedirect(how), http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// Watching for the edge

// wizInstallState is the install operation as the checklist last saw it.
type wizInstallState struct {
	Seen, Running, OK bool
	Text              string
}

// installState reads the current operation when it is the edge install, and
// remembers how it ended, so a later operation doesn't erase it. The caller
// holds wz.mu.
func (wz *wizard) installState(o *opsState) wizInstallState {
	o.mu.Lock()
	cur := o.cur
	var st wizInstallState
	if cur != nil && cur.Kind == "edge-push" {
		st = wizInstallState{Seen: true, Running: cur.Ended.IsZero(), OK: cur.OK, Text: cur.Result.Text}
	}
	o.mu.Unlock()
	if st.Seen {
		wz.install = st
	}
	return wz.install
}

// watchInput is everything the checklist is made from.
type watchInput struct {
	Cfg  *config.Settings
	Host string
	SSH  bool
	Now  time.Time

	Install wizInstallState
	Probe   monitor.ProbeSample
	HasPro  bool // a fresh probe of Host
	GW      monitor.GatewaySample
	HasGW   bool // a fresh probe through the tunnel

	// EdgeSince and TunnelSince: when the edge was first seen answering and
	// the tunnel first seen up; zero while they aren't.
	EdgeSince, TunnelSince time.Time
}

// edgeAnswers reports whether the probe reached the edge's public port: it
// passed, connected, or got as far as a later hop.
func edgeAnswers(p monitor.ProbeSample) bool {
	if p.Up || p.Connect > 0 {
		return true
	}
	f := p.Finding
	return f != nil && f.Hop != project.HopNone && f.Hop != project.HopDNS && f.Hop != project.HopEdge
}

// tunnelUp reports whether Hearthgate's probe of gateway:45899 got the edge's
// answer through the tunnel (CM2).
func tunnelUp(g monitor.GatewaySample) bool { return g.TunnelUp() }

// certAnswers reports whether the probe saw the hostname answer with a
// certificate.
func certAnswers(p monitor.ProbeSample) bool {
	if p.CertExpiry.IsZero() {
		return false
	}
	f := p.Finding
	return f == nil || f.Hop != project.HopCertificate || f.Status != project.StatusFail
}

// watchItems is the checklist: the install (SSH path), then the three
// things home can see, each waiting for the one before.
func watchItems(in watchInput) []wizItem {
	cfg := in.Cfg
	var items []wizItem
	if in.SSH {
		it := wizItem{ID: "install", Label: "Install the edge and start it", State: "wait", Sub: "press Install the edge once the connection works"}
		switch st := in.Install; {
		case st.Running:
			it.State, it.Sub = "run", "copying the four files to "+edgeDirShown(cfg.SSHDir())+" and starting the containers"
		case st.Seen && st.OK:
			it.State, it.Sub = "ok", "wireguard and nginx containers started" // CH3: S3 names
		case st.Seen:
			it.State, it.Sub = "fail", st.Text
		}
		items = append(items, it)
	}

	prevDone := true
	add := func(it wizItem) {
		if !prevDone && it.State != "ok" && it.State != "warn" {
			it.State, it.Sub = "wait", "after the step above"
		}
		items = append(items, it)
		prevDone = it.State == "ok" || it.State == "warn"
	}

	// 1. The edge answers.
	edge := wizItem{ID: "edge", Label: "The edge answers on " + net.JoinHostPort(cfg.Edge.Address, strconv.Itoa(config.PublicHTTPSPort)), State: "run"}
	switch {
	case in.HasPro && edgeAnswers(in.Probe):
		edge.State, edge.Sub = "ok", "answered, probed from home"
		if c := in.Probe.Connect; c > 0 {
			edge.Sub = "answered in " + strconv.Itoa(max(1, int(c.Milliseconds()))) + " ms, probed from home"
		}
	case !in.HasPro:
		edge.Sub = "waiting for the first probe from home"
	case in.SSH:
		edge.Sub = "probing from home"
	default:
		edge.Sub = "watching from home: nothing answers yet"
	}
	add(edge)

	// 2. Home connects through the tunnel.
	tun := wizItem{ID: "tunnel", Label: "Home connected through the tunnel", State: "run", Sub: "waiting for the tunnel to come up"}
	switch {
	case in.HasGW && tunnelUp(in.GW):
		tun.State, tun.Sub = "ok", "the edge answered through the tunnel "+span(max(0, in.Now.Sub(in.GW.At)))+" ago"
	case !in.HasGW:
		tun.Sub = "waiting for the first probe through the tunnel"
	case !in.EdgeSince.IsZero() && in.Now.Sub(in.EdgeSince) >= wizTunnelGrace:
		tun.State, tun.Sub = "fail", "the tunnel is not up "+span(in.Now.Sub(in.EdgeSince))+" after the edge started answering"
	}
	add(tun)

	// 3. The hostname answers with a certificate.
	host := in.Host
	if host == "" {
		host = "the hostname"
	}
	cert := wizItem{ID: "cert", Label: host + " answers with a certificate", State: "run", Sub: "the first visit: Caddy is getting one"}
	switch {
	case in.HasPro && certAnswers(in.Probe):
		cert.State = "ok"
		cert.Sub = certText(cfg.TLS.CA, in.Probe.CertExpiry, in.Now)
	case in.HasPro && cfg.TLS.CA != config.CAInternal && (in.Probe.DNS == monitor.DNSElsewhere || in.Probe.DNS == monitor.DNSMissing):
		cert.State, cert.Sub = "warn", "not yet: Let’s Encrypt needs DNS pointing at "+cfg.Edge.Address
	case !in.TunnelSince.IsZero() && in.Now.Sub(in.TunnelSince) >= wizCertGrace:
		cert.State, cert.Sub = "fail", "no certificate "+span(in.Now.Sub(in.TunnelSince))+" after the tunnel came up"
		if f := in.Probe.Finding; in.HasPro && f != nil && f.Hop == project.HopCertificate {
			cert.Sub = f.Message
		}
	}
	add(cert)
	return items
}

func certText(ca string, expiry, now time.Time) string {
	days := int(expiry.Sub(now).Hours() / 24)
	switch ca {
	case config.CAInternal:
		return "self-signed by Caddy’s own certificate authority, expires in " + days2(days)
	case config.CALetsEncryptStaging:
		return "issued by Let’s Encrypt staging, expires in " + days2(days)
	}
	return "issued by Let’s Encrypt, expires in " + days2(days)
}

func days2(n int) string {
	if n == 1 {
		return "1 day"
	}
	return strconv.Itoa(max(0, n)) + " days"
}

// watch reads the store and works out the checklist for cfg. ssh says
// whether the user chose the SSH path. It also keeps the times the edge and
// the tunnel were first seen, which decide when waiting turns into a problem.
func (wz *wizard) watch(cfg *config.Settings, ssh bool) wizWatch {
	s := wz.s
	now := s.now()
	in := watchInput{Cfg: cfg, SSH: ssh, Now: now}
	if len(cfg.Publish) > 0 {
		in.Host = cfg.Publish[0].Hostname
	}
	set := monitor.DefaultSettings()
	if s.control != nil {
		set = s.control.Settings()
	}
	if s.store != nil {
		if p, ok := s.store.LatestProbe(in.Host); ok && !monitor.Stale(p.At, now, set.Cadence(monitor.SourceProbe)) {
			in.Probe, in.HasPro = p, true
		}
		if g, ok := s.store.LatestGateway(); ok && !monitor.Stale(g.At, now, set.Cadence(monitor.SourceGateway)) {
			in.GW, in.HasGW = g, true
		}
	}
	edgeOK := in.HasPro && edgeAnswers(in.Probe)
	tunOK := in.HasGW && tunnelUp(in.GW)
	if tunOK {
		s.ops.settleTunnelWait(in.GW) // CX6: an install that only timed out waiting for home ended well
	}

	wz.mu.Lock()
	if !edgeOK {
		wz.edgeSince = time.Time{}
	} else if wz.edgeSince.IsZero() {
		wz.edgeSince = now
	}
	if !tunOK {
		wz.tunnelSince = time.Time{}
	} else if wz.tunnelSince.IsZero() {
		wz.tunnelSince = now
	}
	in.EdgeSince, in.TunnelSince = wz.edgeSince, wz.tunnelSince
	in.Install = wz.installState(s.ops)
	genEnd := wz.genEnd
	wz.mu.Unlock()

	items := watchItems(in)
	out := wizWatch{Items: items}
	out.Fresh = !genEnd.IsZero() && in.HasPro && in.HasGW && !in.Probe.At.Before(genEnd) && !in.GW.At.Before(genEnd)
	last := items[len(items)-3:] // edge, tunnel, certificate
	out.Done = true
	certWarn := false
	for _, it := range last {
		if it.State != "ok" && it.State != "warn" {
			out.Done = false
		}
		if it.State == "fail" && it.ID == "tunnel" {
			out.Failed = true
		}
		certWarn = certWarn || (it.ID == "cert" && it.State == "warn")
	}
	if out.Failed {
		out.Hints = project.TunnelHints(cfg)
	}
	if out.Done {
		out.Body = in.Host + " is published through " + cfg.Edge.Address + ". "
		if certWarn {
			out.Body += "Its certificate comes once DNS points at the VPS; the dashboard will show when. "
		}
		out.Body += "From here on, the dashboard shows the path, the tunnel and every hostname live."
	}
	return out
}

// kick asks the sampler for fresh probe and gateway samples.
func (wz *wizard) kick() {
	if c := wz.s.control; c != nil {
		c.Kick(monitor.SourceProbe)
		c.Kick(monitor.SourceGateway)
	}
}

// ensureWatch starts the watch if it isn't running, and extends it. It
// kicks the sampler every kickEvery until the checklist is done, the wizard
// closes, the window passes or the server stops.
func (wz *wizard) ensureWatch() {
	wz.mu.Lock()
	defer wz.mu.Unlock()
	wz.watchUntil = wz.s.now().Add(wizWatchWindow)
	if wz.watching {
		return
	}
	wz.watching = true
	go wz.watchLoop(wz.kickEvery)
}

func (wz *wizard) watchLoop(every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for wz.keepWatching() {
		wz.kick()
		select {
		case <-wz.s.ctx.Done():
			wz.mu.Lock()
			wz.watching = false
			wz.mu.Unlock()
			return
		case <-t.C:
		}
	}
}

// keepWatching reports whether the watch goes on, and notices when the
// checklist is done. When it says no it has already cleared watching, in the
// same critical section that decided: an ensureWatch that comes later starts
// a new loop, and one that came earlier has extended the window, which the
// decision honours.
func (wz *wizard) keepWatching() bool {
	s := wz.s
	wz.mu.Lock()
	until := wz.watchUntil
	wz.mu.Unlock()
	if s.ctx.Err() == nil && s.wizardMarked() && s.now().Before(until) {
		if cfg, err := readConfig(s.dir); err == nil {
			// Done counts only from samples taken after Generate, as in
			// settle: an edge already answering (another stack on the same
			// host, reused keys) must not close the wizard before its install.
			if w := wz.watch(cfg, cfg.Edge.SSH != nil); !w.Done || !w.Fresh {
				return true
			}
			wz.complete()
			until = time.Time{}
		}
	}
	wz.mu.Lock()
	defer wz.mu.Unlock()
	if until.IsZero() || s.ctx.Err() != nil {
		wz.watching = false
		return false
	}
	// Stopping for a reason, unless ensureWatch extended the window since.
	if wz.watchUntil.After(until) && s.now().Before(wz.watchUntil) && s.wizardMarked() {
		return true
	}
	wz.watching = false
	return false
}

// settle marks the edge files as on the VPS once the checklist is done after
// a manual install: home saw them work. With SSH, the install already did.
func (wz *wizard) settle() {
	s := wz.s
	cfg, err := readConfig(s.dir)
	if err != nil || cfg.Edge.SSH != nil {
		return
	}
	// Done must come from samples taken after Generate finished: a live edge
	// with reused keys answers the same before the files were copied.
	if w := wz.watch(cfg, false); !w.Done || !w.Fresh {
		return
	}
	wz.mu.Lock()
	again := wz.settled
	wz.settled = true
	wz.mu.Unlock()
	if again {
		return
	}
	if bundle, err := s.readEdgeFiles(); err == nil {
		if _, err := s.markEdgeCopied(bundle, bundle.Paths(), markedByWatch); err != nil {
			s.log.Printf("saving %s: %v", fileEdgeCopied, err)
		}
	}
}

// complete closes the wizard once the checklist is done: the marker goes, so
// /setup and its actions (SSH deploy among them) stop being reachable, and
// "Open the dashboard" removes it again, harmlessly. The page and its live
// regions go on showing the finished checklist until a new run starts.
func (wz *wizard) complete() {
	wz.settle()
	wz.mu.Lock()
	wz.completed = true
	wz.mu.Unlock()
	if err := wz.s.state.Remove(fileWizardRun); err != nil && !errors.Is(err, fs.ErrNotExist) {
		wz.s.log.Printf("setup: %v", err)
	}
	wz.s.startWatching() // UX3
}

func (wz *wizard) isCompleted() bool {
	wz.mu.Lock()
	defer wz.mu.Unlock()
	return wz.completed
}
