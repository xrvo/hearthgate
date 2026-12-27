// The wizard's install step, in sub-steps with a page each
// (/setup/install/<sub>); the user sees them as steps of the one list.
//
// Over SSH ("recommended"): Connect (the user names the SSH user, authorises
// Hearthgate's own deploy key and verifies SSH, which pins the host key on
// first contact, edge_ssh.go), Install ("Install the edge" turns edge.ssh on
// and pushes the files as an operation, its output shown as it comes), Go
// live. Connect and Install go on by themselves when the test or the install
// they started succeeds (GoOn). By hand: Copy the files, Go live. There is no "I've
// installed it" button on either path: Go live watches from home, through
// the sampler, for the edge answering on 443, then the tunnel answering from
// home, then the hostname's certificate, and the wizard closes by itself.
// The server decides which sub-step to go on with (wizInstall.current).
//
// While the page is open (and for a while after) a goroutine kicks the
// sampler's probe and gateway sources every few seconds, so the answers come
// as soon as they can, not on the 60 s cadence.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"html/template"
	"io/fs"
	"net"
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
	How string // "ssh" or "manual": the path the sub-step is on
	// Sub is the sub-step shown (subConnect, ...); "" on Generate's status
	// page, which the install step shows until Generate is done.
	Sub string
	// Back is the page before Sub's.
	Back string
	// Gen is where Generate stands: "running", "failed" or "done". GenText
	// says why it failed.
	Gen, GenText string
	// GoOn: what Sub waited for succeeded and its next page hasn't been shown
	// yet, so the browser goes there by itself.
	GoOn bool

	HTTPSPort int
	WG        int // the tunnel's UDP port on the VPS
	Dir       string
	DirShown  string // "~/hearthgate"
	SSHPort   int
	DirErrs   []string
	PortErrs  []string
	Busy      bool // an operation runs: its buttons wait (they are in live regions)

	User   string
	SSH    *setupView // SSH setup state, for this config
	SSHOn  bool
	Target string // edge.ssh, when on
	VPS    string // the host SSH reaches, for the Install sentence
	// SSHReady: SSH access is on, or a passed test lets deploy turn it on:
	// the Install sub-step is open.
	SSHReady bool
	// SignedIn and HostFPs are what the Install sub-step says about the VPS:
	// user@host, and the host keys pinned for it.
	SignedIn  string
	HostFPs   []string
	Installed wizInstallState // the edge install, as last seen
	Out       wizOutput

	Cmds  edgeCommands
	Files []edgeFile

	Watch wizWatch
}

// The install step's sub-steps, each a page at /setup/install/<sub>. subRun is
// an old page, now part of subDownload's, which it redirects to.
const (
	subConnect  = "connect"
	subInstall  = "install"
	subGoLive   = "golive"
	subDownload = "download"
	subRun      = "run"
)

// wizSubs are the sub-steps of each path, in order.
var wizSubs = map[string][]wizStepKey{
	"ssh":    {{subConnect, "Connect"}, {subInstall, "Install"}, {subGoLive, "Go live"}},
	"manual": {{subDownload, "Copy the files"}, {subGoLive, "Go live"}},
}

var wizSubKeys = []string{subConnect, subInstall, subGoLive, subDownload, subRun}

// subPath is a sub-step's page.
func subPath(sub string) string { return stepPath(stepInstall) + "/" + sub }

// howOf is the path a sub-step is on. Go live is on the SSH path once SSH
// access is on; without a sub-step, the path asked for (SSH unless manual).
func howOf(sub string, sshOn bool, how string) string {
	switch sub {
	case subConnect, subInstall:
		return "ssh"
	case subDownload, subRun:
		return "manual"
	case subGoLive:
		if sshOn {
			return "ssh"
		}
		return "manual"
	}
	if how == "manual" {
		return "manual"
	}
	return "ssh"
}

// installDone reports whether the last edge install over SSH succeeded.
func (in *wizInstall) installDone() bool {
	return in.Installed.Seen && in.Installed.OK && !in.Installed.Running
}

// current is the sub-step to go on with on the page's path: Go live once
// the checklist is done (with fresh samples); by hand, Download; over SSH,
// Connect until a test passed (or SSH access is on), then Install until the
// install succeeded.
func (in *wizInstall) current() string {
	switch {
	case in.Watch.Done && in.Watch.Fresh:
		return subGoLive
	case in.How == "manual":
		return subDownload
	case in.installDone():
		return subGoLive
	case in.SSHReady:
		return subInstall
	}
	return subConnect
}

// goOn reports whether what Sub waited for succeeded and wz hasn't shown the
// page after it yet. t is the last SSH test.
func (in *wizInstall) goOn(wz *wizard, t *sshTest) bool {
	wz.mu.Lock()
	defer wz.mu.Unlock()
	switch in.Sub {
	case subConnect:
		return !in.SSHOn && in.SSHReady && t != nil && t.ID != wz.leftTest
	case subInstall:
		return in.installDone() && in.Installed.ID != wz.leftInstall
	}
	return false
}

// shown notes that sub's page was shown, so the page before it doesn't go on
// to it by itself again.
func (wz *wizard) shown(sub string, t *sshTest) {
	wz.mu.Lock()
	defer wz.mu.Unlock()
	switch {
	case sub == subInstall && t != nil:
		wz.leftTest = t.ID
	case sub == subGoLive:
		wz.leftInstall = wz.install.ID
	}
}

// allowed reports whether sub may be shown now: Install needs a passed test
// or SSH access, Go live over SSH a finished install.
func (in *wizInstall) allowed(sub string) bool {
	switch sub {
	case subInstall:
		return in.SSHReady
	case subGoLive:
		return in.How == "manual" || in.installDone() || (in.Watch.Done && in.Watch.Fresh)
	}
	return true
}

// place is Sub's place in its path, 0 for Generate's status page; it fills in
// Back, the page before Sub's.
func (in *wizInstall) place() int {
	subs := wizSubs[in.How]
	cur := slices.IndexFunc(subs, func(k wizStepKey) bool { return k.Key == in.Sub })
	in.Back = stepPath(stepCertificates)
	if cur > 0 {
		in.Back = subPath(subs[cur-1].Key)
	}
	return max(cur, 0)
}

// signedIn fills in SignedIn and HostFPs: the target SSH access is on for, or
// else the one the test passed with.
func (in *wizInstall) signedIn(s *server, cfg *config.Settings, t *sshTest) {
	host, port := cfg.SSHHost(), cfg.SSHPort()
	in.SignedIn = in.Target
	if !in.SSHOn {
		in.SignedIn, host, port = t.Target, hostOf(t.Target), t.Port
	}
	if data, err := s.readKnownHosts(); err == nil {
		in.HostFPs = pinnedFPs(data, host, port)
	}
}

// wizOutput is the Install sub-step's output box: the last lines of the
// install operation, the newest marked while it runs.
type wizOutput struct {
	Lines   []wizOutLine
	Running bool
	Seen    bool // the current operation is the install
}

// wizOutLine is a line of the output box; Cur marks the newest while the
// operation runs.
type wizOutLine struct {
	opLine
	Cur bool
}

// wizOutLines is how many lines the output box holds; /ops has them all.
const wizOutLines = 12

// output returns the last n lines of the current operation when it is of
// kind.
func (o *opsState) output(kind string, n int) wizOutput {
	o.mu.Lock()
	defer o.mu.Unlock()
	run := o.cur
	if run == nil || run.Kind != kind {
		return wizOutput{}
	}
	out := wizOutput{Running: run.Ended.IsZero(), Seen: true}
	lines := run.Lines[max(0, len(run.Lines)-n):]
	for i, l := range lines {
		out.Lines = append(out.Lines, wizOutLine{opLine: l, Cur: out.Running && i == len(lines)-1})
	}
	return out
}

// wizWatch is the checklist and what it adds up to.
type wizWatch struct {
	Items  []wizItem
	Done   bool
	Failed bool
	Hints  []string
	Host   string // the hostname published
	Body   string // what "<host> is live" says
	// Fresh is whether the samples behind Done were taken after the last
	// Generate finished, so they show its files at work.
	Fresh bool
	// LockHref leads to the record that lets only home get certificates, once
	// home has one from Let's Encrypt; "" when there is nothing to add.
	LockHref string
}

// wizItem is one line of the checklist. State is ok, warn, run, wait or fail.
type wizItem struct{ ID, Label, Sub, State, More string } // More: the authority's own words

// wizardInstallPage builds the install step for the page and for its live
// regions: sub-step sub, or Generate's status page with "". how is the path
// asked for when sub doesn't say. It returns an error when there is nothing
// to install: the wizard is closed, or still at the draft.
func (s *server) wizardInstallPage(csrf, sub, how, user string, zone *time.Location) (*wizPage, error) {
	ph, err := s.wizardPhase()
	if err != nil {
		return nil, err
	}
	completed := s.wizard().isCompleted()
	if ph != phaseInstall && ph != phaseGenerate && !completed {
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
	sshOn := cfg.Edge.SSH != nil
	how = howOf(sub, sshOn, how)
	dir, sshPort := s.wizard().installOptions(cfg)
	in := &wizInstall{
		How: how, Sub: sub, HTTPSPort: config.PublicHTTPSPort, WG: cfg.Edge.WireGuardPort,
		Dir: dir, DirShown: edgeDirShown(dir), SSHPort: sshPort, Busy: s.ops.running(),
		SSHOn: sshOn, Target: cfg.SSHTarget(), Cmds: manualCommands(dir, nil), Files: edgeFiles, // an install needs only up -d
	}
	cur := in.place()
	pg := &wizPage{CSRF: csrf, Step: "install", Steps: wizStepViews(how, stepInstall+cur, ph != phaseNone), File: f, Install: in}
	if len(cfg.Publish) > 0 {
		pg.Host = cfg.Publish[0].Hostname
	}
	genOp := s.ops.lastGenerate()
	genDone := (ph == phaseInstall || (ph == phaseNone && completed)) && !genOp.Running && !genOp.Failed
	switch {
	case genOp.Running:
		in.Gen = "running"
	case genOp.Failed:
		in.Gen, in.GenText = "failed", genOp.Text
	case genDone:
		in.Gen = "done"
	default:
		in.Gen, in.GenText = "failed", genOp.Text
	}
	if genDone {
		in.Watch = s.wizard().watch(cfg, how == "ssh", zone)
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
		test := s.edge().getTest()
		in.SSHReady = sshOn || test.ready(s.now())
		in.Installed = s.wizard().lastInstall()
		in.Out = s.ops.output(installKind, wizOutLines)
		in.VPS = in.SSH.THost
		if sshOn {
			in.VPS = cfg.SSHHost()
		}
		if sub == subInstall && in.SSHReady {
			in.signedIn(s, cfg, test)
		}
		in.GoOn = in.goOn(s.wizard(), test)
		if last := &pg.Steps[len(pg.Steps)-1]; sub == subGoLive && in.Watch.Done && in.Watch.Fresh {
			last.Done, last.State = true, "current, done"
		}
	}
	return pg, nil
}

// installKind is the edge install operation's kind (installSpec).
const installKind = "edge-push"

var errWizardClosed = errors.New("the setup isn't open")

func errText(err error) string {
	if err == nil {
		return "unknown error"
	}
	return err.Error()
}

// setupInstall answers GET /setup/install and /setup/install/<sub>. Until
// Generate is done /setup/install shows how it stands and the sub-steps go
// there; after, /setup/install, and a sub-step that isn't open yet, go to
// the sub-step to go on with, keeping the query (an old ?how= link picks
// the path).
func (s *server) setupInstall(w http.ResponseWriter, r *http.Request, ph wizPhase, sub string) {
	q := r.URL.Query()
	pg, err := s.wizardInstallPage(mustSession(r).csrf, sub, q.Get("how"), q.Get("user"), zoneOf(r))
	if err != nil {
		s.log.Printf("setup: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The setup can't show this step", sentence(err.Error()))
		return
	}
	in := pg.Install
	switch {
	case in.Gen != "done" && sub != "":
		http.Redirect(w, r, stepPath(stepInstall), http.StatusSeeOther)
		return
	case sub == subRun:
		http.Redirect(w, r, withQuery(subPath(subDownload), q), http.StatusSeeOther)
		return
	case in.Gen == "done" && (sub == "" || !in.allowed(sub)):
		q.Del("how")
		http.Redirect(w, r, withQuery(subPath(in.current()), q), http.StatusSeeOther)
		return
	}
	s.showWizardInstall(w, r, http.StatusOK, pg, wizMessageOf(q.Get("msg")), nil)
}

// setupInstallSub is GET /setup/install/<sub>.
func (s *server) setupInstallSub(w http.ResponseWriter, r *http.Request) {
	ph, ok := s.wizardGate(w, r)
	if !ok {
		return
	}
	if ph == phaseDraft {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	s.setupInstall(w, r, ph, strings.TrimPrefix(r.URL.Path, stepPath(stepInstall)+"/"))
}

// renderWizardInstall writes sub-step sub again with errs (a refused save
// of its Advanced fields).
func (s *server) renderWizardInstall(w http.ResponseWriter, r *http.Request, status int, sub, user string, errs fieldErrors) {
	pg, err := s.wizardInstallPage(mustSession(r).csrf, sub, "", user, zoneOf(r))
	if err != nil {
		s.log.Printf("setup: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The setup can't show this step", sentence(err.Error()))
		return
	}
	s.showWizardInstall(w, r, status, pg, nil, errs)
}

// showWizardInstall writes the install step's page pg.
func (s *server) showWizardInstall(w http.ResponseWriter, r *http.Request, status int, pg *wizPage, note *wizNote, errs fieldErrors) {
	pg.Note, pg.Errs = note, errs
	if pg.Install.Gen == "done" {
		s.wizard().shown(pg.Install.Sub, s.edge().getTest())
		if pg.Install.Watch.Done && pg.Install.Watch.Fresh {
			s.wizard().complete()
		} else {
			s.wizard().ensureWatch() // it only watches while someone looks
		}
	}
	pg.Install.DirErrs = errs.For("edge.ssh.dir")
	pg.Install.PortErrs = errs.For("edge.ssh.port")
	pg.Top = errs.Except("edge.ssh.dir", "edge.ssh.port")
	s.renderWizard(w, r, status, pg, s.liveOn("setup", map[string]string{"sub": pg.Install.Sub}))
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

// wizardLiveView is the install step's live view. Each region belongs to one
// sub-step (Generate's status page: ""), and every button whose state
// follows an operation is inside one, so it is rendered again when the
// operation moves on or ends.
func wizardLiveView() view.View[*server] {
	store := monitor.ChangeProbe | monitor.ChangeGateway | monitor.ChangeEdge
	region := func(id, tmpl, sub string, on view.Topic) view.Region[*server] {
		return view.Region[*server]{ID: id, On: on,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				if in.Params["sub"] != sub {
					return "", nil // not on this page
				}
				pg, err := s.wizardInstallPage(in.CSRF, sub, "", "", in.Zone)
				if err != nil {
					return "", nil // closed: nothing to show
				}
				if sub == subGoLive && pg.Install.Gen == "done" && pg.Install.Watch.Done && pg.Install.Watch.Fresh {
					s.wizard().complete()
				}
				return s.wizardPartial(tmpl, pg)
			}}
	}
	ops := view.TopicProgress | view.TopicPending
	return view.View[*server]{Name: "setup", Params: []string{"sub"}, Regions: []view.Region[*server]{
		region("setup-status", "wizard-status", "", ops),
		region("setup-ssh", "wizard-ssh", subConnect, ops),
		region("setup-verify", "wizard-verify", subConnect, ops),
		region("setup-run", "wizard-run", subInstall, ops),
		region("setup-out", "wizard-out", subInstall, view.TopicProgress),
		region("setup-watch", "wizard-watch", subGoLive, store|view.TopicProgress),
	}}
}

// generateNote is how the last Generate operation stands.
type generateNote struct {
	Running bool
	Failed  bool
	Text    string
}

// lastGenerate reports the current operation when it is Generate.
func (o *opsState) lastGenerate() generateNote {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cur == nil || o.cur.Kind != "generate" {
		return generateNote{}
	}
	running := o.cur.Ended.IsZero()
	return generateNote{Running: running, Failed: !running && !o.cur.OK, Text: o.cur.Result.Text}
}

// ---------------------------------------------------------------------------
// The SSH path

// wizardSubRedirect is sub-step sub's page with a query of key, value pairs.
func wizardSubRedirect(sub string, extra ...string) string {
	q := url.Values{}
	for i := 0; i+1 < len(extra); i += 2 {
		q.Set(extra[i], extra[i+1])
	}
	return withQuery(subPath(sub), q)
}

// setupSSHKey makes Hearthgate's own SSH key, which the user then authorises
// on the VPS.
func (s *server) setupSSHKey(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	if _, err := s.ensureDeployKey(); err != nil {
		s.log.Printf("setup: making the deploy key: %v", err)
		http.Redirect(w, r, wizardSubRedirect(subConnect, "msg", "key"), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, wizardSubRedirect(subConnect), http.StatusSeeOther)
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
		msg := "bad-user"
		if err != nil {
			es := err.Error()
			switch {
			case strings.Contains(es, "edge.ssh.host"):
				msg = "bad-host"
			case strings.Contains(es, "edge.ssh.port"):
				msg = "bad-port"
			case !strings.Contains(es, "edge.ssh.user") && !strings.Contains(es, "SSH user"):
				msg = "bad-ssh"
			}
		}
		http.Redirect(w, r, wizardSubRedirect(subConnect, "msg", msg, "user", user), http.StatusSeeOther)
		return
	}
	if _, err := s.ensureDeployKey(); err != nil {
		http.Redirect(w, r, wizardSubRedirect(subConnect, "msg", "key"), http.StatusSeeOther)
		return
	}
	s.startEdgeOpTo(w, r, s.sshTestSpec(cand), wizardSubRedirect(subConnect, "user", user))
}

// setupSSHTrust saves the host key the test saw when it differs from the
// pinned one ("It matches: trust it").
func (s *server) setupSSHTrust(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	switch err := s.trustTest(r.PostFormValue("test")); {
	case errors.Is(err, errNoPassedTest):
		http.Redirect(w, r, wizardSubRedirect(subConnect, "msg", "test-first"), http.StatusSeeOther)
	case errors.Is(err, errStaleTest):
		s.message(w, r, http.StatusConflict, "Nothing was trusted", "The key you were shown isn’t the one from the latest connection test: go back and compare the key shown now.")
	case err != nil:
		s.log.Printf("setup: saving the host key: %v", err)
		s.message(w, r, http.StatusInternalServerError, "Not saved", "The host key couldn't be saved in known_hosts.")
	default:
		http.Redirect(w, r, wizardSubRedirect(subConnect, "msg", "trusted"), http.StatusSeeOther)
	}
}

// setupSSHCancel forgets the test ("It doesn't match"): nothing was saved.
func (s *server) setupSSHCancel(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	s.edge().setTest(nil)
	http.Redirect(w, r, wizardSubRedirect(subConnect, "msg", "mismatch"), http.StatusSeeOther)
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
			http.Redirect(w, r, wizardSubRedirect(subConnect, "msg", "test-first"), http.StatusSeeOther)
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
	s.startEdgeOpTo(w, r, s.installSpec(false, installAnswer(r), "/setup/ssh/deploy"), wizardSubRedirect(subInstall))
}

// setupWatch is "Keep watching": the watch starts over, on Go live.
func (s *server) setupWatch(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	wz := s.wizard()
	wz.mu.Lock()
	wz.edgeSince, wz.tunnelSince = time.Time{}, time.Time{}
	wz.mu.Unlock()
	wz.ensureWatch()
	http.Redirect(w, r, wizardSubRedirect(subGoLive), http.StatusSeeOther)
}

// ---------------------------------------------------------------------------
// Watching for the edge

// wizInstallState is the install operation as the checklist last saw it.
type wizInstallState struct {
	ID                string // the operation's
	Seen, Running, OK bool
	Text              string
	More              string // the detail behind Text
	Replace           string // where "Replace them and install" posts, when the install asks
	TakeOver          string // the other Hearthgate the files are from, or ""
}

// installState reads the current operation when it is the edge install, and
// remembers how it ended, so a later operation doesn't erase it. The caller
// holds wz.mu.
func (wz *wizard) installState(o *opsState) wizInstallState {
	o.mu.Lock()
	cur := o.cur
	var st wizInstallState
	if cur != nil && cur.Kind == installKind {
		st = wizInstallState{ID: cur.ID, Seen: true, Running: cur.Ended.IsZero(), OK: cur.OK, Text: cur.Result.Text, More: cur.Result.More, Replace: cur.Result.Replace, TakeOver: cur.Result.TakeOver}
	}
	o.mu.Unlock()
	if st.Seen {
		wz.install = st
	}
	return wz.install
}

// lastInstall is installState for a caller that doesn't hold wz.mu.
func (wz *wizard) lastInstall() wizInstallState {
	wz.mu.Lock()
	defer wz.mu.Unlock()
	return wz.installState(wz.s.ops)
}

// watchInput is everything the checklist is made from.
type watchInput struct {
	Cfg  *config.Settings
	Host string
	SSH  bool
	Now  time.Time

	Probe  monitor.ProbeSample
	HasPro bool // a fresh probe of Host
	GW     monitor.GatewaySample
	HasGW  bool // a fresh probe through the tunnel

	// EdgeSince and TunnelSince: when the edge was first seen answering and
	// the tunnel first seen up; zero while they aren't.
	EdgeSince, TunnelSince time.Time

	// Held while caddy.json asks for no certificate yet; Cert is what
	// Caddy's TLS log says about Host.
	Held bool
	Cert project.CertLog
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
// answer through the tunnel.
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

// watchItems is the checklist: the three things home can see, each waiting
// for the one before. (The install itself is the sub-step before.)
func watchItems(in watchInput) []wizItem {
	cfg := in.Cfg
	var items []wizItem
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
	tun := wizItem{ID: "tunnel", Label: "Home’s tunnel is up", State: "run", Sub: "waiting for the tunnel to come up"}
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
	cert := wizItem{ID: "cert", Label: "Certificate for " + host, State: "run", Sub: askingText(cfg.TLS.CA, host)}
	if in.Held {
		cert.Sub = "Caddy asks for it once the edge answers and the tunnel is up"
	}
	// Caddy's own reason, from a try made since the tunnel came up.
	cause, raw, hasCause := "", "", false
	if !in.TunnelSince.IsZero() && !in.Cert.ErrAt.Before(in.TunnelSince) {
		cause, raw, hasCause = project.CertCause(in.Cert, host, cfg.TLS.CA, in.Now)
	}
	switch {
	case in.HasPro && certAnswers(in.Probe):
		cert.State = "ok"
		cert.Sub = certText(cfg.TLS.CA, in.Probe.CertExpiry, in.Now)
	case in.HasPro && cfg.TLS.CA != config.CAInternal && (in.Probe.DNS == monitor.DNSElsewhere || in.Probe.DNS == monitor.DNSMissing):
		cert.State, cert.Sub = "warn", "not yet: Let’s Encrypt needs DNS pointing at "+cfg.Edge.Address
	case hasCause && in.Cert.RateLimited(in.Now):
		cert.State, cert.Sub, cert.More = "fail", cause, raw
	case !in.TunnelSince.IsZero() && in.Now.Sub(in.TunnelSince) >= wizCertGrace:
		cert.State, cert.Sub = "fail", "no certificate "+span(in.Now.Sub(in.TunnelSince))+" after the tunnel came up"
		if f := in.Probe.Finding; hasCause {
			cert.Sub, cert.More = cause, raw
		} else if in.HasPro && f != nil && f.Hop == project.HopCertificate {
			cert.Sub = f.Message
		}
	case hasCause:
		cert.Sub, cert.More = cause, raw
	}
	add(cert)
	return items
}

// askingText is the certificate row while Caddy asks for it.
func askingText(ca, host string) string {
	switch ca {
	case config.CAInternal:
		return "Caddy is making " + host + "’s certificate"
	case config.CALetsEncryptStaging:
		return "Asking Let’s Encrypt (practice) for " + host + "’s certificate"
	}
	return "Asking Let’s Encrypt for " + host + "’s certificate"
}

func certText(ca string, expiry, now time.Time) string {
	days := int(expiry.Sub(now).Hours() / 24)
	switch ca {
	case config.CAInternal:
		return "self-signed by Caddy’s own certificate authority, expires in " + days2(days)
	case config.CALetsEncryptStaging:
		return "issued by Let’s Encrypt (practice), expires in " + days2(days)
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
func (wz *wizard) watch(cfg *config.Settings, ssh bool, zone *time.Location) wizWatch {
	s := wz.s
	now := s.nowIn(zone)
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
		s.ops.settleTunnelWait(in.GW) // an install that only timed out waiting for home ended well
	}
	// The path exists, so Caddy's first try can succeed.
	if edgeOK && tunOK {
		s.releaseCaddyHold("the edge answers and the tunnel is up")
	}
	in.Held = s.dir != "" && s.ops.project().CaddyHeld()
	in.Cert = certLogs(cfg)[in.Host]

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
	wz.installState(s.ops) // remembered for the Install sub-step
	genEnd := wz.genEnd
	wz.mu.Unlock()
	if genEnd.IsZero() {
		genEnd = s.edgeAppliedAt()
	}

	items := watchItems(in)
	out := wizWatch{Items: items}
	out.Fresh = !genEnd.IsZero() && in.HasPro && in.HasGW && !in.Probe.At.Before(genEnd) && !in.GW.At.Before(genEnd)
	out.Done = true
	certWarn := false
	for _, it := range items {
		if it.State != "ok" && it.State != "warn" {
			out.Done = false
		}
		if it.State == "fail" && it.ID == "tunnel" {
			out.Failed = true
		}
		certWarn = certWarn || (it.ID == "cert" && it.State == "warn")
		if it.ID == "cert" && it.State == "ok" && cfg.TLS.CA == config.CALetsEncrypt &&
			s.hostLock(in.Host, s.acmeAccount()) != project.CAARight {
			out.LockHref = s.lockHref(in.Host)
		}
	}
	if out.Failed {
		out.Hints = project.TunnelHints(cfg)
	}
	out.Host = in.Host
	if out.Done {
		out.Body = "Visitors reach it through " + cfg.Edge.Address + "."
		if len(cfg.Publish) > 0 {
			out.Body = "Visitors reach " + cfg.Publish[0].Target.String() + " through " + cfg.Edge.Address + "."
		}
		if certWarn {
			out.Body += " Its certificate comes once DNS points at the VPS."
		}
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
	wz.watching = wz.s.goBG(func() { wz.watchLoop(wz.kickEvery) })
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
			if w := wz.watch(cfg, cfg.Edge.SSH != nil, nil); !w.Done || !w.Fresh {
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
	if w := wz.watch(cfg, false, nil); !w.Done || !w.Fresh {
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
	already := wz.completed
	wz.completed = true
	wz.mu.Unlock()
	if already && !wz.s.wizardMarked() {
		return
	}
	wz.s.releaseCaddyHold("the setup is done") // already released at Go live, unless it failed then
	if err := wz.s.state.Remove(fileWizardRun); err != nil && !errors.Is(err, fs.ErrNotExist) {
		wz.s.log.Printf("setup: %v", err)
	}
	wz.s.startWatching()
}

// edgeAppliedAt returns edge-applied.json's timestamp when wz.genEnd is zero
// (for example, after a container restart mid-install).
func (s *server) edgeAppliedAt() time.Time {
	if s.state == nil {
		return time.Time{}
	}
	data, err := readRegularLimit(s.state, fileEdgeApplied, maxEdgeApplied)
	if err != nil {
		return time.Time{}
	}
	var rec edgeAppliedRecord
	if json.Unmarshal(data, &rec) != nil {
		return time.Time{}
	}
	return rec.At
}

func (wz *wizard) isCompleted() bool {
	wz.mu.Lock()
	defer wz.mu.Unlock()
	return wz.completed
}
