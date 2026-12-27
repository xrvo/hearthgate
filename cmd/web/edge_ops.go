// What the Edge page runs: start, stop and restart the edge, install its
// files ("Install the edge files", "Update the edge to match"), ask it for
// its status, read its logs, and run the checks.
//
// Every one of them is an operation: it holds the OpLock the edge poll waits
// on, shows in the progress strip, and builds its own SSH client (a
// remote.Client is never shared by concurrent operations). Output from the
// edge is attacker-controlled: it reaches the page only cleaned
// (remote.Clean, ANSI colours stripped), capped (capLine) and escaped
// (html/template), and is never parsed into an action.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

func init() {
	addRoute("POST", "/edge/check", (*server).edgeCheckPost)
	addSSHRoute("POST", "/edge/up", (*server).edgeUpPost)
	addSSHRoute("POST", "/edge/down", (*server).edgeDownPost)
	addSSHRoute("POST", "/edge/restart", (*server).edgeRestartPost)
	addSSHRoute("POST", "/edge/push", (*server).edgePushPost)
	addSSHRoute("POST", "/edge/status", (*server).edgeStatusPost)
	addSSHRoute("POST", "/edge/logs", (*server).edgeLogsPost)
}

// The edge's logs: how many lines are asked for, and kept.
const (
	edgeLogTail     = 200
	edgeLogMaxLines = 500
)

// edgeSteps are the parts of the Edge page's operations that leave the
// process; tests replace them.
type edgeSteps struct {
	compose func(ctx context.Context, c *remote.Client, cfg *config.Settings, p project.Progress, action string) error
	// send installs or updates the edge with edge's files (by path in the
	// edge directory), sending only those that differ, after asking
	// what the edge directory holds (project.SendEdge).
	send       func(ctx context.Context, c *remote.Client, cfg *config.Settings, edge render.Files, owner project.EdgeOwner, step string, p project.Progress) (*project.EdgeSend, error)
	waitTunnel func(ctx context.Context, c *remote.Client, cfg *config.Settings, wait time.Duration, p project.Progress) error
	logs       func(ctx context.Context, c *remote.Client, cfg *config.Settings, service string, tail int, p project.Progress) error
	query      func(ctx context.Context, c *remote.Client, cfg *config.Settings, paths []string) (*project.EdgeState, error)
	preflight  func(ctx context.Context, c *remote.Client, cfg *config.Settings, onFinding func(project.Finding)) []project.Finding
	probeHome  func(ctx context.Context, c *remote.Client, cfg *config.Settings, onFinding func(project.Finding)) []project.Finding
	// capture is the connection test's first contact: the host key
	// the VPS presents, without signing in.
	capture func(ctx context.Context, c *remote.Client) (*remote.HostKey, error)
	// public runs the checks that need no SSH: DNS and the public endpoints.
	public func(ctx context.Context, cfg *config.Settings, p project.Progress)
}

func defaultEdgeSteps() edgeSteps {
	return edgeSteps{
		compose: func(ctx context.Context, c *remote.Client, cfg *config.Settings, p project.Progress, action string) error {
			switch action {
			case "up":
				return project.EdgeUp(ctx, c, cfg, p)
			case "down":
				return project.EdgeDown(ctx, c, cfg, p)
			case "restart":
				return project.EdgeRestart(ctx, c, cfg, p)
			}
			return fmt.Errorf("unknown edge action %q", action)
		},
		send: func(ctx context.Context, c *remote.Client, cfg *config.Settings, edge render.Files, owner project.EdgeOwner, step string, p project.Progress) (*project.EdgeSend, error) {
			return project.SendEdge(ctx, c, cfg, edge, owner, step, p)
		},
		waitTunnel: project.WaitForTunnel,
		logs: func(ctx context.Context, c *remote.Client, cfg *config.Settings, service string, tail int, p project.Progress) error {
			return project.EdgeLogs(ctx, c, cfg, service, tail, false, p)
		},
		query: func(ctx context.Context, c *remote.Client, cfg *config.Settings, paths []string) (*project.EdgeState, error) {
			return project.QueryEdge(ctx, c, cfg, paths)
		},
		preflight: func(ctx context.Context, c *remote.Client, cfg *config.Settings, on func(project.Finding)) []project.Finding {
			return project.PreflightEdge(ctx, c, cfg, on)
		},
		probeHome: func(ctx context.Context, c *remote.Client, cfg *config.Settings, on func(project.Finding)) []project.Finding {
			return project.ProbeHome(ctx, c, cfg, on)
		},
		capture: func(ctx context.Context, c *remote.Client) (*remote.HostKey, error) { return c.CaptureHostKey(ctx) },
		public:  func(ctx context.Context, cfg *config.Settings, p project.Progress) { runChecks(ctx, cfg, nil, p) },
	}
}

// edgeState is what the Edge page remembers between requests: the last
// connection test, the last answer from the edge and the last logs. In
// memory only.
type edgeState struct {
	steps edgeSteps

	mu     sync.Mutex
	test   *sshTest
	status *edgeStatus
	logs   *edgeLogs
	// sentAt is when the edge last took this Hearthgate's files, and other
	// the other Hearthgate an install found there at otherAt (edge_owner.go).
	sentAt  time.Time
	other   string
	otherAt time.Time
	// changedAt is when an operation last changed what the edge runs, and
	// settledAt when the edge has had time to follow (edge_owner.go).
	changedAt, settledAt time.Time
}

// edgeStatus is the edge's last answer to "Ask the edge" or the checks.
type edgeStatus struct {
	At       time.Time
	Findings []project.Finding
	Running  map[string]bool // nil when the edge couldn't be asked
}

// edgeLogs is the last logs read from the edge: cleaned, capped lines.
type edgeLogs struct {
	Service string
	At      time.Time
	Lines   []string
	Dropped int
}

func (s *server) edge() *edgeState {
	return part(s, &s.parts.edge, func() *edgeState { return &edgeState{steps: defaultEdgeSteps()} })
}

func (es *edgeState) getTest() *sshTest {
	es.mu.Lock()
	defer es.mu.Unlock()
	return es.test
}

func (es *edgeState) setTest(t *sshTest) {
	es.mu.Lock()
	es.test = t
	es.mu.Unlock()
}

// finishTest records res as the result of the test it has the ID of, unless
// that test was cancelled or replaced while it ran.
func (es *edgeState) finishTest(res *sshTest) {
	es.mu.Lock()
	if es.test != nil && es.test.ID == res.ID {
		es.test = res
	}
	es.mu.Unlock()
}

// abortTest ends the unfinished test id as not passed, with msg. It does
// nothing to a test that is finished, cancelled or replaced.
func (es *edgeState) abortTest(id uint64, msg string) {
	es.mu.Lock()
	if t := es.test; t != nil && t.ID == id && !t.Done {
		failed := *t
		failed.Done, failed.Passed, failed.Err = true, false, msg
		failed.seal()
		es.test = &failed
	}
	es.mu.Unlock()
}

func (es *edgeState) setStatus(st *edgeStatus) {
	es.mu.Lock()
	es.status = st
	es.mu.Unlock()
}

// ---------------------------------------------------------------------------
// Edge output as text

// reANSI matches terminal escape sequences, and the SGR colour codes
// remote.Clean leaves behind once it has removed their ESC.
var reANSI = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b.|\[[0-9;]{0,16}m`)

// edgeText makes one line from the edge safe to keep: escape sequences and
// control characters gone, invalid UTF-8 replaced, cut to opMaxLineRune.
// html/template escapes it when shown.
func edgeText(s string) string {
	return capLine(remote.Clean(reANSI.ReplaceAllString(s, "")))
}

func (l *edgeLogs) add(line string) {
	var n int
	l.Lines, n = keepLast(l.Lines, edgeText(line), edgeLogMaxLines)
	l.Dropped += n
}

// ---------------------------------------------------------------------------
// Starting operations

// startEdgeOp starts spec and returns to the Edge page, where the strip
// follows it.
func (s *server) startEdgeOp(w http.ResponseWriter, r *http.Request, spec opSpec) {
	s.startEdgeOpTo(w, r, spec, "/edge")
}

func (s *server) startEdgeOpTo(w http.ResponseWriter, r *http.Request, spec opSpec, back string) {
	if _, err := s.ops.start(spec); err != nil {
		s.message(w, r, http.StatusConflict, "Another operation is running",
			"Only one operation runs at a time. Wait for the one at the top of the page to finish, or cancel it, then try again.")
		return
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// sshConfig reads hearthgate.yml for an operation that needs SSH.
func (s *server) sshConfig() (*config.Settings, error) {
	cfg, err := readConfig(s.dir)
	if err != nil {
		return nil, err
	}
	if cfg.Edge.SSH == nil {
		return nil, errors.New("SSH access is off")
	}
	return cfg, nil
}

// client is a new SSH client for one operation; callers Close it.
func (s *server) client(cfg *config.Settings) *remote.Client {
	return s.ops.project().Client(cfg, s.ops.keys(), nil)
}

// kickEdgePoll asks the sampler for a fresh edge poll after an operation
// changed the edge.
func (s *server) kickEdgePoll() {
	if s.control != nil {
		s.control.Kick(monitor.SourceEdge)
	}
}

// sshSpec wraps an operation that needs SSH: it reads the config, builds the
// client, and kicks the edge poll afterwards. Turning SSH access off cancels
// it.
func (s *server) sshSpec(spec opSpec, run func(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress) (opResult, error)) opSpec {
	spec.SSH = true
	spec.Run = func(ctx context.Context, p project.Progress) (opResult, error) {
		cfg, err := s.sshConfig()
		if err != nil {
			return opResult{Link: "/edge"}, err
		}
		c := s.client(cfg)
		defer s.kickEdgePoll()
		return run(ctx, cfg, c, p)
	}
	return spec
}

// ---------------------------------------------------------------------------
// Start, stop, restart

var composeActions = map[string]struct{ step, title, running, done string }{
	"up":      {"edge-up", "Start the edge stack", "Starting the edge", "The edge is running"},
	"down":    {"edge-down", "Stop the edge stack", "Stopping the edge", "The edge is stopped"},
	"restart": {"edge-restart", "Restart the edge stack", "Restarting the edge", "The edge restarted"},
}

func (s *server) composeSpec(action string) opSpec {
	a := composeActions[action]
	return s.sshSpec(opSpec{Kind: "edge-" + action, Title: a.running, Done: a.done,
		Steps: []opStep{{Key: a.step, Title: a.title}}},
		func(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress) (opResult, error) {
			if err := s.edge().steps.compose(ctx, c, cfg, p, action); err != nil {
				return opResult{Link: "/edge"}, err
			}
			s.edge().changed(s.now(), tunnelSettle)
			if action == "down" {
				return opResult{Text: "Every published hostname is offline until you start the edge again. Nothing was deleted."}, nil
			}
			return opResult{}, nil
		})
}

func (s *server) edgeUpPost(w http.ResponseWriter, r *http.Request) {
	s.startEdgeOp(w, r, s.composeSpec("up"))
}

func (s *server) edgeRestartPost(w http.ResponseWriter, r *http.Request) {
	s.startEdgeOpTo(w, r, s.composeSpec("restart"), "/edge#edge-state")
}

// edgeDownPost stops the edge, only from the confirmation (confirm=stop),
// which says every hostname goes offline.
func (s *server) edgeDownPost(w http.ResponseWriter, r *http.Request) {
	if r.PostFormValue("confirm") != "stop" {
		http.Redirect(w, r, "/edge?confirm=stop&msg=stop-first#stop", http.StatusSeeOther)
		return
	}
	s.startEdgeOp(w, r, s.composeSpec("down"))
}

// ---------------------------------------------------------------------------
// Install the edge files

// pushSpec installs the edge files as the last Apply rendered them
// (edge-applied.json), sending only those that differ on the edge, and
// waits for home to connect when the tunnel restarted. update retitles it
// "Update the edge to match": the edge drifted from what Hearthgate wrote,
// or runs older images.
func (s *server) pushSpec(update bool) opSpec {
	return s.installSpec(update, project.EdgeOwner{}, "/edge/push")
}

// installSpec is pushSpec with the user's answer (its Replace and TakeOver)
// to an edge directory holding files Hearthgate didn't put there. When it
// stops to ask, its result offers that, posting to from.
func (s *server) installSpec(update bool, answer project.EdgeOwner, from string) opSpec {
	title, done, kind := "Installing the edge files", "The edge has the current files", "edge-push"
	if update {
		title, done, kind = "Updating the edge", "The edge matches home", "edge-update"
	}
	if answer.TakeOver != "" {
		title, done = "Taking over the edge", "The edge is this Hearthgate’s now"
	}
	return s.sshSpec(opSpec{Kind: kind, Title: title, Done: done,
		Steps: []opStep{{Key: stepPush, Title: "Update the edge"}, {Key: stepWaitTunnel, Title: "Wait for home to connect"}}},
		func(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress) (res opResult, err error) {
			bundle, err := s.readEdgeFiles()
			if err != nil {
				return opResult{}, err
			}
			// As with an Apply: until a probe has seen the new files, the pages
			// don't offer this update again.
			s.ops.beginEdgeUpdate()
			s.ops.notify(view.TopicProgress)
			ok := false
			defer func() {
				s.ops.endEdgeUpdate(ok)
				if ok && s.control != nil {
					s.control.Kick(monitor.SourceGateway)
				}
			}()
			res, err = s.installEdge(ctx, cfg, c, bundle, answer, from, p)
			ok = err == nil
			return res, err
		})
}

// The steps of sending the edge its files.
const (
	stepPush       = "push"
	stepWaitTunnel = "wait-tunnel"
)

// installEdge sends bundle (paths relative to the edge directory), records
// what the edge has, and waits for the tunnel when it restarted. An edge
// directory holding files Hearthgate didn't put there stops it, unless
// answer covers them, with a result that asks, posting to from.
func (s *server) installEdge(ctx context.Context, cfg *config.Settings, c *remote.Client, bundle render.Files, answer project.EdgeOwner, from string, p project.Progress) (opResult, error) {
	res, err := s.sendEdgeFiles(ctx, cfg, c, bundle, answer, stepPush, p)
	if taken := (*project.EdgeDirTaken)(nil); errors.As(err, &taken) {
		return opResult{Replace: from, TakeOver: taken.Owner}, err
	}
	if err != nil {
		return opResult{Link: "/edge"}, err
	}
	if !res.RestartsTunnel() {
		return opResult{}, nil
	}
	if err := s.waitEdgeTunnel(ctx, cfg, c, p); err != nil {
		if ctx.Err() != nil {
			return opResult{}, ctx.Err()
		}
		return opResult{Link: "/edge"}, errors.New("home has not connected to the edge, which has its files and runs\nThe output lists the possible causes.")
	}
	return opResult{}, nil
}

// sendEdgeFiles sends the edge bundle's files that differ there, then
// marks the files the edge has now, sent or already there, in
// edge-copied.json. Its error says whether the edge took the files; it is a
// *project.EdgeDirTaken when the edge directory holds files Hearthgate
// didn't put there and answer doesn't cover them. The edge directory is marked with
// Hearthgate's deploy key fingerprint, which tells its own installs apart.
func (s *server) sendEdgeFiles(ctx context.Context, cfg *config.Settings, c *remote.Client, bundle render.Files, answer project.EdgeOwner, step string, p project.Progress) (*project.EdgeSend, error) {
	id, err := s.edgeOwnerID()
	if err != nil {
		return nil, err
	}
	owner := project.EdgeOwner{ID: id, Replace: answer.Replace, TakeOver: answer.TakeOver}
	res, err := s.edge().steps.send(ctx, c, cfg, bundle, owner, step, p)
	if res != nil {
		if has := res.Has(); len(has) > 0 {
			if _, merr := s.markEdgeCopied(bundle, has, markedByPush); merr != nil {
				s.log.Printf("saving %s: %v", fileEdgeCopied, merr)
			}
		}
	}
	if taken := (*project.EdgeDirTaken)(nil); errors.As(err, &taken) && taken.Owner != "" {
		s.edge().foundOther(taken.Owner, s.now())
	} else if err == nil {
		s.edge().tookEdge(s.now())
	}
	return res, err
}

// edgeOwnerID is this Hearthgate's ID on the edge: its deploy key's
// fingerprint.
func (s *server) edgeOwnerID() (string, error) {
	k, err := s.readDeployKey()
	if err != nil {
		return "", fmt.Errorf("Hearthgate's SSH key can't be read: %w", err)
	}
	return strings.TrimPrefix(k.Fingerprint, "ED25519 "), nil
}

// waitEdgeTunnel waits for home to connect to the edge after a send that
// started or restarted the edge's WireGuard, with the hints when it doesn't.
func (s *server) waitEdgeTunnel(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress) error {
	err := s.edge().steps.waitTunnel(ctx, c, cfg, tunnelWait, p)
	if err != nil && ctx.Err() == nil {
		for _, h := range project.TunnelHints(cfg) {
			p.Emit(project.Event{Kind: project.EventLog, Step: stepWaitTunnel, Text: "- " + h})
		}
	}
	return err
}

// sendEdgeOverSSH is Apply's edge half: with SSH on, it sends
// the edge the files Apply just kept and runs what they need, then waits
// for home to connect when the tunnel restarted. A tunnel that doesn't come
// back is left to the checks after it. Without SSH it is the manual path.
// Its error tells how it stopped (stopOf with ctx): it failed, the VPS
// didn't finish in time, or the user cancelled it or turned SSH off.
// On error, the bool reports whether files were copied onto the edge and not
// already restored there (so Apply knows whether to roll back the edge).
func sendEdgeOverSSH(ctx context.Context, o *opsState, pd *pending, p project.Progress) (bool, error) {
	if pd.cfg.Edge.SSH == nil {
		return false, nil
	}
	s := o.s
	if now, err := readConfig(s.dir); err == nil && now.Edge.SSH == nil {
		return false, errSSHOff // since the changes were reviewed
	}
	c := s.client(pd.cfg)
	res, err := s.sendEdgeFiles(ctx, pd.cfg, c, pd.plan.Files.WithPrefix(render.EdgePrefix), project.EdgeOwner{TakeOver: pd.takeOver}, stepEdge, p)
	if err != nil {
		edgeModified := res != nil && res.Copied && !(res.Restored && len(res.Sent) == 1 && res.Sent[0] == "nginx/nginx.conf")
		return edgeModified, err
	}
	if pd.edgeTook != nil { // SE4: home's half of the tunnel follows the VPS's
		if err := pd.edgeTook(); err != nil {
			return true, err
		}
	}
	if res.RestartsTunnel() && s.waitEdgeTunnel(ctx, pd.cfg, c, p) != nil && ctx.Err() == nil {
		p.Emit(project.Event{Kind: project.EventLog, Step: stepWaitTunnel, Text: "Home hasn't connected yet; the checks below say more."})
	}
	o.doneWithSSH() // the checks after it need none
	return true, ctx.Err()
}

// rollbackEdgeOverSSH sends prev (the previous edge files from before Apply)
// back to the edge over SSH after a stopped Apply. ctx outlives the
// operation's cancel, but not SSH access: it sends nothing once that is off.
func rollbackEdgeOverSSH(ctx context.Context, o *opsState, cfg *config.Settings, prev render.Files, p project.Progress) error {
	if cfg.Edge.SSH == nil {
		return nil
	}
	s := o.s
	ctx, done := o.untilSSHOff(ctx)
	defer done()
	c := s.client(cfg)
	_, err := s.sendEdgeFiles(ctx, cfg, c, prev, project.EdgeOwner{}, stepEdge, p)
	if errors.Is(context.Cause(ctx), errSSHOff) {
		return errSSHOff
	}
	return err
}

// edgePushPost installs the edge files; confirm=replace, or takeover naming
// the other Hearthgate, is the answer to the question an install asks when
// the edge directory holds files Hearthgate didn't put there. The install
// looks at the directory again.
func (s *server) edgePushPost(w http.ResponseWriter, r *http.Request) {
	s.startEdgeOp(w, r, s.installSpec(r.PostFormValue("update") == "1", installAnswer(r), "/edge/push"))
}

func installAnswer(r *http.Request) project.EdgeOwner {
	return project.EdgeOwner{Replace: r.PostFormValue("confirm") == "replace", TakeOver: takeOverForm(r)}
}

// ---------------------------------------------------------------------------
// Ask the edge

func (s *server) statusSpec() opSpec {
	return s.sshSpec(opSpec{Kind: "edge-status", Title: "Asking the edge", Done: "Asked the edge",
		Steps: []opStep{{Key: "edge", Title: "Edge"}}},
		func(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress) (opResult, error) {
			s.inspectEdge(ctx, cfg, c, p)
			if ctx.Err() != nil {
				return opResult{}, ctx.Err()
			}
			if fails := s.ops.fails(); fails > 0 {
				return opResult{Failed: true, FailTitle: "The edge has " + plural(fails, "problem"),
					Text: s.ops.firstFail(), More: "Later problems often follow from the first one, so start there."}, nil
			}
			return opResult{}, nil
		})
}

func (s *server) edgeStatusPost(w http.ResponseWriter, r *http.Request) {
	s.startEdgeOpTo(w, r, s.statusSpec(), "/edge#edge-state")
}

// inspectEdge asks the edge what it runs and reports it as the status check
// does, keeping the result for the page. It returns the edge's state, nil
// when the edge couldn't be asked.
func (s *server) inspectEdge(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress) *project.EdgeState {
	es := s.edge()
	const step = "edge"
	p.Emit(project.Event{Kind: project.EventStep, Step: step, Title: "Edge (" + cfg.SSHTarget() + ")"})
	report := project.FindingsTo(p, step)
	bundle, berr := s.readEdgeFiles()
	var paths []string
	if berr == nil {
		paths = bundle.Paths()
	}
	st, err := es.steps.query(ctx, c, cfg, paths)
	var fs []project.Finding
	if err != nil {
		fs = []project.Finding{{Hop: project.HopEdge, Status: project.StatusFail, Message: "could not ask the edge", Detail: err.Error()}}
		st = nil
	} else {
		age, herr := st.HandshakeAge()
		fs = edgeStateFindings(cfg, st, age, herr, bundle, berr == nil, s.othersEdge(st.Owner))
		if berr == nil && st.Installed && len(project.Differing(bundle, st.Files)) == 0 {
			s.markEdgeCopied(bundle, bundle.Paths(), markedByPoll)
		}
	}
	for _, f := range fs {
		report(f)
	}
	rec := &edgeStatus{At: s.now(), Findings: fs}
	if st != nil {
		rec.Running = map[string]bool{}
		for k, v := range st.Running {
			rec.Running[k] = v
		}
	}
	es.setStatus(rec)
	return st
}

// othersEdge reports whether owner, an ID the edge gave, is another
// Hearthgate's.
func (s *server) othersEdge(owner string) bool {
	id, err := s.edgeOwnerID()
	return err == nil && owner != "" && owner != id
}

// edgeStateFindings is the report of the edge, with the page's actions as
// hints. age and herr are its last handshake's age, or why there is none.
// compare is false when the edge files at home can't be read; other says
// another Hearthgate installed the edge last.
func edgeStateFindings(cfg *config.Settings, st *project.EdgeState, age time.Duration, herr error, bundle render.Files, compare, other bool) []project.Finding {
	var out []project.Finding
	add := func(hop project.Hop, status project.Status, msg string, hints ...string) {
		out = append(out, project.Finding{Hop: hop, Status: status, Message: msg, Hints: hints})
	}
	if !st.Installed {
		add(project.HopEdge, project.StatusFail, fmt.Sprintf("the edge is not installed: there is no bundle in %s on the VPS", cfg.SSHDir()),
			"install and start it: Install the edge files, under Remote control")
		return out
	}
	lastStopped := -1
	for _, svc := range project.EdgeServices {
		if st.Running[svc] {
			add(project.HopEdge, project.StatusOK, svc+" container is running")
		} else {
			add(project.HopEdge, project.StatusFail, svc+" container is not running")
			lastStopped = len(out) - 1
		}
	}
	if lastStopped >= 0 {
		out[lastStopped].Hints = []string{"start the edge: Start the edge, under Remote control", "if it stops again, read its logs there to see why"}
	}
	differ := project.Differing(bundle, st.Files)
	other = other && compare && len(differ) > 0
	switch {
	case !compare:
		add(project.HopNone, project.StatusSkip, "cannot compare the edge with home until the edge files are generated")
	case other:
		add(project.HopNone, project.StatusFail, "another Hearthgate installed the edge, with files and keys of its own",
			"take it over: Take over the edge, at the top of the Edge page")
	case len(differ) > 0:
		add(project.HopNone, project.StatusFail,
			fmt.Sprintf("the edge differs from what Hearthgate wrote: %s there (%s)", filesDiffer(len(differ)), strings.Join(differ, ", ")),
			"send it the files Hearthgate wrote: Update the edge to match, under Remote control")
	default:
		add(project.HopNone, project.StatusOK, "the edge has the configuration generated at home")
	}
	switch {
	case other:
		add(project.HopTunnel, project.StatusSkip, "tunnel: not checked, since the edge has the other Hearthgate's keys")
	case !st.Running["wireguard"]:
		add(project.HopTunnel, project.StatusSkip, "tunnel: not checked while the wireguard container is stopped")
	case herr != nil:
		add(project.HopTunnel, project.StatusFail, "tunnel: "+herr.Error(), project.TunnelHints(cfg)...)
	case age > project.MaxHandshakeAge:
		add(project.HopTunnel, project.StatusFail, fmt.Sprintf("tunnel: last handshake was %s ago; home is not connected", age.Round(time.Second)), project.TunnelHints(cfg)...)
	default:
		add(project.HopTunnel, project.StatusOK, fmt.Sprintf("tunnel: home is connected, last handshake %s ago", age.Round(time.Second)))
	}
	return out
}

// ---------------------------------------------------------------------------
// Logs

func (s *server) logsSpec(service string) opSpec {
	return s.sshSpec(opSpec{Kind: "edge-logs", Title: "Reading the " + service + " logs", Done: "Read the " + service + " logs",
		Steps: []opStep{{Key: "edge-logs", Title: "Edge logs"}}},
		func(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress) (opResult, error) {
			logs := &edgeLogs{Service: service, At: s.now()}
			var mu sync.Mutex
			capture := project.Progress(func(e project.Event) {
				if e.Kind == project.EventLog && e.Edge {
					mu.Lock()
					logs.add(e.Text)
					mu.Unlock()
					return
				}
				p.Emit(e)
			})
			err := s.edge().steps.logs(ctx, c, cfg, service, edgeLogTail, capture)
			mu.Lock()
			es := s.edge()
			es.mu.Lock()
			es.logs = logs
			es.mu.Unlock()
			n := len(logs.Lines)
			mu.Unlock()
			if err == nil {
				err = ctx.Err() // reading ends without an error when it is cancelled
			}
			if err != nil {
				return opResult{Link: "/edge"}, err
			}
			return opResult{Text: fmt.Sprintf("%s, shown under Logs on the Edge page.", plural(n, "line")), Link: "/edge"}, nil
		})
}

func (s *server) edgeLogsPost(w http.ResponseWriter, r *http.Request) {
	service := r.PostFormValue("service")
	if !slices.Contains(project.EdgeServices, service) {
		http.Redirect(w, r, "/edge?msg=no-service", http.StatusSeeOther)
		return
	}
	s.startEdgeOpTo(w, r, s.logsSpec(service), "/edge#edge-logs")
}

// ---------------------------------------------------------------------------
// Checks

// checksSpec runs the checks: with SSH the full checks; without, the
// configuration, DNS and the public endpoints, with the edge skipped.
func (s *server) checksSpec() opSpec {
	steps := []opStep{{Key: "config", Title: "Configuration"}, {Key: "dns", Title: "DNS"},
		{Key: "endpoints", Title: "Public endpoints"}, {Key: "edge", Title: "Edge"}}
	return opSpec{Kind: "check", Title: "Running the checks", Done: "All checks passed", Steps: steps, SSH: s.readEdgeSSH(),
		Run: func(ctx context.Context, p project.Progress) (opResult, error) {
			cfg, err := readConfig(s.dir)
			if err != nil {
				return opResult{}, err
			}
			es := s.edge()
			count := func(step string) func(project.Finding) { return project.FindingsTo(p, step) }
			p.Emit(project.Event{Kind: project.EventStep, Step: "config", Title: "Configuration"})
			for _, f := range s.configFindings() {
				count("config")(f)
			}
			es.steps.public(ctx, cfg, p)
			if ctx.Err() != nil {
				return opResult{}, ctx.Err()
			}
			if cfg.Edge.SSH == nil {
				p.Emit(project.Event{Kind: project.EventStep, Step: "edge", Title: "Edge"})
				count("edge")(project.Finding{Status: project.StatusSkip, Message: "SSH access is off, so the edge itself isn't inspected"})
				if bundle, err := s.readEdgeFiles(); err == nil {
					if stale := s.edgeStale(bundle); len(stale) > 0 {
						count("edge")(project.Finding{Status: project.StatusWarn,
							Message: plural(len(stale), "edge file") + " changed since you last copied them: " + strings.Join(stale, ", "),
							Hints:   []string{"copy them to the VPS from the Edge page, then mark them copied"}})
					}
				}
			} else {
				c := s.client(cfg)
				defer s.kickEdgePoll()
				if st := s.inspectEdge(ctx, cfg, c, p); st != nil && st.Running["wireguard"] {
					p.Emit(project.Event{Kind: project.EventStep, Step: "home-firewall", Title: "Home firewall, probed from the edge"})
					es.steps.probeHome(ctx, c, cfg, count("home-firewall"))
				}
			}
			if ctx.Err() != nil {
				return opResult{}, ctx.Err()
			}
			if fails := s.ops.fails(); fails > 0 {
				return opResult{Failed: true, FailTitle: plural(fails, "check") + " failed",
					Text: s.ops.firstFail(), More: "Later failures often follow from the first one, so start there.", Link: "/edge"}, nil
			}
			return opResult{}, nil
		}}
}

// configFindings is the checks' Configuration section.
func (s *server) configFindings() []project.Finding {
	pd, err := s.ops.compute()
	if err != nil {
		return []project.Finding{{Status: project.StatusFail, Message: reviewError(err)}}
	}
	out := []project.Finding{{Status: project.StatusOK, Message: "hearthgate.yml is valid"}}
	if n := len(pd.changes); n > 0 {
		return append(out, project.Finding{Status: project.StatusFail,
			Message: fmt.Sprintf("home or edge files do not match hearthgate.yml (%s)", filesDiffer(n)),
			Hints:   []string{"review and apply the difference: open the pending changes in the top bar"}})
	}
	return append(out, project.Finding{Status: project.StatusOK, Message: "home and edge files match hearthgate.yml"})
}

func (s *server) edgeCheckPost(w http.ResponseWriter, r *http.Request) {
	s.startEdgeOp(w, r, s.checksSpec())
}

// ---------------------------------------------------------------------------
// The Remote control panel

type remoteView struct {
	Access      sshAccessView
	Status      *edgeStatusView
	Stale       []string // edge files changed while SSH was off
	Other       bool     // another Hearthgate has the edge: the tunnel notice says so
	Drift       []string // edge files changed on the VPS since Hearthgate wrote them
	Outdated    []imageRow
	ConfirmStop bool
	Running     bool // the last answer says both containers run
	Stopped     bool // the last answer says a container is stopped
	Logs        *edgeLogsView
}

type edgeStatusView struct {
	Age   monAge
	Old   bool // from before Hearthgate last sent files: the edge is asked again
	Lines []findingView
}

type findingView struct{ Status, Word, Message, Detail string }

type edgeLogsView struct {
	Service string
	Age     monAge
	Lines   []string
	Dropped int
}

type imageRow struct{ Service, Edge, Home string }

func (s *server) remoteView(cfg *config.Settings, q url.Values, bundle render.Files) *remoteView {
	v := &remoteView{Access: s.sshAccessView(cfg), ConfirmStop: q.Get("confirm") == "stop"}
	if bundle != nil {
		if v.Other = s.otherHearthgate(bundle) != ""; !v.Other {
			v.Stale = s.edgeStale(bundle)
			v.Drift = s.edgeDrift(bundle)
		}
	}
	status := s.edgeAnswer(cfg, bundle)
	es := s.edge()
	es.mu.Lock()
	logs, sentAt := es.logs, es.sentAt
	if logs != nil {
		v.Logs = &edgeLogsView{Service: logs.Service, Age: s.monAge(logs.At, 0),
			Lines: append([]string(nil), logs.Lines...), Dropped: logs.Dropped}
	}
	es.mu.Unlock()
	if status != nil {
		sv := &edgeStatusView{Age: s.monAge(status.At, edgePollCadence(s.monitorSettings())), Old: status.At.Before(sentAt)}
		for _, f := range status.Findings {
			sv.Lines = append(sv.Lines, findingView{Status: string(f.Status), Word: statusWord(f.Status),
				Message: edgeText(f.Message), Detail: edgeText(strings.ReplaceAll(f.Detail, "\n", " "))})
		}
		v.Status = sv
		if status.Running != nil {
			all := true
			for _, svc := range project.EdgeServices {
				all = all && status.Running[svc]
			}
			v.Running, v.Stopped = all, !all
		}
	}
	if !v.Other {
		v.Outdated = s.outdatedImages()
	}
	return v
}

// edgeAnswer is the edge's latest answer: the last time the user asked, or
// the edge poll when that is newer.
func (s *server) edgeAnswer(cfg *config.Settings, bundle render.Files) *edgeStatus {
	es := s.edge()
	es.mu.Lock()
	asked := es.status
	es.mu.Unlock()
	e, _, ok := s.latestEdge()
	if !ok || (asked != nil && !e.At.After(asked.At)) {
		return asked
	}
	st := &project.EdgeState{Installed: e.Installed, Files: e.Files, Running: map[string]bool{}}
	for _, c := range e.Containers {
		st.Running[c.Service] = c.Running
	}
	var herr error
	if !e.HasHandshake {
		herr = errors.New("home isn't connected")
	}
	return &edgeStatus{At: e.At, Running: st.Running,
		Findings: edgeStateFindings(cfg, st, e.HandshakeAge, herr, bundle, bundle != nil, s.othersEdge(e.Owner))}
}

// edgeDrift lists the files of bundle (what Hearthgate last wrote,
// edge-applied.json) that the edge had, as marked in edge-copied.json, but
// whose checksum in an edge poll taken since differs: they were changed on
// the VPS. A poll from before the last send says nothing. A file not marked yet is waiting to be sent (edgeStale), not
// drift; a poll from before the mark says nothing about it.
func (s *server) edgeDrift(bundle render.Files) []string {
	if s.store == nil {
		return nil
	}
	sample, current, ok := s.latestEdge()
	if !ok || !current || !sample.Installed {
		return nil
	}
	edgeCopiedMu.Lock()
	rec := s.loadEdgeCopied()
	edgeCopiedMu.Unlock()
	var out []string
	for _, f := range edgeFiles {
		b, ok := bundle[f.Path]
		if !ok {
			continue
		}
		want, mark := sha256Hex(b.Content), rec.Files[f.Path]
		if mark.SHA256 == want && sample.At.After(mark.At) && sample.Files[f.Path] != want {
			out = append(out, f.Path)
		}
	}
	return out
}

// filesDiffer is "1 file differs", "2 files differ".
func filesDiffer(n int) string {
	if n == 1 {
		return "1 file differs"
	}
	return fmt.Sprintf("%d files differ", n)
}

func statusWord(st project.Status) string {
	return map[project.Status]string{project.StatusOK: "ok", project.StatusWarn: "warn",
		project.StatusFail: "failed", project.StatusSkip: "skipped"}[st]
}

// outdatedImages compares the images the edge poll saw with the ones home
// names. Empty without a poll.
func (s *server) outdatedImages() []imageRow {
	if s.store == nil {
		return nil
	}
	sample, current, ok := s.latestEdge()
	if !ok || !current {
		return nil
	}
	images, err := project.EdgeImages()
	if err != nil {
		return nil
	}
	want := map[string]string{"wireguard": images.WireGuard, "nginx": images.Nginx}
	var out []imageRow
	for _, c := range sample.Containers {
		if home, ok := want[c.Service]; ok && c.Image != "" && c.Image != home {
			out = append(out, imageRow{Service: c.Service, Edge: c.Image, Home: home})
		}
	}
	return out
}
