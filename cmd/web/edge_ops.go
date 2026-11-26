// Ticket P4: what the Edge page runs (plan A § Steps 4 and Decision 17):
// start, stop and restart the edge, install its files ("Install the edge
// files", "Update the edge to match"), ask it for its status, read its logs,
// run the checks, and rotate the tunnel keys.
//
// Every one of them is a P1 operation: it holds the OpLock the edge poll
// waits on, shows in the progress strip, and builds its own SSH client
// (R3: a remote.Client is never shared by concurrent operations). Output
// from the edge is attacker-controlled: it reaches the page only cleaned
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
	"strings"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

func init() {
	addRoute("POST", "/edge/check", (*server).edgeCheckPost)
	addRoute("POST", "/edge/rotate", (*server).edgeRotatePost)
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
	compose    func(ctx context.Context, c *remote.Client, cfg *config.Config, p project.Progress, action string) error
	push       func(ctx context.Context, c *remote.Client, cfg *config.Config, files render.Files, p project.Progress) error
	waitTunnel func(ctx context.Context, c *remote.Client, cfg *config.Config, wait time.Duration, p project.Progress) error
	logs       func(ctx context.Context, c *remote.Client, cfg *config.Config, service string, tail int, p project.Progress) error
	query      func(ctx context.Context, c *remote.Client, cfg *config.Config, paths []string) (*project.EdgeState, error)
	preflight  func(ctx context.Context, c *remote.Client, cfg *config.Config, onFinding func(project.Finding)) []project.Finding
	probeHome  func(ctx context.Context, c *remote.Client, cfg *config.Config, onFinding func(project.Finding)) []project.Finding
	// public runs the checks that need no SSH: DNS and the public
	// endpoints, as P1's runChecks without a client.
	public func(ctx context.Context, cfg *config.Config, p project.Progress)
}

func defaultEdgeSteps() edgeSteps {
	return edgeSteps{
		compose: func(ctx context.Context, c *remote.Client, cfg *config.Config, p project.Progress, action string) error {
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
		push:       project.Push,
		waitTunnel: project.WaitForTunnel,
		logs: func(ctx context.Context, c *remote.Client, cfg *config.Config, service string, tail int, p project.Progress) error {
			return project.EdgeLogs(ctx, c, cfg, service, tail, false, p)
		},
		query: func(ctx context.Context, c *remote.Client, cfg *config.Config, paths []string) (*project.EdgeState, error) {
			return project.QueryEdge(ctx, c, cfg, paths)
		},
		preflight: func(ctx context.Context, c *remote.Client, cfg *config.Config, on func(project.Finding)) []project.Finding {
			return project.PreflightEdge(ctx, c, cfg, on)
		},
		probeHome: func(ctx context.Context, c *remote.Client, cfg *config.Config, on func(project.Finding)) []project.Finding {
			return project.ProbeHome(ctx, c, cfg, on)
		},
		public: func(ctx context.Context, cfg *config.Config, p project.Progress) { runChecks(ctx, cfg, nil, p) },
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

// edgeStates holds each server's edgeState; server.go has no field for it.
var edgeStates sync.Map // *server → *edgeState

func (s *server) edge() *edgeState {
	if v, ok := edgeStates.Load(s); ok {
		return v.(*edgeState)
	}
	v, _ := edgeStates.LoadOrStore(s, &edgeState{steps: defaultEdgeSteps()})
	return v.(*edgeState)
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
	l.Lines = append(l.Lines, edgeText(line))
	if n := len(l.Lines) - edgeLogMaxLines; n > 0 {
		l.Lines = append(l.Lines[:0:0], l.Lines[n:]...)
		l.Dropped += n
	}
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
			"Only one operation runs at a time. Wait for the one at the top of the page to finish, then try again.")
		return
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// sshConfig reads hearthgate.yml for an operation that needs SSH.
func (s *server) sshConfig() (*config.Config, error) {
	cfg, err := readConfig(s.dir)
	if err != nil {
		return nil, err
	}
	if cfg.SSH == "" {
		return nil, errors.New("SSH access is off")
	}
	return cfg, nil
}

// client is a new SSH client for one operation; callers Close it.
func (s *server) client(cfg *config.Config) *remote.Client {
	return s.ops.project().Client(cfg, s.ops.keys(), nil)
}

// kickEdgePoll asks the sampler (M7) for a fresh edge poll after an
// operation changed the edge.
func (s *server) kickEdgePoll() {
	if s.control != nil {
		s.control.Kick(monitor.SourceEdge)
	}
}

// sshSpec wraps an operation that needs SSH: it reads the config, builds the
// client and closes it, and kicks the edge poll afterwards.
func (s *server) sshSpec(spec opSpec, run func(ctx context.Context, cfg *config.Config, c *remote.Client, p project.Progress) (opResult, error)) opSpec {
	spec.Run = func(ctx context.Context, p project.Progress) (opResult, error) {
		cfg, err := s.sshConfig()
		if err != nil {
			return opResult{Link: "/edge"}, err
		}
		c := s.client(cfg)
		defer c.Close()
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
		func(ctx context.Context, cfg *config.Config, c *remote.Client, p project.Progress) (opResult, error) {
			if err := s.edge().steps.compose(ctx, c, cfg, p, action); err != nil {
				return opResult{Link: "/edge"}, err
			}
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
	s.startEdgeOp(w, r, s.composeSpec("restart"))
}

// edgeDownPost stops the edge, only from the confirmation (confirm=stop),
// which says every hostname goes offline.
func (s *server) edgeDownPost(w http.ResponseWriter, r *http.Request) {
	if r.PostFormValue("confirm") != "stop" {
		http.Redirect(w, r, "/edge?confirm=stop&msg=stop-first", http.StatusSeeOther)
		return
	}
	s.startEdgeOp(w, r, s.composeSpec("down"))
}

// ---------------------------------------------------------------------------
// Install the edge files

// pushSpec installs the edge files as they are in generated/edge/, waits for
// home to connect, and marks the files copied. update retitles it "Update
// the edge to match" (Decision 18): the files name home's images.
func (s *server) pushSpec(update bool) opSpec {
	title, done, kind := "Installing the edge files", "The edge has the current files", "edge-push"
	if update {
		title, done, kind = "Updating the edge", "The edge matches home", "edge-update"
	}
	return s.sshSpec(opSpec{Kind: kind, Title: title, Done: done,
		Steps: []opStep{{Key: "push", Title: "Update the edge"}, {Key: "wait-tunnel", Title: "Wait for home to connect"}}},
		func(ctx context.Context, cfg *config.Config, c *remote.Client, p project.Progress) (opResult, error) {
			bundle, err := s.readEdgeFiles()
			if err != nil {
				return opResult{}, err
			}
			return s.installEdge(ctx, cfg, c, bundle, p)
		})
}

// installEdge pushes bundle (paths relative to generated/edge/), records
// that the edge has it, and waits for the tunnel.
func (s *server) installEdge(ctx context.Context, cfg *config.Config, c *remote.Client, bundle render.Files, p project.Progress) (opResult, error) {
	es := s.edge()
	files := withEdgePrefix(bundle)
	if err := es.steps.push(ctx, c, cfg, files, p); err != nil {
		return opResult{Link: "/edge"}, fmt.Errorf("the edge didn't take its files: %v", err)
	}
	s.ops.markPushed(files)
	if _, err := s.markEdgeCopied(bundle, bundle.Paths(), markedByPush); err != nil {
		s.log.Printf("saving %s: %v", fileEdgeCopied, err)
	}
	if err := es.steps.waitTunnel(ctx, c, cfg, tunnelWait, p); err != nil {
		if ctx.Err() != nil {
			return opResult{}, ctx.Err()
		}
		for _, h := range project.TunnelHints(cfg) {
			p.Emit(project.Event{Kind: project.EventLog, Step: "wait-tunnel", Text: "- " + h})
		}
		return opResult{Link: "/edge"}, errors.New("home has not connected to the edge. The edge has its files and is running, so this is about the home side or the path to it")
	}
	return opResult{}, nil
}

func (s *server) edgePushPost(w http.ResponseWriter, r *http.Request) {
	s.startEdgeOp(w, r, s.pushSpec(r.PostFormValue("update") == "1"))
}

// ---------------------------------------------------------------------------
// Ask the edge

func (s *server) statusSpec() opSpec {
	return s.sshSpec(opSpec{Kind: "edge-status", Title: "Asking the edge", Done: "Asked the edge",
		Steps: []opStep{{Key: "edge", Title: "Edge"}}},
		func(ctx context.Context, cfg *config.Config, c *remote.Client, p project.Progress) (opResult, error) {
			s.inspectEdge(ctx, cfg, c, p)
			if fails := s.ops.fails(); fails > 0 {
				return opResult{Failed: true, FailTitle: "The edge has " + plural(fails, "problem"),
					Text: "Fix the first one and look again: later ones often follow from it."}, nil
			}
			return opResult{}, nil
		})
}

func (s *server) edgeStatusPost(w http.ResponseWriter, r *http.Request) {
	s.startEdgeOp(w, r, s.statusSpec())
}

// inspectEdge asks the edge what it runs and reports it as `ctl status`
// does, keeping the result for the page. It returns the edge's state, nil
// when the edge couldn't be asked.
func (s *server) inspectEdge(ctx context.Context, cfg *config.Config, c *remote.Client, p project.Progress) *project.EdgeState {
	es := s.edge()
	const step = "edge"
	p.Emit(project.Event{Kind: project.EventStep, Step: step, Title: "Edge (" + cfg.SSH + ")"})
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
		fs = edgeStateFindings(cfg, st, bundle, berr == nil)
		if berr == nil && st.Installed && len(project.Differing(bundle, st.Files)) == 0 {
			s.ops.markPushed(withEdgePrefix(bundle))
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

// edgeStateFindings is ctl's report of the edge (cmd/ctl reportEdge), with
// the page's actions as hints. compare is false when the edge files at home
// can't be read.
func edgeStateFindings(cfg *config.Config, st *project.EdgeState, bundle render.Files, compare bool) []project.Finding {
	var out []project.Finding
	add := func(hop project.Hop, status project.Status, msg string, hints ...string) {
		out = append(out, project.Finding{Hop: hop, Status: status, Message: msg, Hints: hints})
	}
	if !st.Installed {
		add(project.HopEdge, project.StatusFail, fmt.Sprintf("the edge is not installed: there is no bundle in %s on the VPS", cfg.EdgeDir),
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
	switch differ := project.Differing(bundle, st.Files); {
	case !compare:
		add(project.HopNone, project.StatusSkip, "cannot compare the edge with home until the edge files are generated")
	case len(differ) > 0:
		add(project.HopNone, project.StatusFail,
			fmt.Sprintf("the edge is out of date: %s there from generated/edge (%s)", filesDiffer(len(differ)), strings.Join(differ, ", ")),
			"send it the current files: Install the edge files, under Remote control")
	default:
		add(project.HopNone, project.StatusOK, "the edge has the configuration generated at home")
	}
	switch age, err := st.HandshakeAge(); {
	case !st.Running["tunnel"]:
		add(project.HopTunnel, project.StatusSkip, "tunnel: not checked while the tunnel container is stopped")
	case err != nil:
		add(project.HopTunnel, project.StatusFail, "tunnel: "+err.Error(), project.TunnelHints(cfg)...)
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
		func(ctx context.Context, cfg *config.Config, c *remote.Client, p project.Progress) (opResult, error) {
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
			if err != nil {
				return opResult{Link: "/edge"}, err
			}
			return opResult{Text: fmt.Sprintf("%s, shown under Logs on the Edge page.", plural(n, "line")), Link: "/edge"}, nil
		})
}

func (s *server) edgeLogsPost(w http.ResponseWriter, r *http.Request) {
	service := r.PostFormValue("service")
	if service != "tunnel" && service != "proxy" {
		http.Redirect(w, r, "/edge?msg=no-service", http.StatusSeeOther)
		return
	}
	s.startEdgeOp(w, r, s.logsSpec(service))
}

// ---------------------------------------------------------------------------
// Checks

// checksSpec runs the checks: with SSH the full `ctl check`; without, the
// configuration, DNS and the public endpoints, with the edge skipped.
func (s *server) checksSpec() opSpec {
	steps := []opStep{{Key: "config", Title: "Configuration"}, {Key: "dns", Title: "DNS"},
		{Key: "endpoints", Title: "Public endpoints"}, {Key: "edge", Title: "Edge"}}
	return opSpec{Kind: "check", Title: "Running the checks", Done: "All checks passed", Steps: steps,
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
			if cfg.SSH == "" {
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
				defer c.Close()
				defer s.kickEdgePoll()
				if st := s.inspectEdge(ctx, cfg, c, p); st != nil && st.Running["tunnel"] {
					p.Emit(project.Event{Kind: project.EventStep, Step: "home-firewall", Title: "Home firewall, probed from the edge"})
					es.steps.probeHome(ctx, c, cfg, count("home-firewall"))
				}
			}
			if ctx.Err() != nil {
				return opResult{}, ctx.Err()
			}
			if fails := s.ops.fails(); fails > 0 {
				return opResult{Failed: true, FailTitle: plural(fails, "check") + " failed",
					Text: "Fix the first failure and check again: later failures often follow from it.", Link: "/edge"}, nil
			}
			return opResult{}, nil
		}}
}

// configFindings is `ctl check`'s Configuration section.
func (s *server) configFindings() []project.Finding {
	pd, err := s.ops.compute()
	if err != nil {
		return []project.Finding{{Status: project.StatusFail, Message: reviewError(err)}}
	}
	out := []project.Finding{{Status: project.StatusOK, Message: "hearthgate.yml is valid"}}
	if n := len(pd.changes); n > 0 {
		return append(out, project.Finding{Status: project.StatusFail,
			Message: fmt.Sprintf("generated files do not match hearthgate.yml (%s)", filesDiffer(n)),
			Hints:   []string{"review and apply the difference: open the pending changes in the top bar"}})
	}
	return append(out, project.Finding{Status: project.StatusOK, Message: "generated files match hearthgate.yml"})
}

func (s *server) edgeCheckPost(w http.ResponseWriter, r *http.Request) {
	s.startEdgeOp(w, r, s.checksSpec())
}

// ---------------------------------------------------------------------------
// Rotate keys

// rotateSpec replaces the tunnel keys (plan A § Steps 4: typed confirmation
// → new state → write). With SSH it installs the new edge files and waits
// for home to reconnect; without, home switches at once and the new
// tunnel/wg0.conf waits to be copied.
func (s *server) rotateSpec(ssh bool) opSpec {
	steps := []opStep{{Key: "rotate", Title: "Make new keys"}, {Key: project.StepSave, Title: "Save the new keys"},
		{Key: project.StepWrite, Title: "Write the generated files"}}
	if ssh {
		steps = append(steps, opStep{Key: "push", Title: "Install the new keys on the edge"},
			opStep{Key: "wait-tunnel", Title: "Wait for home to reconnect with the new keys"})
	} else {
		steps = append(steps, opStep{Key: "edge-files", Title: "Mark the edge files to copy"})
	}
	done := "Keys rotated"
	if !ssh {
		done = "Home has the new keys"
	}
	return opSpec{Kind: "rotate", Title: "Rotating the tunnel keys", Done: done, Steps: steps,
		Run: func(ctx context.Context, p project.Progress) (opResult, error) {
			cfg, err := s.ops.pending.Config()
			if err != nil {
				return opResult{}, err
			}
			proj := s.ops.project()
			var res opResult
			err = project.Rotate(ctx, proj.StatePath(), func(ctx context.Context, st *state.State) error {
				all, err := proj.Render(cfg, st)
				if err != nil {
					return err
				}
				files := render.Files{}
				for path, f := range all {
					if path != render.EnvFile { // only ctl writes .env (spikes/S3.md)
						files[path] = f
					}
				}
				changes, err := proj.Apply(st, files, true, p)
				if err != nil {
					return err
				}
				s.ops.pending.Applied(cfg)
				s.ops.notify(view.TopicPending)
				var changed []string
				for _, c := range changes {
					if rest, ok := strings.CutPrefix(c.Path, render.EdgeDir); ok {
						changed = append(changed, rest)
					}
				}
				if cfg.SSH == "" {
					p.Emit(project.Event{Kind: project.EventStep, Step: "edge-files", Title: "Mark the edge files to copy"})
					p.Emit(project.Event{Kind: project.EventLog, Step: "edge-files", Text: "Changed: " + strings.Join(changed, ", ")})
					s.ops.record(monitor.Event{At: s.now(), Kind: monitor.EventEdgeFilesChanged, Files: changed})
					res.Text = "Home uses the new keys. Copy the new tunnel/wg0.conf to the VPS and restart the edge there: the hostnames are offline until you do."
					res.Link = "/edge?file=tunnel/wg0.conf"
					return nil
				}
				c := s.client(cfg)
				defer c.Close()
				defer s.kickEdgePoll()
				r, err := s.installEdge(ctx, cfg, c, files.WithPrefix(render.EdgeDir), p)
				if err != nil {
					res = r
					return fmt.Errorf("%v. The new keys are saved at home, and the edge may still have the old ones: install the edge files from the Edge page once it is reachable", err)
				}
				res.Text = "Both ends use the new keys. The old ones are gone from generated/state.json."
				return nil
			}, p)
			if err == nil {
				if pd, perr := s.ops.compute(); perr == nil && pd.envDiffers {
					res.Next = envCommands
				}
			}
			return res, err
		}}
}

func (s *server) edgeRotatePost(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.PostFormValue("confirm")) != "rotate" {
		http.Redirect(w, r, "/edge?rotate=1&msg=rotate-typo", http.StatusSeeOther)
		return
	}
	// Rotating renders and writes every generated file from the saved
	// config, and so would apply edits the user has not reviewed: it waits
	// until nothing is pending.
	pd, err := s.ops.compute()
	if err != nil {
		s.message(w, r, http.StatusConflict, "Keys not rotated", reviewError(err))
		return
	}
	if len(pd.edits) > 0 || len(pd.changes) > 0 {
		s.message(w, r, http.StatusConflict, "Keys not rotated",
			"There are changes waiting for review, and rotating would apply them too. Review and apply them first (the pending changes in the top bar), then rotate the keys.")
		return
	}
	s.startEdgeOp(w, r, s.rotateSpec(pd.cfg.SSH != ""))
}

// ---------------------------------------------------------------------------
// The Remote control panel

type remoteView struct {
	Access      sshAccessView
	Status      *edgeStatusView
	Stale       []string // edge files changed while SSH was off
	Outdated    []imageRow
	ConfirmStop bool
	Running     bool // the last answer says both containers run
	Stopped     bool // the last answer says a container is stopped
	Logs        *edgeLogsView
}

type edgeStatusView struct {
	Ago   string
	Lines []findingView
}

type findingView struct{ Status, Word, Message, Detail string }

type edgeLogsView struct {
	Service, Ago string
	Lines        []string
	Dropped      int
}

type imageRow struct{ Service, Edge, Home string }

func (s *server) remoteView(cfg *config.Config, q url.Values, bundle render.Files) *remoteView {
	v := &remoteView{Access: s.sshAccessView(cfg), ConfirmStop: q.Get("confirm") == "stop"}
	if bundle != nil {
		v.Stale = s.edgeStale(bundle)
	}
	es := s.edge()
	es.mu.Lock()
	status, logs := es.status, es.logs
	if logs != nil {
		v.Logs = &edgeLogsView{Service: logs.Service, Ago: ago(s.now().Sub(logs.At)),
			Lines: append([]string(nil), logs.Lines...), Dropped: logs.Dropped}
	}
	es.mu.Unlock()
	if status != nil {
		sv := &edgeStatusView{Ago: ago(s.now().Sub(status.At))}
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
	v.Outdated = s.outdatedImages()
	return v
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

// outdatedImages compares the images the edge poll (M6, through M7's store)
// saw with the ones home names (Decision 18). Empty without a poll.
func (s *server) outdatedImages() []imageRow {
	if s.store == nil {
		return nil
	}
	sample, ok := s.store.LatestEdge()
	if !ok {
		return nil
	}
	images, err := project.EdgeImages()
	if err != nil {
		return nil
	}
	want := map[string]string{"tunnel": images.WireGuard, "proxy": images.Nginx}
	var out []imageRow
	for _, c := range sample.Containers {
		if home, ok := want[c.Service]; ok && c.Image != "" && c.Image != home {
			out = append(out, imageRow{Service: c.Service, Edge: c.Image, Home: home})
		}
	}
	return out
}
