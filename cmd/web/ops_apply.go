// Ticket P1: pending changes, the tray, Review and Apply (plan B Decision
// "Navigation"; plan A § Steps 4, Apply; spikes/S3.md).
//
// Config edits are saved to hearthgate.yml as they are made (P0). What is
// pending is the difference between the files hearthgate.yml renders and the
// files on disk. The tray in the top bar counts it and opens Review; Apply
// writes the files, waits for home to reload them, and then, with SSH,
// installs the edge files when they changed, waits for the tunnel and runs
// the checks; without SSH it runs the checks when only home changed, and
// otherwise marks the edge files and points to them.
//
// The UI never writes .env: its project mount is read-only, and a
// UI-written .env could merge a UI-written compose file (spikes/S3.md). When
// the .env hearthgate.yml renders differs from /work/.env, Review and Apply
// say to run `ctl apply`, then `docker compose up -d`.
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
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
	addRoute("GET", "/review", (*server).reviewPage)
	addRoute("POST", "/apply", (*server).applyChanges)
}

// envAdvice is what Review and Apply say when the rendered .env differs
// from the project's: only ctl writes .env (spikes/S3.md).
const envAdvice = "Run `docker compose run --rm ctl apply`, then `docker compose up -d`"

// The commands in envAdvice, as Apply lists them.
var envCommands = []string{"docker compose run --rm ctl apply", "docker compose up -d"}

// PendingSource is how operations learn what is pending. P0 (config editing)
// provides one by setting newPendingSource from its init(); until then the
// UI reads generated/hearthgate.yml as saved and has no list of edits.
type PendingSource interface {
	// Config returns hearthgate.yml as saved, parsed and validated: what
	// Review compares with the files on disk and Apply renders.
	Config() (*config.Config, error)
	// Edits lists the edits saved since the last apply, oldest first, for
	// Review and the tray; nil when there is no record of them.
	Edits() []PendingEdit
	// Applied is called once Apply has written the files rendered from cfg:
	// the edits made up to cfg are in effect now.
	Applied(cfg *config.Config)
}

// PendingEdit is one saved edit not yet applied, as P0 describes it.
type PendingEdit struct {
	Title string // "Publish wiki.example.com", "Change the HTTPS port to 8443"
	// Hash, on the last edit only, is the hearthgate.yml it wrote: the form
	// hash for P0's /config/undo and /config/discard. Undo says whether the
	// last edit can be undone.
	Hash string
	Undo bool
}

// newPendingSource, when set (by P0, from init()), makes the server's
// PendingSource.
var newPendingSource func(s *server) PendingSource

// savedConfig is the PendingSource until P0 provides one.
type savedConfig struct{ s *server }

func (c savedConfig) Config() (*config.Config, error) { return readConfig(c.s.dir) }
func (savedConfig) Edits() []PendingEdit              { return nil }
func (savedConfig) Applied(*config.Config)            {}

// readConfig reads dir/generated/hearthgate.yml through generated/, so no
// link leads it elsewhere.
func readConfig(dir string) (*config.Config, error) {
	f, err := os.OpenInRoot(filepath.Join(dir, "generated"), "hearthgate.yml")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	return config.Parse(data)
}

// errNotSetUp: there are no keys yet, so nothing can be applied (the wizard,
// P2, sets the project up).
var errNotSetUp = errors.New("not set up: there are no tunnel keys in generated/state.json")

// pending is what applying hearthgate.yml would change.
type pending struct {
	cfg     *config.Config
	st      *state.State
	edits   []PendingEdit
	files   render.Files    // the generated files, without .env
	changes project.Changes // of files, against the disk
	// envDiffers: the .env cfg renders differs from the project's .env (or
	// there is none). Only ctl can write it.
	envDiffers bool
	// hash names everything Apply would write, so Apply writes what Review
	// showed and nothing newer.
	hash string
}

func (o *opsState) project() *project.Project {
	return &project.Project{Dir: o.s.dir, ConfigPath: filepath.Join(o.s.dir, "generated", "hearthgate.yml")}
}

// compute renders hearthgate.yml and compares the result with the disk.
func (o *opsState) compute() (*pending, error) {
	cfg, err := o.pending.Config()
	if err != nil {
		return nil, err
	}
	p := o.project()
	if !state.Exists(p.StatePath()) {
		return nil, errNotSetUp
	}
	st, err := state.Load(p.StatePath())
	if err != nil {
		return nil, err
	}
	all, err := p.Render(cfg, st)
	if err != nil {
		return nil, err
	}
	files := render.Files{}
	for path, f := range all {
		if path != render.EnvFile {
			files[path] = f
		}
	}
	changes, err := p.Pending(files)
	if err != nil {
		return nil, err
	}
	env, err := os.ReadFile(filepath.Join(o.s.dir, render.EnvFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	envDiffers := !bytes.Equal(env, all[render.EnvFile].Content)
	edits := o.pending.Edits()
	if len(edits) > 0 && len(changes) == 0 && !envDiffers {
		// The files already match cfg (an edit that renders nothing, or ctl
		// applied it): the edits up to cfg are in effect.
		o.pending.Applied(cfg)
		edits = o.pending.Edits()
	}
	return &pending{
		cfg: cfg, st: st, edits: edits, files: files, changes: changes,
		envDiffers: envDiffers,
		hash:       files.Hash(),
	}, nil
}

// ---------------------------------------------------------------------------
// The tray

type trayView struct {
	Count int
	Text  string // "3 changes not applied"
}

// tray counts what is pending: the saved edits when P0 lists them, else the
// files to write, plus .env when only ctl can bring it up to date. It is
// empty when nothing is pending or nothing can be worked out (Review says
// why).
func (o *opsState) tray() trayView {
	pd, err := o.compute()
	if err != nil {
		return trayView{}
	}
	n, word := len(pd.edits), "change"
	if n == 0 {
		n, word = len(pd.changes), "file"
		if pd.envDiffers {
			n++
		}
	}
	if n == 0 {
		return trayView{}
	}
	return trayView{Count: n, Text: plural(n, word) + " not applied"}
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// ---------------------------------------------------------------------------
// Review

type reviewData struct {
	Err        string
	Edits      []PendingEdit
	Home, Edge []fileChange
	EnvDiffers bool
	SSH        bool
	Busy       bool // an operation runs: Apply waits
	Moved      bool // Apply refused: the changes moved since the page was shown
	Hash       string
	CSRF       string
}

// Nothing reports that there is nothing for Apply to write.
func (d reviewData) Nothing() bool { return len(d.Home) == 0 && len(d.Edge) == 0 }

type fileChange struct {
	Path           string
	Added, Removed int
	Lines          []diffLine
}

type diffLine struct{ Class, Text string }

func (s *server) reviewPage(w http.ResponseWriter, r *http.Request) {
	d := reviewData{CSRF: mustSession(r).csrf, Busy: s.ops.running(), Moved: r.URL.Query().Get("moved") == "1"}
	pd, err := s.ops.compute()
	if err != nil {
		d.Err = reviewError(err)
	} else {
		d.Edits, d.EnvDiffers, d.SSH, d.Hash = pd.edits, pd.envDiffers, pd.cfg.SSH != "", pd.hash
		for _, c := range pd.changes {
			fc := fileChange{Path: c.Path}
			for _, l := range c.Lines {
				cls := "same"
				switch {
				case strings.HasPrefix(l, "+"):
					cls, fc.Added = "add", fc.Added+1
				case strings.HasPrefix(l, "-"):
					cls, fc.Removed = "del", fc.Removed+1
				}
				fc.Lines = append(fc.Lines, diffLine{Class: cls, Text: capLine(l)})
			}
			if strings.HasPrefix(c.Path, render.EdgeDir) {
				d.Edge = append(d.Edge, fc)
			} else {
				d.Home = append(d.Home, fc)
			}
		}
	}
	s.render(w, r, http.StatusOK, "review", page{Title: "Review changes", Data: d})
}

func reviewError(err error) string {
	switch {
	case errors.Is(err, errNotSetUp):
		return "Hearthgate isn't set up yet, so there is nothing to apply. Finish the setup first."
	case errors.Is(err, fs.ErrNotExist):
		return "There is no generated/hearthgate.yml yet, so there is nothing to apply."
	}
	return sentence("the saved hearthgate.yml can't be applied: " + err.Error())
}

// ---------------------------------------------------------------------------
// Apply

// applyChanges starts Apply for the changes Review showed (the form's hash),
// then goes to the dashboard, where the strip and the map follow it.
func (s *server) applyChanges(w http.ResponseWriter, r *http.Request) {
	pd, err := s.ops.compute()
	if err != nil {
		s.message(w, r, http.StatusConflict, "Nothing applied", reviewError(err))
		return
	}
	if r.PostFormValue("hash") != pd.hash {
		http.Redirect(w, r, "/review?moved=1", http.StatusSeeOther)
		return
	}
	if len(pd.changes) == 0 {
		text := "The generated files already match hearthgate.yml."
		if pd.envDiffers {
			text += " " + envAdvice + "."
		}
		s.message(w, r, http.StatusOK, "Nothing to apply", text)
		return
	}
	if _, err := s.ops.start(s.ops.applySpec(pd)); err != nil {
		s.message(w, r, http.StatusConflict, "Another operation is running",
			"Only one operation runs at a time. Wait for the one at the top of the page to finish, then apply again.")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// applySteps are the parts of Apply that leave the process: tests replace
// them.
type applySteps struct {
	// waitHome waits for the home stack to pick up files written at since.
	waitHome func(ctx context.Context, o *opsState, since time.Time, p project.Progress)
	push     func(ctx context.Context, c *remote.Client, cfg *config.Config, files render.Files, p project.Progress) error
	// waitTunnel is project.WaitForTunnel.
	waitTunnel func(ctx context.Context, c *remote.Client, cfg *config.Config, wait time.Duration, p project.Progress) error
	// checks runs the checks; c is nil without SSH.
	checks func(ctx context.Context, cfg *config.Config, c *remote.Client, p project.Progress)
}

// Apply's waits.
var (
	// tunnelWait is how long Apply waits for home to connect after a push.
	tunnelWait = monitor.Scaled(3 * time.Minute)
	// homeReloadWait is how long Apply waits for the home stack to reload
	// when it can't see the gateway report (the store isn't wired), and a
	// third of how long it waits for a report when it can.
	homeReloadWait = monitor.GatewayStatusInterval
)

func defaultApplySteps() applySteps {
	return applySteps{
		waitHome:   waitHomeReload,
		push:       project.Push,
		waitTunnel: project.WaitForTunnel,
		checks:     runChecks,
	}
}

// waitHomeReload waits until the gateway's watcher has written its status
// file after the write (its loop reloads changed files before it reports),
// or, without the store, for one status interval. Home reloads by itself;
// this only gives it time before the next steps look.
func waitHomeReload(ctx context.Context, o *opsState, since time.Time, p project.Progress) {
	const step = "home"
	p.Emit(project.Event{Kind: project.EventLog, Step: step,
		Text: "The home gateway, Caddy and nginx pick up their new files by themselves."})
	timer := time.NewTimer(homeReloadWait)
	defer timer.Stop()
	if o.s.store == nil {
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		return
	}
	timer.Reset(3 * homeReloadWait)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if g, ok := o.s.store.LatestGateway(); ok && g.Written.After(since) {
			p.Emit(project.Event{Kind: project.EventLog, Step: step, Text: "The home gateway has reported since the write."})
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			p.Emit(project.Event{Kind: project.EventLog, Step: step,
				Text: "The home gateway hasn't reported since the write; carrying on."})
			return
		case <-tick.C:
		}
	}
}

// runChecks runs the checks Apply ends with: DNS and the public endpoints,
// and with SSH the home firewall probed from the edge (as `ctl check`).
func runChecks(ctx context.Context, cfg *config.Config, c *remote.Client, p project.Progress) {
	p.Emit(project.Event{Kind: project.EventStep, Step: "dns", Title: "DNS"})
	project.CheckDNS(ctx, net.DefaultResolver.LookupHost, cfg, project.FindingsTo(p, "dns"))
	p.Emit(project.Event{Kind: project.EventStep, Step: "endpoints", Title: "Public endpoints"})
	project.CheckEndpoints(ctx, cfg, project.FindingsTo(p, "endpoints"))
	if c != nil {
		p.Emit(project.Event{Kind: project.EventStep, Step: "home-firewall", Title: "Home firewall, probed from the edge"})
		project.ProbeHome(ctx, c, cfg, project.FindingsTo(p, "home-firewall"))
	}
}

// applySpec is Apply for pd, as plan A § Steps 4 lays it out.
func (o *opsState) applySpec(pd *pending) opSpec {
	cfg, ssh := pd.cfg, pd.cfg.SSH != ""
	home, edge := pd.changes.Home(), o.edgeNeedsFiles(pd)
	checks := ssh || !edge

	steps := []opStep{{Key: project.StepWrite, Title: "Write the generated files"}}
	if home {
		steps = append(steps, opStep{Key: "home", Title: "Home reloads its files"})
	}
	switch {
	case edge && ssh:
		steps = append(steps, opStep{Key: "push", Title: "Update the edge"}, opStep{Key: "wait-tunnel", Title: "Wait for home to connect"})
	case edge:
		steps = append(steps, opStep{Key: "edge-files", Title: "Mark the edge files to copy"})
	}
	if checks {
		steps = append(steps, opStep{Key: "dns", Title: "DNS"}, opStep{Key: "endpoints", Title: "Public endpoints"})
		if ssh {
			steps = append(steps, opStep{Key: "home-firewall", Title: "Home firewall, probed from the edge"})
		}
	}
	n := len(pd.edits)
	if n == 0 {
		n = len(pd.changes)
	}
	what := plural(n, "change")
	if len(pd.edits) == 0 {
		what = plural(n, "file")
	}

	return opSpec{
		Kind: "apply", Title: "Applying " + what, Done: "Applied " + what, Steps: steps,
		Run: func(ctx context.Context, p project.Progress) (res opResult, err error) {
			pushed := false
			// L6: a finished Apply asks for fresh samples, so the dashboard
			// doesn't show the state from before it until the next tick.
			defer func() {
				if err == nil {
					o.s.kickAfterApply(pushed)
				}
			}()
			if pd.envDiffers {
				res.Next = envCommands
			}
			proj := o.project()
			if edge && pd.cfg.SSH != "" {
				o.setPushPending(pd.files) // before the edge files change: see edgeNeedsFiles
			}
			if _, err := proj.Apply(pd.st, pd.files, false, p); err != nil {
				return res, fmt.Errorf("writing the generated files: %w", err)
			}
			written := o.now()
			o.pending.Applied(cfg)
			o.record(monitor.Event{At: written, Kind: monitor.EventApplied, Message: "Applied " + what})
			o.notify(view.TopicPending)

			if home {
				p.Emit(project.Event{Kind: project.EventStep, Step: "home", Title: "Home reloads its files"})
				o.apply.waitHome(ctx, o, written, p)
			}
			var c *remote.Client
			if ssh {
				c = proj.Client(cfg, o.keys(), nil)
				defer c.Close()
			}
			edgeFiles := pd.changedEdgeFiles()
			if len(edgeFiles) == 0 {
				for _, f := range pd.files.WithPrefix(render.EdgeDir).Paths() {
					edgeFiles = append(edgeFiles, strings.TrimPrefix(f, render.EdgeDir))
				}
			}
			switch {
			case edge && ssh:
				if err := o.apply.push(ctx, c, cfg, pd.files, p); err != nil {
					res.Link = "/edge"
					return res, fmt.Errorf("the files at home are written, but the edge didn't take its new files: %v. "+
						"Fix that, then install them from the Edge page", err)
				}
				o.markPushed(pd.files)
				pushed = true
				o.record(monitor.Event{At: o.now(), Kind: monitor.EventEdgeFilesCopied, Files: edgeFiles, By: "push"})
				if err := o.apply.waitTunnel(ctx, c, cfg, tunnelWait, p); err != nil {
					if ctx.Err() != nil {
						return res, ctx.Err()
					}
					for _, h := range project.TunnelHints(cfg) {
						p.Emit(project.Event{Kind: project.EventLog, Step: "wait-tunnel", Text: "- " + h})
					}
					return res, fmt.Errorf("home has not connected to the edge. The edge has its new files and is running, so this is about the home side or the path to it")
				}
			case edge:
				p.Emit(project.Event{Kind: project.EventStep, Step: "edge-files", Title: "Mark the edge files to copy"})
				p.Emit(project.Event{Kind: project.EventLog, Step: "edge-files", Text: "Changed: " + strings.Join(edgeFiles, ", ")})
				o.record(monitor.Event{At: o.now(), Kind: monitor.EventEdgeFilesChanged, Files: edgeFiles})
				o.notify(view.TopicPending)
				res.Text = "Home has the new files. The edge files changed too: copy them to the VPS from the Edge page."
				res.Link = "/edge"
			}
			if checks {
				before := o.fails()
				o.apply.checks(ctx, cfg, c, p)
				if ctx.Err() != nil {
					return res, ctx.Err()
				}
				if n := o.fails() - before; n > 0 {
					res.Failed = true
					res.FailTitle = "Applied " + what + ", but " + plural(n, "check") + " failed"
					res.Text = "Fix the first failure and check again: later failures often follow from it."
				}
			}
			if pd.envDiffers {
				res.Text = strings.TrimSpace(res.Text + " The project's .env needs updating too, which only ctl does.")
			}
			return res, nil
		},
	}
}

// kickAfterApply asks the sampler for a fresh probe, and for an edge poll
// when Apply pushed the edge's files (which needs SSH). The sampler spaces
// kicks by KickMinGap itself.
func (s *server) kickAfterApply(pushed bool) {
	if s.control == nil {
		return
	}
	s.control.Kick(monitor.SourceProbe)
	if pushed {
		s.kickEdgePoll()
	}
}

// fails returns the failed checks of the current operation.
func (o *opsState) fails() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cur == nil {
		return 0
	}
	return o.cur.Fails
}

// changedEdgeFiles lists the edge files Apply changes, relative to
// generated/edge/, sorted.
func (pd *pending) changedEdgeFiles() []string {
	var out []string
	for _, c := range pd.changes {
		if rest, ok := strings.CutPrefix(c.Path, render.EdgeDir); ok {
			out = append(out, rest)
		}
	}
	return out
}

// markPushed records the bundle the edge now has, in the file ctl keeps for
// the same purpose (generated/edge.pushed), so `ctl apply` doesn't think
// the edge is behind. A failure only costs that hint.
func (o *opsState) markPushed(files render.Files) {
	root, err := os.OpenRoot(filepath.Join(o.s.dir, "generated"))
	if err != nil {
		return
	}
	defer root.Close()
	f, err := root.OpenFile("edge.pushed", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		o.s.log.Printf("recording the pushed edge files: %v", err)
		return
	}
	fmt.Fprintln(f, files.WithPrefix(render.EdgeDir).Hash())
	f.Close()
	o.writeGenerated("edge.pending", "")
	o.removeStateBackup()
}

// removeStateBackup deletes generated/state.json.bak, the keys a rotation
// replaced, once the edge has the new ones (ctl does the same in markPushed).
func (o *opsState) removeStateBackup() {
	if err := o.project().RemoveStateBackup(); err != nil {
		o.s.log.Printf("removing generated/state.json.bak, the keys before the last rotation: %v", err)
	}
}

// edgeNeedsFiles reports whether Apply must give the edge its files: they
// changed now, or an earlier Apply that failed partway wrote them already and
// the edge never got them. With SSH, the second is "generated/edge.pending is
// set": an Apply writes it before it changes the edge files and a push that
// succeeds empties it (ctl keeps the same file). Without SSH only a change now
// counts. An edge installed by hand is left alone by a home-only change.
func (o *opsState) edgeNeedsFiles(pd *pending) bool {
	if pd.changes.Edge() {
		return true
	}
	return pd.cfg.SSH != "" && len(pd.changes) > 0 && o.pushPending()
}

// setPushPending and pushPending keep generated/edge.pending (see
// edgeNeedsFiles; ctl keeps the same file). A failure to write it only costs
// the retry.
func (o *opsState) setPushPending(files render.Files) {
	o.writeGenerated("edge.pending", files.WithPrefix(render.EdgeDir).Hash()+"\n")
}

func (o *opsState) pushPending() bool {
	f, err := os.OpenInRoot(filepath.Join(o.s.dir, "generated"), "edge.pending")
	if err != nil {
		return false
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, 256))
	return strings.TrimSpace(string(data)) != ""
}

func (o *opsState) writeGenerated(name, content string) {
	root, err := os.OpenRoot(filepath.Join(o.s.dir, "generated"))
	if err != nil {
		return
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		o.s.log.Printf("writing generated/%s: %v", name, err)
		return
	}
	fmt.Fprint(f, content)
	f.Close()
}
