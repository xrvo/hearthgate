// Pending changes, the tray, Review and Apply.
//
// Config edits are saved to hearthgate.yml as they are made (configedit.go).
// What is pending is what Prepare renders from it that isn't in place yet:
// home's files against the volumes, the edge's against the edge files the last
// Apply handed over (edge-applied.json, edge.go). The tray counts it and
// opens Review, which lists the home and edge files, the command each change
// needs, and warns when one restarts a tunnel. Apply writes the home files
// (ApplyPlan), keeps the edge files, then gives the edge part to
// sendEdgeOverSSH (edge_ops.go) when SSH is on; without SSH Apply ends
// with the files and the commands to run on the VPS, and the Edge page says
// the edge needs updating until the user marks it done.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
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
	addRoute("GET", "/review", (*server).reviewPage)
	addRoute("POST", "/apply", (*server).applyChanges)
}

// PendingSource is how operations learn what is pending; configedit_store.go
// provides one by setting newPendingSource from its init().
type PendingSource interface {
	// Config returns hearthgate.yml as saved, parsed and validated: what
	// Review compares with the files in place and Apply renders.
	Config() (*config.Settings, error)
	// Edits lists the edits saved since the last apply, oldest first, for
	// Review and the tray; nil when there is no record of them.
	Edits() []PendingEdit
	// Applied is called once Apply has written the files rendered from cfg:
	// the edits made up to cfg are in effect now.
	Applied(cfg *config.Settings)
}

// PendingEdit is one saved edit not yet applied.
type PendingEdit struct {
	Title string // "Publish wiki.example.com", "Change the HTTPS port to 8443"
	// Hash, on the last edit only, is the hearthgate.yml it wrote: the form
	// hash for /config/undo and /config/discard. Undo says whether the
	// last edit can be undone.
	Hash string
	Undo bool
}

// newPendingSource is set by configedit_store.go's init() to make the
// server's PendingSource.
var newPendingSource func(s *server) PendingSource

// readConfig reads dir/hearthgate.yml through dir, so no link leads it
// elsewhere.
func readConfig(dir string) (*config.Settings, error) {
	f, err := os.OpenInRoot(dir, project.ConfigName)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return nil, err
	}
	return config.ParseSettings(data)
}

// errNotSetUp: there are no keys yet, so nothing can be applied (the wizard
// sets the project up).
var errNotSetUp = errors.New("not set up: there are no tunnel keys in state.json")

// pending is what applying hearthgate.yml would change.
type pending struct {
	cfg     *config.Settings
	plan    *project.Plan // the settings, keys, resolved VPS address and seven files
	edits   []PendingEdit
	changes project.Changes // of plan.Files: home against the volumes, edge against edge-applied.json
	// hash names everything Apply would write, so Apply writes what Review
	// showed and nothing newer.
	hash string
}

// home and edge split the changes by side.
func (pd *pending) home() project.Changes { return side(pd.changes, render.HomePrefix) }
func (pd *pending) edge() project.Changes { return side(pd.changes, render.EdgePrefix) }

func side(cs project.Changes, prefix string) project.Changes {
	var out project.Changes
	for _, c := range cs {
		if strings.HasPrefix(c.Path, prefix) {
			out = append(out, c)
		}
	}
	return out
}

// needs reports whether one of cs needs action a.
func needs(cs project.Changes, a render.Action) bool {
	for _, c := range cs {
		if c.Action == a {
			return true
		}
	}
	return false
}

// commands are the commands cs need, in the order they run (Actions).
func commands(cs project.Changes) []string {
	var out []string
	for _, a := range cs.Actions() {
		out = append(out, a.Commands()...)
	}
	return out
}

// project is the S3 project: the settings, keys and edge-applied.json in the
// data folder, the home files under Out, edge.address resolved through
// lookup.
func (o *opsState) project() *project.Project {
	return &project.Project{Dir: o.s.dir, Out: o.s.out, Resolve: o.lookup, WizardOpen: o.s.wizardMarked} // UX14: WizardOpen
}

// compute renders hearthgate.yml (Prepare) and compares the result with
// what is in place.
func (o *opsState) compute() (*pending, error) {
	cfg, err := o.pending.Config()
	if err != nil {
		return nil, err
	}
	p := o.project()
	if !p.HasState() {
		return nil, errNotSetUp
	}
	st, err := p.LoadState()
	if err != nil {
		return nil, err
	}
	plan, err := p.Prepare(o.s.ctx, cfg, st)
	if err != nil {
		return nil, err
	}
	changes, err := p.Compare(plan.Files, o.s.edgeHas())
	if err != nil {
		return nil, err
	}
	edits := o.pending.Edits()
	if len(edits) > 0 && len(changes) == 0 {
		// The files already match cfg (an edit that renders nothing): the
		// edits up to cfg are in effect.
		o.pending.Applied(cfg)
		edits = o.pending.Edits()
	}
	return &pending{cfg: cfg, plan: plan, edits: edits, changes: changes, hash: plan.Files.Hash()}, nil
}

// ---------------------------------------------------------------------------
// Resolving the VPS address

// Lookups of edge.address are kept for a while: the tray works out what is
// pending on every page, and a name that doesn't resolve would otherwise
// hold each page for up to project.ResolveTimeout.
const (
	resolveKeep     = time.Minute
	resolveKeepFail = 15 * time.Second
)

type resolveCache struct {
	mu sync.Mutex
	m  map[string]resolvedName
}

type resolvedName struct {
	addrs []string
	err   error
	at    time.Time
}

var resolveCaches sync.Map // *opsState → *resolveCache

// lookup is project.Lookup through the cache, with the wizard's lookup
// (tests stub it) or the system resolver.
func (o *opsState) lookup(ctx context.Context, name string) ([]string, error) {
	v, _ := resolveCaches.LoadOrStore(o, &resolveCache{m: map[string]resolvedName{}})
	c := v.(*resolveCache)
	c.mu.Lock()
	r, ok := c.m[name]
	c.mu.Unlock()
	keep := resolveKeep
	if r.err != nil {
		keep = resolveKeepFail
	}
	if ok && time.Since(r.at) < keep {
		return r.addrs, r.err
	}
	addrs, err := o.lookupUncached(ctx, name)
	if ctx.Err() == nil { // a cancelled request says nothing about the name
		c.mu.Lock()
		c.m[name] = resolvedName{addrs: addrs, err: err, at: time.Now()}
		c.mu.Unlock()
	}
	return addrs, err
}

// lookupUncached resolves name without the tray cache, respecting the wizard's
// stub resolver in tests and falling back to the system resolver.
func (o *opsState) lookupUncached(ctx context.Context, name string) ([]string, error) {
	look := o.s.wizard().lookup
	if look == nil {
		look = net.DefaultResolver.LookupHost
	}
	return look(ctx, name)
}

// ---------------------------------------------------------------------------
// Edge updating window

// edgeUpdateWindow caps how long after an SSH Apply ends the UI treats
// TunnelOldFiles / AgentNotOnEdge as "updating" before a fresh gateway probe
// lands (UX17).
const edgeUpdateWindow = 60 * time.Second

type edgeUpdateState struct {
	mu      sync.Mutex
	running bool      // an Apply sending edge files over SSH is running
	ended   time.Time // when the last successful SSH-sending Apply ended
}

var edgeUpdates sync.Map // *opsState → *edgeUpdateState

func (o *opsState) edgeUpdate() *edgeUpdateState {
	v, _ := edgeUpdates.LoadOrStore(o, &edgeUpdateState{})
	return v.(*edgeUpdateState)
}

func (o *opsState) beginEdgeUpdate() {
	st := o.edgeUpdate()
	st.mu.Lock()
	st.running = true
	st.ended = time.Time{}
	st.mu.Unlock()
}

func (o *opsState) endEdgeUpdate(sent bool) {
	v, ok := edgeUpdates.Load(o)
	if !ok {
		return
	}
	st := v.(*edgeUpdateState)
	st.mu.Lock()
	st.running = false
	if sent {
		st.ended = o.now()
	} else {
		st.ended = time.Time{}
	}
	st.mu.Unlock()
}

// edgeUpdating reports whether an Apply that sends edge files over SSH is
// running, or succeeded recently and no gateway sample has been taken since.
func (o *opsState) edgeUpdating() bool {
	v, ok := edgeUpdates.Load(o)
	if !ok {
		return false
	}
	st := v.(*edgeUpdateState)
	st.mu.Lock()
	running, ended := st.running, st.ended
	st.mu.Unlock()
	if running {
		return true
	}
	if ended.IsZero() {
		return false
	}
	now := o.now()
	if now.Before(ended) || !now.Before(ended.Add(edgeUpdateWindow)) {
		return false
	}
	if g, ok := o.s.reader().LatestGateway(); ok && g.At.After(ended) {
		return false
	}
	return true
}

func (s *server) edgeUpdating() bool {
	if s.ops == nil {
		return false
	}
	return s.ops.edgeUpdating()
}

// ---------------------------------------------------------------------------
// The tray

type trayView struct {
	Count int
	Text  string // "3 changes not applied"
}

// tray counts what is pending: the saved edits when listed, else the
// files to write. It is empty when nothing is pending or nothing can be
// worked out (Review says why).
func (o *opsState) tray() trayView {
	pd, err := o.compute()
	if err != nil {
		return trayView{}
	}
	n, word := len(pd.edits), "change"
	if n == 0 {
		n, word = len(pd.changes), "file"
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
	// EdgeNext is what the changes need run on the VPS (in EdgeDir); home's
	// files apply by themselves. Tunnel warns that one of them can restart
	// a WireGuard container, which drops the tunnel for a few seconds.
	EdgeNext []string
	EdgeDir  string
	Tunnel   bool
	SSH      bool
	Busy     bool // an operation runs: Apply waits
	Moved    bool // Apply refused: the changes moved since the page was shown
	Hash     string
	CSRF     string
}

// Nothing reports that there is nothing for Apply to write.
func (d reviewData) Nothing() bool { return len(d.Home) == 0 && len(d.Edge) == 0 }

type fileChange struct {
	Path           string // without home/ or edge/
	Need           string // what it takes effect with
	Added, Removed int
	Lines          []diffLine
}

type diffLine struct{ Class, Text string }

// need says what a changed file takes effect with.
func need(c project.Change) string {
	cmds := c.Commands()
	if c.Action == render.ActionHomeWireGuard {
		return "Home’s WireGuard picks it up by itself"
	}
	if len(cmds) == 0 {
		return "Caddy loads it by itself"
	}
	return strings.Join(cmds, ", then ")
}

func (s *server) reviewPage(w http.ResponseWriter, r *http.Request) {
	d := reviewData{CSRF: mustSession(r).csrf, Busy: s.ops.running(), Moved: r.URL.Query().Get("moved") == "1"}
	pd, err := s.ops.compute()
	if err != nil {
		d.Err = reviewError(err)
	} else {
		d.Edits, d.SSH, d.Hash = pd.edits, pd.cfg.Edge.SSH != nil, pd.hash
		d.EdgeDir = edgeDirShown(pd.cfg.SSHDir())
		home, edge := pd.home(), pd.edge()
		d.EdgeNext = commands(edge)
		d.Tunnel = needs(home, render.ActionHomeWireGuard) || needs(edge, render.ActionEdgeRestartWireGuard) ||
			needs(edge, render.ActionEdgeUp)
		for _, c := range pd.changes {
			fc := fileChange{Need: need(c)}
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
			if rest, ok := strings.CutPrefix(c.Path, render.EdgePrefix); ok {
				fc.Path = rest
				d.Edge = append(d.Edge, fc)
			} else {
				fc.Path = strings.TrimPrefix(c.Path, render.HomePrefix)
				d.Home = append(d.Home, fc)
			}
		}
	}
	s.render(w, r, http.StatusOK, "review", page{Title: "Review changes", Data: d})
}

func reviewError(err error) string {
	switch {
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
		s.message(w, r, http.StatusOK, "Nothing to apply", "The home and edge files already match hearthgate.yml.")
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
	// sendEdge is the edge half of Apply, called once the home files are
	// written and edge-applied.json holds the new edge files, when edge
	// files changed. It sends them and runs what they need, and reports
	// whether the edge has them now; false leaves them to the user (the
	// manual path). nil, the default, is sendEdgeOverSSH with SSH on and
	// the manual path without (CH2); tests set a fake.
	sendEdge func(ctx context.Context, o *opsState, pd *pending, p project.Progress) (sent bool, err error)
	// checks runs the checks; c is nil without SSH.
	checks func(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress)
	// checksAfterCA is checks right after tls.ca changed: the endpoint
	// check waits for the new certificates (UX13). nil runs checks.
	checksAfterCA func(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress)
	// dropCerts waits, after a change of CA wrote caddy.json with the
	// certificates held back, until Caddy has dropped the old ones (UX16).
	// nil writes no hold.
	dropCerts func(ctx context.Context, cfg *config.Settings, p project.Progress)
}

// Apply's waits.
var (
	// tunnelWait is how long an edge install waits for home to connect.
	tunnelWait = monitor.Scaled(3 * time.Minute)
	// homeReloadWait is how long Apply waits for Caddy to load its file
	// when it can't see the probes (the store isn't wired), and a third of
	// how long it waits for a probe round when it can.
	homeReloadWait = monitor.GatewayStatusInterval
	// TR2: how often waitHomeReload looks for a probe round, and the
	// lookup runChecks resolves names with; tests replace both.
	homeReloadTick                = time.Second
	checksLookup   project.Lookup = net.DefaultResolver.LookupHost
)

func defaultApplySteps() applySteps {
	return applySteps{waitHome: waitHomeReload, checks: runChecks, checksAfterCA: runChecksAfterCA, dropCerts: waitCertsDropped}
}

// waitCertsDropped waits until Caddy presents no certificate for cfg's
// hostnames, or a bounded while (UX16, project.WaitCertsDropped).
func waitCertsDropped(ctx context.Context, cfg *config.Settings, p project.Progress) {
	say := func(text string) { p.Emit(project.Event{Kind: project.EventLog, Step: stepDrop, Text: text}) }
	if project.WaitCertsDropped(ctx, cfg, project.DropWait, project.DropBlind, project.DropEvery, say) {
		say("Caddy has dropped it.")
	}
}

// waitHomeReload gives Caddy time to load caddy.json (--watch picks it up in
// a second or two; written counts as applied, plan C § Open items) until a
// probe round has run since the write, or, without the store, for one
// interval, so the checks after it see the new config.
func waitHomeReload(ctx context.Context, o *opsState, since time.Time, p project.Progress) {
	const step = "home"
	p.Emit(project.Event{Kind: project.EventLog, Step: step, Text: "Caddy loads caddy.json by itself."})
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
	tick := time.NewTicker(homeReloadTick) // TR2
	defer tick.Stop()
	for {
		if g, ok := o.s.store.LatestGateway(); ok && g.At.After(since) { // CM2: a probe round since the write
			p.Emit(project.Event{Kind: project.EventLog, Step: step, Text: "Hearthgate has probed the path since the write."})
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			p.Emit(project.Event{Kind: project.EventLog, Step: step,
				Text: "No probe has run since the write; carrying on."})
			return
		case <-tick.C:
		}
	}
}

// runChecks runs the checks Apply ends with: DNS and the public endpoints,
// and with SSH the home firewall probed from the edge (as the full checks do).
func runChecks(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress) {
	runChecksWith(ctx, cfg, c, p, false)
}

// How long, and how often, the endpoint check after a change of tls.ca
// tries again for the new certificates (UX13). Let's Encrypt decides how
// long issuing takes, so these aren't scaled for the test timing.
var (
	certWait      = 3 * time.Minute
	certWaitEvery = 10 * time.Second
)

// runChecksAfterCA is runChecks right after tls.ca changed: the endpoint
// check waits up to certWait for each hostname's new certificate.
func runChecksAfterCA(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress) {
	runChecksWith(ctx, cfg, c, p, true)
}

func runChecksWith(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress, waitCerts bool) {
	p.Emit(project.Event{Kind: project.EventStep, Step: "dns", Title: "DNS"})
	project.CheckDNS(ctx, checksLookup, cfg, project.FindingsTo(p, "dns")) // TR2: was net.DefaultResolver.LookupHost
	p.Emit(project.Event{Kind: project.EventStep, Step: "endpoints", Title: "Public endpoints"})
	endpoints := withCertCause(cfg, time.Now, project.FindingsTo(p, "endpoints")) // UX14: Caddy's reason
	if waitCerts {
		say := func(text string) { p.Emit(project.Event{Kind: project.EventLog, Step: "endpoints", Text: text}) }
		project.WaitEndpoints(ctx, cfg, certWait, certWaitEvery, say, endpoints)
	} else {
		project.CheckEndpoints(ctx, cfg, endpoints)
	}
	if c != nil {
		p.Emit(project.Event{Kind: project.EventStep, Step: "home-firewall", Title: "Home firewall, probed from the edge"})
		project.ProbeHome(ctx, c, cfg, project.FindingsTo(p, "home-firewall"))
	}
}

// Apply's step keys besides project's.
const (
	stepHome = "home" // Caddy loads caddy.json
	stepEdge = "edge" // the edge part: sent, or handed to the user
	stepDrop = "drop" // UX16: Caddy drops the old CA's certificates
)

// dropText is the drop step's title (UX16).
const dropText = "Asking Caddy to drop the old certificate"

// homeWireGuardText is Apply's result when home's WireGuard has new files
// to pick up, which it does by itself after Apply ends.
const homeWireGuardText = "Home has its new files: home’s WireGuard picks them up by itself within seconds, which can drop the tunnel briefly."

// applySpec is Apply for pd: write the home files, keep the edge files,
// give the edge part to sendEdge or to the user, and run the checks when
// nothing is left for the user to do.
func (o *opsState) applySpec(pd *pending) opSpec {
	cfg := pd.cfg
	home, edge := pd.home(), pd.edge()
	homeWG := needs(home, render.ActionHomeWireGuard)
	caddy := needs(home, render.ActionNone)
	newCA := caddy && o.caChanges(pd) // UX13: read before the write
	// UX16: a cached certificate outlives a reload that only changes the
	// CA, so Caddy is first asked to manage none, then the new CA's.
	drop := newCA && len(cfg.Publish) > 0 && o.apply.dropCerts != nil
	send := o.apply.sendEdge
	if send == nil && cfg.Edge.SSH != nil { // CH2
		send = sendEdgeOverSSH
	}
	willSend := len(edge) > 0 && send != nil

	var steps []opStep
	if drop {
		steps = append(steps, opStep{Key: stepDrop, Title: dropText})
	}
	steps = append(steps, opStep{Key: project.StepWrite, Title: "Write the home files"})
	if caddy {
		steps = append(steps, opStep{Key: stepHome, Title: "Caddy loads its new file"})
	}
	if len(edge) > 0 {
		title := "Hand over the edge files"
		if send != nil { // CH2
			title = "Update the edge"
		}
		steps = append(steps, opStep{Key: stepEdge, Title: title})
	}
	// With edge files to copy, or home's WireGuard still to pick up its
	// files, the checks would only test the old state.
	checks := !homeWG && (len(edge) == 0 || send != nil)
	if checks {
		steps = append(steps, opStep{Key: "dns", Title: "DNS"}, opStep{Key: "endpoints", Title: "Public endpoints"})
	}
	n := len(pd.edits)
	what := plural(n, "change")
	if n == 0 {
		what = plural(len(pd.changes), "file")
	}

	return opSpec{
		Kind: "apply", Title: "Applying " + what, Done: "Applied " + what, Steps: steps,
		Run: func(ctx context.Context, p project.Progress) (res opResult, err error) {
			sent := false
			finishedOK := false
			if willSend {
				o.beginEdgeUpdate()
				o.notify(view.TopicProgress)
			} else if len(edge) > 0 {
				o.endEdgeUpdate(false)
			}
			// L6/UX17: a finished Apply asks for fresh samples, so the dashboard
			// doesn't show the state from before it until the next tick.
			defer func() {
				if willSend {
					o.endEdgeUpdate(finishedOK && sent)
				}
				if finishedOK {
					o.s.kickAfterApply(sent)
				}
			}()
			undo := func() error { return nil }
			if drop {
				p.Emit(project.Event{Kind: project.EventStep, Step: stepDrop, Title: dropText})
				p.Emit(project.Event{Kind: project.EventLog, Step: stepDrop, Text: "Until the new certificate comes, visitors get a TLS error."})
				if undo, err = o.project().HoldCaddyCerts(ctx, cfg); err != nil {
					return res, fmt.Errorf("asking Caddy to drop the old certificate: %w", err)
				}
				o.apply.dropCerts(ctx, cfg, p)
				if err := ctx.Err(); err != nil {
					if uerr := undo(); uerr != nil {
						return res, fmt.Errorf("stopped with Caddy's certificates held back, and caddy.json couldn't be put back (%v): apply again", uerr)
					}
					return res, err
				}
			}
			if _, err := o.project().ApplyPlan(pd.plan, o.s.edgeHas(), false, p); err != nil {
				if uerr := undo(); uerr != nil {
					return res, fmt.Errorf("writing the home files: %w; Caddy's certificates are still held back (%v): apply again", err, uerr)
				}
				return res, fmt.Errorf("writing the home files: %w", err)
			}
			if len(edge) > 0 {
				if err := o.s.saveEdgeApplied(pd.plan.Files); err != nil {
					return res, fmt.Errorf("the home files are written, but the new edge files couldn't be kept (%v): apply again", err)
				}
			}
			written := o.now()
			o.pending.Applied(cfg)
			o.record(monitor.Event{At: written, Kind: monitor.EventApplied, Message: "Applied " + what})
			o.notify(view.TopicPending)

			if caddy {
				p.Emit(project.Event{Kind: project.EventStep, Step: stepHome, Title: "Caddy loads its new file"})
				o.apply.waitHome(ctx, o, written, p)
			}
			if len(edge) > 0 {
				if send != nil {
					if sent, err = send(ctx, o, pd, p); err != nil {
						res.Link = "/edge"
						return res, fmt.Errorf("the home files are written, but %v. Fix that, then update the edge from the Edge page", err) // CH2: SendEdge's errors say what the edge took
					}
				}
				if !sent {
					o.handOverEdge(pd, edge, p, &res)
				}
			}
			if checks && (sent || len(edge) == 0) {
				before := o.fails()
				run := o.apply.checks
				if newCA && o.apply.checksAfterCA != nil {
					run = o.apply.checksAfterCA
				}
				run(ctx, cfg, nil, p)
				if ctx.Err() != nil {
					return res, ctx.Err()
				}
				if n := o.fails() - before; n > 0 {
					res.Failed = true
					res.FailTitle = "Applied " + what + ", but " + plural(n, "check") + " failed"
					res.Text = "Start with the first failure: later ones often follow from it."
					if before == 0 {
						res.Text, res.More = o.firstFail(), "Later failures often follow from the first one, so start there."
					}
				}
			}
			if res.Text == "" && homeWG {
				res.Text = homeWireGuardText
			}
			finishedOK = true
			return res, nil
		},
	}
}

// caChanges reports whether Apply would change the certificate authority
// in caddy.json: the issuer pd renders against the one in place (UX13).
func (o *opsState) caChanges(pd *pending) bool {
	f, ok := pd.plan.Files[render.HomeCaddyJSON]
	if !ok {
		return false
	}
	out := o.s.out
	if out == "" {
		out = project.OutDir
	}
	old, err := project.Volumes{Data: o.s.dir, Out: out}.ReadHome(render.HomeCaddyJSON)
	if err != nil {
		return false
	}
	was, okWas := caddyIssuer(old)
	now, okNow := caddyIssuer(f.Content)
	return okWas && okNow && was != now
}

// caddyIssuer is the certificate authority caddy.json's TLS policy names:
// the issuer's module and ACME directory, without the contact email.
func caddyIssuer(data []byte) (string, bool) {
	var c struct {
		Apps struct {
			TLS struct {
				Automation struct {
					Policies []struct {
						Issuers []struct{ Module, CA string }
					}
				}
			}
		}
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return "", false
	}
	var out []string
	for _, p := range c.Apps.TLS.Automation.Policies {
		for _, i := range p.Issuers {
			out = append(out, i.Module+" "+i.CA)
		}
	}
	return strings.Join(out, ","), true
}

// handOverEdge ends Apply on the manual path: the changed edge files and
// the commands they need, for the user to run on the VPS. The Edge page
// says the edge needs updating until they mark it done.
func (o *opsState) handOverEdge(pd *pending, edge project.Changes, p project.Progress, res *opResult) {
	var paths []string
	for _, c := range edge {
		paths = append(paths, strings.TrimPrefix(c.Path, render.EdgePrefix))
	}
	p.Emit(project.Event{Kind: project.EventStep, Step: stepEdge, Title: "Hand over the edge files"})
	p.Emit(project.Event{Kind: project.EventLog, Step: stepEdge, Text: "Changed: " + strings.Join(paths, ", ")})
	o.record(monitor.Event{At: o.now(), Kind: monitor.EventEdgeFilesChanged, Files: paths})
	o.notify(view.TopicPending)
	res.EdgeNext, res.EdgeDir, res.Link = commands(edge), edgeDirShown(pd.cfg.SSHDir()), "/edge"
	res.Text = "Home has its new files; copy the " + plural(len(paths), "changed edge file") + " to the VPS from the Edge page."
	res.More = "The Edge page has each file and all of them as one .tar.gz; once they are on the VPS and the commands below have run there, mark it done on that page."
}

// kickAfterApply asks the sampler for a fresh probe, and for a gateway probe
// and edge poll when Apply sent the edge its files (which needs SSH). The
// sampler spaces kicks by KickMinGap itself.
func (s *server) kickAfterApply(sent bool) {
	if s.control == nil {
		return
	}
	s.control.Kick(monitor.SourceProbe)
	if sent {
		s.control.Kick(monitor.SourceGateway)
		s.kickEdgePoll()
	}
}

// firstFail is the current operation's first failed check, as one
// sentence, or "".
func (o *opsState) firstFail() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.cur == nil {
		return ""
	}
	return o.cur.Fail1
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
