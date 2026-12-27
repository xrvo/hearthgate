// Pending changes, the tray, Review and Apply.
//
// Config edits are saved to hearthgate.yml as they are made (configedit.go).
// What is pending is what Prepare renders from it that isn't in place yet:
// home's files against the volumes, the edge's against the edge files the last
// Apply handed over (edge-applied.json, edge.go). The tray counts it and
// opens Review, which lists the home and edge files, the command each change
// needs, and warns when one restarts a tunnel. Apply writes the home files
// (ApplyPlan), then gives the edge part to sendEdgeOverSSH (edge_ops.go) when
// SSH is on, and keeps the edge files once the VPS has them; without SSH Apply
// keeps them at once and ends
// with the files and the commands to run on the VPS, and the Edge page says
// the edge needs updating until the user marks it done.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"os"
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
	addRoute("GET", "/changes", (*server).changesPage)
	addRoute("GET", "/review", (*server).reviewRedirect)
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
	// HomeApplied is called when only home's half of cfg is in effect: the
	// edits up to cfg that change nothing else stop being pending.
	HomeApplied(cfg *config.Settings)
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
	// edgeTook, set by Apply, is called once the VPS has taken its files and
	// run what they need, before home is waited for: it keeps them as applied
	// and writes home's half of the tunnel. nil does nothing.
	edgeTook func() error
	// takeOver is the other Hearthgate the user, told of it, takes the edge
	// over from (project.EdgeOwner.TakeOver), or "".
	takeOver string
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

// project is the project: the settings, keys and edge-applied.json in the
// data folder, the home files under Out, edge.address resolved through
// lookup.
func (o *opsState) project() *project.Project {
	return &project.Project{Dir: o.s.dir, Out: o.s.out, LogsDir: o.s.logsDir, Resolve: o.lookup, WizardOpen: o.s.wizardMarked} // WizardOpen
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

// resolveCache returns o's name cache, made on first use.
func (o *opsState) resolveCache() *resolveCache {
	o.partsMu.Lock()
	defer o.partsMu.Unlock()
	if o.resolve == nil {
		o.resolve = &resolveCache{m: map[string]resolvedName{}}
	}
	return o.resolve
}

// dropResolveCache forgets every cached name (on backup restore).
func (o *opsState) dropResolveCache() {
	o.partsMu.Lock()
	o.resolve = nil
	o.partsMu.Unlock()
}

// lookup is project.Lookup through the cache, with the wizard's lookup
// (tests stub it) or the system resolver.
func (o *opsState) lookup(ctx context.Context, name string) ([]string, error) {
	c := o.resolveCache()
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

// edgeUpdateWindow caps how long after an SSH Apply, or the Edge page's
// "Update the edge", ends the UI treats
// TunnelOldFiles / AgentNotOnEdge as "updating" before a fresh gateway probe
// lands.
const edgeUpdateWindow = 60 * time.Second

type edgeUpdateState struct {
	mu      sync.Mutex
	running bool      // an operation sending edge files over SSH is running
	ended   time.Time // when the last one that succeeded ended
}

// edgeUpdate returns o's edge update state, made on first use.
func (o *opsState) edgeUpdate() *edgeUpdateState {
	o.partsMu.Lock()
	defer o.partsMu.Unlock()
	if o.edgeUpd == nil {
		o.edgeUpd = &edgeUpdateState{}
	}
	return o.edgeUpd
}

// edgeUpdateIfAny returns o's edge update state, or nil before the first
// edgeUpdate.
func (o *opsState) edgeUpdateIfAny() *edgeUpdateState {
	o.partsMu.Lock()
	defer o.partsMu.Unlock()
	return o.edgeUpd
}

func (o *opsState) beginEdgeUpdate() {
	st := o.edgeUpdate()
	st.mu.Lock()
	st.running = true
	st.ended = time.Time{}
	st.mu.Unlock()
}

func (o *opsState) endEdgeUpdate(sent bool) {
	st := o.edgeUpdateIfAny()
	if st == nil {
		return
	}
	st.mu.Lock()
	st.running = false
	if sent {
		st.ended = o.now()
		o.s.edge().changed(st.ended, edgeSettle)
	} else {
		st.ended = time.Time{}
	}
	st.mu.Unlock()
}

// edgeUpdating reports whether an operation that sends edge files over SSH is
// running, or succeeded recently and no gateway sample has seen the edge
// since (gatewayCurrent).
func (o *opsState) edgeUpdating() bool {
	st := o.edgeUpdateIfAny()
	if st == nil {
		return false
	}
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
	if g, ok := o.s.reader().LatestGateway(); ok && o.s.gatewayCurrent(g) {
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
// Pending changes (the Changes panel and standalone /changes page)

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

type reviewData struct {
	Err         string
	Edits       []PendingEdit
	Home, Edge  []fileChange
	HomeSummary string
	EdgeSummary string
	ApplyLabel  string // "3 changes", "1 file"
	// EdgeNext is what the changes need run on the VPS (in EdgeDir); home's
	// files apply by themselves. Tunnel warns that one of them can restart
	// a WireGuard container, which drops the tunnel for a few seconds.
	EdgeNext []string
	EdgeDir  string
	Tunnel   bool
	TakeOver string // the other Hearthgate Apply takes the edge over from, or ""
	SSH      bool
	Busy     bool // an operation runs: Apply waits
	Moved    bool // Apply refused: the changes moved since the page was shown
	Hash     string
	CSRF     string
	Back     string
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

func homeSummaryText(home project.Changes) string {
	if len(home) == 0 {
		return "No change at home."
	}
	wg := needs(home, render.ActionHomeWireGuard)
	caddy := needs(home, render.ActionNone)
	switch {
	case wg && caddy:
		return "Caddy reloads by itself and home’s WireGuard picks up its files."
	case wg:
		return "Home’s WireGuard picks up its files by itself."
	default:
		return "Caddy reloads by itself."
	}
}

func edgeSummaryText(edge project.Changes, ssh bool) string {
	if len(edge) == 0 {
		return "No change on the edge."
	}
	if !ssh {
		return "SSH access is off: after applying, copy " + plural(len(edge), "file") + " to the VPS from the Edge page."
	}
	what := "updates the edge"
	up := needs(edge, render.ActionEdgeUp)
	wg := needs(edge, render.ActionEdgeRestartWireGuard)
	ng := needs(edge, render.ActionEdgeNginxReload)
	switch {
	case up:
		what = "updates the edge containers"
	case wg && ng:
		what = "restarts WireGuard and reloads nginx"
	case wg:
		what = "restarts WireGuard"
	case ng:
		what = "reloads nginx"
	}
	return "Apply sends " + plural(len(edge), "file") + " over SSH and " + what + "."
}

// takeOver is the other Hearthgate that has the edge, when applying pd sends
// the edge files over SSH.
func (o *opsState) takeOver(pd *pending) string {
	if pd.cfg.Edge.SSH == nil || len(pd.edge()) == 0 {
		return ""
	}
	return o.s.otherHasEdge()
}

func (o *opsState) buildReviewData(pd *pending, csrf, back string, moved bool) reviewData {
	d := reviewData{
		CSRF:    csrf,
		Back:    back,
		Busy:    o.running(),
		Moved:   moved,
		Edits:   pd.edits,
		SSH:     pd.cfg.Edge.SSH != nil,
		Hash:    pd.hash,
		EdgeDir: edgeDirShown(pd.cfg.SSHDir()),
	}
	home, edge := pd.home(), pd.edge()
	d.HomeSummary = homeSummaryText(home)
	d.EdgeSummary = edgeSummaryText(edge, d.SSH)
	d.TakeOver = o.takeOver(pd)
	d.EdgeNext = commands(edge)
	d.Tunnel = needs(home, render.ActionHomeWireGuard) || needs(edge, render.ActionEdgeRestartWireGuard) ||
		needs(edge, render.ActionEdgeUp)
	n, word := len(pd.edits), "change"
	if n == 0 {
		n, word = len(pd.changes), "file"
	}
	d.ApplyLabel = plural(n, word)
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
	return d
}

// changesPage is GET /changes: the standalone no-JS Changes view, using the
// same panel partial as the slide-over drawer.
func (s *server) changesPage(w http.ResponseWriter, r *http.Request) {
	sess := mustSession(r)
	moved := r.URL.Query().Get("moved") == "1"
	tab := ""
	if r.URL.Query().Get("tab") == "recent" {
		tab = "recent"
	}
	var params map[string]string
	if tab != "" {
		params = map[string]string{"tab": tab}
	}
	d := s.ops.panel(sess.csrf, "/changes", moved, true, tab)
	s.render(w, r, http.StatusOK, "changes", page{
		Title: "Changes", Data: d,
		Live: s.liveOn(changesViewName, params),
	})
}

// reviewRedirect redirects legacy GET /review links to /changes.
func (s *server) reviewRedirect(w http.ResponseWriter, r *http.Request) {
	to := "/changes"
	if r.URL.Query().Get("moved") == "1" {
		to = "/changes?moved=1"
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func reviewError(err error) string {
	return sentence("the saved hearthgate.yml can't be applied: " + err.Error())
}

// ---------------------------------------------------------------------------
// Apply

// applyChanges starts Apply for the changes shown (the form's hash),
// then returns to the page with the Changes panel open (or /changes without JS).
func (s *server) applyChanges(w http.ResponseWriter, r *http.Request) {
	pd, err := s.ops.compute()
	if err != nil {
		s.message(w, r, http.StatusConflict, "Nothing applied", reviewError(err))
		return
	}
	if r.PostFormValue("hash") != pd.hash {
		http.Redirect(w, r, "/changes?moved=1", http.StatusSeeOther)
		return
	}
	if len(pd.changes) == 0 {
		s.message(w, r, http.StatusOK, "Nothing to apply", "The home and edge files already match hearthgate.yml.")
		return
	}
	pd.takeOver = takeOverForm(r)
	if _, err := s.ops.start(s.ops.applySpec(pd)); err != nil {
		s.message(w, r, http.StatusConflict, "Another operation is running",
			"Only one operation runs at a time. Wait for the one in the top bar to finish, then apply again.")
		return
	}
	back := r.PostFormValue("back")
	switch {
	case back == "/changes":
		http.Redirect(w, r, "/changes", http.StatusSeeOther)
	case back != "":
		http.Redirect(w, r, s.backTo(back)+"?panel=1", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/", http.StatusSeeOther)
	}
}

// applySteps are the parts of Apply that leave the process: tests replace
// them.
type applySteps struct {
	// waitHome waits for the home stack to pick up files written at since.
	waitHome func(ctx context.Context, o *opsState, since time.Time, p project.Progress)
	// sendEdge is the edge half of Apply, called once the home files are
	// written and edge-applied.json holds the new edge files, when edge
	// files changed. It sends them and runs what they need, and reports
	// whether the edge was modified (on nil err: edge has them now; on
	// non-nil err: files were copied onto the edge and need rollback).
	// nil, the default, is sendEdgeOverSSH with SSH on and the manual path
	// without; tests set a fake.
	sendEdge func(ctx context.Context, o *opsState, pd *pending, p project.Progress) (sent bool, err error)
	// rollbackEdge puts the previous edge files back on the VPS after a
	// stopped Apply that already copied files to the edge. nil
	// defaults to rollbackEdgeOverSSH when SSH is on.
	rollbackEdge func(ctx context.Context, o *opsState, cfg *config.Settings, prev render.Files, p project.Progress) error
	// checks runs the checks; c is nil without SSH.
	checks func(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress)
	// checksAfterCA is checks right after tls.ca changed: the endpoint
	// check waits for the new certificates. nil runs checks.
	checksAfterCA func(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress)
	// dropCerts waits, after a change of CA wrote caddy.json with the
	// certificates held back, until Caddy has dropped the old ones.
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
	// How often waitHomeReload looks for a probe round, and the
	// lookup runChecks resolves names with; tests replace both.
	homeReloadTick                = time.Second
	checksLookup   project.Lookup = net.DefaultResolver.LookupHost
)

func defaultApplySteps() applySteps {
	return applySteps{waitHome: waitHomeReload, checks: runChecks, checksAfterCA: runChecksAfterCA, dropCerts: waitCertsDropped}
}

// waitCertsDropped waits until Caddy presents no certificate for cfg's
// hostnames, or a bounded while (project.WaitCertsDropped).
func waitCertsDropped(ctx context.Context, cfg *config.Settings, p project.Progress) {
	say := func(text string) { p.Emit(project.Event{Kind: project.EventLog, Step: stepDrop, Text: text}) }
	if project.WaitCertsDropped(ctx, cfg, project.DropWait, project.DropBlind, project.DropEvery, say) {
		say("Caddy has dropped it.")
	}
}

// waitHomeReload gives Caddy time to load caddy.json (--watch picks it up in
// a second or two; written counts as applied) until a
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
	tick := time.NewTicker(homeReloadTick)
	defer tick.Stop()
	for {
		if g, ok := o.s.store.LatestGateway(); ok && g.At.After(since) { // a probe round since the write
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
// tries again for the new certificates. Let's Encrypt decides how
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
	project.CheckDNS(ctx, checksLookup, cfg, project.FindingsTo(p, "dns")) // was net.DefaultResolver.LookupHost
	p.Emit(project.Event{Kind: project.EventStep, Step: "endpoints", Title: "Public endpoints"})
	endpoints := withCertCause(cfg, time.Now, project.FindingsTo(p, "endpoints")) // Caddy's reason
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
	stepDrop = "drop" // Caddy drops the old CA's certificates
)

// dropText is the drop step's title.
const dropText = "Asking Caddy to drop the old certificate"

// homeWireGuardText is Apply's result when home's WireGuard has new files
// to pick up, which it does by itself after Apply ends.
const homeWireGuardText = "Home has its new files: home’s WireGuard picks them up by itself within seconds, which can drop the tunnel briefly."

// checksStoppedText is what an Apply says that was cancelled during its last
// checks.
const checksStoppedText = "The changes are in effect and stay. The checks after them were stopped before the end: run them again from the Edge page."

// edgeRollbackTimeout bounds putting the previous edge files back over SSH
// after a stopped Apply.
var edgeRollbackTimeout = 30 * time.Second

// applyHomeKeys are the home files Apply snapshots before writing, in
// restore order (wg0.conf last, matching homeOrder).
var applyHomeKeys = []string{
	render.HomeCaddyJSON,
	render.HomeRules,
	render.HomeWireGuardConf,
}

type fileSnap struct {
	existed bool
	data    []byte
}

type applySnapshot struct {
	vols          project.Volumes
	home          map[string]fileSnap
	vpsIP         fileSnap
	edgeApplied   fileSnap
	prevEdgeFiles render.Files
	hasPrevEdge   bool
}

func (o *opsState) volumes() project.Volumes {
	out := o.s.out
	if out == "" {
		out = project.OutDir
	}
	return project.Volumes{Data: o.s.dir, Out: out}
}

func readDataSnap(dir, name string) (fileSnap, error) {
	if dir == "" {
		return fileSnap{}, nil
	}
	f, err := os.OpenInRoot(dir, name)
	if errors.Is(err, fs.ErrNotExist) {
		return fileSnap{}, nil
	}
	if err != nil {
		return fileSnap{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return fileSnap{}, err
	}
	return fileSnap{existed: true, data: b}, nil
}

func readRootSnap(root *os.Root, name string) (fileSnap, error) {
	if root == nil {
		return fileSnap{}, nil
	}
	f, err := root.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return fileSnap{}, nil
	}
	if err != nil {
		return fileSnap{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxEdgeApplied+1))
	if err != nil {
		return fileSnap{}, err
	}
	return fileSnap{existed: true, data: b}, nil
}

func (o *opsState) snapshotBeforeApply() (*applySnapshot, error) {
	vols := o.volumes()
	snap := &applySnapshot{
		vols: vols,
		home: make(map[string]fileSnap, len(applyHomeKeys)),
	}
	for _, key := range applyHomeKeys {
		b, err := vols.ReadHome(key)
		switch {
		case err == nil:
			snap.home[key] = fileSnap{existed: true, data: b}
		case errors.Is(err, fs.ErrNotExist):
			snap.home[key] = fileSnap{}
		default:
			return nil, fmt.Errorf("reading %s before apply: %w", strings.TrimPrefix(key, render.HomePrefix), err)
		}
	}
	var err error
	if snap.vpsIP, err = readDataSnap(vols.Data, project.ResolvedEdgeFile); err != nil {
		return nil, fmt.Errorf("reading %s before apply: %w", project.ResolvedEdgeFile, err)
	}
	if snap.edgeApplied, err = readRootSnap(o.s.state, fileEdgeApplied); err != nil {
		return nil, fmt.Errorf("reading %s before apply: %w", fileEdgeApplied, err)
	}
	if prev, _, perr := o.s.loadEdgeApplied(); perr == nil {
		snap.prevEdgeFiles = prev
		snap.hasPrevEdge = true
	}
	return snap, nil
}

// tunnelHomeKey is home's half of the tunnel: with vps-ip.json, what must
// match what the VPS has.
const tunnelHomeKey = render.HomeWireGuardConf

// homeFirst is plan without home's half of the tunnel, which stays as snap
// has it: what Apply writes before the VPS has taken its files. With nothing
// to keep there it is plan.
func homeFirst(plan *project.Plan, snap *applySnapshot) *project.Plan {
	wg := snap.home[tunnelHomeKey]
	edge, err := config.ParseResolvedEdge(snap.vpsIP.data)
	if !wg.existed || !snap.vpsIP.existed || err != nil {
		return plan
	}
	first := *plan
	first.Edge = *edge
	first.Files = maps.Clone(plan.Files)
	f := first.Files[tunnelHomeKey]
	f.Content = wg.data
	first.Files[tunnelHomeKey] = f
	return &first
}

// changesTunnel reports whether plan changes home's half of the tunnel.
func changesTunnel(plan *project.Plan, snap *applySnapshot) bool {
	ip, err := plan.Edge.Encode()
	return err != nil || !bytes.Equal(ip, snap.vpsIP.data) ||
		!bytes.Equal(plan.Files[tunnelHomeKey].Content, snap.home[tunnelHomeKey].data)
}

// restoreHome puts back all of home's files, vps-ip.json and
// edge-applied.json.
func (o *opsState) restoreHome(snap *applySnapshot) error {
	return errors.Join(o.restoreFiles(snap, applyHomeKeys), o.restoreEdgeApplied(snap))
}

// restoreFiles puts back the home files keys and vps-ip.json where they
// differ from snap. Without the project lock it touches nothing and says so.
func (o *opsState) restoreFiles(snap *applySnapshot, keys []string) error {
	if snap.vols.Data != "" {
		unlock, err := o.project().Lock(context.Background())
		if err != nil {
			return fmt.Errorf("locking the project: %w", err)
		}
		defer unlock()
	}
	var errs []error
	for _, key := range keys {
		want := snap.home[key]
		now, err := snap.vols.ReadHome(key)
		switch {
		case want.existed && err == nil && bytes.Equal(now, want.data):
			continue
		case want.existed:
			err = snap.vols.WriteHome(key, want.data)
		default:
			err = snap.vols.RemoveHome(key)
		}
		errs = append(errs, err)
	}
	if snap.vols.Data != "" {
		var err error
		if snap.vpsIP.existed {
			err = snap.vols.WriteData(project.ResolvedEdgeFile, snap.vpsIP.data, project.DataFileMode)
		} else {
			err = snap.vols.RemoveData(project.ResolvedEdgeFile)
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// restoreEdgeApplied puts back edge-applied.json, so the edge's change is
// pending again. edge-copied.json stays: it says what the VPS has, which
// each send records for itself.
func (o *opsState) restoreEdgeApplied(snap *applySnapshot) error {
	if o.s.state == nil {
		return nil
	}
	if snap.edgeApplied.existed {
		return writeFileAtomic(o.s.state, fileEdgeApplied, snap.edgeApplied.data, 0o600)
	}
	return removeIfExists(o.s.state, fileEdgeApplied)
}

// causeText is err's first line, to put in brackets in a sentence.
func causeText(err error) string {
	first, _, _ := strings.Cut(strings.TrimSpace(err.Error()), "\n")
	return strings.TrimSuffix(headline(first), ".")
}

// rollbackSummary says what a full rollback put back. live is whether home's
// new files had been in effect, tunnel whether they changed home's half of
// the tunnel.
func rollbackSummary(homeErr error, live, edgeTouched bool, edgeErr error, tunnel bool) string {
	switch {
	case homeErr == nil && !edgeTouched && !live:
		return "Home kept its previous files, so nothing changed for visitors."
	case homeErr == nil && !edgeTouched:
		return "Home was put back to its previous files."
	case homeErr == nil && edgeErr == nil:
		return "Home and the edge were put back to their previous files."
	case homeErr == nil:
		text := fmt.Sprintf("Home was put back to its previous files, but the edge couldn't be put back (%s): apply again, or check the Edge page.", causeText(edgeErr))
		if tunnel {
			text += " Until then the tunnel may be down, as the edge may have the new address or port."
		}
		return text
	case !edgeTouched:
		return fmt.Sprintf("Home's previous files couldn't all be put back (%s): apply again.", causeText(homeErr))
	case edgeErr == nil:
		return fmt.Sprintf("The edge was put back to its previous files, but home's couldn't all be put back (%s): apply again.", causeText(homeErr))
	default:
		return fmt.Sprintf("Neither home nor the edge could be put back cleanly (home: %s; edge: %s): check the Edge page and apply again.", causeText(homeErr), causeText(edgeErr))
	}
}

// keptAtHome is what an Apply says whose VPS half stopped.
type keptAtHome struct {
	home        bool  // home's own files changed, and stay
	tunnel      bool  // home's half of the tunnel changes with the VPS's
	tunnelErr   error // it couldn't be put back
	edgeTouched bool  // files had reached the VPS
	edgeErr     error // they couldn't be put back
}

func (k keptAtHome) String() string {
	var b strings.Builder
	switch {
	case k.home:
		b.WriteString("Home’s changes are in effect and stay.")
	case !k.edgeTouched:
		b.WriteString("Home’s files are unchanged, so nothing changed for visitors.")
	default:
		b.WriteString("Home’s files are unchanged.")
	}
	switch {
	case k.edgeTouched && k.edgeErr != nil:
		fmt.Fprintf(&b, " The VPS couldn’t be put back (%s), so it may have some of its new files.", causeText(k.edgeErr))
	case k.edgeTouched:
		b.WriteString(" The VPS was put back to its previous files.")
	}
	b.WriteString(" The VPS’s update is still to do: try again to finish it.")
	switch {
	case k.tunnelErr != nil:
		fmt.Fprintf(&b, " Home couldn’t be put back to match the VPS (%s), so the tunnel may be down until then.", causeText(k.tunnelErr))
	case k.tunnel && k.edgeErr != nil:
		b.WriteString(" Home keeps its previous tunnel settings until then, so the tunnel may be down.")
	case k.tunnel:
		b.WriteString(" Home keeps its previous tunnel settings until then.")
	}
	return b.String()
}

// applySpec is Apply for pd: write the home files, keep the edge files,
// give the edge part to sendEdge or to the user, and run the checks when
// nothing is left for the user to do.
//
// When it sends the edge its files, home's own files (caddy.json and the
// rules) come first; edge-applied.json, wg0.conf and vps-ip.json follow only
// once the VPS has taken its files. So wherever it stops, a kill included,
// home's change is in effect, the edge's is pending, and home's half of the
// tunnel is the one the VPS had.
//
// What a stopped Apply undoes depends on where it stopped:
//   - writing home's own files, or an Apply with nothing to send: all of it;
//   - the VPS half (from when home's files are written until the VPS has its
//     files and home was waited for): the edge's files and home's half of the
//     tunnel. Home's own files stay: the VPS has no say in them;
//   - the checks after that: nothing. Both sides have their new files, so
//     only the checks stop, and Apply is done.
//
// hearthgate.yml keeps what is pending, to fix or try again.
func (o *opsState) applySpec(pd *pending) opSpec {
	cfg := pd.cfg
	home, edge := pd.home(), pd.edge()
	homeWG := needs(home, render.ActionHomeWireGuard)
	caddy := needs(home, render.ActionNone)
	newCA := caddy && o.caChanges(pd) // read before the write
	// A cached certificate outlives a reload that only changes the
	// CA, so Caddy is first asked to manage none, then the new CA's.
	drop := newCA && len(cfg.Publish) > 0 && o.apply.dropCerts != nil
	send := o.apply.sendEdge
	if send == nil && cfg.Edge.SSH != nil {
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
		if send != nil {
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
		SSH: willSend && cfg.Edge.SSH != nil, // SE3: turning SSH off cancels it until the edge half is done
		Run: func(ctx context.Context, p project.Progress) (res opResult, err error) {
			sent := false
			finishedOK := false
			if willSend {
				o.beginEdgeUpdate()
				o.notify(view.TopicProgress)
			} else if len(edge) > 0 {
				o.endEdgeUpdate(false)
			}
			// A finished Apply asks for fresh samples, so the dashboard
			// doesn't show the state from before it until the next tick.
			defer func() {
				if willSend {
					o.endEdgeUpdate(finishedOK && sent)
				}
				if finishedOK {
					o.s.kickAfterApply(sent)
				}
			}()

			snap, snapErr := o.snapshotBeforeApply()
			if snapErr != nil {
				return res, snapErr
			}
			first := pd.plan
			if willSend {
				first = homeFirst(pd.plan, snap)
			}
			tunnel := changesTunnel(pd.plan, snap)
			written := o.now()
			applied := false
			commitApplied := func() {
				if applied {
					return
				}
				applied = true
				o.pending.Applied(cfg)
				o.record(monitor.Event{At: written, Kind: monitor.EventApplied, Message: "Applied " + what})
				o.notify(view.TopicPending)
			}
			// putEdgeBack sends the VPS its previous files, for up to
			// edgeRollbackTimeout even when ctx has ended.
			putEdgeBack := func() error {
				rb := o.apply.rollbackEdge
				if rb == nil && cfg.Edge.SSH != nil {
					rb = rollbackEdgeOverSSH
				}
				if !snap.hasPrevEdge {
					return errors.New("no previous edge files were kept")
				}
				if rb == nil {
					return nil
				}
				p.Emit(project.Event{Kind: project.EventLog, Step: stepEdge, Text: "Putting the edge's previous files back ..."})
				rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), edgeRollbackTimeout)
				defer cancel()
				return rb(rbCtx, o, cfg, snap.prevEdgeFiles, p)
			}
			live := false // home's new files, or the certificate hold, are in effect
			rollback := func(edgeTouched bool) {
				homeErr := o.restoreHome(snap)
				var edgeErr error
				if edgeTouched {
					edgeErr = putEdgeBack()
				}
				res.Rollback = rollbackSummary(homeErr, live, edgeTouched, edgeErr, tunnel)
				p.Emit(project.Event{Kind: project.EventLog, Step: project.StepWrite, Text: res.Rollback})
				o.notify(view.TopicPending)
			}
			// stopEdgeHalf ends an Apply whose VPS half stopped: home's own
			// files stay as written. The edge's change is pending again before
			// the VPS is asked for anything.
			took := false
			stopEdgeHalf := func(edgeTouched bool) {
				k := keptAtHome{home: homeOwnChanged(home), tunnel: tunnel, edgeTouched: edgeTouched}
				k.tunnelErr = o.restoreEdgeApplied(snap)
				if edgeTouched {
					k.edgeErr = putEdgeBack()
				}
				if took && k.edgeErr != nil && len(o.s.edgeStale(pd.plan.Files.WithPrefix(render.EdgePrefix))) == 0 {
					// The VPS took everything and still has it, so home,
					// which matches it, keeps its side too.
					if err := o.s.saveEdgeApplied(pd.plan.Files); err == nil {
						commitApplied()
						res.Rollback = "The VPS couldn’t be put back (" + causeText(k.edgeErr) + "), so home and the VPS both keep their new files: nothing is left to apply."
						p.Emit(project.Event{Kind: project.EventLog, Step: stepEdge, Text: res.Rollback})
						o.s.kickAfterApply(true)
						return
					}
				}
				if took || first == pd.plan { // otherwise it was never written
					k.tunnelErr = errors.Join(k.tunnelErr, o.restoreFiles(snap, []string{tunnelHomeKey}))
				}
				res.Rollback = k.String()
				p.Emit(project.Event{Kind: project.EventLog, Step: stepEdge, Text: res.Rollback})
				if k.home {
					o.pending.HomeApplied(cfg)
					o.record(monitor.Event{At: written, Kind: monitor.EventApplied, Message: "Applied the changes at home; the VPS’s are still to do"})
				}
				if k.home || edgeTouched {
					o.s.kickAfterApply(edgeTouched)
				}
				o.notify(view.TopicPending)
			}

			if drop {
				p.Emit(project.Event{Kind: project.EventStep, Step: stepDrop, Title: dropText})
				p.Emit(project.Event{Kind: project.EventLog, Step: stepDrop, Text: "Until the new certificate comes, visitors get a TLS error."})
				if _, err = o.project().HoldCaddyCerts(ctx, cfg); err != nil {
					return res, fmt.Errorf("asking Caddy to drop the old certificate: %w", err)
				}
				live = true
				o.apply.dropCerts(ctx, cfg, p)
				if err := ctx.Err(); err != nil {
					rollback(false)
					return res, err
				}
			}
			if _, err := o.project().ApplyPlan(first, o.s.edgeHas(), false, p); err != nil {
				rollback(false)
				return res, fmt.Errorf("writing the home files: %w", err)
			}
			if len(edge) > 0 && !willSend {
				if err := o.s.saveEdgeApplied(pd.plan.Files); err != nil {
					rollback(false)
					return res, fmt.Errorf("keeping the new edge files: %w", err)
				}
			}
			live, written = true, o.now()

			if caddy {
				p.Emit(project.Event{Kind: project.EventStep, Step: stepHome, Title: "Caddy loads its new file"})
				o.apply.waitHome(ctx, o, written, p)
				if err := ctx.Err(); err != nil {
					if willSend {
						stopEdgeHalf(false)
					} else {
						rollback(false)
					}
					return res, err
				}
			}
			if len(edge) > 0 {
				if send != nil {
					var homeErr error
					pd.edgeTook = func() error {
						if took {
							return homeErr
						}
						took = true
						homeErr = o.s.saveEdgeApplied(pd.plan.Files)
						if homeErr == nil {
							_, homeErr = o.project().ApplyPlan(pd.plan, nil, false, func(e project.Event) {
								if e.Kind == project.EventLog { // still the edge's step
									e.Step = stepEdge
									p.Emit(e)
								}
							})
						}
						if homeErr != nil {
							homeErr = fmt.Errorf("writing home's tunnel settings: %w", homeErr)
						}
						return homeErr
					}
					if sent, err = send(ctx, o, pd, p); err == nil {
						err = pd.edgeTook()
					}
					if err != nil {
						res.Link = "/edge"
						if homeErr != nil {
							rollback(sent) // home's own files failed, not the VPS
						} else {
							stopEdgeHalf(sent)
						}
						return res, err
					}
				}
				if !sent {
					commitApplied()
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
					// Both sides have their new files, so only the checks end
					// here; what they said while ending counts for nothing.
					res.Text = checksStoppedText
				} else if n := o.fails() - before; n > 0 {
					res.Failed = true
					res.FailTitle = "Applied " + what + ", but " + plural(n, "check") + " failed"
					res.Text = "Start with the first failure: later ones often follow from it."
					if before == 0 {
						res.Text, res.More = o.firstFail(), "Later failures often follow from the first one, so start there."
					}
				}
			}
			commitApplied()
			if res.Text == "" && homeWG {
				res.Text = homeWireGuardText
			}
			finishedOK = true
			return res, nil
		},
	}
}

// homeOwnChanged reports whether home holds a file other than its half of the
// tunnel.
func homeOwnChanged(home project.Changes) bool {
	return slices.ContainsFunc(home, func(c project.Change) bool { return c.Path != tunnelHomeKey })
}

// caChanges reports whether Apply would change the certificate authority
// in caddy.json: the issuer pd renders against the one in place.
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
