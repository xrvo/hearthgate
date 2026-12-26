// The operations runner and the progress strip: one operation at a time,
// shown on a page that refreshes itself without JS.
//
// One operation runs at a time. It holds monitor.OpLock, the lock the edge
// poll takes around each SSH use, for as long as it runs, so a poll never
// interleaves with a push or a restart. A second operation is refused while
// one runs, never queued.
//
// An operation reports through project.Progress. The runner turns its
// Events into steps across the strip and a capped log, and notifies
// view.TopicProgress, so the strip at the top of every page (a live region
// in every view, see withOps) follows it. Without JS, every page refreshes
// itself while an operation runs, and /ops shows its whole output.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
)

func init() {
	addRoute("GET", "/ops", (*server).opsPage)
	addRoute("POST", "/ops/close", (*server).opsClose)
	addRoute("POST", "/ops/cancel", (*server).opsCancel)
	views.Register(opsBarView())
	views.Register(opsPageView())
	views.Register(changesPageView())
}

// Limits on what an operation keeps of its output. Lines from the edge are
// attacker-controlled text: they are shown escaped and cut to length.
const (
	opMaxLines    = 2000             // the oldest lines go first
	opMaxLineRune = 400              // runes per line
	maxOpHistory  = 20               // operations kept in memory with their output
	toastTTL      = 10 * time.Second // how long after ending a success toast is rendered
	// opRefreshSeconds is how often a page refreshes itself without JS
	// while an operation runs.
	opRefreshSeconds = 3
)

// errBusy refuses an operation while another runs.
var errBusy = errors.New("another operation is running")

// Why an operation's context ended, as its context.Cause.
var (
	errOpCancelled = errors.New("the user cancelled the operation")
	errSSHOff      = errors.New("SSH access was turned off")
)

// stopKind is why an operation stopped before its end.
type stopKind int

const (
	stopFailed    stopKind = iota // a step failed
	stopTimedOut                  // the VPS didn't finish a command in time
	stopCancelled                 // the user cancelled it
	stopSSHOff                    // the user turned SSH access off
)

// stopOf says why an operation whose context is ctx stopped with err.
// Apply's edge half can ask too: err is what it returned.
func stopOf(ctx context.Context, err error) stopKind {
	if errors.Is(err, context.Canceled) {
		switch cause := context.Cause(ctx); {
		case errors.Is(cause, errOpCancelled):
			return stopCancelled
		case errors.Is(cause, errSSHOff):
			return stopSSHOff
		}
	}
	if errors.Is(err, remote.ErrTimeLimit) {
		return stopTimedOut
	}
	return stopFailed
}

// cancelled reports whether the user stopped it.
func (k stopKind) cancelled() bool { return k == stopCancelled || k == stopSSHOff }

// Step states, as the strip shows them.
const (
	stepWait = "wait"
	stepRun  = "run"
	stepDone = "done"
	stepFail = "fail"
	stepSkip = "skip"
)

// opStep is one step of an operation: Key is project.Event.Step, never shown.
type opStep struct {
	Key, Title string
	State      string
	failed     bool // a check in it failed; it ends as stepFail
}

// opLine is one line of an operation's output.
type opLine struct {
	Step   string
	Text   string
	Edge   bool   // from the edge or ssh: hostile text, shown escaped
	Status string // a finding's status, for its class; "" for other lines
}

// opSpec describes an operation for opsState.start.
type opSpec struct {
	Kind  string   // a short name, for the activity log: "apply", "edge-restart", ...
	Title string   // while it runs: "Applying 3 changes"
	Done  string   // when it succeeds: "Applied 3 changes"
	Steps []opStep // the steps it expects to take, in order; more may appear
	SSH   bool     // it uses SSH: turning SSH access off cancels it
	// Run does the work. It reports through p and returns what to tell the
	// user. A non-nil error ends the operation as failed, with the error's
	// text as the result. It must stop when ctx ends.
	Run func(ctx context.Context, p project.Progress) (opResult, error)
}

// opResult is what an operation says when it ends.
type opResult struct {
	Text string // one sentence: what happened, or the cause found
	// More is the detail behind Text (an explanation's other lines, the
	// other possible causes), shown folded under "More"; "" for none.
	More string
	Next []string // commands the user runs next at home, each shown as code
	// NextWhy says why Next is the user's to run.
	NextWhy string
	// EdgeNext are commands the user runs on the VPS, in EdgeDir (the
	// manual edge path).
	EdgeNext []string
	EdgeDir  string
	Link     string // a page that helps next ("/edge"), or ""
	// Replace is where "Replace them and install" posts, when an edge
	// install stopped because the edge directory holds files Hearthgate
	// didn't put there; "" otherwise.
	Replace string
	// TakeOver, with Replace, is the ID of the other Hearthgate those files
	// are from: the form takes the edge over from it.
	TakeOver string
	// Failed ends the operation as failed even though Run returned no
	// error, with FailTitle as its heading (checks that failed).
	Failed    bool
	FailTitle string
	// Rollback says what was put back after a stopped Apply, or "".
	Rollback string
}

// opRun is one operation, running or finished. Guarded by opsState.mu.
type opRun struct {
	ID      string
	Kind    string
	Title   string
	Started time.Time
	Ended   time.Time // zero while it runs
	OK      bool
	Wizard  bool // started while the setup wizard was open
	Steps   []opStep
	Lines   []opLine
	Dropped int    // lines dropped from the front
	Fails   int    // failed checks
	Fail1   string // the first failed check, as one sentence
	Result  opResult
	Stop    stopKind // why it stopped, when an error ended it

	ssh        bool                    // it uses SSH and isn't done with it (doneWithSSH)
	cancel     context.CancelCauseFunc // ends its context
	cancelling bool                    // cancel was called; it is stopping
	sshOff     chan struct{}           // closed when SSH access is turned off while it runs

	closed  bool      // the user dismissed the finished operation
	done    string    // spec.Done, for settleTunnelWait
	toastAt time.Time // when the outcome became ready to toast (Ended, or settleTunnelWait)
}

// opsState is the server's operations: the runner, the pending changes and
// Apply's steps. One per server.
type opsState struct {
	s    *server
	lock *monitor.OpLock
	now  func() time.Time
	// notify tells the live layer what changed: topics.Notify.
	notify func(view.Topic)
	// pending is what Apply applies (from configedit_store.go).
	pending PendingSource
	// keys is where the SSH client finds Hearthgate's deploy key and known_hosts.
	keys func() project.KeySource
	// apply holds the steps Apply takes that leave the process; tests
	// replace them.
	apply applySteps

	mu      sync.Mutex
	cur     *opRun
	history []*opRun       // newest first, capped at maxOpHistory (includes cur)
	busy    bool           // a synchronous exclusive operation (restore) is running
	wg      sync.WaitGroup // running operations, for tests

	// partsMu guards the helpers made on first use (ops_apply.go); a leaf
	// lock.
	partsMu sync.Mutex
	resolve *resolveCache
	edgeUpd *edgeUpdateState
}

func newOpsState(s *server) *opsState {
	o := &opsState{
		s:      s,
		lock:   s.opLock,
		now:    func() time.Time { return s.now() },
		notify: func(t view.Topic) { topics.Notify(t) },
		apply:  defaultApplySteps(),
	}
	o.keys = func() project.KeySource {
		if s.state == nil {
			return project.KeySource{}
		}
		return project.KeySource{KeyDir: s.state.Name(), KeyDirName: "Hearthgate's data folder", KnownHosts: s.knownHostsPath()}
	}
	o.pending = newPendingSource(s)
	return o
}

// running reports whether an operation is running.
func (o *opsState) running() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.busy || (o.cur != nil && o.cur.Ended.IsZero())
}

// beginExclusive reserves the operation runner and OpLock for a synchronous
// operation (backup restore), refusing while another operation or
// restore is running so neither Apply nor a second restore can race with it.
func (o *opsState) beginExclusive(ctx context.Context) (func(), error) {
	o.mu.Lock()
	if o.busy || (o.cur != nil && o.cur.Ended.IsZero()) {
		o.mu.Unlock()
		return nil, errBusy
	}
	o.busy = true
	o.mu.Unlock()
	if err := o.lock.Lock(ctx); err != nil {
		o.mu.Lock()
		o.busy = false
		o.mu.Unlock()
		return nil, err
	}
	return func() {
		o.lock.Unlock()
		o.mu.Lock()
		o.busy = false
		o.mu.Unlock()
	}, nil
}

// start runs spec in the background and returns its id, or errBusy while
// another operation runs. The operation takes the OpLock before its first
// step, waiting (and saying so) while the edge poll holds it, and keeps it
// until it ends. It stops when the server does, when the user cancels it,
// and, if it uses SSH, when SSH access is turned off.
func (o *opsState) start(spec opSpec) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	run := &opRun{ID: hex.EncodeToString(b[:]), Kind: spec.Kind, Title: spec.Title, Started: o.now(), Wizard: !o.s.setupDone(), done: spec.Done,
		ssh: spec.SSH, sshOff: make(chan struct{})}
	ctx, cancel := context.WithCancelCause(o.s.ctx)
	run.cancel = cancel
	for _, st := range spec.Steps {
		st.State, st.failed = stepWait, false
		run.Steps = append(run.Steps, st)
	}
	o.mu.Lock()
	if o.busy || (o.cur != nil && o.cur.Ended.IsZero()) {
		o.mu.Unlock()
		cancel(nil)
		return "", errBusy
	}
	o.cur = run
	keep := o.history
	if len(keep) >= maxOpHistory {
		keep = keep[:maxOpHistory-1]
	}
	next := make([]*opRun, 0, len(keep)+1)
	next = append(next, run)
	o.history = append(next, keep...)
	o.wg.Add(1)
	o.mu.Unlock()
	o.notify(view.TopicProgress)

	work := func() {
		defer o.wg.Done()
		defer cancel(nil)
		p := project.Progress(func(e project.Event) { o.event(run, e) })
		if !o.lock.TryLock() {
			p(project.Event{Kind: project.EventLog, Text: "Waiting for the edge poll to finish ..."})
			if err := o.lock.Lock(ctx); err != nil {
				o.finish(ctx, run, spec, opResult{}, err)
				return
			}
		}
		defer o.lock.Unlock()
		res, err := safeRun(ctx, spec.Run, p)
		o.finish(ctx, run, spec, res, err)
	}
	if !o.s.goBG(work) {
		go work() // Close has begun: s.ctx has ended, so the run ends at once
	}
	return run.ID, nil
}

// stop cancels the operation id while it runs. It does nothing to one that
// is already stopping, has ended, or isn't the current one.
func (o *opsState) stop(id string) {
	o.mu.Lock()
	run := o.cur
	ok := run != nil && run.ID == id && run.Ended.IsZero() && !run.cancelling
	if ok {
		run.cancelling = true
		run.cancel(errOpCancelled)
	}
	o.mu.Unlock()
	if ok {
		o.notify(view.TopicProgress)
	}
}

// stopSSH cancels the running operation if it still needs SSH, and ends what
// runs under untilSSHOff. It doesn't wait for the operation.
func (o *opsState) stopSSH() {
	o.mu.Lock()
	run := o.cur
	ok := run != nil && run.Ended.IsZero()
	if ok {
		select {
		case <-run.sshOff:
		default:
			close(run.sshOff)
		}
		if ok = run.ssh && !run.cancelling; ok {
			run.cancelling = true
			run.cancel(errSSHOff)
		}
	}
	o.mu.Unlock()
	if ok {
		o.notify(view.TopicProgress)
	}
}

// doneWithSSH says the running operation needs SSH no more, so turning it
// off lets the rest finish.
func (o *opsState) doneWithSSH() {
	o.mu.Lock()
	if o.cur != nil {
		o.cur.ssh = false
	}
	o.mu.Unlock()
}

// untilSSHOff returns ctx, ended with the cause errSSHOff when SSH access is
// turned off, for SSH work that a cancelled operation still does. Call the
// function it returns when the work ends.
func (o *opsState) untilSSHOff(ctx context.Context) (context.Context, func()) {
	o.mu.Lock()
	run := o.cur
	o.mu.Unlock()
	if run == nil {
		return ctx, func() {}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	select {
	case <-run.sshOff:
		cancel(errSSHOff) // already: nothing may start
	default:
	}
	go func() {
		select {
		case <-run.sshOff:
			cancel(errSSHOff)
		case <-ctx.Done():
		}
	}()
	return ctx, func() { cancel(nil) }
}

// safeRun calls run, turning a panic into an error: an operation's bug must
// not take the UI down with it, nor leave the strip spinning.
func safeRun(ctx context.Context, run func(context.Context, project.Progress) (opResult, error), p project.Progress) (res opResult, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error: %v", r)
		}
	}()
	return run(ctx, p)
}

// event records one progress Event. Operations call it in order from one
// goroutine.
func (o *opsState) event(run *opRun, e project.Event) {
	o.mu.Lock()
	switch e.Kind {
	case project.EventStep:
		for i := range run.Steps {
			if run.Steps[i].State == stepRun {
				run.Steps[i].State = endState(run.Steps[i], stepDone)
			}
		}
		if i := run.step(e.Step); i >= 0 {
			run.Steps[i].State = stepRun
			if e.Title != "" {
				run.Steps[i].Title = e.Title
			}
		} else {
			run.Steps = append(run.Steps, opStep{Key: e.Step, Title: e.Title, State: stepRun})
		}
	case project.EventLog:
		run.add(opLine{Step: e.Step, Text: e.Text, Edge: e.Edge})
	case project.EventFinding:
		if e.Finding != nil {
			f := *e.Finding
			f.Detail = project.EdgeDetail(f.Detail) // it can quote the edge
			if f.Status == project.StatusFail {
				run.Fails++
				if run.Fail1 == "" {
					run.Fail1 = findingCause(f)
				}
				if i := run.step(e.Step); i >= 0 {
					run.Steps[i].failed = true
				}
			}
			for _, l := range findingLines(f) {
				run.add(opLine{Step: e.Step, Text: l, Status: string(f.Status)})
			}
		}
	}
	o.mu.Unlock()
	o.notify(view.TopicProgress)
}

// finish ends run, whose context was ctx, with Run's result.
func (o *opsState) finish(ctx context.Context, run *opRun, spec opSpec, res opResult, err error) {
	o.mu.Lock()
	run.Ended = o.now()
	run.toastAt = run.Ended
	run.OK = err == nil && !res.Failed
	switch {
	case err != nil:
		run.Title = spec.Title + ": stopped"
		res.Text, res.More = splitCause(err.Error())
		res.Failed, res.FailTitle = false, ""
		if run.Stop = stopOf(ctx, err); run.Stop.cancelled() {
			run.Title = spec.Title + ": cancelled"
			res.Text, res.More = cancelledText(run.Stop, spec.SSH), ""
		}
	case res.Failed:
		run.Title = res.FailTitle
		if run.Title == "" {
			run.Title = spec.Title + ": stopped"
		}
	default:
		run.Title = spec.Done
	}
	res.Text = headline(res.Text)
	run.Result = res
	for i := range run.Steps {
		switch run.Steps[i].State {
		case stepRun:
			if err != nil {
				run.Steps[i].State = stepFail
			} else {
				run.Steps[i].State = endState(run.Steps[i], stepDone)
			}
		case stepWait:
			run.Steps[i].State = stepSkip
		}
	}
	title, ok := run.Title, run.OK
	o.mu.Unlock()
	o.record(monitor.Event{At: o.now(), Kind: monitor.EventOperation, Operation: spec.Kind, OK: ok, Message: title})
	o.notify(view.TopicProgress)
}

// cancelledText is what a cancelled operation says; ssh is whether it used
// SSH.
func cancelledText(k stopKind, ssh bool) string {
	text := "You cancelled it"
	if k == stopSSHOff {
		text = "You turned SSH access off, so it stopped"
	}
	if ssh {
		text += "; a command it had started on the VPS may still finish there"
	}
	return text + "."
}

// record adds an event to the activity log when monitoring is wired.
func (o *opsState) record(e monitor.Event) {
	if rec, ok := o.s.store.(interface{ AddEvent(monitor.Event) }); ok {
		rec.AddEvent(e)
	}
}

func endState(st opStep, ok string) string {
	if st.failed {
		return stepFail
	}
	return ok
}

func (r *opRun) step(key string) int {
	for i, st := range r.Steps {
		if st.Key == key {
			return i
		}
	}
	return -1
}

// failedStep returns the title of the first failed step, or "". Caller holds o.mu.
func (r *opRun) failedStep() string {
	for _, st := range r.Steps {
		if st.State == stepFail {
			return st.Title
		}
	}
	return ""
}

func (r *opRun) add(l opLine) {
	l.Text = capLine(l.Text)
	var n int
	r.Lines, n = keepLast(r.Lines, l, opMaxLines)
	r.Dropped += n
}

// keepLast appends v to s and drops from the front what is over max, and
// says how many it dropped. It moves the window instead of copying it:
// append copies the window only when it runs out of room, so a line costs
// the same however many came before it.
func keepLast[T any](s []T, v T, max int) ([]T, int) {
	s = append(s, v)
	n := len(s) - max
	if n <= 0 {
		return s, 0
	}
	clear(s[:n]) // the dropped ones needn't be kept until the next copy
	return s[n:], n
}

// capLine keeps one line of printable text within opMaxLineRune runes.
func capLine(s string) string {
	s = strings.ToValidUTF8(s, "�")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) <= opMaxLineRune {
		return s
	}
	return string([]rune(s)[:opMaxLineRune-1]) + "…"
}

// headline is one line of text that can quote the edge, for an operation's
// result: remote.Clean and capLine.
func headline(s string) string { return capLine(remote.Clean(s)) }

// findingLines prints a Finding as the checks always have: the status word, the
// message, the detail indented, and the hints.
func findingLines(f project.Finding) []string {
	word := map[project.Status]string{project.StatusOK: "ok", project.StatusWarn: "warn",
		project.StatusFail: "FAIL", project.StatusSkip: "skip"}[f.Status]
	out := []string{fmt.Sprintf("%-5s %s", word, f.Message)}
	if f.Detail != "" {
		for _, l := range strings.Split(f.Detail, "\n") {
			out = append(out, "      "+l)
		}
	}
	for _, h := range f.Hints {
		out = append(out, "      - "+h)
	}
	return out
}

// splitCause splits an error's text into its first line, as a sentence,
// and the rest: an explained failure names the cause on its first line and
// what to check on the lines after it. Both are cleaned and capped.
func splitCause(s string) (cause, more string) {
	first, rest, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return sentence(headline(first)), project.EdgeDetail(strings.TrimSpace(rest))
}

// sentence ends s with a full stop and starts it with a capital.
func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	r, n := utf8.DecodeRuneInString(s)
	s = strings.ToUpper(string(r)) + s[n:]
	if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "?") && !strings.HasSuffix(s, "!") && !strings.HasSuffix(s, "…") {
		s += "."
	}
	return s
}

// settleTunnelWait ends an edge install or update well after all when
// it stopped only at "Wait for home to connect" and a probe through the
// tunnel answered after it stopped: the edge took its files and home has
// connected since (say, once home WireGuard brought its tunnel up), so the strip,
// the wizard and the Dashboard stop showing "home has not connected". An
// operation whose send failed, or a tunnel still down, changes nothing.
func (o *opsState) settleTunnelWait(g monitor.GatewaySample) {
	if !g.TunnelUp() {
		return
	}
	o.mu.Lock()
	run := o.cur
	ok := run != nil && run.onlyTunnelWaitFailed() && g.At.After(run.Ended)
	if ok {
		run.OK = true
		run.Title = run.done
		run.toastAt = o.now()
		run.Steps[run.step(stepWaitTunnel)].State = stepDone
		run.Result = opResult{Text: "Home connected to the edge " + span(g.At.Sub(run.Ended)) + " after the wait ended."}
		run.add(opLine{Step: stepWaitTunnel, Text: "Home connected to the edge after the wait ended."})
	}
	o.mu.Unlock()
	if ok {
		o.record(monitor.Event{At: o.now(), Kind: monitor.EventOperation, Operation: run.Kind, OK: true, Message: "Home connected to the edge after the wait ended"})
		o.notify(view.TopicProgress)
	}
}

// onlyTunnelWaitFailed reports whether r is an edge install or update that
// ended at "Wait for home to connect" after its send was done. The caller
// holds o.mu.
func (r *opRun) onlyTunnelWaitFailed() bool {
	if r.Ended.IsZero() || r.OK || (r.Kind != "edge-push" && r.Kind != "edge-update") {
		return false
	}
	push, wait := r.step(stepPush), r.step(stepWaitTunnel)
	return push >= 0 && wait >= 0 && r.Steps[push].State == stepDone && r.Steps[wait].State == stepFail
}

// runOpSettle calls settleTunnelWait after each gateway sample, until ctx
// ends.
func (s *server) runOpSettle(ctx context.Context) {
	if s.store == nil {
		return
	}
	for c := range s.store.Watch(ctx) {
		if !c.Has(monitor.ChangeGateway) {
			continue
		}
		if g, ok := s.store.LatestGateway(); ok {
			s.ops.settleTunnelWait(g)
		}
	}
}

// close hides the finished operation id from the strip.
func (o *opsState) close(id string) {
	o.mu.Lock()
	changed := false
	if o.cur != nil && o.cur.ID == id && !o.cur.Ended.IsZero() && !o.cur.closed {
		o.cur.closed, changed = true, true
	}
	o.mu.Unlock()
	if changed {
		o.notify(view.TopicProgress)
	}
}

// ---------------------------------------------------------------------------
// What the templates see

// opsView is one operation's progress and result, for the panel and /ops.
type opsView struct {
	Show     bool // an operation runs, or ended and is not closed
	NotFound bool // /ops?id=... requested an operation no longer in memory
	Running  bool
	// Cancelling is set while it stops after a cancel, Cancelled once the
	// user's cancel (or turning SSH off) ended it.
	Cancelling, Cancelled bool

	OK      bool
	Wizard  bool
	ID      string
	Kind    string
	Title   string
	Started string // RFC 3339, for data-since
	Ago     string // "12 s ago"
	Steps   []stepView
	Last    string // the latest line, while it runs
	Result  opResult
	Fails   int
	Lines   []opLine // /ops only
	Dropped int
	CSRF    string
	Back    string // where Dismiss returns to
}

type stepView struct{ Title, State, Word string }

var stepWords = map[string]string{stepWait: "waiting", stepRun: "running", stepDone: "done", stepFail: "failed", stepSkip: "skipped"}

// view returns the latest operation as the templates show it. With lines, it
// includes the whole output (for /ops); a closed operation shows there too.
func (o *opsState) view(csrf, back string, lines bool) opsView {
	return o.viewByID("", csrf, back, lines)
}

// viewByID returns operation id from the 20-op history ring, or the latest
// operation when id is empty.
func (o *opsState) viewByID(id, csrf, back string, lines bool) opsView {
	o.mu.Lock()
	defer o.mu.Unlock()
	var run *opRun
	if id == "" {
		run = o.cur
	} else {
		for _, r := range o.history {
			if r.ID == id {
				run = r
				break
			}
		}
		if run == nil {
			return opsView{NotFound: true, CSRF: csrf, Back: back}
		}
	}
	if run == nil || (run.closed && !lines) {
		return opsView{CSRF: csrf, Back: back}
	}
	v := opsView{
		Show: true, Running: run.Ended.IsZero(), Cancelling: run.cancelling && run.Ended.IsZero(), Cancelled: !run.OK && run.Stop.cancelled(), OK: run.OK, Wizard: run.Wizard, ID: run.ID, Kind: run.Kind, Title: run.Title,
		Started: run.Started.UTC().Format(time.RFC3339), Ago: ago(o.now().Sub(run.Started)),
		Result: run.Result, Fails: run.Fails, CSRF: csrf, Back: back,
	}
	for _, st := range run.Steps {
		v.Steps = append(v.Steps, stepView{Title: st.Title, State: st.State, Word: stepWords[st.State]})
	}
	if v.Running && len(run.Lines) > 0 {
		v.Last = run.Lines[len(run.Lines)-1].Text
	}
	if lines {
		v.Lines = append([]opLine(nil), run.Lines...)
		v.Dropped = run.Dropped
	}
	return v
}

func agoRecent(d time.Duration) string {
	if d < time.Second {
		return "just now"
	}
	return ago(d)
}

func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s ago", max(0, int(d/time.Second)))
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d/time.Minute))
	}
	return fmt.Sprintf("%d h ago", int(d/time.Hour))
}

// controlView is the one top-bar control for change state:
// running, failed, pending changes, edge files to copy, or empty when idle.
type controlView struct {
	State   string // "", "run", "fail", "pending", "copy"
	Running bool   // sets data-running for app.js busy()
	Label   string
	Sub     string // "step 3 of 5", while running
}

// yields reports whether a failed operation gives way to changes that wait
// for Apply, in the top-bar control and the Changes panel: what failed is
// over, and its toast and the Recent tab still tell of it. An Apply that
// stopped keeps its place, since it offers to try again, and so does an
// operation that asks something.
func yields(kind string, res opResult) bool {
	if kind == "apply" {
		return res.Failed
	}
	return res.Replace == ""
}

// control computes the top-bar control's current state. Hidden while the
// wizard runs (!setupDone) or when idle.
func (o *opsState) control() controlView {
	if !o.s.setupDone() {
		return controlView{}
	}
	o.mu.Lock()
	var run *opRun
	if o.cur != nil {
		cp := *o.cur
		cp.Steps = append([]opStep(nil), o.cur.Steps...)
		run = &cp
	}
	o.mu.Unlock()

	if run != nil && run.Ended.IsZero() {
		label := run.Title
		if run.Kind == "apply" {
			label = "Applying"
		}
		return controlView{State: "run", Running: true, Label: label, Sub: stepProgress(run.Steps)}
	}
	if run != nil && !run.OK && !run.closed && !run.Wizard {
		if !yields(run.Kind, run.Result) {
			return controlView{State: "fail", Label: opStoppedLabel(run)}
		}
		if pd, err := o.compute(); err == nil && len(pd.changes) > 0 {
			n, word := len(pd.edits), "change"
			if n == 0 {
				n, word = len(pd.changes), "file"
			}
			return controlView{State: "pending", Label: plural(n, word) + " to apply"}
		}
		return controlView{State: "fail", Label: opStoppedLabel(run)}
	}
	if pd, err := o.compute(); err == nil && len(pd.changes) > 0 {
		n, word := len(pd.edits), "change"
		if n == 0 {
			n, word = len(pd.changes), "file"
		}
		return controlView{State: "pending", Label: plural(n, word) + " to apply"}
	}
	if o.s.dir != "" {
		if cfg, err := readConfig(o.s.dir); err == nil {
			if n := o.s.staleEdgeCount(cfg); n > 0 {
				return controlView{State: "copy", Label: plural(n, "file") + " to copy"}
			}
		}
	}
	return controlView{}
}

func stepProgress(steps []opStep) string {
	if len(steps) == 0 {
		return ""
	}
	cur := 1
	for i, st := range steps {
		if st.State == stepRun {
			cur = i + 1
			break
		}
		if st.State == stepDone || st.State == stepFail {
			cur = i + 1
		}
	}
	return fmt.Sprintf("step %d of %d", cur, len(steps))
}

func opStoppedLabel(r *opRun) string {
	label := stoppedLabel(r)
	if s, ok := strings.CutSuffix(label, " stopped"); ok && r.Stop.cancelled() {
		return s + " cancelled"
	}
	return label
}

func stoppedLabel(r *opRun) string {
	if r.Kind == "apply" {
		if r.Result.Failed {
			return "Apply checks failed"
		}
		return "Apply stopped"
	}
	if r.Result.Failed && r.Title != "" {
		return r.Title
	}
	switch r.Kind {
	case "edge-push":
		return "Edge install stopped"
	case "edge-update":
		return "Edge update stopped"
	case "edge-restart":
		return "Edge restart stopped"
	case "edge-up":
		return "Edge start stopped"
	case "edge-down":
		return "Edge stop stopped"
	case "edge-status":
		return "Edge check stopped"
	case "edge-logs":
		return "Edge logs stopped"
	case "check":
		return "Checks stopped"
	}
	if r.Title != "" {
		return r.Title
	}
	return "Operation stopped"
}

// opOutcomeTitle formats an operation's concise title for Recent and Toasts.
// Caller holds o.mu.
func opOutcomeTitle(r *opRun) string {
	if r.Ended.IsZero() || r.OK {
		if r.Title != "" {
			return r.Title
		}
		return "Operation"
	}
	if r.Result.Failed && r.Title != "" {
		return r.Title
	}
	base := opStoppedLabel(r)
	if step := r.failedStep(); step != "" {
		return fmt.Sprintf("%s at “%s”", base, step)
	}
	return base
}

// recentItem is one row in the Recent tab of the Changes panel.
type recentItem struct {
	ID    string
	State string // "ok", "fail", "run"
	Icon  string // "done", "fail", "run" (ops-step-icon)
	Word  string // screen-reader status word
	Title string
	At    string // RFC 3339, for data-since
	Ago   string // "just now", "2 min ago", ...
	Sub   string // "took 18 s", "running", or ""
}

// recent returns the last maxOpHistory operations, newest first, including
// wizard operations.
func (o *opsState) recent() []recentItem {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.now()
	out := make([]recentItem, 0, len(o.history))
	for _, r := range o.history {
		item := recentItem{ID: r.ID, Title: opOutcomeTitle(r)}
		switch {
		case r.Ended.IsZero():
			item.State, item.Icon, item.Word = "run", stepRun, "running"
			item.At = r.Started.UTC().Format(time.RFC3339)
			item.Ago = agoRecent(now.Sub(r.Started))
			item.Sub = "running"
		case r.OK:
			item.State, item.Icon, item.Word = "ok", stepDone, "done"
			item.At = r.Ended.UTC().Format(time.RFC3339)
			item.Ago = agoRecent(now.Sub(r.Ended))
			if d := r.Ended.Sub(r.Started); d >= time.Second {
				item.Sub = "took " + span(d)
			}
		default:
			item.State, item.Icon, item.Word = "fail", stepFail, "failed"
			item.At = r.Ended.UTC().Format(time.RFC3339)
			item.Ago = agoRecent(now.Sub(r.Ended))
			if d := r.Ended.Sub(r.Started); d >= time.Second {
				item.Sub = "took " + span(d)
			}
		}
		out = append(out, item)
	}
	return out
}

// toastView is the bottom-right outcome toast (#ops-toast).
type toastView struct {
	Kind    string // "", "ok", "fail"
	ID      string
	Title   string
	Summary string
	Asks    bool // the panel has a question to answer
	Aside   bool // the panel shows waiting changes instead of this operation
	CSRF    string
	Back    string
}

// toast computes the bottom-right toast for the latest finished operation.
// Hidden while the wizard runs, for wizard operations, while running, when
// dismissed, or (for success) once toastTTL has passed since it ended.
func (o *opsState) toast(csrf, back string) toastView {
	if !o.s.setupDone() {
		return toastView{}
	}
	o.mu.Lock()
	run := o.cur
	if run == nil || run.Ended.IsZero() || run.Wizard || run.closed {
		o.mu.Unlock()
		return toastView{}
	}
	cp := *run
	run = &cp
	o.mu.Unlock()
	kind, aside := "fail", false
	if run.OK {
		at := run.toastAt
		if at.IsZero() {
			at = run.Ended
		}
		if o.now().Sub(at) > toastTTL {
			return toastView{}
		}
		kind = "ok"
	} else if yields(run.Kind, run.Result) {
		pd, err := o.compute()
		aside = err == nil && len(pd.changes) > 0
	}
	summary := strings.TrimSpace(run.Result.Text)
	if rb := strings.TrimSpace(run.Result.Rollback); rb != "" {
		if summary != "" {
			summary += " "
		}
		summary += rb
	}
	return toastView{
		Kind:    kind,
		ID:      run.ID,
		Title:   opOutcomeTitle(run),
		Summary: summary,
		Asks:    run.Result.Replace != "",
		Aside:   aside,
		CSRF:    csrf,
		Back:    back,
	}
}

// on is t for the page at path with ?id=id: empty where the page itself
// already shows how that operation ended.
func (t toastView) on(path, id string) toastView {
	if path == "/ops" && (id == "" || id == t.ID) || path == "/changes" && t.Kind == "fail" && !t.Aside {
		return toastView{}
	}
	return t
}

// copyData is the "files to copy to the VPS" view (no SSH, stale edge files).
type copyData struct {
	Files    []string
	Commands edgeCommands
}

// panelView is the slide-over Changes panel and standalone /changes page.
type panelView struct {
	Mode           string // "", "run", "fail", "pending", "copy", "err", "empty"
	Tab            string // "changes" (default) or "recent"
	Title          string
	Standalone     bool
	CSRF           string
	Back           string
	Moved          bool
	Err            string
	Op             *opsView
	Pending        *reviewData
	Copy           *copyData
	RetryHash      string // non-empty in fail mode when a rolled-back Apply can be retried
	TakeOver       string // with RetryHash: the other Hearthgate that has the edge
	NothingPending bool   // true in fail mode when Apply applied everything and only checks failed
	Recent         []recentItem
}

// panel builds the Changes panel data for the drawer (standalone=false) or
// /changes (standalone=true).
func (o *opsState) panel(csrf, back string, moved, standalone bool, tab string) panelView {
	if !o.s.setupDone() && !standalone {
		return panelView{}
	}
	activeTab := "changes"
	if tab == "recent" {
		activeTab = "recent"
	}
	v := panelView{Tab: activeTab, Standalone: standalone, CSRF: csrf, Back: back, Moved: moved, Title: "Changes", Recent: o.recent()}
	op := o.view(csrf, back, false)
	if op.Show && op.Running {
		v.Mode, v.Title, v.Op = "run", op.Title, &op
		return v
	}
	if op.Show && !op.OK && !op.Wizard {
		// Without waiting changes, the panel shows what failed, and after an
		// Apply that committed everything also that nothing is left to apply.
		if yields(op.Kind, op.Result) {
			if pd, err := o.compute(); err == nil {
				if len(pd.changes) > 0 {
					rev := o.buildReviewData(pd, csrf, back, moved)
					n, word := len(pd.edits), "change"
					if n == 0 {
						n, word = len(pd.changes), "file"
					}
					v.Mode, v.Title, v.Pending = "pending", plural(n, word)+" to apply", &rev
					return v
				}
				v.NothingPending = op.Kind == "apply"
			}
		}
		v.Mode, v.Op = "fail", &op
		if op.Kind == "apply" && !op.Result.Failed {
			v.Title = "Apply stopped"
			if op.Cancelled {
				v.Title = "Apply cancelled"
			}
		} else {
			v.Title = op.Title
		}
		if op.Kind == "apply" && !op.Result.Failed {
			if pd, err := o.compute(); err == nil && len(pd.changes) > 0 {
				v.RetryHash, v.TakeOver = pd.hash, o.takeOver(pd)
			}
		}
		return v
	}
	pd, err := o.compute()
	if err != nil {
		v.Mode, v.Err = "err", reviewError(err)
		return v
	}
	if len(pd.changes) > 0 {
		rev := o.buildReviewData(pd, csrf, back, moved)
		n, word := len(pd.edits), "change"
		if n == 0 {
			n, word = len(pd.changes), "file"
		}
		v.Mode, v.Title, v.Pending = "pending", plural(n, word)+" to apply", &rev
		return v
	}
	if pd.cfg != nil && pd.cfg.Edge.SSH == nil {
		if bundle, err := o.s.readEdgeFiles(); err == nil {
			if stale := o.s.edgeStale(bundle); len(stale) > 0 {
				v.Mode = "copy"
				v.Title = plural(len(stale), "file") + " to copy to the VPS"
				v.Copy = &copyData{Files: stale, Commands: manualCommands(pd.cfg.SSHDir(), stale)}
				return v
			}
		}
	}
	v.Mode = "empty"
	return v
}

// opsBar is what the layout shows on every signed-in page: the top-bar control,
// the slide-over Changes panel, and the bottom-right outcome toast.
type opsBar struct {
	Control  controlView
	Panel    panelView
	Toast    toastView
	Refresh  int  // seconds; non-zero while an operation runs, for <noscript>
	NoDrawer bool // true on /changes, which renders the panel directly as its body
}

// bar returns the layout's opsBar for a page at path back.
func (o *opsState) bar(csrf, back string, noDrawer bool) *opsBar {
	b := &opsBar{
		Control:  o.control(),
		Toast:    o.toast(csrf, back),
		NoDrawer: noDrawer,
	}
	if !noDrawer {
		b.Panel = o.panel(csrf, back, false, false, "")
	}
	if o.running() {
		b.Refresh = opRefreshSeconds
	}
	return b
}

// decorate fills the layout's part of p for a signed-in request: the top-bar
// control, the slide-over panel, and, on a page without a live view of its
// own, the "ops-bar" view, so the control and panel update there too.
func (s *server) decorate(r *http.Request, p *page) {
	back := ""
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		back = r.URL.Path
	}
	p.Ops = s.ops.bar(p.CSRF, back, r.URL.Path == "/changes")
	p.Ops.Toast = p.Ops.Toast.on(r.URL.Path, r.URL.Query().Get("id"))
	if p.Live == nil {
		p.Live = s.liveOn(opsBarViewName, nil)
	}
}

// ---------------------------------------------------------------------------
// Live regions

// The ids of the operations regions. Every view carries the first three (withOps).
const (
	regionControl = "ops-control"
	regionPanel   = "ops-panel"
	regionToast   = "ops-toast"
	regionLog     = "ops-log"
	regionChanges = "changes-body"

	opsBarViewName  = "ops-bar" // pages without a view of their own
	opsPageViewName = "ops"     // /ops
	changesViewName = "changes" // /changes

	opsLiveTopics = view.TopicProgress | view.TopicPending | monitor.ChangeGateway | monitor.ChangeEdge
)

func controlRegion() view.Region[*server] {
	return view.Region[*server]{ID: regionControl, On: opsLiveTopics,
		Render: func(_ context.Context, s *server, _ view.Input) (template.HTML, error) {
			return s.partial("ops-control", s.ops.control())
		}}
}

func panelRegion() view.Region[*server] {
	return view.Region[*server]{ID: regionPanel, On: opsLiveTopics,
		Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
			return s.partial("ops-panel", s.ops.panel(in.CSRF, "", false, false, ""))
		}}
}

// toastRegion is the toast on the page at path, "" for one that doesn't show
// how an operation ended itself.
func toastRegion(path string) view.Region[*server] {
	return view.Region[*server]{ID: regionToast, On: view.TopicProgress | view.TopicPending,
		Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
			return s.partial("ops-toast", s.ops.toast(in.CSRF, "").on(path, in.Params["id"]))
		}}
}

func opsBarView() view.View[*server] {
	return view.View[*server]{Name: opsBarViewName, Regions: []view.Region[*server]{controlRegion(), panelRegion(), toastRegion("")}}
}

func opsPageView() view.View[*server] {
	return view.View[*server]{Name: opsPageViewName, Params: []string{"id"}, Regions: []view.Region[*server]{controlRegion(), panelRegion(), toastRegion("/ops"),
		{ID: regionLog, On: view.TopicProgress,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				return s.partial("ops-log", s.ops.viewByID(in.Params["id"], in.CSRF, "/ops", true))
			}}}}
}

func changesPageView() view.View[*server] {
	return view.View[*server]{Name: changesViewName, Params: []string{"tab"}, Regions: []view.Region[*server]{controlRegion(), panelRegion(), toastRegion("/changes"),
		{ID: regionChanges, On: opsLiveTopics,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				tab := ""
				if in.Params["tab"] == "recent" {
					tab = "recent"
				}
				return s.partial("ops-panel", s.ops.panel(in.CSRF, "/changes", false, true, tab))
			}}}}
}

// withOps returns v with the control, panel and toast regions added when it
// lacks them: they are in the layout of every page, so every page's stream
// carries them. /live applies it to whichever view it serves.
func withOps(v view.View[*server]) view.View[*server] {
	regions := append([]view.Region[*server](nil), v.Regions...)
	for _, r := range []view.Region[*server]{controlRegion(), panelRegion(), toastRegion("")} {
		if _, ok := v.Region(r.ID); !ok {
			regions = append(regions, r)
		}
	}
	v.Regions = regions
	return v
}

// partial renders one shared template (templates/partials/) to HTML.
func (s *server) partial(name string, data any) (template.HTML, error) {
	t := s.pages["message"] // every page's set holds the partials
	if t == nil {
		return "", errors.New("no templates")
	}
	var b strings.Builder
	if err := t.ExecuteTemplate(&b, name, data); err != nil {
		return "", err
	}
	return template.HTML(b.String()), nil
}

// ---------------------------------------------------------------------------
// Pages

// opsPage is /ops: the latest operation's whole output (or ?id=<id> from the
// 20-op history ring), and the no-JS progress page.
func (s *server) opsPage(w http.ResponseWriter, r *http.Request) {
	sess := mustSession(r)
	id := r.URL.Query().Get("id")
	var params map[string]string
	if id != "" {
		params = map[string]string{"id": id}
	}
	s.render(w, r, http.StatusOK, "ops", page{Title: "Progress", Live: s.liveOn(opsPageViewName, params),
		Data: s.ops.viewByID(id, sess.csrf, "/ops", true)})
}

// opsClose hides a finished operation from the strip and goes back to the
// page the form was on, when that is a page of this UI. When an SSE push
// replaced the strip with an empty back field, fall back to a same-origin
// Referer path (validated through backTo).
func (s *server) opsClose(w http.ResponseWriter, r *http.Request) {
	s.ops.close(r.PostFormValue("id"))
	s.opsBack(w, r)
}

// opsCancel cancels the running operation the form names and goes back as
// opsClose does. The operation ends by itself soon after.
func (s *server) opsCancel(w http.ResponseWriter, r *http.Request) {
	s.ops.stop(r.PostFormValue("id"))
	s.opsBack(w, r)
}

func (s *server) opsBack(w http.ResponseWriter, r *http.Request) {
	back := r.PostFormValue("back")
	if back == "" {
		back = refererPath(r)
	}
	http.Redirect(w, r, s.backTo(back), http.StatusSeeOther)
}

// refererPath returns the path of a single same-origin HTTPS Referer header,
// or "".
func refererPath(r *http.Request) string {
	refs := r.Header.Values("Referer")
	if len(refs) != 1 || r.Host == "" || strings.ContainsAny(r.Host, "/?#@ \t\r\n") {
		return ""
	}
	ref, err := url.Parse(refs[0])
	if err != nil || !strings.EqualFold(ref.Scheme, "https") || ref.Host == "" ||
		strings.HasSuffix(ref.Host, ":") || ref.User != nil {
		return ""
	}
	h, err := url.Parse("https://" + r.Host)
	if err != nil || h.Host == "" || strings.HasSuffix(h.Host, ":") || h.User != nil || h.Path != "" {
		return ""
	}
	if !strings.EqualFold(stripDefaultHTTPSPort(ref), stripDefaultHTTPSPort(h)) {
		return ""
	}
	return ref.Path
}

// backTo returns path when it is exactly one of this UI's GET routes, and
// "/" otherwise: a form's "back" field never sends anyone elsewhere.
func (s *server) backTo(path string) string {
	if _, ok := s.table[path]["GET"]; ok && routePath.MatchString(path) && !strings.HasPrefix(path, "/static/") {
		return path
	}
	return "/"
}
