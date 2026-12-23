package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/remote/remotetest"
	"github.com/xrvo/hearthgate/internal/render"
)

// untilCancelled is an operation that runs until its context ends.
func untilCancelled(started chan<- struct{}) opSpec {
	return opSpec{Kind: "generate", Title: "Working", Done: "Worked", Steps: []opStep{{Key: "a", Title: "A"}},
		Run: func(ctx context.Context, p project.Progress) (opResult, error) {
			p(project.Event{Kind: project.EventStep, Step: "a", Title: "A"})
			close(started)
			<-ctx.Done()
			return opResult{}, ctx.Err()
		}}
}

func TestCancelOperation(t *testing.T) {
	o := newOpsHarness(t)
	started := make(chan struct{})
	id, err := o.s.ops.start(untilCancelled(started))
	if err != nil {
		t.Fatal(err)
	}
	<-started
	for _, path := range []string{"/changes", "/ops"} {
		if body := o.get(path, o.token).Body.String(); !strings.Contains(body, `action="/ops/cancel"`) || !strings.Contains(body, `value="`+id+`"`) {
			t.Errorf("%s has no Cancel for the running operation", path)
		}
	}

	post := func(id, csrf string) int {
		return o.request("POST", "/ops/cancel", o.token, url.Values{csrfField: {csrf}, "id": {id}, "back": {"/changes"}}).Code
	}
	if code := post(id, "wrong"); code != http.StatusForbidden {
		t.Errorf("without the CSRF token: %d", code)
	}
	if code := post("another", o.csrf(o.token)); code != http.StatusSeeOther {
		t.Errorf("another id: %d", code)
	}
	if !o.s.ops.running() || o.run().cancelling {
		t.Fatal("cancelled without its own id or the CSRF token")
	}
	wantRedirect(t, o.request("POST", "/ops/cancel", o.token, url.Values{csrfField: {o.csrf(o.token)}, "id": {id}, "back": {"/changes"}}), "/changes")
	o.s.ops.wg.Wait()

	r := o.run()
	if r.OK || r.Stop != stopCancelled || r.Title != "Working: cancelled" || r.Result.Text != "You cancelled it." || r.Result.More != "" {
		t.Errorf("run: %+v", r)
	}
	if !o.s.opLock.TryLock() {
		t.Fatal("the OpLock is still held")
	}
	o.s.opLock.Unlock()
	if body := o.get("/ops", o.token).Body.String(); !strings.Contains(body, ">Cancelled<") || strings.Contains(body, "/ops/cancel") {
		t.Errorf("/ops after the cancel:\n%s", body)
	}
	// A second click, after it ended, does nothing.
	if code := post(id, o.csrf(o.token)); code != http.StatusSeeOther {
		t.Errorf("second cancel: %d", code)
	}
	if r2 := o.run(); r2.Title != r.Title || r2.Result.Text != r.Result.Text {
		t.Errorf("the second cancel changed it: %+v", r2)
	}
}

// Cancel ends an operation that still waits for the edge poll, too.
func TestCancelWhileWaitingForThePoll(t *testing.T) {
	o := newOpsHarness(t)
	if !o.s.opLock.TryLock() {
		t.Fatal("the lock is held")
	}
	defer o.s.opLock.Unlock()
	id, err := o.s.ops.start(opSpec{Title: "Working", Run: func(context.Context, project.Progress) (opResult, error) {
		t.Error("it ran")
		return opResult{}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	o.s.ops.stop(id)
	o.s.ops.wg.Wait()
	if r := o.run(); r.Stop != stopCancelled {
		t.Errorf("run: %+v", r)
	}
}

func TestStopOf(t *testing.T) {
	ended := func(cause error) context.Context {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)
		return ctx
	}
	wrapped := errors.Join(errors.New("the edge didn't take its new files"), context.Canceled)
	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		want stopKind
	}{
		{"a step failed", context.Background(), errors.New("no"), stopFailed},
		{"the limit", context.Background(), errors.Join(remote.ErrTimeLimit), stopTimedOut},
		{"the user", ended(errOpCancelled), wrapped, stopCancelled},
		{"SSH off", ended(errSSHOff), wrapped, stopSSHOff},
		{"the server stops", ended(nil), context.Canceled, stopFailed},
		{"failed just before a cancel", ended(errOpCancelled), errors.New("no"), stopFailed},
	} {
		if got := stopOf(tc.ctx, tc.err); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, got, tc.want)
		}
	}
}

// deafVPS is a fakeVPS that signs in and answers keep-alives, but never a
// command.
func (e *edgeHarness) deafVPS(t *testing.T) *remotetest.Server {
	t.Helper()
	e.s.edge().steps = defaultEdgeSteps()
	return e.fakeVPSOpt(t, nil, remotetest.Options{NoExec: true})
}

func (e *edgeHarness) waitCommand(t *testing.T, srv *remotetest.Server) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); len(srv.Commands()) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("no command reached the VPS")
		}
	}
}

func (e *edgeHarness) ended(t *testing.T) *opRun {
	t.Helper()
	done := make(chan struct{})
	go func() { e.s.ops.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		t.Fatal("the operation still runs")
	}
	e.s.ops.mu.Lock()
	defer e.s.ops.mu.Unlock()
	r := *e.s.ops.cur
	r.Lines = slices.Clone(r.Lines)
	return &r
}

// A VPS that never answers a command ends the operation at the limit, with
// one sentence, and frees the lock.
func TestOperationEndsWhenTheVPSNeverAnswers(t *testing.T) {
	old := remote.Limits
	remote.Limits.Query, remote.Limits.Change = 200*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { remote.Limits = old })
	e := newEdgeHarness(t, true)
	e.deafVPS(t)
	for path, want := range map[string]string{
		"/edge/restart": "The VPS didn't finish within 200ms, so Hearthgate stopped waiting.",
		"/edge/push":    "The edge didn't take its new files: the VPS didn't finish within 200ms, so Hearthgate stopped waiting.",
	} {
		if w := e.post(path, nil); w.Code != http.StatusSeeOther {
			t.Fatalf("%s: %d", path, w.Code)
		}
		if r := e.ended(t); r.OK || r.Stop != stopTimedOut || r.Result.Text != want || r.Result.More != "" {
			t.Errorf("%s: %+v", path, r.Result)
		}
		if !e.s.opLock.TryLock() {
			t.Fatal("the OpLock is still held")
		}
		e.s.opLock.Unlock()
	}
}

// Turning SSH access off cancels the operation that uses it and disconnects,
// and doesn't wait for the lock that operation holds.
func TestSSHOffStopsTheRunningOperation(t *testing.T) {
	e := newEdgeHarness(t, true)
	srv := e.deafVPS(t)
	if w := e.post("/edge/restart", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("restart: %d", w.Code)
	}
	e.waitCommand(t, srv)
	if body := e.get("/edge", e.token).Body.String(); !strings.Contains(body, `<button class="btnq" type="submit">Turn off SSH access</button>`) {
		t.Error("SSH access can't be turned off while an operation runs")
	}
	wantRedirect(t, e.post("/edge/ssh/off", nil), "/edge?msg=ssh-off")
	r := e.ended(t)
	if r.OK || r.Stop != stopSSHOff || r.Title != "Restarting the edge: cancelled" ||
		r.Result.Text != "You turned SSH access off, so it stopped; a command it had started on the VPS may still finish there." {
		t.Errorf("run: %+v", r)
	}
	logins := srv.Logins()
	if w := e.post("/edge/restart", nil); w.Code != http.StatusConflict {
		t.Errorf("restart with SSH off: %d", w.Code)
	}
	e.s.ops.wg.Wait()
	if n := len(srv.Commands()); n != 0 || srv.Logins() != logins {
		t.Errorf("%d commands and %d logins after SSH was turned off", n, srv.Logins()-logins)
	}
}

// It leaves alone what doesn't use SSH, or is done with it.
func TestSSHOffLeavesOtherOperations(t *testing.T) {
	o := newOpsHarness(t)
	started := make(chan struct{})
	spec := untilCancelled(started)
	spec.SSH = true
	id, err := o.s.ops.start(spec)
	if err != nil {
		t.Fatal(err)
	}
	<-started
	o.s.ops.doneWithSSH()
	o.s.ops.stopSSH()
	if o.run().cancelling {
		t.Error("turning SSH off cancelled an operation that was done with it")
	}
	// What a cancelled operation still does over SSH ends as well.
	ctx, done := o.s.ops.untilSSHOff(context.Background())
	defer done()
	if !errors.Is(context.Cause(ctx), errSSHOff) {
		t.Errorf("work started after SSH was turned off has cause %v", context.Cause(ctx))
	}
	o.s.ops.stop(id)
	o.s.ops.wg.Wait()
}

func TestUntilSSHOff(t *testing.T) {
	o := newOpsHarness(t)
	started := make(chan struct{})
	id, err := o.s.ops.start(untilCancelled(started))
	if err != nil {
		t.Fatal(err)
	}
	<-started
	ctx, done := o.s.ops.untilSSHOff(context.Background())
	defer done()
	o.s.ops.stop(id)
	o.s.ops.wg.Wait()
	if ctx.Err() != nil {
		t.Fatal("the user's cancel ended it")
	}
	ctx2, done2 := o.s.ops.untilSSHOff(ctx)
	defer done2()
	close(o.run().sshOff)
	select {
	case <-ctx2.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("still running")
	}
}

// An Apply that is cancelled in its edge half says so, and keeps its changes
// pending.
func TestCancelApplyInItsEdgeHalf(t *testing.T) {
	o := newOpsHarness(t)
	sending := make(chan struct{})
	o.s.ops.apply.sendEdge = func(ctx context.Context, _ *opsState, _ *pending, p project.Progress) (bool, error) {
		p.Emit(project.Event{Kind: project.EventStep, Step: stepEdge, Title: "Update the edge"})
		close(sending)
		<-ctx.Done()
		return false, ctx.Err()
	}
	o.pending.set(opsTestConfig+opsTestAgent, PendingEdit{Title: "Add agent exporter"})
	pd, err := o.s.ops.compute()
	if err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, o.request("POST", "/apply", o.token, url.Values{csrfField: {o.csrf(o.token)}, "hash": {pd.hash}}), "/")
	<-sending
	o.s.ops.stop(o.run().ID)
	o.s.ops.wg.Wait()
	if r := o.run(); r.Stop != stopCancelled || opStoppedLabel(r) != "Apply cancelled" || r.Result.Rollback == "" {
		t.Errorf("run: %+v", r)
	}
	body := o.get("/changes", o.token).Body.String()
	for _, want := range []string{"Apply cancelled", "You cancelled it", "Try again"} {
		if !strings.Contains(body, want) {
			t.Errorf("/changes lacks %q", want)
		}
	}
}

// What the edge says reaches a result as short clean text.
func TestResultsHoldShortCleanText(t *testing.T) {
	o := newOpsHarness(t)
	hostile := "bad\x1b[2J\u009b" + strings.Repeat("y", 1<<20) + strings.Repeat("\nz", 1<<20)
	check := func(what, s string, lines int) {
		t.Helper()
		if strings.ContainsAny(s, "\x1b\u009b") || len(s) > (opMaxLineRune+4)*lines || strings.Count(s, "\n") > lines {
			t.Errorf("%s: %d bytes, %.60q", what, len(s), s)
		}
	}
	o.s.ops.start(opSpec{Title: "Asking", Run: func(_ context.Context, p project.Progress) (opResult, error) {
		project.FindingsTo(p, "a")(project.Finding{Status: project.StatusFail, Message: hostile})
		return opResult{}, errors.New(hostile)
	}})
	o.s.ops.wg.Wait()
	r := o.run()
	check("Fail1", r.Fail1, 1)
	check("Text", r.Result.Text, 1)
	check("More", r.Result.More, 25)
	o.s.ops.start(opSpec{Title: "Asking", Run: func(_ context.Context, p project.Progress) (opResult, error) {
		project.FindingsTo(p, "a")(project.Finding{Status: project.StatusFail, Message: "no", Detail: hostile})
		return opResult{Text: hostile}, nil
	}})
	o.s.ops.wg.Wait()
	r = o.run()
	check("Fail1 from a detail", r.Fail1, 1)
	check("a returned Text", r.Result.Text, 1)
	if len(r.Lines) > 30 {
		t.Errorf("a finding became %d lines", len(r.Lines))
	}
}

// 4 MiB of empty lines costs an operation's output and the kept logs no more
// than linear time.
func TestMillionsOfEmptyLines(t *testing.T) {
	const n = 4 << 20
	start := time.Now()
	r, l := &opRun{}, &edgeLogs{}
	for range n {
		r.add(opLine{Edge: true})
		l.add("")
	}
	r.add(opLine{Text: "last"})
	l.add("last")
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("it took %v", d)
	}
	if len(r.Lines) != opMaxLines || r.Dropped != n+1-opMaxLines || r.Lines[opMaxLines-1].Text != "last" {
		t.Errorf("kept %d lines, dropped %d", len(r.Lines), r.Dropped)
	}
	if len(l.Lines) != edgeLogMaxLines || l.Dropped != n+1-edgeLogMaxLines || l.Lines[edgeLogMaxLines-1] != "last" {
		t.Errorf("kept %d log lines, dropped %d", len(l.Lines), l.Dropped)
	}
	if cap(r.Lines) > 4*opMaxLines {
		t.Errorf("the window holds room for %d lines", cap(r.Lines))
	}
}

func TestKeepLast(t *testing.T) {
	var s []int
	dropped := 0
	for i := range 100 {
		var n int
		s, n = keepLast(s, i, 3)
		dropped += n
	}
	if !slices.Equal(s, []int{97, 98, 99}) || dropped != 97 {
		t.Errorf("kept %v, dropped %d", s, dropped)
	}
}

// SSH turned off while the changes were on their way in: nothing is sent.
func TestApplySendsNothingOnceSSHIsOff(t *testing.T) {
	e := newEdgeHarness(t, true)
	srv := e.fakeVPSOpt(t, func(string, io.Reader, io.Writer, io.Writer) int { return 0 }, remotetest.Options{})
	cfg, err := readConfig(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.setEdgeSSH(nil); err != nil {
		t.Fatal(err)
	}
	pd := &pending{cfg: cfg, plan: &project.Plan{Files: render.Files{}}}
	if sent, err := sendEdgeOverSSH(context.Background(), e.s.ops, pd, nil); sent || !errors.Is(err, errSSHOff) {
		t.Errorf("sent = %v, err = %v", sent, err)
	}
	if srv.Logins() != 0 {
		t.Error("it signed in")
	}
}
