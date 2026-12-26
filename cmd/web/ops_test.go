package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

const opsTestConfig = `
edge:
  address: 198.51.100.7
publish:
  photos.example.net: immich-server:2283
agents:
  beszel: {target: beszel-agent:45876, port: 45800}
`

// opsTestAgent adds a second agent: an edge-only change (nginx.conf).
const opsTestAgent = "  exporter: {target: node-exporter:9100, port: 45801}\n"

// setUpRendered sets s up from doc as the wizard does (generateProject): both key
// pairs, home's files under s.out and edge-applied.json.
func setUpRendered(t *testing.T, s *server, doc string) {
	t.Helper()
	if err := s.generateProject(context.Background(), mustParse(t, doc), nil); err != nil {
		t.Fatal(err)
	}
}

// fakePending is the PendingSource the config editor provides: a config the test sets,
// a list of edits, and a record of Applied.
type fakePending struct {
	mu      sync.Mutex
	doc     string
	edits   []PendingEdit
	applied []*config.Settings
	// homeApplied records HomeApplied.
	homeApplied []*config.Settings
}

func (f *fakePending) Config() (*config.Settings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return config.ParseSettings([]byte(f.doc))
}

func (f *fakePending) Edits() []PendingEdit {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.edits)
}

func (f *fakePending) Applied(cfg *config.Settings) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, cfg)
	f.edits = nil
}

func (f *fakePending) HomeApplied(cfg *config.Settings) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.homeApplied = append(f.homeApplied, cfg)
}

func (f *fakePending) set(doc string, edits ...PendingEdit) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.doc, f.edits = doc, edits
}

// opsHarness is a signed-in harness over a project set up from
// opsTestConfig, with the operation views registered, a fake PendingSource, Apply's
// outside steps recorded and the page topics it notifies recorded.
type opsHarness struct {
	*harness
	token   string
	dir     string
	pending *fakePending

	mu     sync.Mutex
	calls  []string
	topics []view.Topic
	// gate, when set, holds the checks step until it is closed.
	gate chan struct{}
	// sendErr is what the fake sendEdge returns (useSend installs it).
	sendErr error
	// findings are what the fake checks report.
	findings []project.Finding
}

func newOpsHarness(t *testing.T) *opsHarness {
	t.Helper()
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "linuxserver/wireguard:9.9.99999999")
	t.Setenv("HEARTHGATE_NGINX_IMAGE", "nginx:9.98-alpine")
	h := newHarness(t)
	h.s.views.Register(opsBarView())
	h.s.views.Register(opsPageView())
	h.s.views.Register(changesPageView())
	o := &opsHarness{harness: h, dir: h.s.dir, pending: &fakePending{doc: opsTestConfig}}

	setUpRendered(t, h.s, opsTestConfig)
	markSetUp(t, h.s)

	ops := h.s.ops
	ops.pending = o.pending
	ops.notify = func(tp view.Topic) {
		o.mu.Lock()
		o.topics = append(o.topics, tp)
		o.mu.Unlock()
	}
	ops.apply = applySteps{
		waitHome: func(ctx context.Context, _ *opsState, _ time.Time, p project.Progress) { o.call("wait-home") },
		checks: func(ctx context.Context, cfg *config.Settings, c *remote.Client, p project.Progress) {
			if c == nil {
				o.call("checks")
			} else {
				o.call("checks ssh")
			}
			if o.gate != nil {
				<-o.gate
			}
			p.Emit(project.Event{Kind: project.EventStep, Step: "dns", Title: "DNS"})
			for _, f := range o.findings {
				project.FindingsTo(p, "dns")(f)
			}
			p.Emit(project.Event{Kind: project.EventStep, Step: "endpoints", Title: "Public endpoints"})
		},
	}
	o.token = h.claim()
	return o
}

// useSend installs a fake edge half of Apply (the seam for sending over SSH), which records the
// edge files it got and returns sendErr.
func (o *opsHarness) useSend() {
	o.s.ops.apply.sendEdge = func(ctx context.Context, _ *opsState, pd *pending, p project.Progress) (bool, error) {
		o.call(fmt.Sprintf("send %d", len(pd.edge())))
		p.Emit(project.Event{Kind: project.EventStep, Step: stepEdge, Title: "Update the edge"})
		p.Emit(project.Event{Kind: project.EventLog, Step: stepEdge, Text: "<b>recreated</b>", Edge: true})
		return o.sendErr == nil, o.sendErr
	}
}

// readOut reads a home file from the volumes, "" when it is missing.
func (o *opsHarness) readOut(rel string) string {
	data, err := os.ReadFile(filepath.Join(o.s.out, filepath.FromSlash(rel)))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		o.t.Fatal(err)
	}
	return string(data)
}

func (o *opsHarness) call(c string) {
	o.mu.Lock()
	o.calls = append(o.calls, c)
	o.mu.Unlock()
}

func (o *opsHarness) callList() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.calls)
}

func (o *opsHarness) notified(tp view.Topic) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Contains(o.topics, tp)
}

// addHost publishes one more hostname ("name: target") in doc.
func addHost(doc, line string) string {
	return strings.Replace(doc, "publish:\n", "publish:\n  "+line+"\n", 1)
}

// apply posts Apply for the changes as they stand and waits for it to end.
func (o *opsHarness) apply() {
	o.t.Helper()
	pd, err := o.s.ops.compute()
	if err != nil {
		o.t.Fatal(err)
	}
	w := o.request("POST", "/apply", o.token, url.Values{csrfField: {o.csrf(o.token)}, "hash": {pd.hash}})
	wantRedirect(o.t, w, "/")
	o.s.ops.wg.Wait()
}

func (o *opsHarness) read(rel string) string {
	data, err := os.ReadFile(filepath.Join(o.dir, filepath.FromSlash(rel)))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		o.t.Fatal(err)
	}
	return string(data)
}

func (o *opsHarness) run() *opRun {
	o.s.ops.mu.Lock()
	defer o.s.ops.mu.Unlock()
	if o.s.ops.cur == nil {
		o.t.Fatal("no operation ran")
	}
	r := *o.s.ops.cur
	r.Steps = slices.Clone(r.Steps)
	r.Lines = slices.Clone(r.Lines)
	return &r
}

func stepStates(r *opRun) []string {
	var out []string
	for _, st := range r.Steps {
		out = append(out, st.Key+" "+st.State)
	}
	return out
}

func wantStrings(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

// ---------------------------------------------------------------------------
// The runner

func TestOneOperationAtATime(t *testing.T) {
	o := newOpsHarness(t)
	ops := o.s.ops
	release := make(chan struct{})
	started := make(chan struct{})
	id, err := ops.start(opSpec{Kind: "test", Title: "Testing", Done: "Tested",
		Run: func(ctx context.Context, p project.Progress) (opResult, error) {
			close(started)
			<-release
			return opResult{}, nil
		}})
	if err != nil || id == "" {
		t.Fatalf("start: %q %v", id, err)
	}
	<-started
	if !ops.running() {
		t.Error("not running")
	}
	if _, err := ops.start(opSpec{Run: func(context.Context, project.Progress) (opResult, error) {
		t.Error("a second operation ran")
		return opResult{}, nil
	}}); !errors.Is(err, errBusy) {
		t.Errorf("second start: %v", err)
	}
	// The edge poll can't take the lock while the operation holds it.
	if o.s.opLock.TryLock() {
		t.Error("the OpLock is free while an operation runs")
	}
	close(release)
	ops.wg.Wait()
	if ops.running() {
		t.Error("still running")
	}
	if !o.s.opLock.TryLock() {
		t.Fatal("the operation kept the OpLock")
	}
	o.s.opLock.Unlock()
	if r := o.run(); !r.OK || r.Title != "Tested" {
		t.Errorf("ended as %+v", r)
	}
}

func TestOperationWaitsForTheEdgePoll(t *testing.T) {
	o := newOpsHarness(t)
	if !o.s.opLock.TryLock() { // the poll holds it
		t.Fatal("lock")
	}
	ran := make(chan struct{})
	if _, err := o.s.ops.start(opSpec{Title: "Testing", Done: "Tested",
		Run: func(context.Context, project.Progress) (opResult, error) { close(ran); return opResult{}, nil }}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ran:
		t.Fatal("the operation ran while the poll held the lock")
	case <-time.After(50 * time.Millisecond):
	}
	if _, err := o.s.ops.start(opSpec{}); !errors.Is(err, errBusy) {
		t.Errorf("a second operation while the first waits: %v", err)
	}
	o.s.opLock.Unlock()
	o.s.ops.wg.Wait()
	select {
	case <-ran:
	default:
		t.Fatal("the operation never ran")
	}
	if r := o.run(); len(r.Lines) == 0 || !strings.Contains(r.Lines[0].Text, "edge poll") {
		t.Errorf("no word about waiting: %+v", r.Lines)
	}
}

func TestRunnerTurnsEventsIntoSteps(t *testing.T) {
	o := newOpsHarness(t)
	long := strings.Repeat("x", 2*opMaxLineRune)
	_, err := o.s.ops.start(opSpec{Title: "Checking", Done: "Checked",
		Steps: []opStep{{Key: "a", Title: "A"}, {Key: "b", Title: "B"}, {Key: "c", Title: "C"}, {Key: "d", Title: "D"}},
		Run: func(ctx context.Context, p project.Progress) (opResult, error) {
			p(project.Event{Kind: project.EventStep, Step: "a", Title: "A, retitled"})
			p(project.Event{Kind: project.EventLog, Step: "a", Text: long + "\x1b[31m", Edge: true})
			p(project.Event{Kind: project.EventStep, Step: "b"})
			p(project.Event{Kind: project.EventFinding, Step: "b", Finding: &project.Finding{Status: project.StatusFail,
				Message: "x.example: no answer", Detail: "dial tcp", Hints: []string{"check the tunnel"}}})
			p(project.Event{Kind: project.EventStep, Step: "extra", Title: "Extra"})
			return opResult{}, errors.New("the edge went away")
		}})
	if err != nil {
		t.Fatal(err)
	}
	o.s.ops.wg.Wait()
	r := o.run()
	wantStrings(t, "steps", stepStates(r), []string{"a done", "b fail", "c skip", "d skip", "extra fail"})
	if r.Steps[0].Title != "A, retitled" || r.OK || r.Fails != 1 || r.Title != "Checking: stopped" ||
		r.Result.Text != "The edge went away." {
		t.Errorf("run: %+v", r)
	}
	if n := len([]rune(r.Lines[0].Text)); n != opMaxLineRune || strings.ContainsRune(r.Lines[0].Text, 0x1b) {
		t.Errorf("an edge line kept %d runes or its escape", n)
	}
	wantStrings(t, "finding lines", []string{r.Lines[1].Text, r.Lines[2].Text, r.Lines[3].Text},
		[]string{"FAIL  x.example: no answer", "      dial tcp", "      - check the tunnel"})
	if !o.notified(view.TopicProgress) {
		t.Error("TopicProgress never notified")
	}
}

func TestRunnerCapsItsOutput(t *testing.T) {
	o := newOpsHarness(t)
	o.s.ops.start(opSpec{Run: func(ctx context.Context, p project.Progress) (opResult, error) {
		for range opMaxLines + 10 {
			p(project.Event{Kind: project.EventLog, Text: "line"})
		}
		panic("boom")
	}})
	o.s.ops.wg.Wait()
	r := o.run()
	if len(r.Lines) != opMaxLines || r.Dropped != 10 {
		t.Errorf("kept %d lines, dropped %d", len(r.Lines), r.Dropped)
	}
	if r.OK || !strings.Contains(r.Result.Text, "boom") {
		t.Errorf("a panicking operation ended as %+v", r.Result)
	}
	if !o.s.opLock.TryLock() {
		t.Fatal("a panicking operation kept the OpLock")
	}
	o.s.opLock.Unlock()
}

// ---------------------------------------------------------------------------
// The top-bar control, Changes panel and /ops

func TestTopBarControlAndPanelOnEveryPage(t *testing.T) {
	o := newOpsHarness(t)
	if body := o.get("/password", o.token).Body.String(); !strings.Contains(body, `<div id="ops-control" class="syncslot" aria-live="polite" data-live></div>`) ||
		strings.Contains(body, "http-equiv") || !strings.Contains(body, `data-live-view="ops-bar"`) {
		t.Errorf("idle page: no empty control region, or a refresh:\n%s", body)
	}

	release := make(chan struct{})
	logged := make(chan struct{})
	o.s.ops.start(opSpec{Kind: "test", Title: "Testing things", Done: "Tested things",
		Steps: []opStep{{Key: "one", Title: "Step one"}, {Key: "two", Title: "Step two"}},
		Run: func(ctx context.Context, p project.Progress) (opResult, error) {
			p(project.Event{Kind: project.EventStep, Step: "one"})
			p(project.Event{Kind: project.EventLog, Step: "one", Text: `<script>alert(1)</script>`, Edge: true})
			close(logged)
			<-release
			return opResult{Text: "All good.", Next: []string{"docker compose pull", "docker compose up -d"}}, nil
		}})
	<-logged

	for _, path := range []string{"/password", "/changes", "/ops", "/"} {
		body := o.get(path, o.token).Body.String()
		for _, want := range []string{
			`<noscript><meta http-equiv="refresh" content="3"></noscript>`,
			`class="sync sync-run"`, `data-running`, `step 1 of 2`,
			`Step one`, `Step two`,
			`&lt;script&gt;alert(1)&lt;/script&gt;`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s while running: no %s in\n%s", path, want, body)
			}
		}
		if strings.Contains(body, `<script>alert`) || strings.Contains(body, `action="/ops/close"`) {
			t.Errorf("%s: the edge's line unescaped, or Dismiss while running", path)
		}
		if len(inlineProblems(body)) > 0 {
			t.Errorf("%s: %v", path, inlineProblems(body))
		}
	}
	if body := o.get("/ops", o.token).Body.String(); !strings.Contains(body, `<span class="ln edge">edge | &lt;script&gt;`) ||
		!strings.Contains(body, `data-live-view="ops"`) {
		t.Errorf("/ops lacks the output or its view:\n%s", body)
	}

	close(release)
	o.s.ops.wg.Wait()
	// After a successful op, the top-bar control goes quiet and nothing stays on the page.
	body := o.get("/password", o.token).Body.String()
	if strings.Contains(body, "http-equiv") {
		t.Error("a page still refreshes itself after the operation ended")
	}
	if !strings.Contains(body, `<div id="ops-control" class="syncslot" aria-live="polite" data-live></div>`) {
		t.Errorf("control stayed visible after success:\n%s", body)
	}
	// /ops keeps the finished operation's result, steps and output.
	opsBody := o.get("/ops", o.token).Body.String()
	for _, want := range []string{`<h2 id="op-title">Tested things</h2>`, `<p class="op-result">All good.</p>`,
		`<p class="op-next">At home, in the folder with Hearthgate’s compose file, run <code>docker compose pull</code>, then <code>docker compose up -d</code>.</p>`,
		"edge | &lt;script&gt;"} {
		if !strings.Contains(opsBody, want) {
			t.Errorf("/ops after success: no %s in\n%s", want, opsBody)
		}
	}

	// A failed operation stays red in the top-bar control until dismissed.
	o.s.ops.start(opSpec{Kind: "test", Title: "Testing fail", Done: "Tested fail",
		Steps: []opStep{{Key: "one", Title: "Step one"}},
		Run: func(ctx context.Context, p project.Progress) (opResult, error) {
			p(project.Event{Kind: project.EventStep, Step: "one"})
			return opResult{}, errors.New("something broke\nmore detail")
		}})
	o.s.ops.wg.Wait()
	id := o.run().ID
	body = o.get("/password", o.token).Body.String()
	for _, want := range []string{`class="sync sync-fail"`, "Something broke.", "more detail",
		`action="/ops/close"`, `<input type="hidden" name="back" value="/password">`} {
		if !strings.Contains(body, want) {
			t.Errorf("after failure: no %s in\n%s", want, body)
		}
	}

	// Dismiss hides it, and goes back only to a page of this UI.
	for back, to := range map[string]string{"https://evil.example/": "/", "//evil.example": "/", "/password": "/password", "/nope": "/"} {
		w := o.request("POST", "/ops/close", o.token, url.Values{csrfField: {o.csrf(o.token)}, "id": {"wrong"}, "back": {back}})
		wantRedirect(t, w, to)
	}
	if !strings.Contains(o.get("/password", o.token).Body.String(), `class="sync sync-fail"`) {
		t.Error("a wrong id dismissed the failed operation")
	}
	wantRedirect(t, o.request("POST", "/ops/close", o.token, url.Values{csrfField: {o.csrf(o.token)}, "id": {id}}), "/")
	if body := o.get("/password", o.token).Body.String(); !strings.Contains(body, `<div id="ops-control" class="syncslot" aria-live="polite" data-live></div>`) {
		t.Errorf("the control stayed after Dismiss:\n%s", body)
	}
	if !strings.Contains(o.get("/ops", o.token).Body.String(), "Something broke.") {
		t.Error("/ops lost a dismissed operation")
	}
}

func TestEveryLiveViewCarriesControlAndPanel(t *testing.T) {
	o := newOpsHarness(t)
	o.s.views.Register(testView())
	saved := serveLive
	t.Cleanup(func() { serveLive = saved })
	var got view.View[*server]
	serveLive = func(s *server, w http.ResponseWriter, r *http.Request, lr liveRequest) { got = lr.View }
	wantStatus(t, o.get("/live?view=w2-test", o.token), http.StatusOK)
	var ids []string
	for _, r := range got.Regions {
		ids = append(ids, r.ID)
	}
	wantStrings(t, "w2-test regions", ids, []string{"r", regionControl, regionPanel, regionToast})
	if v := withOps(opsPageView()); len(v.Regions) != 4 {
		t.Errorf("withOps added to a view that has them: %d regions", len(v.Regions))
	}

	// A region renders what the page shows.
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"), PendingEdit{Title: "Publish wiki.example.net"})
	ctrl, _ := got.Region(regionControl)
	html, err := ctrl.Render(context.Background(), o.s, view.Input{})
	if err != nil || !strings.Contains(string(html), `1 change to apply`) {
		t.Errorf("control region: %q %v", html, err)
	}
	page := o.get("/password", o.token).Body.String()
	if !strings.Contains(page, `<div id="ops-control" class="syncslot" aria-live="polite" data-live>`+string(html)+`</div>`) {
		t.Errorf("the page's control differs from the region's %q:\n%s", html, page)
	}
	panel, _ := got.Region(regionPanel)
	if phtml, err := panel.Render(context.Background(), o.s, view.Input{CSRF: "c"}); err != nil || !strings.Contains(string(phtml), "Publish wiki.example.net") {
		t.Errorf("panel region: %q %v", phtml, err)
	}
}

// ---------------------------------------------------------------------------
// The top-bar control and /changes (legacy /review redirects)

func TestControlAndChanges(t *testing.T) {
	o := newOpsHarness(t)
	wantRedirect(t, o.get("/review", o.token), "/changes")
	wantRedirect(t, o.get("/review?moved=1", o.token), "/changes?moved=1")
	// Before edge files are marked copied (no SSH), /changes shows the copy state.
	if body := o.get("/changes", o.token).Body.String(); !strings.Contains(body, "files to copy to the VPS") || strings.Contains(body, `action="/apply"`) {
		t.Errorf("changes with uncopied edge files:\n%s", body)
	}
	if files, err := o.s.readEdgeFiles(); err != nil {
		t.Fatal(err)
	} else {
		o.s.markEdgeCopied(files, files.Paths(), markedByUser)
	}
	if body := o.get("/password", o.token).Body.String(); strings.Contains(body, `class="sync `) {
		t.Errorf("a control with nothing pending:\n%s", body)
	}
	if body := o.get("/changes", o.token).Body.String(); !strings.Contains(body, "Nothing to apply") || strings.Contains(body, `action="/apply"`) {
		t.Errorf("changes with nothing pending:\n%s", body)
	}

	// A hostname changes home's caddy.json, an agent the edge's nginx.conf;
	// The config editor lists the edits.
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80")+opsTestAgent,
		PendingEdit{Title: "Publish wiki.example.net"}, PendingEdit{Title: "Add the agent <exporter>"})
	body := o.get("/password", o.token).Body.String()
	for _, want := range []string{`class="sync sync-pending"`, `href="/changes"`, `data-panel-open`, `<span>2 changes to apply</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("no pending control %s:\n%s", want, body)
		}
	}
	pd, err := o.s.ops.compute()
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, c := range pd.changes {
		paths = append(paths, c.Path)
	}
	wantStrings(t, "pending", paths, []string{render.EdgeNginxConf, render.HomeCaddyJSON})
	body = o.get("/changes", o.token).Body.String()
	for _, want := range []string{
		"<span>Add the agent &lt;exporter&gt;</span>",
		`<input type="hidden" name="hash" value="` + pd.hash + `">`,
		`<span class="mono small">caddy/caddy.json</span>`, "Caddy loads it by itself",
		`<span class="mono small">nginx/nginx.conf</span>`,
		"<code>docker compose exec -T nginx nginx -t</code>, then <code>docker compose exec -T nginx nginx -s reload</code>",
		"SSH access is off", "copy 1 file to the VPS from the Edge page",
		`<span class="dl add">&#43; `,
		"Apply 2 changes",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("changes: no %s in\n%s", want, body)
		}
	}
	// One diff line per line, in the terminal style that colours them.
	if !strings.Contains(body, `<pre class="term diff"><span class="dl `) || strings.Contains(body, "</span>\n\n<span class=\"dl ") {
		t.Errorf("changes: diff lines not one per line in a .term pre:\n%s", body)
	}
	if strings.Contains(body, "drops the tunnel") {
		t.Error("changes warns of a tunnel restart for a hostname and an agent")
	}

	// The tunnel port changes both WireGuard sides: Changes warns.
	o.pending.set(strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  wireguard_port: 51821\n", 1))
	body = o.get("/changes", o.token).Body.String()
	for _, want := range []string{"drops the tunnel", `<span class="mono small">wireguard/wg0.conf</span>`,
		"Home’s WireGuard picks it up by itself", "<code>docker compose up -d --remove-orphans</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("changes of a port change: no %s in\n%s", want, body)
		}
	}
	if strings.Contains(body, "<code>docker compose restart wireguard</code>") {
		t.Errorf("changes of a port change asks for a restart at home:\n%s", body)
	}
	if strings.Contains(body, "PrivateKey = ") && !strings.Contains(body, "redacted") {
		t.Error("changes shows a key")
	}

	// Without the config editor's list, the control counts files.
	o.pending.set(opsTestConfig + opsTestAgent)
	if body := o.get("/password", o.token).Body.String(); !strings.Contains(body, "1 file to apply") {
		t.Errorf("control without edits, want 1 file:\n%s", body)
	}

	// Broken config: no control, and /changes says why.
	o.pending.set("edge: [")
	if body := o.get("/password", o.token).Body.String(); strings.Contains(body, `class="sync `) {
		t.Error("a control for a broken config")
	}
	if body := o.get("/changes", o.token).Body.String(); !strings.Contains(body, "The saved hearthgate.yml can&#39;t be applied") {
		t.Errorf("changes of a broken config:\n%s", body)
	}
}

// Invalid settings (out-of-range agent port, removed https_port) are refused
// before anything renders.
func TestReviewRefusesWhatRenderCant(t *testing.T) {
	o := newOpsHarness(t)
	for doc, want := range map[string]string{
		opsTestConfig + "  old: {target: old-agent:9100, port: 9100}\n":                                                 "45800",
		strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  https_port: 8443\n", 1): `unknown setting "https_port"`,
	} {
		o.pending.set(doc)
		if _, err := o.s.ops.compute(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("compute: %v, want %q", err, want)
		}
	}
	s := mustParse(t, strings.Replace(opsTestConfig, "  address: 198.51.100.7\n",
		"  address: 198.51.100.7\n  ssh:\n    host: vps.example.net\n    port: 2222\n    user: deploy\n    dir: edge\n", 1))
	if a := s.Agents[0]; a.Name != "beszel" || a.Port != 45800 || a.Target.String() != "beszel-agent:45876" {
		t.Errorf("agent: %+v", a)
	}
	if ssh := s.Edge.SSH; ssh == nil || *ssh != (config.SSHSettings{Host: "vps.example.net", Port: 2222, User: "deploy", Dir: "edge"}) {
		t.Errorf("ssh: %+v", ssh)
	}
}

func mustParse(t *testing.T, doc string) *config.Settings {
	t.Helper()
	cfg, err := config.ParseSettings([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// ---------------------------------------------------------------------------
// Apply

func TestApplyHomeOnlyRunsTheChecks(t *testing.T) {
	o := newOpsHarness(t)
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"), PendingEdit{Title: "Publish wiki.example.net"})
	pd, _ := o.s.ops.compute()
	if len(pd.edge()) != 0 || len(pd.home()) != 1 {
		t.Fatalf("a hostname should change caddy.json only: %v", pd.changes)
	}
	o.apply()
	wantStrings(t, "calls", o.callList(), []string{"wait-home", "checks"})
	r := o.run()
	wantStrings(t, "steps", stepStates(r), []string{"write done", "home done", "dns done", "endpoints done"})
	if !r.OK || r.Title != "Applied 1 change" || len(r.Result.Next)+len(r.Result.EdgeNext) != 0 {
		t.Errorf("run: %+v", r)
	}
	if !strings.Contains(o.readOut("caddy/caddy.json"), "wiki.example.net") {
		t.Error("caddy.json wasn't written into its volume")
	}
	if after, _ := o.s.ops.compute(); len(after.changes) != 0 {
		t.Errorf("still pending after Apply: %v", after.changes)
	}
	if len(o.pending.applied) != 1 || !o.notified(view.TopicPending) {
		t.Error("P0 wasn't told, or the tray wasn't notified")
	}
}

func TestApplyFailedChecks(t *testing.T) {
	o := newOpsHarness(t)
	o.findings = []project.Finding{{Status: project.StatusFail, Message: "wiki.example.net: no answer"},
		{Status: project.StatusOK, Message: "photos.example.net: ok"}}
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"))
	o.apply()
	r := o.run()
	if r.OK || !strings.Contains(r.Title, "but 1 check failed") {
		t.Errorf("run: %+v", r)
	}
	wantStrings(t, "steps", stepStates(r), []string{"write done", "home done", "dns fail", "endpoints done"})
}

// Without SSH, Apply ends with the edge files and the commands, and the
// Edge page says the edge needs updating until the user marks it done.
func TestApplyEdgeChangeHandsOverTheFiles(t *testing.T) {
	o := newOpsHarness(t)
	hashBefore := o.s.lastEdgeHash()
	o.pending.set(opsTestConfig + opsTestAgent)
	o.apply()
	wantStrings(t, "calls", o.callList(), nil)
	r := o.run()
	wantStrings(t, "steps", stepStates(r), []string{"write done", "edge done"})
	wantStrings(t, "edge commands", r.Result.EdgeNext, []string{"docker compose exec -T nginx nginx -t", "docker compose exec -T nginx nginx -s reload"})
	if !r.OK || r.Result.Link != "/edge" || r.Result.EdgeDir != "~/hearthgate" || len(r.Result.Next) != 0 ||
		!strings.Contains(r.Result.Text, "copy the 1 changed edge file to the VPS from the Edge page") {
		t.Errorf("result: %+v", r.Result)
	}
	files, err := o.s.readEdgeFiles()
	if err != nil || !strings.Contains(string(files["nginx/nginx.conf"].Content), "45801") {
		t.Fatalf("edge-applied.json doesn't hold the new nginx.conf: %v", err)
	}
	if h := o.s.lastEdgeHash(); h == hashBefore || h != edgeHashOf(files) || len(h) != 64 {
		t.Errorf("edge hash %q (before %q)", h, hashBefore)
	}
	if after, _ := o.s.ops.compute(); len(after.changes) != 0 {
		t.Errorf("still pending after Apply: %v", after.changes)
	}
	body := o.get("/ops", o.token).Body.String()
	for _, want := range []string{`<a href="/edge">Go to the Edge page</a>`, "In <code>~/hearthgate</code>, run <code>docker compose exec -T nginx nginx -t</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("result: no %s in\n%s", want, body)
		}
	}
	// The Edge page: the edge needs updating, nginx.conf only, until marked.
	if err := os.WriteFile(filepath.Join(o.dir, "hearthgate.yml"), []byte(opsTestConfig+opsTestAgent), 0o600); err != nil {
		t.Fatal(err)
	}
	o.s.markEdgeCopied(files, []string{"compose.yml", "wireguard/wg0.conf", "wireguard/edge-noflush.rules"}, markedByUser)
	wantStrings(t, "stale", o.s.edgeStale(files), []string{"nginx/nginx.conf"})
	// Top-bar control turns amber ("1 file to copy") and panel lists the file and commands.
	pwBody := o.get("/password", o.token).Body.String()
	for _, want := range []string{`class="sync sync-copy"`, `1 file to copy`, `nginx/nginx.conf`, `href="/edge/bundle"`, `In <code>~/hearthgate</code>, run <code>docker compose exec -T nginx nginx -t</code>`} {
		if !strings.Contains(pwBody, want) {
			t.Errorf("copy control/panel: no %s in\n%s", want, pwBody)
		}
	}
	body = o.get("/edge", o.token).Body.String()
	for _, want := range []string{"The edge needs updating", "docker compose exec -T nginx nginx -s reload", "Mark it done"} {
		if !strings.Contains(body, want) {
			t.Errorf("edge page: no %s", want)
		}
	}
	w := o.request("POST", "/edge/copied", o.token, url.Values{csrfField: {o.csrf(o.token)}, "hash": {files.Hash()}})
	wantRedirect(t, w, "/edge?msg=copied")
	if stale := o.s.edgeStale(files); len(stale) != 0 {
		t.Errorf("still stale once marked: %v", stale)
	}
}

// Home's WireGuard picks up a changed wg0.conf by itself after Apply: Apply
// asks the user to run nothing, says so, and skips the checks.
func TestApplyHomeWireGuardChangeNeedsNoRestart(t *testing.T) {
	o := newOpsHarness(t)
	o.pending.set(strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.9\n", 1))
	pd, _ := o.s.ops.compute()
	if !needs(pd.home(), render.ActionHomeWireGuard) || len(pd.edge()) != 0 {
		t.Fatalf("a new VPS address should change home's wg0.conf only: %v", pd.changes)
	}
	o.apply()
	r := o.run()
	wantStrings(t, "calls", o.callList(), nil)
	wantStrings(t, "next", r.Result.Next, nil)
	if !r.OK || r.Result.Text != homeWireGuardText {
		t.Errorf("result: %+v", r.Result)
	}
	if !strings.Contains(o.readOut("wireguard/wg0.conf"), "Endpoint = 198.51.100.9:51820") {
		t.Error("home's wg0.conf wasn't written")
	}
	if body := o.get("/ops", o.token).Body.String(); !strings.Contains(body, homeWireGuardText) || strings.Contains(body, "restart wireguard") {
		t.Errorf("the result should say home's WireGuard picks it up by itself:\n%s", body)
	}
}

// The SSH send seam: with sendEdge set, Apply hands it the edge part, and runs the
// checks once the edge has its files.
func TestApplySendsTheEdgeThroughTheSeam(t *testing.T) {
	o := newOpsHarness(t)
	o.useSend()
	o.pending.set(opsTestConfig + opsTestAgent)
	o.apply()
	wantStrings(t, "calls", o.callList(), []string{"send 1", "checks"})
	r := o.run()
	wantStrings(t, "steps", stepStates(r), []string{"write done", "edge done", "dns done", "endpoints done"})
	if !r.OK || len(r.Result.EdgeNext) != 0 {
		t.Errorf("run: %+v", r)
	}

	o.calls, o.sendErr = nil, errors.New("ssh: connection refused")
	o.pending.set(opsTestConfig + strings.Replace(opsTestAgent, "45801", "45802", 1))
	o.apply()
	wantStrings(t, "calls", o.callList(), []string{"send 1"})
	r = o.run()
	if r.OK || !strings.Contains(r.Result.Text, "connection refused") || r.Result.Link != "/edge" {
		t.Errorf("run: %+v", r)
	}
	wantStrings(t, "steps", stepStates(r), []string{"write done", "edge fail", "dns skip", "endpoints skip"})
}

// There is no .env. A leftover one in the project is
// neither read nor written, and Review and Apply never mention it.
func TestApplyIgnoresEnv(t *testing.T) {
	o := newOpsHarness(t)
	const env = "HEARTHGATE_PUID=4242\n"
	if err := os.WriteFile(filepath.Join(o.dir, ".env"), []byte(env), 0o644); err != nil {
		t.Fatal(err)
	}
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"))
	if body := o.get("/changes", o.token).Body.String(); strings.Contains(body, ".env") || strings.Contains(body, "ctl apply") {
		t.Errorf("changes mentions .env:\n%s", body)
	}
	o.apply()
	r := o.run()
	if len(r.Result.Next) != 0 || strings.Contains(r.Result.Text, ".env") {
		t.Errorf("Apply advises about .env: %+v", r.Result)
	}
	if got := o.read(".env"); got != env {
		t.Errorf(".env became %q", got)
	}
	pd, _ := o.s.ops.compute()
	if len(pd.changes) != 0 {
		t.Fatalf("pending after Apply: %v", pd.changes)
	}
	if _, ok := pd.plan.Files[".env"]; ok {
		t.Error("a .env is rendered")
	}
	w := o.request("POST", "/apply", o.token, url.Values{csrfField: {o.csrf(o.token)}, "hash": {pd.hash}})
	if strings.Contains(w.Body.String(), ".env") || strings.Contains(w.Body.String(), "ctl apply") {
		t.Errorf("nothing to apply mentions .env:\n%s", w.Body)
	}
}

func TestApplyRefusesWhatReviewDidntShow(t *testing.T) {
	o := newOpsHarness(t)
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"))
	pd, _ := o.s.ops.compute()
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:81"))
	before := o.readOut("caddy/caddy.json")
	w := o.request("POST", "/apply", o.token, url.Values{csrfField: {o.csrf(o.token)}, "hash": {pd.hash}})
	wantRedirect(t, w, "/changes?moved=1")
	o.s.ops.wg.Wait()
	if o.readOut("caddy/caddy.json") != before || len(o.callList()) != 0 {
		t.Error("Apply wrote changes Review didn't show")
	}
	if body := o.get("/changes?moved=1", o.token).Body.String(); !strings.Contains(body, "The changes moved") {
		t.Errorf("no word that the changes moved:\n%s", body)
	}
	// Without the form's token, nothing happens either (the CSRF check).
	wantStatus(t, o.request("POST", "/apply", o.token, url.Values{"hash": {pd.hash}}), http.StatusForbidden)
}

func TestApplyRefusedWhileAnotherOperationRuns(t *testing.T) {
	o := newOpsHarness(t)
	o.gate = make(chan struct{})
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"))
	pd, _ := o.s.ops.compute()
	wantRedirect(t, o.request("POST", "/apply", o.token, url.Values{csrfField: {o.csrf(o.token)}, "hash": {pd.hash}}), "/")
	for !slices.Contains(o.callList(), "checks") {
		time.Sleep(time.Millisecond)
	}
	if body := o.get("/changes", o.token).Body.String(); strings.Contains(body, `action="/apply"`) {
		t.Error("Changes offers Apply while an operation runs")
	}
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:81"))
	pd, _ = o.s.ops.compute()
	w := o.request("POST", "/apply", o.token, url.Values{csrfField: {o.csrf(o.token)}, "hash": {pd.hash}})
	wantStatus(t, w, http.StatusConflict)
	close(o.gate)
	o.s.ops.wg.Wait()
	if n := strings.Count(strings.Join(o.callList(), ","), "wait-home"); n != 1 {
		t.Errorf("%d applies ran", n)
	}
}

func TestOperationEventsReachTheStore(t *testing.T) {
	o := newOpsHarness(t)
	rec := &eventRecorder{}
	o.s.store = rec
	o.pending.set(opsTestConfig + opsTestAgent)
	o.apply()
	var kinds []string
	for _, e := range rec.events {
		kinds = append(kinds, string(e.Kind))
	}
	wantStrings(t, "events", kinds, []string{string(monitor.EventApplied), string(monitor.EventEdgeFilesChanged), string(monitor.EventOperation)})
	if e := rec.events[1]; !slices.Equal(e.Files, []string{"nginx/nginx.conf"}) {
		t.Errorf("edge files event: %+v", e)
	}
	if e := rec.events[2]; !e.OK || e.Operation != "apply" {
		t.Errorf("operation event: %+v", e)
	}
}

// eventRecorder is a monitor.Reader that also keeps AddEvent's events.
type eventRecorder struct {
	monitor.Reader
	mu     sync.Mutex
	events []monitor.Event
}

func (r *eventRecorder) AddEvent(e monitor.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
}

// POST /ops/close with an empty back field (e.g. after an SSE swap)
// falls back to a same-origin Referer path validated through backTo.
func TestOpsCloseRefererFallback(t *testing.T) {
	o := newOpsHarness(t)
	post := func(back string, referers ...string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{csrfField: {o.csrf(o.token)}, "id": {"none"}}
		if back != "" {
			form.Set("back", back)
		}
		r := httptest.NewRequest("POST", "https://"+testHost+"/ops/close", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", "https://"+testHost)
		for _, ref := range referers {
			r.Header.Add("Referer", ref)
		}
		r.AddCookie(&http.Cookie{Name: cookieName, Value: o.token})
		w := httptest.NewRecorder()
		o.s.ServeHTTP(w, r)
		return w
	}

	cases := []struct {
		name     string
		back     string
		referers []string
		want     string
	}{
		{"same-origin edge", "", []string{"https://" + testHost + "/edge"}, "/edge"},
		{"same-origin default 443 and query", "", []string{"https://" + testHost + ":443/edge?setup=1"}, "/edge"},
		{"explicit back wins over referer", "/password", []string{"https://" + testHost + "/edge"}, "/password"},
		{"cross-origin referer", "", []string{"https://evil.example/edge"}, "/"},
		{"http referer rejected", "", []string{"http://" + testHost + "/edge"}, "/"},
		{"unknown path referer", "", []string{"https://" + testHost + "/nope"}, "/"},
		{"static path referer", "", []string{"https://" + testHost + "/static/app.js"}, "/"},
		{"duplicate referer", "", []string{"https://" + testHost + "/edge", "https://" + testHost + "/edge"}, "/"},
		{"malformed referer", "", []string{"://bad"}, "/"},
		{"no referer", "", nil, "/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantRedirect(t, post(tc.back, tc.referers...), tc.want)
		})
	}
}

// opsState keeps the last 20 operations newest-first with bounded output,
// serves /ops?id=<id> (and a clean not-found message for evicted/unknown IDs),
// and includes wizard operations in Recent.
func TestOpHistoryRingAndLookupByID(t *testing.T) {
	o := newOpsHarness(t)
	base := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	clock := base
	var clockMu sync.Mutex
	o.s.ops.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		clock = clock.Add(d)
		clockMu.Unlock()
	}

	// Empty state before any operation has run.
	emptyBody := o.get("/changes?tab=recent", o.token).Body.String()
	for _, want := range []string{
		`No operations have run since Hearthgate started.`,
		`The last 20 operations are kept, with their output, until Hearthgate restarts.`,
	} {
		if !strings.Contains(emptyBody, want) {
			t.Errorf("empty Recent lacks %q:\n%s", want, emptyBody)
		}
	}

	var ids []string
	for i := 1; i <= maxOpHistory+2; i++ {
		n := i
		id, err := o.s.ops.start(opSpec{
			Kind:  "edge-restart",
			Title: fmt.Sprintf("Restarting #%d", n),
			Done:  fmt.Sprintf("Restarted #%d", n),
			Steps: []opStep{{Key: "edge-restart", Title: "Restart the edge stack"}},
			Run: func(ctx context.Context, p project.Progress) (opResult, error) {
				p(project.Event{Kind: project.EventStep, Step: "edge-restart"})
				p(project.Event{Kind: project.EventLog, Step: "edge-restart", Text: fmt.Sprintf("log-for-op-%d", n)})
				advance(18 * time.Second)
				if n == 5 {
					return opResult{}, errors.New("edge refused restart")
				}
				return opResult{Text: fmt.Sprintf("done-%d", n)}, nil
			},
		})
		if err != nil {
			t.Fatalf("op %d: %v", n, err)
		}
		o.s.ops.wg.Wait()
		ids = append(ids, id)
		advance(time.Minute)
	}

	rec := o.s.ops.recent()
	if len(rec) != maxOpHistory {
		t.Fatalf("recent len = %d, want %d", len(rec), maxOpHistory)
	}
	// Newest first: op #22 at index 0, op #3 at index 19; #1 and #2 evicted.
	if rec[0].ID != ids[len(ids)-1] || rec[0].Title != "Restarted #22" || rec[0].State != "ok" || rec[0].Sub != "took 18 s" {
		t.Errorf("newest recent item = %+v", rec[0])
	}
	if rec[len(rec)-1].ID != ids[2] || rec[len(rec)-1].Title != "Restarted #3" {
		t.Errorf("oldest kept recent item = %+v", rec[len(rec)-1])
	}
	// Op #5 failed at "Restart the edge stack".
	op5Idx := len(ids) - 5
	if rec[op5Idx].ID != ids[4] || rec[op5Idx].State != "fail" || rec[op5Idx].Title != "Edge restart stopped at “Restart the edge stack”" {
		t.Errorf("failed op #5 in recent = %+v", rec[op5Idx])
	}

	// GET /ops (no ?id=) shows the latest operation (#22).
	latestBody := o.get("/ops", o.token).Body.String()
	for _, want := range []string{`Restarted #22`, `log-for-op-22`, `href="/changes?tab=recent">Back to Changes</a>`} {
		if !strings.Contains(latestBody, want) {
			t.Errorf("GET /ops lacks %q:\n%s", want, latestBody)
		}
	}

	// GET /ops?id=<id of #5> shows op #5's output, even though 17 newer ops ran.
	op5Body := o.get("/ops?id="+ids[4], o.token).Body.String()
	for _, want := range []string{
		`Restarting #5: stopped`,
		`Edge refused restart.`,
		`log-for-op-5`,
		`data-live-query="id=` + ids[4] + `"`,
		`href="/changes?tab=recent">Back to Changes</a>`,
	} {
		if !strings.Contains(op5Body, want) {
			t.Errorf("GET /ops?id=#5 lacks %q:\n%s", want, op5Body)
		}
	}

	// Evicted op (#1) and unknown ID show a clean not-found message without echoing input.
	for _, bad := range []string{ids[0], "no-such-id-<script>"} {
		body := o.get("/ops?id="+url.QueryEscape(bad), o.token).Body.String()
		if !strings.Contains(body, "That operation isn’t in memory") {
			t.Errorf("GET /ops?id=%q lacks not-found message:\n%s", bad, body)
		}
		if strings.Contains(body, "<script>") {
			t.Errorf("GET /ops?id=%q reflected unescaped input", bad)
		}
	}
}

// The Changes panel (drawer and standalone /changes) renders the
// Changes/Recent tab header and Recent list, working without JS via ?tab=recent.
func TestChangesPanelRecentTab(t *testing.T) {
	o := newOpsHarness(t)
	o.useSend()
	o.sendErr = errors.New("nginx: unknown directive")
	o.pending.set(opsTestConfig + opsTestAgent)
	o.apply()
	failID := o.run().ID

	// Default /changes selects the Changes tab and hides the Recent panel.
	chBody := o.get("/changes", o.token).Body.String()
	for _, want := range []string{
		`role="tablist"`,
		`<a role="tab" href="/changes" data-ptab="changes" aria-selected="true">Changes</a>`,
		`<a role="tab" href="/changes?tab=recent" data-ptab="recent" aria-selected="false">Recent</a>`,
		`<div class="pbody" role="tabpanel" data-ppanel="changes">`,
		`<div class="pbody" role="tabpanel" data-ppanel="recent" hidden>`,
	} {
		if !strings.Contains(chBody, want) {
			t.Errorf("GET /changes lacks %q:\n%s", want, chBody)
		}
	}

	// /changes?tab=recent selects the Recent tab and shows the failed Apply row.
	recBody := o.get("/changes?tab=recent", o.token).Body.String()
	for _, want := range []string{
		`data-live-query="tab=recent"`,
		`<a role="tab" href="/changes" data-ptab="changes" aria-selected="false">Changes</a>`,
		`<a role="tab" href="/changes?tab=recent" data-ptab="recent" aria-selected="true">Recent</a>`,
		`<div class="pbody" role="tabpanel" data-ppanel="changes" hidden>`,
		`<div class="pbody" role="tabpanel" data-ppanel="recent">`,
		`<ul class="hist">`,
		`class="hic fail"`,
		`<strong>Apply stopped at “Update the edge”</strong>`,
		`href="/ops?id=` + failID + `">Output</a>`,
	} {
		if !strings.Contains(recBody, want) {
			t.Errorf("GET /changes?tab=recent lacks %q:\n%s", want, recBody)
		}
	}

	// The slide-over drawer on another page also carries the tabs and Recent list.
	pwBody := o.get("/password", o.token).Body.String()
	for _, want := range []string{`data-ptab="recent"`, `<ul class="hist">`, `href="/ops?id=` + failID + `">Output</a>`} {
		if !strings.Contains(pwBody, want) {
			t.Errorf("drawer on /password lacks %q:\n%s", want, pwBody)
		}
	}
	if len(inlineProblems(recBody)) > 0 {
		t.Errorf("/changes?tab=recent inline problems: %v", inlineProblems(recBody))
	}
}

// Bottom-right toasts show on whichever post-setup page is open:
// success toasts fade via CSS and expire server-side after toastTTL or dismiss;
// failed toasts stay sticky until dismissed; wizard ops never toast.
func TestOpsToasts(t *testing.T) {
	o := newOpsHarness(t)
	now := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	o.s.ops.now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	// Non-Apply success op shows toast-ok within toastTTL on any post-setup page.
	okID, err := o.s.ops.start(opSpec{
		Kind:  "edge-restart",
		Title: "Restarting the edge",
		Done:  "The edge restarted",
		Steps: []opStep{{Key: "edge-restart", Title: "Restart the edge stack"}},
		Run: func(ctx context.Context, p project.Progress) (opResult, error) {
			p(project.Event{Kind: project.EventStep, Step: "edge-restart"})
			return opResult{Text: "Both edge containers are running."}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	o.s.ops.wg.Wait()

	for _, path := range []string{"/", "/password", "/changes"} {
		body := o.get(path, o.token).Body.String()
		for _, want := range []string{
			`<div id="ops-toast" aria-live="polite" data-live>`,
			`class="toast toast-ok" role="status" data-toast-id="` + okID + `"`,
			`<strong>The edge restarted</strong>`,
			`Both edge containers are running.`,
			`href="/ops?id=` + okID + `">Output</a>`,
			`<span class="tbar" aria-hidden="true"></span>`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s success toast lacks %q:\n%s", path, want, body)
			}
		}
		if len(inlineProblems(body)) > 0 {
			t.Errorf("%s inline problems: %v", path, inlineProblems(body))
		}
	}

	// After toastTTL elapses, reloading no longer replays the old success toast.
	// First verify toastRegion("") renders the same fresh toast for SSE streams.
	if frag, err := toastRegion("").Render(context.Background(), o.s, view.Input{CSRF: "c"}); err != nil || !strings.Contains(string(frag), `data-toast-id="`+okID+`"`) {
		t.Errorf("toastRegion fresh = %q %v", frag, err)
	}
	advance(toastTTL + time.Second)
	if body := o.get("/password", o.token).Body.String(); !strings.Contains(body, `<div id="ops-toast" aria-live="polite" data-live></div>`) {
		t.Errorf("success toast replayed after TTL:\n%s", body)
	}
	if frag, err := toastRegion("").Render(context.Background(), o.s, view.Input{CSRF: "c"}); err != nil || string(frag) != "" {
		t.Errorf("toastRegion after TTL = %q %v, want empty", frag, err)
	}

	// Dismissing a fresh success toast via /ops/close clears it immediately.
	okID2, err := o.s.ops.start(opSpec{
		Kind:  "check",
		Title: "Running the checks",
		Done:  "All checks passed",
		Run:   func(context.Context, project.Progress) (opResult, error) { return opResult{}, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	o.s.ops.wg.Wait()
	if body := o.get("/password", o.token).Body.String(); !strings.Contains(body, `data-toast-id="`+okID2+`"`) {
		t.Fatalf("fresh success toast missing:\n%s", body)
	}
	wantRedirect(t, o.request("POST", "/ops/close", o.token, url.Values{csrfField: {o.csrf(o.token)}, "id": {okID2}, "back": {"/password"}}), "/password")
	if body := o.get("/password", o.token).Body.String(); !strings.Contains(body, `<div id="ops-toast" aria-live="polite" data-live></div>`) {
		t.Errorf("success toast stayed after dismiss:\n%s", body)
	}

	// Failed Apply produces a sticky toast-fail with rollback text, "See details", and Dismiss.
	o.useSend()
	o.sendErr = errors.New("ssh: connection refused")
	o.pending.set(opsTestConfig + opsTestAgent)
	o.apply()
	failID := o.run().ID

	// Still sticky even an hour later, on every open post-setup page.
	advance(time.Hour)
	for _, path := range []string{"/", "/password"} {
		body := o.get(path, o.token).Body.String()
		for _, want := range []string{
			`class="toast toast-fail" role="alert" data-toast-id="` + failID + `"`,
			`<strong>Apply stopped at “Update the edge”</strong>`,
			`Ssh: connection refused. Home’s files are unchanged, so nothing changed for visitors. The VPS’s update is still to do: try again to finish it.`,
			`<a href="/changes" data-panel-open>See details</a>`,
			`action="/ops/close"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s failed toast lacks %q:\n%s", path, want, body)
			}
		}
	}

	// /changes and /ops show how it ended themselves.
	for _, path := range []string{"/changes", "/ops", "/ops?id=" + failID} {
		if body := o.get(path, o.token).Body.String(); strings.Contains(body, `class="toast`) || !strings.Contains(body, "Ssh: connection refused.") {
			t.Errorf("%s repeats the failure in a toast, or doesn't show it", path)
		}
	}

	// Dismissing clears the failed toast.
	wantRedirect(t, o.request("POST", "/ops/close", o.token, url.Values{csrfField: {o.csrf(o.token)}, "id": {failID}, "back": {"/password"}}), "/password")
	if body := o.get("/password", o.token).Body.String(); !strings.Contains(body, `<div id="ops-toast" aria-live="polite" data-live></div>`) {
		t.Errorf("failed toast stayed after dismiss:\n%s", body)
	}
}

// Wizard operations (Wizard: true) never produce a toast (neither during
// the wizard nor after setup closes), while still being recorded in Recent and
// viewable via /ops?id=<id>.
func TestWizardOpsNeverToastButAppearInRecent(t *testing.T) {
	w := newGeneratedHarness(t)
	if w.s.setupDone() {
		t.Fatal("expected wizard to be open")
	}
	wizID, err := w.s.ops.start(opSpec{
		Kind:  "generate",
		Title: "Setting up Hearthgate",
		Done:  "Hearthgate is set up",
		Run: func(ctx context.Context, p project.Progress) (opResult, error) {
			p(project.Event{Kind: project.EventLog, Text: "wizard-generated-ok"})
			return opResult{Text: "Files are ready."}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	w.s.ops.wg.Wait()

	// During the wizard: no #ops-toast container and empty toast().
	wizBody := w.get("/setup/install", w.token).Body.String()
	if strings.Contains(wizBody, `id="ops-toast"`) || strings.Contains(wizBody, `class="toast`) {
		t.Errorf("toast rendered during wizard:\n%s", wizBody)
	}
	if tv := w.s.ops.toast("c", "/"); tv.Kind != "" {
		t.Errorf("toast during wizard = %+v, want empty", tv)
	}

	// Close the wizard onto the dashboard: still no toast for the wizard op,
	// and the wizard op IS listed in Recent and viewable via /ops?id=<wizID>.
	wantRedirect(t, w.post("/setup/finish", url.Values{}), "/")
	if tv := w.s.ops.toast("c", "/"); tv.Kind != "" {
		t.Errorf("wizard op leaked into post-setup toast: %+v", tv)
	}
	if body := w.get("/password", w.token).Body.String(); !strings.Contains(body, `<div id="ops-toast" aria-live="polite" data-live></div>`) {
		t.Errorf("post-setup page toasted a wizard op:\n%s", body)
	}
	recBody := w.get("/changes?tab=recent", w.token).Body.String()
	if !strings.Contains(recBody, `<strong>Hearthgate is set up</strong>`) || !strings.Contains(recBody, `href="/ops?id=`+wizID+`">Output</a>`) {
		t.Errorf("Recent tab missing wizard op:\n%s", recBody)
	}
	opsBody := w.get("/ops?id="+wizID, w.token).Body.String()
	if !strings.Contains(opsBody, "wizard-generated-ok") {
		t.Errorf("/ops?id=<wizard> missing output:\n%s", opsBody)
	}
}

// When Apply succeeds in writing home and edge files and only a post-Apply
// check fails (Result.Failed), /changes notes that nothing is pending, and any
// subsequent edit switches both the top-bar control and panel back to pending.
func TestChangesPanelAfterApplyCheckFailure(t *testing.T) {
	o := newOpsHarness(t)
	o.useSend()
	o.s.ops.apply.checks = func(_ context.Context, _ *config.Settings, _ *remote.Client, p project.Progress) {
		p.Emit(project.Event{Kind: project.EventStep, Step: "endpoints", Title: "Check endpoints"})
		p.Emit(project.Event{Kind: project.EventFinding, Step: "endpoints", Finding: &project.Finding{
			Status:   project.StatusFail,
			Hostname: "app.example.com",
			Message:  "connection refused",
		}})
	}
	o.pending.set(opsTestConfig + opsTestAgent)
	o.apply()
	if r := o.run(); r.OK || !r.Result.Failed {
		t.Fatalf("run = OK:%v Failed:%v, want OK:false Failed:true", r.OK, r.Result.Failed)
	}

	// Nothing left pending: /changes shows the check failure AND says Nothing to apply.
	if c := o.s.ops.control(); c.State != "fail" || c.Label != "Apply checks failed" {
		t.Errorf("control with no pending edits = %+v, want fail/Apply checks failed", c)
	}
	body := o.get("/changes", o.token).Body.String()
	for _, want := range []string{"check failed", "Nothing to apply: the home and edge files match hearthgate.yml."} {
		if !strings.Contains(body, want) {
			t.Errorf("/changes lacks %q:\n%s", want, body)
		}
	}

	// A new edit takes precedence over the stale check warning in control & panel.
	o.pending.set(opsTestConfig)
	if c := o.s.ops.control(); c.State != "pending" {
		t.Errorf("control after new edit = %+v, want pending", c)
	}
	body = o.get("/changes", o.token).Body.String()
	if !strings.Contains(body, `action="/apply"`) || !strings.Contains(body, `Apply `) {
		t.Errorf("/changes after new edit did not show pending Apply:\n%s", body)
	}
}

// Changes that wait for Apply aren't hidden behind an older operation that
// failed: the control and the panel show them, the toast still tells of the
// failure, and once nothing waits the panel shows it again.
func TestWaitingChangesComeBeforeAFailedCheck(t *testing.T) {
	o := newOpsHarness(t)
	id, err := o.s.ops.start(opSpec{Kind: "check", Title: "Running the checks", Done: "All checks passed",
		Run: func(context.Context, project.Progress) (opResult, error) {
			return opResult{Failed: true, FailTitle: "2 checks failed", Text: "The first one."}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	o.s.ops.wg.Wait()
	was := o.pending.doc
	if c := o.s.ops.control(); c.State != "fail" {
		t.Fatalf("control %+v", c)
	}
	o.pending.set(opsTestConfig + opsTestAgent)
	if c := o.s.ops.control(); c.State != "pending" {
		t.Errorf("control %+v, want the waiting changes", c)
	}
	body := o.get("/changes", o.token).Body.String()
	for _, want := range []string{`action="/apply"`, `data-toast-id="` + id + `"`, "The first one."} {
		if !strings.Contains(body, want) {
			t.Errorf("/changes lacks %q", want)
		}
	}
	if strings.Contains(body, "See details") {
		t.Error("the toast's See details leads to a panel without them")
	}
	o.pending.set(was)
	if p := o.s.ops.panel("c", "", false, false, ""); p.Mode != "fail" || p.NothingPending {
		t.Errorf("panel %s", p.Mode)
	}
}
