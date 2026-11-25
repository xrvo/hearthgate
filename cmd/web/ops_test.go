package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
  beszel: beszel-agent:45876
`

// fakePending is the PendingSource P0 will provide: a config the test sets,
// a list of edits, and a record of Applied.
type fakePending struct {
	mu      sync.Mutex
	doc     string
	edits   []PendingEdit
	applied []*config.Config
}

func (f *fakePending) Config() (*config.Config, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return config.Parse([]byte(f.doc))
}

func (f *fakePending) Edits() []PendingEdit {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.edits)
}

func (f *fakePending) Applied(cfg *config.Config) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = append(f.applied, cfg)
	f.edits = nil
}

func (f *fakePending) set(doc string, edits ...PendingEdit) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.doc, f.edits = doc, edits
}

// opsHarness is a signed-in harness over a project set up from
// opsTestConfig, with P1's views registered, a fake PendingSource, Apply's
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
	// pushErr and tunnelErr are what the fake push and wait return.
	pushErr, tunnelErr error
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
	o := &opsHarness{harness: h, dir: h.s.dir, pending: &fakePending{doc: opsTestConfig}}

	cfg, err := config.Parse([]byte(opsTestConfig))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&project.Project{Dir: o.dir}).Init(cfg, nil); err != nil {
		t.Fatal(err)
	}

	ops := h.s.ops
	ops.pending = o.pending
	ops.notify = func(tp view.Topic) {
		o.mu.Lock()
		o.topics = append(o.topics, tp)
		o.mu.Unlock()
	}
	ops.apply = applySteps{
		waitHome: func(ctx context.Context, _ *opsState, _ time.Time, p project.Progress) { o.call("wait-home") },
		push: func(ctx context.Context, c *remote.Client, cfg *config.Config, files render.Files, p project.Progress) error {
			o.call("push " + c.Target)
			if len(files.WithPrefix(render.EdgeDir)) == 0 {
				t.Error("push got no edge files")
			}
			p.Emit(project.Event{Kind: project.EventStep, Step: "push", Title: "Update the edge"})
			p.Emit(project.Event{Kind: project.EventLog, Step: "push", Text: "<b>recreated</b>", Edge: true})
			return o.pushErr
		},
		waitTunnel: func(ctx context.Context, c *remote.Client, cfg *config.Config, wait time.Duration, p project.Progress) error {
			o.call("wait-tunnel")
			p.Emit(project.Event{Kind: project.EventStep, Step: "wait-tunnel", Title: "Wait for home to connect"})
			return o.tunnelErr
		},
		checks: func(ctx context.Context, cfg *config.Config, c *remote.Client, p project.Progress) {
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
	// The edge poll (M6) can't take the lock while the operation holds it.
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
// The strip and /ops

func TestProgressStripOnEveryPage(t *testing.T) {
	o := newOpsHarness(t)
	if body := o.get("/password", o.token).Body.String(); !strings.Contains(body, `<div id="ops-strip" data-live></div>`) ||
		strings.Contains(body, "http-equiv") || !strings.Contains(body, `data-live-view="ops-bar"`) {
		t.Errorf("idle page: no empty strip region, or a refresh:\n%s", body)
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
			return opResult{Text: "All good.", Next: envCommands}, nil
		}})
	<-logged

	for _, path := range []string{"/password", "/review", "/ops", "/"} {
		body := o.get(path, o.token).Body.String()
		for _, want := range []string{
			`<noscript><meta http-equiv="refresh" content="3"></noscript>`,
			`<h2 id="op-title">Testing things</h2>`,
			`<li class="stp run"><span class="sl">Step one</span> <span class="sr">running</span></li>`,
			`<li class="stp wait"><span class="sl">Step two</span> <span class="sr">waiting</span></li>`,
			`&lt;script&gt;alert(1)&lt;/script&gt;`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s while running: no %s in\n%s", path, want, body)
			}
		}
		if strings.Contains(body, `<script>alert`) || strings.Contains(body, `action="/ops/close"`) {
			t.Errorf("%s: the edge's line unescaped, or Close while running", path)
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
	body := o.get("/password", o.token).Body.String()
	if strings.Contains(body, "http-equiv") {
		t.Error("a page still refreshes itself after the operation ended")
	}
	for _, want := range []string{`<h2 id="op-title">Tested things</h2>`, `<p class="op-result">All good.</p>`,
		`<p class="op-next">Run <code>docker compose run --rm ctl apply</code>, then <code>docker compose up -d</code>.</p>`,
		`<input type="hidden" name="back" value="/password">`} {
		if !strings.Contains(body, want) {
			t.Errorf("after: no %s in\n%s", want, body)
		}
	}

	// Close hides it, and goes back only to a page of this UI.
	id := o.run().ID
	for back, to := range map[string]string{"https://evil.example/": "/", "//evil.example": "/", "/password": "/password", "/nope": "/"} {
		w := o.request("POST", "/ops/close", o.token, url.Values{csrfField: {o.csrf(o.token)}, "id": {"wrong"}, "back": {back}})
		wantRedirect(t, w, to)
	}
	if !strings.Contains(o.get("/password", o.token).Body.String(), "Tested things") {
		t.Error("a wrong id closed the strip")
	}
	wantRedirect(t, o.request("POST", "/ops/close", o.token, url.Values{csrfField: {o.csrf(o.token)}, "id": {id}}), "/")
	if body := o.get("/password", o.token).Body.String(); !strings.Contains(body, `<div id="ops-strip" data-live></div>`) {
		t.Errorf("the strip stayed after Close:\n%s", body)
	}
	if !strings.Contains(o.get("/ops", o.token).Body.String(), "edge | &lt;script&gt;") {
		t.Error("/ops lost the output of a closed operation")
	}
}

func TestEveryLiveViewCarriesTheStripAndTray(t *testing.T) {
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
	wantStrings(t, "w2-test regions", ids, []string{"r", regionStrip, regionTray})
	if v := withOps(opsPageView()); len(v.Regions) != 3 {
		t.Errorf("withOps added to a view that has them: %d regions", len(v.Regions))
	}

	// A region renders what the page shows.
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"), PendingEdit{Title: "Publish wiki.example.net"})
	tray, _ := got.Region(regionTray)
	html, err := tray.Render(context.Background(), o.s, view.Input{})
	if err != nil || !strings.Contains(string(html), `1 change not applied`) {
		t.Errorf("tray region: %q %v", html, err)
	}
	page := o.get("/password", o.token).Body.String()
	if !strings.Contains(page, `<div id="ops-tray" class="tray" data-live>`+string(html)+`</div>`) {
		t.Errorf("the page's tray differs from the region's %q:\n%s", html, page)
	}
	strip, _ := got.Region(regionStrip)
	if html, err := strip.Render(context.Background(), o.s, view.Input{CSRF: "c"}); err != nil || html != "" {
		t.Errorf("idle strip region: %q %v", html, err)
	}
}

// ---------------------------------------------------------------------------
// The tray and Review

func TestTrayAndReview(t *testing.T) {
	o := newOpsHarness(t)
	if body := o.get("/password", o.token).Body.String(); strings.Contains(body, `href="/review"`) {
		t.Errorf("a tray with nothing pending:\n%s", body)
	}
	if body := o.get("/review", o.token).Body.String(); !strings.Contains(body, "Nothing to apply") || strings.Contains(body, `action="/apply"`) {
		t.Errorf("review with nothing pending:\n%s", body)
	}

	// An agent changes both sides; P0 lists the edit.
	o.pending.set(opsTestConfig+"  exporter: node-exporter:9100\n", PendingEdit{Title: "Add the agent <exporter>"})
	body := o.get("/password", o.token).Body.String()
	if !strings.Contains(body, `<a class="btn2" href="/review">1 change not applied <span class="pill p-acc">Review</span></a>`) {
		t.Errorf("no tray:\n%s", body)
	}
	pd, err := o.s.ops.compute()
	if err != nil || !pd.changes.Edge() || !pd.changes.Home() {
		t.Fatalf("pending: %v %v", pd, err)
	}
	body = o.get("/review", o.token).Body.String()
	for _, want := range []string{
		"<li>Add the agent &lt;exporter&gt;</li>",
		`<input type="hidden" name="hash" value="` + pd.hash + `">`,
		"SSH access is off: after applying, copy them to the VPS from the Edge page.",
		`<span class="dl add">&#43; `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("review: no %s in\n%s", want, body)
		}
	}
	for _, c := range pd.changes {
		if !strings.Contains(body, `<span class="mono small">`+c.Path+`</span>`) {
			t.Errorf("review doesn't show %s", c.Path)
		}
	}
	if strings.Contains(body, "PrivateKey = ") && !strings.Contains(body, "redacted") {
		t.Error("review shows a key")
	}

	// Without P0's list, the tray counts files.
	o.pending.set(opsTestConfig + "  exporter: node-exporter:9100\n")
	n := len(pd.changes)
	if pd.envDiffers {
		n++
	}
	if body := o.get("/password", o.token).Body.String(); !strings.Contains(body, plural(n, "file")+" not applied") {
		t.Errorf("tray without edits, want %d files:\n%s", n, body)
	}

	// Broken config: no tray, and Review says why.
	o.pending.set("edge: [")
	if body := o.get("/password", o.token).Body.String(); strings.Contains(body, `href="/review"`) {
		t.Error("a tray for a broken config")
	}
	if body := o.get("/review", o.token).Body.String(); !strings.Contains(body, "The saved hearthgate.yml can&#39;t be applied") {
		t.Errorf("review of a broken config:\n%s", body)
	}
}

// ---------------------------------------------------------------------------
// Apply

func TestApplyHomeOnlyWithoutSSHRunsTheChecks(t *testing.T) {
	o := newOpsHarness(t)
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"), PendingEdit{Title: "Publish wiki.example.net"})
	pd, _ := o.s.ops.compute()
	if pd.changes.Edge() || !pd.changes.Home() {
		t.Fatalf("a hostname should change home only: %v", pd.changes)
	}
	o.apply()
	wantStrings(t, "calls", o.callList(), []string{"wait-home", "checks"})
	r := o.run()
	wantStrings(t, "steps", stepStates(r), []string{"write done", "home done", "dns done", "endpoints done"})
	if !r.OK || r.Title != "Applied 1 change" {
		t.Errorf("run: %+v", r)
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

func TestApplyEdgeChangeWithoutSSHMarksTheFiles(t *testing.T) {
	o := newOpsHarness(t)
	o.pending.set(opsTestConfig + "  exporter: node-exporter:9100\n")
	before := o.read("generated/edge/docker-compose.yml") + o.read("generated/edge/tunnel/wg0.conf")
	o.apply()
	wantStrings(t, "calls", o.callList(), []string{"wait-home"})
	r := o.run()
	wantStrings(t, "steps", stepStates(r), []string{"write done", "home done", "edge-files done"})
	if !r.OK || r.Result.Link != "/edge" || !strings.Contains(r.Result.Text, "Edge page") {
		t.Errorf("result: %+v", r.Result)
	}
	if o.read("generated/edge/docker-compose.yml")+o.read("generated/edge/tunnel/wg0.conf") == before {
		t.Error("the edge files at home weren't written")
	}
	if o.read("generated/edge.pushed") != "" {
		t.Error("edge.pushed written without a push")
	}
	if body := o.get("/password", o.token).Body.String(); !strings.Contains(body, `<a href="/edge">Go to the Edge page</a>`) {
		t.Errorf("no pointer to the Edge page:\n%s", body)
	}
}

func TestApplyWithSSHPushesWaitsAndChecks(t *testing.T) {
	o := newOpsHarness(t)
	doc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh: deploy@198.51.100.7\n", 1)
	o.pending.set(doc + "  exporter: node-exporter:9100\n")
	o.apply()
	wantStrings(t, "calls", o.callList(), []string{"wait-home", "push deploy@198.51.100.7", "wait-tunnel", "checks ssh"})
	r := o.run()
	wantStrings(t, "steps", stepStates(r), []string{"write done", "home done", "push done", "wait-tunnel done",
		"dns done", "endpoints done", "home-firewall skip"})
	pd, _ := o.s.ops.compute()
	if got := strings.TrimSpace(o.read("generated/edge.pushed")); got != pd.files.WithPrefix(render.EdgeDir).Hash() {
		t.Errorf("edge.pushed = %q", got)
	}
	if !r.OK {
		t.Errorf("run: %+v", r)
	}

	// SSH and only home changed: no push, still the checks with SSH.
	o.calls = nil
	o.pending.set(addHost(doc+"  exporter: node-exporter:9100\n", "wiki.example.net: bookstack:80"))
	o.apply()
	wantStrings(t, "calls", o.callList(), []string{"wait-home", "checks ssh"})
}

func TestApplyPushFailure(t *testing.T) {
	o := newOpsHarness(t)
	o.pushErr = errors.New("ssh: connection refused")
	doc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh: deploy@198.51.100.7\n", 1)
	o.pending.set(doc + "  exporter: node-exporter:9100\n")
	o.apply()
	wantStrings(t, "calls", o.callList(), []string{"wait-home", "push deploy@198.51.100.7"})
	r := o.run()
	if r.OK || !strings.Contains(r.Result.Text, "connection refused") || r.Result.Link != "/edge" {
		t.Errorf("run: %+v", r)
	}
	wantStrings(t, "steps", stepStates(r), []string{"write done", "home done", "push fail", "wait-tunnel skip",
		"dns skip", "endpoints skip", "home-firewall skip"})
	if o.read("generated/edge.pushed") != "" {
		t.Error("edge.pushed written after a failed push")
	}

	o.pushErr, o.tunnelErr = nil, project.ErrNotConnected
	o.pending.set(doc + "  exporter: node-exporter:9101\n")
	o.apply()
	if r := o.run(); r.OK || !strings.Contains(r.Result.Text, "Home has not connected") {
		t.Errorf("after a failed wait: %+v", r)
	}
}

// spikes/S3.md: the UI never writes .env; when the .env it renders differs,
// Apply says to run ctl apply, then docker compose up -d.
func TestApplyNeverWritesEnv(t *testing.T) {
	o := newOpsHarness(t)
	for i, env := range []string{"HEARTHGATE_PUID=4242\n", ""} {
		path := filepath.Join(o.dir, ".env")
		if env == "" {
			os.Remove(path)
		} else if err := os.WriteFile(path, []byte(env), 0o644); err != nil {
			t.Fatal(err)
		}
		o.pending.set(addHost(opsTestConfig, fmt.Sprintf("wiki%d.example.net: bookstack:80", i)))
		if body := o.get("/review", o.token).Body.String(); !strings.Contains(body,
			"Run <code>docker compose run --rm ctl apply</code>, then <code>docker compose up -d</code>.") {
			t.Errorf("review doesn't send the user to ctl:\n%s", body)
		}
		o.apply()
		if got := o.read(".env"); got != env {
			t.Errorf(".env became %q, was %q", got, env)
		}
		r := o.run()
		wantStrings(t, "next", r.Result.Next, envCommands)
		if body := o.get("/password", o.token).Body.String(); !strings.Contains(body,
			"Run <code>docker compose run --rm ctl apply</code>, then <code>docker compose up -d</code>.") {
			t.Errorf("Apply's result doesn't send the user to ctl:\n%s", body)
		}
	}

	// Only .env differs: nothing for the UI to write, and it says so.
	pd, _ := o.s.ops.compute()
	if len(pd.changes) != 0 || !pd.envDiffers {
		t.Fatalf("pending: %v %v", pd.changes, pd.envDiffers)
	}
	w := o.request("POST", "/apply", o.token, url.Values{csrfField: {o.csrf(o.token)}, "hash": {pd.hash}})
	if !strings.Contains(w.Body.String(), "Run `docker compose run --rm ctl apply`, then `docker compose up -d`.") {
		t.Errorf("only .env differs:\n%s", w.Body)
	}
	if o.read(".env") != "" {
		t.Error(".env written")
	}
}

func TestApplyRefusesWhatReviewDidntShow(t *testing.T) {
	o := newOpsHarness(t)
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:80"))
	pd, _ := o.s.ops.compute()
	o.pending.set(addHost(opsTestConfig, "wiki.example.net: bookstack:81"))
	before := o.read("generated/home/caddy/Caddyfile")
	w := o.request("POST", "/apply", o.token, url.Values{csrfField: {o.csrf(o.token)}, "hash": {pd.hash}})
	wantRedirect(t, w, "/review?moved=1")
	o.s.ops.wg.Wait()
	if o.read("generated/home/caddy/Caddyfile") != before || len(o.callList()) != 0 {
		t.Error("Apply wrote changes Review didn't show")
	}
	if body := o.get("/review?moved=1", o.token).Body.String(); !strings.Contains(body, "The changes moved") {
		t.Errorf("no word that the changes moved:\n%s", body)
	}
	// Without the form's token, nothing happens either (W2's CSRF check).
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
	if body := o.get("/review", o.token).Body.String(); strings.Contains(body, `action="/apply"`) {
		t.Error("Review offers Apply while an operation runs")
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
	o.pending.set(opsTestConfig + "  exporter: node-exporter:9100\n")
	o.apply()
	var kinds []string
	for _, e := range rec.events {
		kinds = append(kinds, string(e.Kind))
	}
	wantStrings(t, "events", kinds, []string{string(monitor.EventApplied), string(monitor.EventEdgeFilesChanged), string(monitor.EventOperation)})
	if e := rec.events[1]; !slices.Contains(e.Files, "docker-compose.yml") && !slices.Contains(e.Files, "tunnel/wg0.conf") {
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
