package main

// The Edge page's monitoring: the tiles from home (no SSH), the
// containers and meters (SSH), Follow, and the CSP rules on all of it.

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
)

// monHarness is an edge harness whose store is a fake.Store.
func newMonHarness(t *testing.T, ssh bool) (*edgeHarness, *fake.Store) {
	t.Helper()
	e := newEdgeHarness(t, ssh)
	st := &fake.Store{}
	e.s.store, e.s.control = st, &fake.Control{Store: st}
	e.s.views.Register(edgeLiveView())
	return e, st
}

func (e *edgeHarness) fillHome(st *fake.Store) {
	now := e.s.now()
	st.AddProbe(monitor.ProbeSample{Hostname: "photos.example.net", At: now.Add(-20 * time.Second), Up: true,
		Connect: 21 * time.Millisecond, TLS: 44 * time.Millisecond, Request: 60 * time.Millisecond, HTTPStatus: 200})
	st.AddGateway(monitor.GatewaySample{At: now.Add(-4 * time.Second), Status: monitor.TunnelUp})
}

func (e *edgeHarness) region(id string) string {
	e.t.Helper()
	v, ok := e.s.views.Lookup(edgeLiveName)
	if !ok {
		e.t.Fatal("the edge view is not registered")
	}
	r, ok := v.Region(id)
	if !ok {
		e.t.Fatalf("no region %s", id)
	}
	html, err := r.Render(context.Background(), e.s, view.Input{CSRF: e.csrfToken})
	if err != nil {
		e.t.Fatal(err)
	}
	if p := inlineProblems(string(html)); len(p) > 0 {
		e.t.Errorf("region %s: CSP: %v", id, p)
	}
	return string(html)
}

func TestEdgeMonitoringTilesWithoutSSH(t *testing.T) {
	skipTestTiming(t)
	e, st := newMonHarness(t, false)
	e.fillHome(st)
	body := e.page("")
	wantAll(t, "tiles", body,
		"What Hearthgate sees from home", "These need no SSH",
		`data-live-view="edge"`, `id="edge-home" data-live`,
		"Public HTTPS port", "Answering", "198.51.100.7:443 · 21 ms to connect, 44 ms round trip",
		"Tunnel", "Connected", "the edge runs the files Hearthgate generated",
		"Agents", "Add one on the Agents page", "Edge files",
		`data-since="2026-03-01T11:59:40Z" data-stale-after="180"`,
		`data-since="2026-03-01T11:59:56Z" data-stale-after="30"`,
	)
	for _, no := range []string{`id="edge-vps"`, `id="edge-follow"`, "The edge’s containers"} {
		if strings.Contains(body, no) {
			t.Errorf("without SSH the page has %q", no)
		}
	}
	if strings.Contains(body, `class="age stale"`) {
		t.Error("fresh numbers are grey")
	}
	if got := e.region("edge-home"); !strings.Contains(got, "Answering") || strings.Contains(got, "<section") {
		t.Errorf("edge-home region:\n%s", got)
	}
	if got := e.region("edge-vps"); got != "" {
		t.Errorf("edge-vps without SSH: %q", got)
	}

	// Time passes with no new samples: the numbers go grey, and the tiles
	// stop saying everything works.
	e.advance(10 * time.Minute)
	body = e.page("")
	wantAll(t, "stale", body, `class="age stale"`, "No recent probe", "Last probe is old")
	if strings.Contains(body, ">Answering<") || strings.Contains(body, ">Connected<") {
		t.Errorf("stale samples read as working:\n%s", body)
	}
}

func TestEdgeMonitoringTilesWithoutSamples(t *testing.T) {
	e, _ := newMonHarness(t, false)
	body := e.page("")
	wantAll(t, "empty", body, "Not probed yet", "Hearthgate probes the tunnel every 10 s", "Edge files")
	if strings.Contains(body, "NaN") {
		t.Error("NaN on the page")
	}
}

func TestEdgeMonitoringTunnelProblems(t *testing.T) {
	e, st := newMonHarness(t, false)
	now := e.s.now()
	st.AddProbe(monitor.ProbeSample{Hostname: "photos.example.net", At: now, Finding: &project.Finding{}})
	st.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelDown})
	body := e.page("")
	wantAll(t, "down", body, "Not answering", "Down", "probe of gateway:45899 got no answer")
	st.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelNoInterface})
	wantAll(t, "no interface", e.page(""), "home WireGuard has no tunnel interface")
	st.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelOldFiles})
	wantAll(t, "old files", e.page(""), "Connected", "the edge runs older files")
}

func TestEdgeMonitoringWithSSH(t *testing.T) {
	skipTestTiming(t)
	e, st := newMonHarness(t, true)
	e.fillHome(st)
	now := e.s.now()
	st.AddEdge(monitor.EdgeSample{At: now.Add(-2 * time.Minute), Installed: true,
		Containers: []monitor.EdgeContainer{
			{Service: "nginx", Running: true, Started: now.Add(-3 * time.Hour), Restarts: 2, Image: "nginx:9.98-alpine"},
			{Service: "wireguard", Running: false, Restarts: 0, Image: "linuxserver/wireguard:1.0.0"},
		},
		HasLoad: true, Load1: 0.14, Load5: 0.2, Load15: 0.1,
		MemTotal: 2_000_000_000, MemAvailable: 1_000_000_000,
		DiskTotal: 40_000_000_000, DiskAvailable: 2_000_000_000})
	body := e.page("")
	wantAll(t, "ssh", body,
		`id="edge-vps" class="rsec" data-live`, "The edge’s containers",
		"Running", "up 3 hours", "restarts 2", "matches home",
		"Stopped", "differs from home", "linuxserver/wireguard:1.0.0",
		"The VPS itself", `data-chart="meter"`, "Memory", "Disk", "1 GB of 2 GB", "38 GB of 40 GB", "Broken",
		"Load", "0.14", `id="edge-follow" data-live`, "Follow the logs",
		`data-since="2026-03-01T11:58:00Z" data-stale-after="900"`,
		"Compared over SSH",
	)
	wantAll(t, "vps region", e.region("edge-vps"), "restarts 2", `data-chart="meter"`)

	// No poll yet, and a poll of an edge with nothing installed.
	e2, _ := newMonHarness(t, true)
	wantAll(t, "no poll", e2.page(""), "Not polled yet")
	e3, st3 := newMonHarness(t, true)
	st3.AddEdge(monitor.EdgeSample{At: e3.s.now(), Installed: false})
	wantAll(t, "not installed", e3.page(""), "has no compose.yml yet")
}

func (e *edgeHarness) followLines() (lines []string, active bool) {
	f := e.s.follow()
	f.mu.Lock()
	cur := f.cur
	f.mu.Unlock()
	if cur == nil {
		return nil, false
	}
	cur.mu.Lock()
	defer cur.mu.Unlock()
	return append([]string(nil), cur.lines...), cur.active
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func fastFollow(t *testing.T) {
	old := followEvery
	followEvery = 10 * time.Millisecond
	t.Cleanup(func() { followEvery = old })
}

func TestEdgeFollowCap(t *testing.T) {
	fastFollow(t)
	e, _ := newMonHarness(t, true)
	e.logLines = []string{"<script>alert(1)</script>", "\x1b[31mred\x1b[0m ok", strings.Repeat("x", 5000)}
	for i := 0; i < 900; i++ {
		e.logLines = append(e.logLines, "line "+strings.Repeat("y", 300))
	}
	e.logLines = append(e.logLines, "<b>last</b>")
	wantRedirect(t, e.post("/edge/follow", url.Values{"service": {"nginx"}}), "/edge#follow")
	waitFor(t, "lines", func() bool { l, _ := e.followLines(); return len(l) > 0 })
	e.post("/edge/follow/stop", nil)
	e.s.follow().wg.Wait()

	lines, active := e.followLines()
	if active {
		t.Error("still active after stop")
	}
	if len(lines) > followMaxLines {
		t.Errorf("%d lines kept, cap %d", len(lines), followMaxLines)
	}
	total := 0
	for _, l := range lines {
		if n := utf8.RuneCountInString(l); n > opMaxLineRune {
			t.Errorf("a line has %d runes", n)
		}
		total += utf8.RuneCountInString(l) + 1
	}
	if total > followMaxRunes {
		t.Errorf("%d runes kept, cap %d", total, followMaxRunes)
	}
	if lines[len(lines)-1] != "<b>last</b>" {
		t.Errorf("the newest line is missing: %q", lines[len(lines)-1])
	}
	html := e.region("edge-follow")
	wantAll(t, "stopped", html, "&lt;b&gt;last&lt;/b&gt;", "Following stopped.", "Follow the logs")
	if strings.Contains(html, "<b>") || strings.Contains(html, "Stop following") {
		t.Errorf("unescaped or still following:\n%.400s", html)
	}
	body := e.page("")
	wantAll(t, "page", body, "&lt;b&gt;last&lt;/b&gt;", `id="edge-follow" data-live`)
}

func TestEdgeFollowHostileLinesAreEscaped(t *testing.T) {
	fastFollow(t)
	e, _ := newMonHarness(t, true)
	e.logLines = []string{"<script>alert(1)</script><img src=x onerror=alert(2)>", "\x1b[31mred\x1b[0m \x1b]0;t\x07ok"}
	wantRedirect(t, e.post("/edge/follow", url.Values{"service": {"wireguard"}}), "/edge#follow")
	waitFor(t, "lines", func() bool { l, _ := e.followLines(); return len(l) > 0 })
	e.post("/edge/follow/stop", nil)
	e.s.follow().wg.Wait()
	html := e.region("edge-follow")
	wantAll(t, "escaped", html, "&lt;script&gt;alert(1)&lt;/script&gt;&lt;img src=x onerror=alert(2)&gt;", "red ok")
	for _, bad := range []string{"<script", "<img", "\x1b", "\x07"} {
		if strings.Contains(html, bad) {
			t.Errorf("the region contains %q", bad)
		}
	}
	// The page, with the region inside it, passes the CSP checks.
	e.page("")
}

// Following reads through the log step on the operation lock, skips a round
// while the lock is held, stops with its session, and is refused without SSH.
func TestEdgeFollowLifecycle(t *testing.T) {
	fastFollow(t)
	e, _ := newMonHarness(t, true)
	e.logLines = []string{"one"}

	// While an operation holds the lock, no SSH runs.
	if !e.s.opLock.TryLock() {
		t.Fatal("lock taken")
	}
	sess1, sess2 := e.newSession(), e.newSession()
	e.s.follow().start(e.s, "wireguard", sess1)
	time.Sleep(5 * followEvery) // five rounds
	if n := len(e.callList()); n != 0 {
		t.Errorf("SSH ran %d times while an operation held the lock: %v", n, e.callList())
	}
	e.s.opLock.Unlock()
	waitFor(t, "a read", func() bool { l, _ := e.followLines(); return len(l) == 1 })

	// Another session ending changes nothing; its own ending stops it.
	e.s.sessions.remove(sess2)
	e.s.ends.End(sess2, view.EndLogout)
	time.Sleep(50 * time.Millisecond)
	if _, active := e.followLines(); !active {
		t.Fatal("stopped by another session's end")
	}
	e.s.sessions.remove(sess1)
	e.s.ends.End(sess1, view.EndLogout)
	e.s.follow().wg.Wait()
	if _, active := e.followLines(); active {
		t.Error("still following after its session ended")
	}
	wantAll(t, "why", e.region("edge-follow"), "stopped when you signed out")
	n := len(e.callList())
	time.Sleep(60 * time.Millisecond)
	if len(e.callList()) != n {
		t.Error("SSH kept running after the session ended")
	}

	// An error ends it, and says so.
	e.s.edge().steps.logs = func(context.Context, *remote.Client, *config.Settings, string, int, project.Progress) error {
		return context.DeadlineExceeded
	}
	e.s.follow().start(e.s, "nginx", e.newSession())
	e.s.follow().wg.Wait()
	wantAll(t, "error", e.region("edge-follow"), "Following stopped: ")

	// Without SSH the route is refused and no run starts.
	off, _ := newMonHarness(t, false)
	if w := off.post("/edge/follow", url.Values{"service": {"wireguard"}}); w.Code == 303 && strings.Contains(w.Header().Get("Location"), "/edge") && off.s.follow().cur != nil {
		t.Error("followed without SSH")
	}
	if off.s.follow().cur != nil {
		t.Error("a run started without SSH")
	}
}

func TestEdgeMonitoringRegionsAreInTheView(t *testing.T) {
	v := edgeLiveView()
	for _, id := range []string{"edge-tunnel", "edge-home", "edge-vps", "edge-follow"} {
		if _, ok := v.Region(id); !ok {
			t.Errorf("no region %s", id)
		}
	}
	if r, ok := v.Region("edge-tunnel"); !ok || !r.On.Has(monitor.ChangeGateway) || !r.On.Has(monitor.ChangeEdge) || !r.On.Has(view.TopicProgress) {
		t.Errorf("edge-tunnel topics = %v", r.On)
	}
	re := regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	if !re.MatchString(v.Name) {
		t.Errorf("view name %q", v.Name)
	}
}

func (e *edgeHarness) newSession() view.SessionID {
	e.t.Helper()
	_, sess, err := e.s.sessions.create(testClient)
	if err != nil {
		e.t.Fatal(err)
	}
	return sess.id
}

// A stalled round ends at followRound and frees the operation lock.
func TestEdgeFollowRoundTimesOut(t *testing.T) {
	old := followRound
	followRound = 50 * time.Millisecond
	t.Cleanup(func() { followRound = old })
	e, _ := newMonHarness(t, true)
	e.s.edge().steps.logs = func(ctx context.Context, _ *remote.Client, _ *config.Settings, _ string, _ int, _ project.Progress) error {
		<-ctx.Done()
		return ctx.Err()
	}
	done := make(chan error, 1)
	go func() { _, err := e.s.followRead(context.Background(), "wireguard"); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a stalled round reported success")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the round did not end")
	}
	if !e.s.opLock.TryLock() {
		t.Fatal("the operation lock is still held")
	}
	e.s.opLock.Unlock()
}

// A round cut short by stopping stores nothing.
func TestEdgeFollowCutRoundIsNotStored(t *testing.T) {
	fastFollow(t)
	e, _ := newMonHarness(t, true)
	started := make(chan struct{})
	e.s.edge().steps.logs = func(ctx context.Context, _ *remote.Client, _ *config.Settings, _ string, _ int, p project.Progress) error {
		p(project.Event{Kind: project.EventLog, Edge: true, Text: "partial"})
		close(started)
		<-ctx.Done()
		return nil // like project.EdgeLogs: no error on cancel
	}
	sess := e.newSession()
	e.s.follow().start(e.s, "wireguard", sess)
	<-started
	e.s.follow().stop(sess)
	e.s.follow().wg.Wait()
	if lines, _ := e.followLines(); len(lines) != 0 {
		t.Errorf("stored a cut round: %v", lines)
	}
}

// Only the owning session stops or replaces a run; a dead session starts none.
func TestEdgeFollowOwnerOnly(t *testing.T) {
	fastFollow(t)
	e, _ := newMonHarness(t, true)
	e.logLines = []string{"one"}
	a, b := e.newSession(), e.newSession()
	if !e.s.follow().start(e.s, "wireguard", a) {
		t.Fatal("start refused")
	}
	if e.s.follow().start(e.s, "nginx", b) {
		t.Error("another session replaced the run")
	}
	if e.s.follow().stop(b) {
		t.Error("another session stopped the run")
	}
	if _, active := e.followLines(); !active {
		t.Error("the run was stopped")
	}
	if e.s.follow().cur.service != "wireguard" {
		t.Error("the run was replaced")
	}
	if !e.s.follow().start(e.s, "nginx", a) {
		t.Error("the owner could not replace its run")
	}
	if !e.s.follow().stop(a) {
		t.Error("the owner could not stop")
	}
	e.s.follow().wg.Wait()
	if !e.s.follow().start(e.s, "wireguard", b) {
		t.Error("a session could not start after the run ended")
	}
	e.s.follow().stop(b)
	e.s.follow().wg.Wait()

	// A session that is already gone ends its run at once.
	e.s.follow().start(e.s, "wireguard", "gone")
	e.s.follow().wg.Wait()
	if _, active := e.followLines(); active {
		t.Error("a run for a dead session kept going")
	}
	wantAll(t, "why", e.region("edge-follow"), "stopped when you signed out")
}

// Over HTTP the other session is redirected with a note, and its region has no buttons.
func TestEdgeFollowOtherSessionRefused(t *testing.T) {
	fastFollow(t)
	e, _ := newMonHarness(t, true)
	wantRedirect(t, e.post("/edge/follow", url.Values{"service": {"nginx"}}), "/edge#follow")
	other := e.newSession()
	cur := e.s.follow().cur
	cur.mu.Lock()
	cur.owner = other
	cur.mu.Unlock()
	wantRedirect(t, e.post("/edge/follow/stop", nil), "/edge?msg=follow-other")
	wantRedirect(t, e.post("/edge/follow", url.Values{"service": {"wireguard"}}), "/edge?msg=follow-other")
	h := e.region("edge-follow")
	wantAll(t, "other session", h, "Another session is following")
	if strings.Contains(h, "Stop following") || strings.Contains(h, `value="wireguard"`) {
		t.Error("buttons shown to a session that does not own the Follow")
	}
	cur.cancel(errFollowStopped)
	e.s.follow().wg.Wait()
}

// An out-of-process reset-password stops an active Follow loop
// before the next SSH round, without waiting for sweepLoop.
func TestEdgeFollowStopsOnResetPassword(t *testing.T) {
	fastFollow(t)
	e, _ := newMonHarness(t, true)
	e.logLines = []string{"one"}
	sess := e.newSession()
	if !e.s.follow().start(e.s, "wireguard", sess) {
		t.Fatal("start refused")
	}
	waitFor(t, "first read", func() bool { l, _ := e.followLines(); return len(l) == 1 })

	if _, err := e.s.code.reset(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		e.s.follow().wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		e.s.follow().cur.cancel(errFollowStopped)
		t.Fatal("followLoop did not stop after reset-password")
	}
	if _, active := e.followLines(); active {
		t.Error("still following after reset-password")
	}
	wantAll(t, "why", e.region("edge-follow"), "stopped when you signed out")
	n := len(e.callList())
	time.Sleep(60 * time.Millisecond)
	if len(e.callList()) != n {
		t.Error("SSH kept running after reset-password")
	}
}

// The SSH setup's test result and "Turn on SSH access" are a live
// region, so they follow the test as it ends instead of staying as the page
// was rendered; the page's live view carries the setup's query.
func TestEdgeSSHResultFollowsTheTest(t *testing.T) {
	e, _ := newMonHarness(t, false)
	wantRedirect(t, e.post("/edge/ssh/setup", nil), "/edge?setup=1")
	body := e.page("?setup=1&user=ubuntu")
	for _, want := range []string{`<div id="edge-ssh" class="edge-sshres" aria-live="polite" data-live>`, `data-live-query="setup=1&amp;user=ubuntu"`, `disabled>Turn on SSH access`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s:\n%s", want, body)
		}
	}
	e.preflight = func(*remote.Client) []project.Finding {
		return []project.Finding{{Status: project.StatusOK, Message: "ssh works"}}
	}
	if r := e.postOp("/edge/ssh/test", url.Values{"user": {"ubuntu"}}); !r.OK {
		t.Fatalf("test: %+v", r.Result)
	}
	v, _ := e.s.views.Lookup(edgeLiveName)
	reg, ok := v.Region("edge-ssh")
	if !ok {
		t.Fatal("no edge-ssh region")
	}
	h, err := reg.Render(context.Background(), e.s, view.Input{CSRF: e.csrfToken, Params: map[string]string{"setup": "1", "user": "ubuntu"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Connected as", `<button class="btn" type="submit">Turn on SSH access</button>`, `value="` + e.csrfToken + `"`} {
		if !strings.Contains(string(h), want) {
			t.Errorf("edge-ssh after the test lacks %s:\n%s", want, h)
		}
	}
	// With SSH on, the region is empty.
	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?msg=ssh-on")
	if h, err := reg.Render(context.Background(), e.s, view.Input{CSRF: e.csrfToken, Params: map[string]string{"setup": "1"}}); err != nil || h != "" {
		t.Errorf("edge-ssh with SSH on: %q %v", h, err)
	}
}

// monHome's Agents tile and monVPS gate status on monitor.Stale so a
// stalled sampler never looks green, and monVPS uses monitor.Settings.Cadence
// (EdgeAskedCadence = 15m when EdgePollInterval == 0).
func TestEdgeMonitoringAgentsAndVPSStaleness(t *testing.T) {
	skipTestTiming(t)
	e, st := newMonHarness(t, true)
	// Add an agent to hearthgate.yml so the Agents tile is populated.
	sshDoc := strings.Replace(edgeTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh:\n    user: ubuntu\n", 1)
	writeTestFile(t, e.dir+"/"+project.SettingsFile,
		sshDoc+"agents:\n  beszel:\n    target: beszel-agent:45876\n    port: 45876\n")
	now := e.s.now()
	st.AddGateway(monitor.GatewaySample{
		At:       now,
		AgentsAt: now,
		Status:   monitor.TunnelUp,
		Agents:   []monitor.AgentPort{{PathProbe: monitor.PathProbe{Port: 45876, At: now}, Status: monitor.AgentUp}},
	})
	st.AddEdge(monitor.EdgeSample{
		At:        now,
		Installed: true,
		Containers: []monitor.EdgeContainer{
			{Service: "nginx", Running: true, Started: now.Add(-time.Hour), Image: "nginx:9.98-alpine"},
			{Service: "wireguard", Running: true, Started: now.Add(-time.Hour), Image: "linuxserver/wireguard:1.0.0"},
		},
		MemTotal: 2_000_000_000, MemAvailable: 1_000_000_000,
	})

	// Fresh: Agents tile says 1 of 1 answering (d-ok) and VPS containers are Running (d-ok).
	wantAll(t, "fresh agents", e.region("edge-home"), `<span class="dot d-ok"></span><span class="mval">1 of 1 answering</span>`)
	wantAll(t, "fresh vps", e.region("edge-vps"), `<span class="dot d-ok"></span>`, `<strong>Running</strong>`)

	// EdgePollInterval == 0 ("only when asked") uses EdgeAskedCadence (15m => 2700s stale-after).
	s := monitor.DefaultSettings()
	s.EdgePollInterval = 0
	if err := e.s.control.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "asked cadence", e.region("edge-vps"), `data-stale-after="2700"`)

	// Advance past both AgentProbeInterval (90s) and EdgeAskedCadence (45m):
	// neither Agents nor VPS containers may look green.
	e.advance(time.Hour)
	staleHome := e.region("edge-home")
	if strings.Contains(staleHome, "1 of 1 answering") {
		t.Errorf("stale Agents tile still claims answering:\n%s", staleHome)
	}
	wantAll(t, "stale agents", staleHome, `<span class="dot d-off"></span><span class="mval">Last probe is old</span>`)

	staleVPS := e.region("edge-vps")
	if strings.Contains(staleVPS, "d-ok") || strings.Contains(staleVPS, ">Running<") {
		t.Errorf("stale VPS containers still look green/running:\n%s", staleVPS)
	}
	wantAll(t, "stale vps", staleVPS, `<span class="dot d-off"></span>`, `<strong>Last poll is old</strong>`, `class="age stale"`)
}

func TestEdgeTunnelLiveRegion(t *testing.T) {
	e, st := newMonHarness(t, true)
	e.fillHome(st)
	body := e.page("")
	wantAll(t, "edge page", body, `<div id="edge-tunnel" class="wresult" data-live></div>`)
	if got := e.region("edge-tunnel"); got != "" {
		t.Errorf("healthy edge-tunnel = %q, want empty", got)
	}

	now := e.s.now()
	st.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelOldFiles})
	wantAll(t, "old files live region", e.region("edge-tunnel"), "The edge runs older files.", e.csrfToken)

	// While an SSH Apply is updating the edge, edge-tunnel suppresses the warning
	// and edge-home shows neutral "Updating".
	e.s.ops.beginEdgeUpdate()
	defer e.s.ops.endEdgeUpdate(false)
	if got := e.region("edge-tunnel"); got != "" {
		t.Errorf("edge-tunnel while updating = %q, want empty", got)
	}
	wantAll(t, "edge-home while updating", e.region("edge-home"), `<span class="dot d-off"></span><span class="mval">Updating</span>`)
}
