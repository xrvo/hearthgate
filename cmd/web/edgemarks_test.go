package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/render"
)

const pathCompose = "compose.yml"

// marksHarness is an edge harness over a fake store, with every edge file
// marked copied and the marker's memory seeded from that state.
type marksHarness struct {
	*edgeHarness
	fs *fake.Store
	m  *edgeMarker
}

func newMarksHarness(t *testing.T) *marksHarness {
	t.Helper()
	e := newEdgeHarness(t, false)
	h := &marksHarness{edgeHarness: e, fs: &fake.Store{}}
	e.s.store = h.fs
	bundle, err := e.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.markEdgeCopied(bundle, bundle.Paths(), markedByUser); err != nil {
		t.Fatal(err)
	}
	h.m = newEdgeMarker(e.s)
	h.m.check()
	wantStrings(t, "after marking them all", e.stale(), nil)
	return h
}

// edit rewrites one kept edge file, as a new Apply would.
func (h *marksHarness) edit(rel string, f func(string) string) {
	h.t.Helper()
	files, err := h.s.readEdgeFiles()
	if err != nil {
		h.t.Fatal(err)
	}
	data := string(files[rel].Content)
	out := f(data)
	if out == data {
		h.t.Fatalf("editing %s changed nothing", rel)
	}
	h.setApplied(rel, []byte(out))
}

func (h *marksHarness) now() time.Time { return h.s.now() }

// seen returns the edge.files_seen events so far.
func (h *marksHarness) seen() []monitor.Event {
	var out []monitor.Event
	for _, e := range h.fs.Events(time.Time{}, h.now().Add(24*time.Hour)) {
		if e.Kind == monitor.EventEdgeFilesSeen {
			out = append(out, e)
		}
	}
	return out
}

func (h *marksHarness) wantSeen(by string, files ...string) {
	h.t.Helper()
	ev := h.seen()
	if len(ev) != 1 || ev[0].By != by || !slices.Equal(ev[0].Files, files) {
		h.t.Fatalf("edge.files_seen events = %+v, want one by %q for %v", ev, by, files)
	}
}

func (h *marksHarness) wantNoSeen() {
	h.t.Helper()
	if ev := h.seen(); len(ev) != 0 {
		h.t.Fatalf("unexpected edge.files_seen events: %+v", ev)
	}
}

// gateway adds a probe round that found the tunnel up ago before now, with
// its agents probed agentsAgo before that.
func (h *marksHarness) gateway(ago, agentsAgo time.Duration, agents ...monitor.AgentPort) {
	g := monitor.GatewaySample{At: h.now().Add(-ago), Status: monitor.TunnelUp}
	if agents != nil {
		g.AgentsAt = g.At.Add(-agentsAgo)
		for _, a := range agents {
			a.At = g.AgentsAt
			g.Agents = append(g.Agents, a)
		}
	}
	h.fs.AddGateway(g)
}

// agentPort is an agent's port, answering or not.
func agentPort(port int, up bool) monitor.AgentPort {
	a := monitor.AgentPort{PathProbe: monitor.PathProbe{Port: port, Result: monitor.PathOpen}, Status: monitor.AgentUp}
	if !up {
		a.Result, a.Status = monitor.PathClosed, monitor.AgentDown
	}
	return a
}

func swapKey(s string) string {
	return strings.Replace(s, "PrivateKey = ", "PrivateKey = rotated", 1)
}

func TestEdgeMarksHandshakeAfterAKeyChange(t *testing.T) {
	h := newMarksHarness(t)
	h.edit(pathWG, swapKey)
	h.m.check()
	wantStrings(t, "key change waiting", h.stale(), []string{pathWG})

	// The tunnel was last probed before the change: the old keys.
	h.advance(10 * time.Second)
	h.gateway(30*time.Second, 0)
	h.m.check()
	h.wantNoSeen()

	// A stale round (monitoring stopped) shows nothing, even with the
	// tunnel up; nor does one that couldn't probe.
	h.advance(5 * time.Minute)
	h.fs.AddGateway(monitor.GatewaySample{At: h.now().Add(-time.Minute), Status: monitor.TunnelUp})
	h.m.check()
	h.wantNoSeen()
	h.fs.AddGateway(monitor.GatewaySample{At: h.now(), Status: monitor.TunnelUnknown})
	h.m.check()
	h.wantNoSeen()

	// Tunnel down: no.
	h.fs.AddGateway(monitor.GatewaySample{At: h.now(), Status: monitor.TunnelDown})
	h.m.check()
	h.wantNoSeen()

	// The tunnel answering after the change: wg0.conf only.
	h.gateway(2*time.Second, 0)
	h.m.check()
	h.wantSeen(seenByHandshake, pathWG)
	wantStrings(t, "after the handshake", h.stale(), nil)

	// Not again.
	h.advance(time.Minute)
	h.gateway(2*time.Second, 0)
	h.m.check()
	h.m.check()
	h.wantSeen(seenByHandshake, pathWG)
}

func TestEdgeMarksHandshakeOnlyForKeys(t *testing.T) {
	h := newMarksHarness(t)
	// A change that isn't the keys is nothing a handshake shows.
	h.edit(pathWG, func(s string) string { return s + "# changed\n" })
	h.m.check()
	h.advance(10 * time.Second)
	h.gateway(time.Second, 0)
	h.m.check()
	h.wantNoSeen()
	wantStrings(t, "still waiting", h.stale(), []string{pathWG})

	// Keys and more together: not shown either.
	h.edit(pathWG, swapKey)
	h.advance(10 * time.Second)
	h.gateway(time.Second, 0)
	h.m.check()
	h.wantNoSeen()
}

func TestEdgeMarksHandshakeNeedsAnEarlierMark(t *testing.T) {
	h := newMarksHarness(t)
	// A restart that lost the saved baseline: the marker knows nothing of
	// what the edge had.
	if err := h.s.state.Remove(fileEdgeOnEdge); err != nil {
		t.Fatal(err)
	}
	h.m = newEdgeMarker(h.s)
	h.edit(pathWG, swapKey)
	h.m.check()
	h.advance(10 * time.Second)
	h.gateway(time.Second, 0)
	h.m.check()
	h.wantNoSeen()
	wantStrings(t, "waits for the user", h.stale(), []string{pathWG})
}

// addAgent edits the edge's nginx.conf the way a new agent does (the
// rules file is static).
func (h *marksHarness) addAgent(port string) {
	h.edit(pathNginx, func(s string) string {
		return strings.Replace(s, "\nstream {\n", "\nstream {\n\tserver {\n\t\tlisten "+port+";\n\t\tproxy_pass $u;\n\t}\n", 1)
	})
}

func TestEdgeMarksNewAgentAnswering(t *testing.T) {
	h := newMarksHarness(t)
	h.addAgent("9000")
	h.m.check()
	wantStrings(t, "agent change waiting", h.stale(), []string{pathNginx})

	// Not answering, or answering other ports: no.
	h.advance(10 * time.Second)
	h.gateway(time.Second, 0, agentPort(9000, false))
	h.m.check()
	h.gateway(time.Second, 0, agentPort(9001, true))
	h.m.check()
	h.wantNoSeen()

	// Answering, but probed before the change.
	h.gateway(time.Second, time.Minute, agentPort(9000, true))
	h.m.check()
	h.wantNoSeen()

	// Answering from an agent probe that has gone stale.
	h.advance(20 * time.Minute)
	h.gateway(time.Second, 16*time.Minute, agentPort(9000, true))
	h.m.check()
	h.wantNoSeen()

	// Answering and fresh: the two files the agent needs, nothing else.
	h.gateway(time.Second, time.Second, agentPort(9000, true))
	h.m.check()
	h.wantSeen(seenByAgent, pathNginx)
	wantStrings(t, "after the agent answered", h.stale(), nil)
	h.m.check()
	h.wantSeen(seenByAgent, pathNginx)
}

func TestEdgeMarksAgentOnlyForPureAdditions(t *testing.T) {
	h := newMarksHarness(t)
	h.addAgent("9000")
	h.m.check()
	// The same change drops 9000's neighbour: not just a new agent.
	h.edit(pathNginx, func(s string) string {
		return strings.Replace(s, "listen 9000;", "listen 9001;", 1)
	})
	h.m.check()
	h.advance(10 * time.Second)
	h.gateway(time.Second, time.Second, agentPort(9001, true))
	h.m.check()
	// nginx.conf gained 9001 and lost nothing relative to the marked file,
	// so it is marked.
	h.wantSeen(seenByAgent, pathNginx)
	wantStrings(t, "nothing waits", h.stale(), nil)

	// A removed agent is nothing to see.
	h = newMarksHarness(t)
	h.addAgent("9000")
	h.m.check()
	h.advance(time.Minute)
	h.gateway(time.Second, time.Second, agentPort(9000, true))
	h.m.check()
	h.wantSeen(seenByAgent, pathNginx)
	h.edit(pathNginx, func(s string) string {
		return strings.Replace(s, "listen 9000;", "listen 9002;", 1)
	})
	h.m.check()
	h.advance(time.Minute)
	h.gateway(time.Second, time.Second, agentPort(9002, false))
	h.m.check()
	if n := len(h.seen()); n != 1 {
		t.Fatalf("%d seen events, want 1", n)
	}
}

func TestEdgeMarksFromThePoll(t *testing.T) {
	h := newMarksHarness(t)
	h.addAgent("9000")
	h.edit(pathWG, swapKey)
	h.m.check()
	bundle, _ := h.s.readEdgeFiles()
	files := map[string]string{
		pathNginx: sha256Hex(bundle[pathNginx].Content),
		pathWG:    sha256Hex([]byte("an older one")), // the VPS still has another
	}
	h.advance(time.Minute)

	// A stale poll shows nothing.
	h.fs.AddEdge(monitor.EdgeSample{At: h.now().Add(-time.Hour), Installed: true, Files: files})
	h.m.check()
	wantStrings(t, "stale poll", h.stale(), []string{pathWG, pathNginx})

	h.fs.AddEdge(monitor.EdgeSample{At: h.now(), Installed: true, Files: files})
	h.m.check()
	wantStrings(t, "after the poll", h.stale(), []string{pathWG})
	h.wantNoSeen() // a read checksum is a "copied" mark, by the poll
	var copied []monitor.Event
	for _, e := range h.fs.Events(time.Time{}, h.now().Add(time.Hour)) {
		if e.Kind == monitor.EventEdgeFilesCopied && e.By == markedByPoll {
			copied = append(copied, e)
		}
	}
	if len(copied) != 1 || !slices.Equal(copied[0].Files, []string{pathNginx}) {
		t.Fatalf("poll events: %+v", copied)
	}
}

// A poll from before a file's mark is older news than the mark.
func TestEdgeMarksIgnoreAPollOlderThanTheMark(t *testing.T) {
	h := newMarksHarness(t)
	old, _ := h.s.readEdgeFiles()
	h.fs.AddEdge(monitor.EdgeSample{At: h.now(), Installed: true, Files: map[string]string{pathNginx: sha256Hex(old[pathNginx].Content)}})
	h.advance(time.Second)
	sent := render.Files{pathNginx: {Content: []byte("sent since")}}
	if _, err := h.s.markEdgeCopied(sent, []string{pathNginx}, markedByPush); err != nil {
		t.Fatal(err)
	}
	h.m.check()
	wantStrings(t, "the kept file differs from what the VPS has", h.stale(), []string{pathNginx})
	h.advance(time.Second)
	h.fs.AddEdge(monitor.EdgeSample{At: h.now(), Installed: true, Files: map[string]string{pathNginx: sha256Hex(old[pathNginx].Content)}})
	h.m.check()
	wantStrings(t, "after a newer poll", h.stale(), nil)
}

func TestEdgeMarksNothingWithoutObservations(t *testing.T) {
	h := newMarksHarness(t)
	h.addAgent("9000")
	h.edit(pathWG, swapKey)
	h.edit(pathCompose, func(s string) string { return s + "# x\n" })
	h.edit(pathNginx, func(s string) string { return s + "# x\n" })
	for range 3 {
		h.advance(time.Minute)
		h.m.check()
	}
	h.wantNoSeen()
	wantStrings(t, "all wait for the user", h.stale(), []string{pathCompose, pathWG, pathNginx})
}

func TestEdgeMarksRunFollowsTheStore(t *testing.T) {
	h := newMarksHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	go func() { defer close(done); h.s.runEdgeMarks(ctx) }()
	h.edit(pathWG, swapKey)
	h.advance(10 * time.Second)
	// The first check may run before or after the edit; either way the
	// gateway change after it is what marks.
	deadline := time.Now().Add(5 * time.Second)
	for len(h.seen()) == 0 && time.Now().Before(deadline) {
		h.advance(time.Second)
		h.gateway(time.Second/2, 0)
		time.Sleep(10 * time.Millisecond)
	}
	if ev := h.seen(); len(ev) != 1 || ev[0].By != seenByHandshake {
		t.Fatalf("events: %+v", ev)
	}
}

func TestEdgeMarkFailureLogsOncePerMinute(t *testing.T) {
	var buf strings.Builder
	s := &server{log: log.New(&buf, "", 0)}
	clk := time.Unix(1000, 0)
	s.now = func() time.Time { return clk }
	m := newEdgeMarker(s)
	err := errors.New("disk full")
	m.logFailure([]string{"a"}, err)
	m.logFailure([]string{"a"}, err)
	clk = clk.Add(30 * time.Second)
	m.logFailure([]string{"a", "b"}, err)
	clk = clk.Add(31 * time.Second)
	m.logFailure([]string{"a"}, err)
	if n := strings.Count(buf.String(), "\n"); n != 3 || strings.Count(buf.String(), "(a)") != 2 || !strings.Contains(buf.String(), "(b)") {
		t.Errorf("log:\n%s", buf.String())
	}
}

// The baseline a waiting file changed from survives a restart.
func TestEdgeMarksBaselineSurvivesARestart(t *testing.T) {
	h := newMarksHarness(t)
	h.edit(pathWG, swapKey)
	h.m.check()
	wantStrings(t, "key change waiting", h.stale(), []string{pathWG})

	h.m = newEdgeMarker(h.s) // a restart: a new marker over the same web-data
	h.m.check()
	h.advance(10 * time.Second)
	h.gateway(2*time.Second, 0)
	h.m.check()
	h.wantSeen(seenByHandshake, pathWG)

	st, err := h.s.state.Stat(fileEdgeOnEdge)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("%s mode %v, want 0600", fileEdgeOnEdge, st.Mode().Perm())
	}
}

func TestEdgeMarksLostBaselineWaitsForTheUser(t *testing.T) {
	for name, damage := range map[string]func(h *marksHarness){
		"corrupt": func(h *marksHarness) {
			if err := h.s.state.WriteFile(fileEdgeOnEdge, []byte("{not json"), 0o600); err != nil {
				h.t.Fatal(err)
			}
		},
		"missing": func(h *marksHarness) {
			if err := h.s.state.Remove(fileEdgeOnEdge); err != nil {
				h.t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newMarksHarness(t)
			h.edit(pathWG, swapKey)
			h.m.check()
			damage(h)
			h.m = newEdgeMarker(h.s)
			h.m.check()
			h.advance(10 * time.Second)
			h.gateway(2*time.Second, 0)
			h.m.check()
			h.wantNoSeen()
			wantStrings(t, "still waiting", h.stale(), []string{pathWG})
		})
	}
}

// The saved baseline holds no key material, and a handshake still marks
// a rotated key after a restart.
func TestEdgeMarksSavedBaselineHasNoKeys(t *testing.T) {
	h := newMarksHarness(t)
	files, err := h.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}
	raw := files[pathWG].Content
	keys := reKeyValue.FindAllSubmatch(raw, -1)
	if len(keys) == 0 {
		t.Fatal("fixture wg0.conf has no key lines")
	}
	h.edit(pathWG, swapKey)
	h.m.check()
	h.m = newEdgeMarker(h.s) // restart
	h.m.check()
	f, err := h.s.state.Open(fileEdgeOnEdge)
	if err != nil {
		t.Fatal(err)
	}
	saved, _ := io.ReadAll(f)
	f.Close()
	var rec edgeOnEdgeRecord
	if err := json.Unmarshal(saved, &rec); err != nil {
		t.Fatal(err)
	}
	for p, c := range rec.Files {
		for _, k := range keys {
			if v := string(k[2]); len(v) > 0 && strings.Contains(string(c), v) {
				t.Errorf("%s keeps a key value from the fixture", p)
			}
		}
	}
	h.advance(10 * time.Second)
	h.gateway(2*time.Second, 0)
	h.m.check()
	h.wantSeen(seenByHandshake, pathWG)
}

// resetEdgeMarks clears the running edgeMarker's in-memory baseline so
// pre-restore entries are neither re-persisted nor used to auto-mark restored
// files.
func TestEdgeMarksResetOnRestore(t *testing.T) {
	h := newMarksHarness(t)
	if len(h.m.onEdge) == 0 {
		t.Fatal("expected seeded onEdge baseline")
	}
	if err := h.s.resetEdgeMarks(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.state.Lstat(fileEdgeOnEdge); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("edge-onedge.json still exists: %v", err)
	}
	// Simulate a restored bundle where all edge files are uncopied (waiting)
	// and wg0.conf keys differ from the pre-restore baseline.
	if err := h.s.state.Remove(fileEdgeCopied); err != nil {
		t.Fatal(err)
	}
	h.edit(pathWG, swapKey)
	h.m.check()
	if len(h.m.onEdge) != 0 {
		t.Errorf("pre-restore onEdge survived reset: %v", h.m.onEdge)
	}
	if _, err := h.s.state.Lstat(fileEdgeOnEdge); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("edge-onedge.json was re-persisted after reset: %v", err)
	}
	// Even with a fresh tunnel handshake after the restore, nothing is falsely
	// marked because there is no baseline from before the restore.
	h.advance(10 * time.Second)
	h.gateway(time.Second, 0)
	h.m.check()
	h.wantNoSeen()
}

// byAgent checks each newly added port's individual probe timestamp
// rather than g.AgentsAt (the oldest agent's timestamp), so adding a 2nd agent
// marks nginx.conf as soon as the new agent answers.
func TestEdgeMarksByAgentPerAgentFreshness(t *testing.T) {
	h := newMarksHarness(t)
	h.addAgent("9000")
	h.m.check()
	h.advance(10 * time.Second)
	h.gateway(time.Second, time.Second, agentPort(9000, true))
	h.m.check()
	h.wantSeen(seenByAgent, pathNginx)

	// Add a 2nd agent later; agent 9000's last probe is old (before this
	// change and even stale), while the new agent 9001 was probed fresh after
	// the change.
	h.advance(10 * time.Minute)
	h.addAgent("9001")
	h.m.check()
	wantStrings(t, "2nd agent waiting", h.stale(), []string{pathNginx})

	h.advance(10 * time.Second)
	oldAt := h.now().Add(-5 * time.Minute) // stale and before change
	freshAt := h.now().Add(-time.Second)   // fresh and after change
	a1 := agentPort(9000, true)
	a1.At = oldAt
	a2 := agentPort(9001, true)
	a2.At = freshAt
	h.fs.AddGateway(monitor.GatewaySample{
		At:       h.now().Add(-time.Second),
		Status:   monitor.TunnelUp,
		AgentsAt: oldAt,
		Agents:   []monitor.AgentPort{a1, a2},
	})
	h.m.check()
	wantStrings(t, "marked by 2nd agent's own fresh probe", h.stale(), nil)
	if ev := h.seen(); len(ev) != 2 || ev[1].By != seenByAgent {
		t.Fatalf("events = %+v, want 2 seenByAgent events", ev)
	}

	// Conversely, if a newly added 3rd agent's own probe is stale or predates
	// the change, nginx.conf stays waiting.
	h.advance(10 * time.Minute)
	h.addAgent("9002")
	h.m.check()
	h.advance(10 * time.Second)
	a3 := agentPort(9002, true)
	a3.At = h.now().Add(-time.Minute) // before the change
	a1.At = h.now().Add(-time.Second)
	h.fs.AddGateway(monitor.GatewaySample{
		At:       h.now().Add(-time.Second),
		Status:   monitor.TunnelUp,
		AgentsAt: a3.At,
		Agents:   []monitor.AgentPort{a1, a3},
	})
	h.m.check()
	wantStrings(t, "3rd agent predates change", h.stale(), []string{pathNginx})
}
