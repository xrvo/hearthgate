package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
)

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

// edit rewrites one generated edge file.
func (h *marksHarness) edit(rel string, f func(string) string) {
	h.t.Helper()
	p := filepath.Join(h.dir, "generated", "edge", filepath.FromSlash(rel))
	data, err := os.ReadFile(p)
	if err != nil {
		h.t.Fatal(err)
	}
	out := f(string(data))
	if out == string(data) {
		h.t.Fatalf("editing %s changed nothing", rel)
	}
	if err := os.WriteFile(p, []byte(out), 0o644); err != nil {
		h.t.Fatal(err)
	}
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

// gateway adds a gateway sample taken now, whose last handshake was ago
// before it and whose agents were probed agentsAgo before it.
func (h *marksHarness) gateway(ago, agentsAgo time.Duration, agents ...monitor.AgentPort) {
	now := h.now()
	g := monitor.GatewaySample{At: now, Written: now, WG0Up: true, FirewallLoaded: true, HasHandshake: true, HandshakeAge: ago}
	if agents != nil {
		g.AgentsAt, g.Agents = now.Add(-agentsAgo), agents
	}
	h.fs.AddGateway(g)
}

func swapKey(s string) string {
	return strings.Replace(s, "PrivateKey = ", "PrivateKey = rotated", 1)
}

func TestEdgeMarksHandshakeAfterAKeyChange(t *testing.T) {
	h := newMarksHarness(t)
	h.edit(pathWG, swapKey)
	h.m.check()
	wantStrings(t, "key change waiting", h.stale(), []string{pathWG})

	// The tunnel's last handshake was before the change: the old keys.
	h.advance(10 * time.Second)
	h.gateway(30*time.Second, 0)
	h.m.check()
	h.wantNoSeen()

	// A stale sample (the watcher stopped) shows nothing, even with a
	// fresh-looking handshake age.
	h.advance(5 * time.Minute)
	h.fs.AddGateway(monitor.GatewaySample{At: h.now().Add(-5 * time.Minute), Written: h.now().Add(-5 * time.Minute),
		WG0Up: true, HasHandshake: true, HandshakeAge: time.Second})
	h.m.check()
	h.wantNoSeen()
	g := monitor.GatewaySample{At: h.now(), Written: h.now().Add(-time.Minute), Stale: true, WG0Up: true, HasHandshake: true}
	h.fs.AddGateway(g)
	h.m.check()
	h.wantNoSeen()

	// Tunnel down: no.
	h.fs.AddGateway(monitor.GatewaySample{At: h.now(), Written: h.now(), WG0Up: false, HasHandshake: true, HandshakeAge: time.Second})
	h.m.check()
	h.wantNoSeen()

	// A handshake after the change, with the tunnel up: wg0.conf only.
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
	h.edit(pathWG, func(s string) string { return strings.Replace(s, "MTU = 1420", "MTU = 1380", 1) })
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

func TestEdgeMarksPortAnswering(t *testing.T) {
	h := newMarksHarness(t)
	cfg := strings.Replace(edgeTestConfig, "  dir: hearthgate\n", "  dir: hearthgate\n  https_port: 8443\n", 1)
	if err := os.WriteFile(filepath.Join(h.dir, "generated", "hearthgate.yml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	h.edit(pathCompose, func(s string) string { return strings.Replace(s, `"443:443"`, `"8443:443"`, 1) })
	h.m.check()
	wantStrings(t, "port change waiting", h.stale(), []string{pathCompose})
	probe := func(at time.Time, up bool) {
		h.fs.AddProbe(monitor.ProbeSample{Hostname: "photos.example.net", At: at, Up: up})
		h.m.check()
	}

	// An answer from before the change, or a failure, shows nothing.
	probe(h.now().Add(-time.Second), true)
	h.advance(time.Minute)
	probe(h.now(), false)
	h.wantNoSeen()

	// A probe that has gone stale shows nothing.
	probe(h.now().Add(-10*time.Minute), true)
	h.wantNoSeen()

	probe(h.now(), true)
	h.wantSeen(seenByPort, pathCompose)
	wantStrings(t, "after the port answered", h.stale(), nil)
	h.advance(time.Minute)
	probe(h.now(), true)
	h.wantSeen(seenByPort, pathCompose)
}

func TestEdgeMarksPortMustBeTheConfiguredOne(t *testing.T) {
	h := newMarksHarness(t)
	// The compose file changes to a port the config doesn't have (the
	// pending file at home is ahead of, or behind, the probe's config).
	h.edit(pathCompose, func(s string) string { return strings.Replace(s, `"443:443"`, `"9443:443"`, 1) })
	h.advance(time.Minute)
	h.fs.AddProbe(monitor.ProbeSample{Hostname: "photos.example.net", At: h.now(), Up: true})
	h.m.check()
	h.wantNoSeen()
	// A compose change that isn't a port shows nothing a probe can.
	h = newMarksHarness(t)
	h.edit(pathCompose, func(s string) string { return s + "# changed\n" })
	h.advance(time.Minute)
	h.fs.AddProbe(monitor.ProbeSample{Hostname: "photos.example.net", At: h.now(), Up: true})
	h.m.check()
	h.wantNoSeen()
}

// addAgent edits the edge's nginx.conf and firewall.sh the way a new agent
// does.
func (h *marksHarness) addAgent(port string) {
	h.edit(pathNginx, func(s string) string {
		return strings.Replace(s, "\n}\n\nhttp {", "\n\tserver {\n\t\tlisten 10.77.0.2:"+port+";\n\t\tproxy_pass $agent_upstream;\n\t}\n}\n\nhttp {", 1)
	})
	h.edit(pathFirewall, func(s string) string {
		return s + "iptables -A INPUT -i \"$WG\" -s 10.77.0.1 -d 10.77.0.2 -p tcp --dport " + port + " -j ACCEPT\n"
	})
}

func TestEdgeMarksNewAgentAnswering(t *testing.T) {
	h := newMarksHarness(t)
	h.addAgent("9000")
	h.m.check()
	wantStrings(t, "agent change waiting", h.stale(), []string{pathNginx, pathFirewall})

	// Not answering, or answering other ports: no.
	h.advance(10 * time.Second)
	h.gateway(time.Second, 0, monitor.AgentPort{Port: 9000, Open: false})
	h.m.check()
	h.gateway(time.Second, 0, monitor.AgentPort{Port: 9001, Open: true})
	h.m.check()
	h.wantNoSeen()

	// Answering, but probed before the change.
	h.gateway(time.Second, time.Minute, monitor.AgentPort{Port: 9000, Open: true})
	h.m.check()
	h.wantNoSeen()

	// Answering from an agent probe that has gone stale.
	h.advance(20 * time.Minute)
	h.gateway(time.Second, 16*time.Minute, monitor.AgentPort{Port: 9000, Open: true})
	h.m.check()
	h.wantNoSeen()

	// Answering and fresh: the two files the agent needs, nothing else.
	h.gateway(time.Second, time.Second, monitor.AgentPort{Port: 9000, Open: true})
	h.m.check()
	h.wantSeen(seenByAgent, pathNginx, pathFirewall)
	wantStrings(t, "after the agent answered", h.stale(), nil)
	h.m.check()
	h.wantSeen(seenByAgent, pathNginx, pathFirewall)
}

func TestEdgeMarksAgentOnlyForPureAdditions(t *testing.T) {
	h := newMarksHarness(t)
	h.addAgent("9000")
	h.m.check()
	// The same change drops 9000's neighbour: not just a new agent.
	h.edit(pathNginx, func(s string) string {
		return strings.Replace(s, "listen 10.77.0.2:9000;", "listen 10.77.0.2:9001;", 1)
	})
	h.m.check()
	h.advance(10 * time.Second)
	h.gateway(time.Second, time.Second, monitor.AgentPort{Port: 9001, Open: true})
	h.m.check()
	// nginx.conf gained 9001 and lost nothing relative to the marked file,
	// so it is marked; firewall.sh (9000) isn't answered and waits.
	h.wantSeen(seenByAgent, pathNginx)
	wantStrings(t, "the firewall rule waits", h.stale(), []string{pathFirewall})

	// A removed agent is nothing to see.
	h = newMarksHarness(t)
	h.addAgent("9000")
	h.m.check()
	h.advance(time.Minute)
	h.gateway(time.Second, time.Second, monitor.AgentPort{Port: 9000, Open: true})
	h.m.check()
	h.wantSeen(seenByAgent, pathNginx, pathFirewall)
	h.edit(pathNginx, func(s string) string {
		return strings.Replace(s, "listen 10.77.0.2:9000;", "listen 10.77.0.2:9002;", 1)
	})
	h.m.check()
	h.advance(time.Minute)
	h.gateway(time.Second, time.Second, monitor.AgentPort{Port: 9002, Open: false})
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
	wantStrings(t, "stale poll", h.stale(), []string{pathNginx, pathFirewall, pathWG})

	h.fs.AddEdge(monitor.EdgeSample{At: h.now(), Installed: true, Files: files})
	h.m.check()
	wantStrings(t, "after the poll", h.stale(), []string{pathFirewall, pathWG})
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
	wantStrings(t, "all wait for the user", h.stale(), []string{pathCompose, pathNginx, pathFirewall, pathWG})
}

func TestEdgeMarksRunFollowsTheStore(t *testing.T) {
	h := newMarksHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	defer func() { cancel(); <-done }()
	go func() { defer close(done); h.s.runEdgeMarks(ctx) }()
	time.Sleep(200 * time.Millisecond) // the first check seeds its memory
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

// L7: the baseline a waiting file changed from survives a restart.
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

// L7: the saved baseline holds no key material, and a handshake still marks
// a rotated key after a restart.
func TestEdgeMarksSavedBaselineHasNoKeys(t *testing.T) {
	h := newMarksHarness(t)
	raw, err := os.ReadFile(filepath.Join(h.dir, "generated", "edge", filepath.FromSlash(pathWG)))
	if err != nil {
		t.Fatal(err)
	}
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
