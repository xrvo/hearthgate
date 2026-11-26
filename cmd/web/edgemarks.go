package main

// Edge files marked by what home observes (P8, decision B9). Without SSH the
// user copies the edge files by hand and says so. Some copies show at home:
//
//   - handshake: the tunnel completes a handshake after wg0.conf's keys
//     changed. Only an edge holding the new keys can answer home's new ones.
//   - port: a visitor-style probe gets through on the new edge.https_port, so
//     the edge's docker-compose.yml publishes it.
//   - agent: the gateway reaches a new agent's port through the tunnel, which
//     takes the edge's nginx.conf listener and its firewall.sh rule.
//
// With an SSH poll, a file whose checksum on the edge is the bundle's is
// marked too (by "poll"). Everything else waits for "I've copied them".
//
// The check runs after each store change that carries a sample (the sampler's
// rounds), from startMonitoring. A sample counts only while it is fresh under
// the monitoring settings (B11) and was taken after the file changed. Marks go
// through markEdgeCopied, so a file is never marked twice, and each mark is
// one edge.files_seen event (edge.files_copied for the poll).
//
// What a file "changed" from is the content it had when it was last marked,
// remembered in edge-onedge.json in web-data (L7), so a restart keeps it. With
// no usable record (missing, corrupt), a file already waiting
// has no such content, so it waits for the user.

import (
	"context"
	"encoding/json"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
)

// Who marked a file when home observed its effect (monitor.Event.By).
const (
	seenByHandshake = "handshake"
	seenByPort      = "port"
	seenByAgent     = "agent"
)

// edgeMarkKind is the event kind of a mark made by by: observed effects are
// "seen", the rest (the user, a push, the poll) "copied".
func edgeMarkKind(by string) monitor.EventKind {
	switch by {
	case seenByHandshake, seenByPort, seenByAgent:
		return monitor.EventEdgeFilesSeen
	}
	return monitor.EventEdgeFilesCopied
}

const (
	pathCompose  = "docker-compose.yml"
	pathNginx    = "proxy/nginx.conf"
	pathFirewall = "tunnel/firewall.sh"
	pathWG       = "tunnel/wg0.conf"
)

// runEdgeMarks checks after every store change that carries a sample, until
// ctx ends.
func (s *server) runEdgeMarks(ctx context.Context) {
	if s.store == nil {
		return
	}
	m := newEdgeMarker(s)
	changes := s.store.Watch(ctx)
	m.check()
	for c := range changes {
		if c.Has(monitor.ChangeProbe | monitor.ChangeGateway | monitor.ChangeEdge) {
			m.check()
		}
	}
}

// edgeMarker is the memory between checks. One goroutine uses it.
type edgeMarker struct {
	s *server
	// onEdge is each file's content when it was last not waiting: what the
	// VPS has, as far as we know.
	onEdge map[string][]byte
	// seen is the checksum of each waiting file as of the last check, and
	// since is when it got that content.
	seen  map[string]string
	since map[string]time.Time
	// logged is when each file's failed mark was last logged.
	logged map[string]time.Time
	dirty  bool // onEdge differs from edge-onedge.json
}

func newEdgeMarker(s *server) *edgeMarker {
	m := &edgeMarker{s: s, onEdge: map[string][]byte{}, seen: map[string]string{}, since: map[string]time.Time{}, logged: map[string]time.Time{}}
	m.load()
	return m
}

// L7: the baseline survives a restart. It holds edge file content with the
// values of wg0.conf's key lines replaced by their SHA-256 (redactKeys, done in
// remember, so memory and file agree). Still mode 0600 and never
// logged.
const (
	fileEdgeOnEdge = "edge-onedge.json"
	maxEdgeOnEdge  = 1 << 20
)

type edgeOnEdgeRecord struct {
	Files map[string][]byte `json:"files"` // base64 in JSON
}

// load restores onEdge. A missing, oversized or corrupt record, and entries
// for unknown paths, are ignored.
func (m *edgeMarker) load() {
	if m.s.state == nil {
		return
	}
	f, err := m.s.state.Open(fileEdgeOnEdge)
	if err != nil {
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxEdgeOnEdge+1))
	if err != nil || len(data) > maxEdgeOnEdge {
		return
	}
	var rec edgeOnEdgeRecord
	if json.Unmarshal(data, &rec) != nil {
		return
	}
	for p, c := range rec.Files {
		if _, ok := edgeFileByPath(p); ok {
			m.onEdge[p] = c
		}
	}
}

// persist writes onEdge when remember changed it since the last write.
func (m *edgeMarker) persist() {
	if !m.dirty || m.s.state == nil {
		return
	}
	data, err := json.Marshal(edgeOnEdgeRecord{Files: m.onEdge})
	if err == nil {
		err = writeFileAtomic(m.s.state, fileEdgeOnEdge, data, 0o600)
	}
	if err != nil {
		m.logFailure([]string{fileEdgeOnEdge}, err) // the next check tries again
		return
	}
	m.dirty = false
}

// remember records p's content as what the edge has.
func (m *edgeMarker) remember(p string, content []byte) {
	content = redactKeys(content)
	if old, ok := m.onEdge[p]; !ok || string(old) != string(content) {
		m.onEdge[p] = content
		m.dirty = true
	}
}

func (m *edgeMarker) settings() monitor.Settings {
	if m.s.control != nil {
		return m.s.control.Settings()
	}
	return monitor.DefaultSettings()
}

// check marks the waiting files whose effect home sees now.
func (m *edgeMarker) check() {
	s := m.s
	bundle, err := s.readEdgeFiles()
	if err != nil {
		return
	}
	now := s.now()
	waiting := s.edgeStale(bundle) // also takes an SSH push's word for it
	m.track(bundle, waiting, now)
	defer m.persist()
	if len(waiting) == 0 {
		return
	}
	set := m.settings()

	// SSH: the edge's own checksums.
	if es, ok := s.store.LatestEdge(); ok && es.Installed && !set.Stale(monitor.SourceEdge, es.At, now) {
		var same []string
		for _, p := range waiting {
			if sum, ok := es.Files[p]; ok && sum == sha256Hex(bundle[p].Content) {
				same = append(same, p)
			}
		}
		m.mark(bundle, same, markedByPoll)
		waiting = slices.DeleteFunc(waiting, func(p string) bool { return slices.Contains(same, p) })
		if len(waiting) == 0 {
			return
		}
	}

	m.mark(bundle, m.byHandshake(bundle, waiting, set, now), seenByHandshake)
	m.mark(bundle, m.byPort(bundle, waiting, set, now), seenByPort)
	m.mark(bundle, m.byAgent(bundle, waiting, set, now), seenByAgent)
}

func (m *edgeMarker) mark(bundle render.Files, paths []string, by string) {
	if len(paths) == 0 {
		return
	}
	slices.Sort(paths)
	if _, err := m.s.markEdgeCopied(bundle, paths, by); err != nil {
		m.logFailure(paths, err) // the next check tries again
		return
	}
	for _, p := range paths {
		m.remember(p, bundle[p].Content)
		delete(m.seen, p)
		delete(m.since, p)
	}
}

// track remembers the content of every file that isn't waiting, and since
// when each waiting one has had its current content.
func (m *edgeMarker) track(bundle render.Files, waiting []string, now time.Time) {
	for p, f := range bundle {
		if !slices.Contains(waiting, p) {
			m.remember(p, f.Content)
			delete(m.seen, p)
			delete(m.since, p)
			continue
		}
		if sum := sha256Hex(f.Content); m.seen[p] != sum {
			m.seen[p], m.since[p] = sum, now
		}
	}
}

// changedAt is when p got its waiting content: when it was first seen so, or
// when Apply recorded the change, if later.
func (m *edgeMarker) changedAt(p string, now time.Time) time.Time {
	at := m.since[p]
	for _, e := range m.s.store.Events(at.Add(-time.Hour), now.Add(time.Second)) {
		if e.Kind == monitor.EventEdgeFilesChanged && slices.Contains(e.Files, p) && e.At.After(at) {
			at = e.At
		}
	}
	return at
}

var (
	reKeyLine   = regexp.MustCompile(`(?m)^(?:PrivateKey|PublicKey|PresharedKey)\s*=.*\n?`)
	reHTTPSPort = regexp.MustCompile(`"(\d+):443"`)
	reNginxPort = regexp.MustCompile(`(?m)^\s*listen\s+[0-9.]+:(\d+);`)
	reFWPort    = regexp.MustCompile(`(?m)-d \S+ -p tcp --dport (\d+) -j ACCEPT`)
)

// onlyKeysChanged: the keys of two wg0.conf texts differ and nothing else does.
func onlyKeysChanged(was, now []byte) bool {
	return string(reKeyLine.ReplaceAll(was, nil)) == string(reKeyLine.ReplaceAll(now, nil)) &&
		string(reKeyLine.Find(was)) != "" &&
		!slices.EqualFunc(reKeyLine.FindAll(was, -1), reKeyLine.FindAll(now, -1), func(a, b []byte) bool { return string(a) == string(b) })
}

func firstPort(re *regexp.Regexp, b []byte) int {
	if m := re.FindSubmatch(b); m != nil {
		n, _ := strconv.Atoi(string(m[1]))
		return n
	}
	return 0
}

func portSet(re *regexp.Regexp, b []byte) []int {
	var out []int
	for _, m := range re.FindAllSubmatch(b, -1) {
		if n, err := strconv.Atoi(string(m[1])); err == nil {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// addedPorts returns the ports in now that were not in was, and false when a
// port went away too: then the change is more than a new agent.
func addedPorts(re *regexp.Regexp, was, now []byte) ([]int, bool) {
	before, after := portSet(re, was), portSet(re, now)
	for _, p := range before {
		if !slices.Contains(after, p) {
			return nil, false
		}
	}
	var added []int
	for _, p := range after {
		if !slices.Contains(before, p) {
			added = append(added, p)
		}
	}
	return added, true
}

// freshGateway returns the latest gateway sample when it is current.
func (m *edgeMarker) freshGateway(set monitor.Settings, now time.Time) (monitor.GatewaySample, bool) {
	g, ok := m.s.store.LatestGateway()
	if !ok || g.Stale || set.Stale(monitor.SourceGateway, g.At, now) {
		return g, false
	}
	return g, true
}

func (m *edgeMarker) byHandshake(bundle render.Files, waiting []string, set monitor.Settings, now time.Time) []string {
	was, known := m.onEdge[pathWG]
	if !slices.Contains(waiting, pathWG) || !known || !onlyKeysChanged(was, redactKeys(bundle[pathWG].Content)) {
		return nil
	}
	g, ok := m.freshGateway(set, now)
	if !ok || !g.WG0Up || !g.HasHandshake {
		return nil
	}
	age := g.HandshakeAge + now.Sub(g.Written)
	if age > project.MaxHandshakeAge || !g.Written.Add(-g.HandshakeAge).After(m.changedAt(pathWG, now)) {
		return nil
	}
	return []string{pathWG}
}

func (m *edgeMarker) byPort(bundle render.Files, waiting []string, set monitor.Settings, now time.Time) []string {
	was, known := m.onEdge[pathCompose]
	if !slices.Contains(waiting, pathCompose) || !known {
		return nil
	}
	port := firstPort(reHTTPSPort, bundle[pathCompose].Content)
	if port == 0 || port == firstPort(reHTTPSPort, was) {
		return nil
	}
	cfg, err := readConfig(m.s.dir)
	if err != nil || cfg.HTTPSPort != port { // the probe dials the configured port
		return nil
	}
	since := m.changedAt(pathCompose, now)
	for _, pub := range cfg.Publish {
		p, ok := m.s.store.LatestProbe(pub.Hostname)
		if ok && p.Up && p.At.After(since) && !set.Stale(monitor.SourceProbe, p.At, now) {
			return []string{pathCompose}
		}
	}
	return nil
}

func (m *edgeMarker) byAgent(bundle render.Files, waiting []string, set monitor.Settings, now time.Time) []string {
	g, ok := m.freshGateway(set, now)
	if !ok || !g.WG0Up || monitor.Stale(g.AgentsAt, now, monitor.AgentProbeInterval) {
		return nil
	}
	var out []string
	for _, f := range []struct {
		path string
		re   *regexp.Regexp
	}{{pathNginx, reNginxPort}, {pathFirewall, reFWPort}} {
		was, known := m.onEdge[f.path]
		if !slices.Contains(waiting, f.path) || !known {
			continue
		}
		added, pure := addedPorts(f.re, was, bundle[f.path].Content)
		if !pure || len(added) == 0 || !g.AgentsAt.After(m.changedAt(f.path, now)) {
			continue
		}
		answering := true
		for _, port := range added {
			if !slices.ContainsFunc(g.Agents, func(a monitor.AgentPort) bool { return a.Port == port && a.Open }) {
				answering = false
			}
		}
		if answering {
			out = append(out, f.path)
		}
	}
	return out
}

// logFailure logs a failed mark, at most once per file per minute.
func (m *edgeMarker) logFailure(paths []string, err error) {
	if m.s.log == nil {
		return
	}
	now := m.s.now()
	var fresh []string
	for _, p := range paths {
		if t, ok := m.logged[p]; !ok || now.Sub(t) >= time.Minute {
			m.logged[p] = now
			fresh = append(fresh, p)
		}
	}
	if len(fresh) > 0 {
		m.s.log.Printf("marking edge files as copied (%s): %v", strings.Join(fresh, ", "), err)
	}
}

var reKeyValue = regexp.MustCompile(`(?m)^((?:PrivateKey|PublicKey|PresharedKey)\s*=\s*)(.*)$`)

// redactKeys replaces the value of every key line with "sha256:<hex of the
// value>", so a baseline can be kept and saved without key material, and two
// texts differ in a key line exactly when their keys differ. Only wg0.conf has
// such lines among the edge files.
func redactKeys(b []byte) []byte {
	return reKeyValue.ReplaceAllFunc(b, func(line []byte) []byte {
		m := reKeyValue.FindSubmatch(line)
		return append(append([]byte{}, m[1]...), "sha256:"+sha256Hex(m[2])...)
	})
}
