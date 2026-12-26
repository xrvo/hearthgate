package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

const edgeTestConfig = `# Hearthgate configuration
edge:
  address: 198.51.100.7
  # where the edge lives on the VPS
publish:
  photos.example.net: immich-server:2283
`

const edgeTestTarget = "ubuntu@198.51.100.7"

// A host key line as ssh writes it to known_hosts on first contact.
const edgeTestHostKey = "198.51.100.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

// edgeHarness is a signed-in harness over a project set up from
// edgeTestConfig (with edge.ssh when ssh), whose edge operations are fakes
// that record their calls, and whose store records events.
type edgeHarness struct {
	*harness
	token, csrfToken string
	dir              string
	store            *edgeStore

	mu    sync.Mutex
	calls []string
	// What the fakes do.
	preflight func(c *remote.Client) []project.Finding
	// hostKey is the VPS's host key as a known_hosts line (edgeTestHostKey
	// when ""); capture, when set, replaces the first contact altogether.
	hostKey   string
	capture   func(c *remote.Client) (*remote.HostKey, error)
	logLines  []string
	edgeState *project.EdgeState
	pushed    render.Files
}

// edgeStore is a monitor.Reader that records events and has one edge poll.
type edgeStore struct {
	eventRecorder
	edge   monitor.EdgeSample
	hasEdg bool
}

func (s *edgeStore) LatestEdge() (monitor.EdgeSample, bool) { return s.edge, s.hasEdg }

func newEdgeHarness(t *testing.T, ssh bool) *edgeHarness {
	t.Helper()
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "linuxserver/wireguard:9.9.99999999")
	t.Setenv("HEARTHGATE_NGINX_IMAGE", "nginx:9.98-alpine")
	h := newHarness(t)
	e := &edgeHarness{harness: h, dir: h.s.dir, store: &edgeStore{}}
	e.store.Reader = noStore{} // the Edge page reads the store
	doc := edgeTestConfig
	if ssh {
		doc = strings.Replace(doc, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh:\n    user: ubuntu\n", 1)
	}
	setUpRendered(t, h.s, doc)
	if err := os.WriteFile(filepath.Join(e.dir, "hearthgate.yml"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	h.s.store = e.store
	h.s.ops.apply.waitHome = func(context.Context, *opsState, time.Time, project.Progress) {}
	e.edgeState = &project.EdgeState{Installed: true, Running: map[string]bool{"wireguard": true, "nginx": true}}
	e.fakeSteps()
	e.token = h.claim()
	e.csrfToken = h.csrf(e.token)
	return e
}

func (e *edgeHarness) call(c string) {
	e.mu.Lock()
	e.calls = append(e.calls, c)
	e.mu.Unlock()
}

func (e *edgeHarness) callList() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.calls)
}

func (e *edgeHarness) fakeSteps() {
	e.s.edge().steps = edgeSteps{
		compose: func(ctx context.Context, c *remote.Client, cfg *config.Settings, p project.Progress, action string) error {
			e.call("compose " + action + " " + c.Target)
			return nil
		},
		send: func(ctx context.Context, c *remote.Client, cfg *config.Settings, files render.Files, _ project.EdgeOwner, step string, p project.Progress) (*project.EdgeSend, error) {
			e.call("send " + step + " " + c.Target)
			e.mu.Lock()
			e.pushed = files
			e.mu.Unlock()
			return &project.EdgeSend{Install: true, Sent: files.Paths(), Actions: []render.Action{render.ActionEdgeUp}, Copied: true}, nil
		},
		waitTunnel: func(context.Context, *remote.Client, *config.Settings, time.Duration, project.Progress) error {
			e.call("wait-tunnel")
			return nil
		},
		logs: func(ctx context.Context, c *remote.Client, cfg *config.Settings, service string, tail int, p project.Progress) error {
			e.call("logs " + service)
			p.Emit(project.Event{Kind: project.EventStep, Step: "edge-logs", Title: "Edge logs"})
			for _, l := range e.logLines {
				p.Emit(project.Event{Kind: project.EventLog, Step: "edge-logs", Text: l, Edge: true})
			}
			return nil
		},
		query: func(ctx context.Context, c *remote.Client, cfg *config.Settings, paths []string) (*project.EdgeState, error) {
			e.call("query")
			return e.edgeState, nil
		},
		preflight: func(ctx context.Context, c *remote.Client, cfg *config.Settings, on func(project.Finding)) []project.Finding {
			e.call("preflight " + c.Target)
			var fs []project.Finding
			if e.preflight != nil {
				fs = e.preflight(c)
			}
			for _, f := range fs {
				on(f)
			}
			return fs
		},
		probeHome: func(ctx context.Context, c *remote.Client, cfg *config.Settings, on func(project.Finding)) []project.Finding {
			e.call("probe-home")
			return nil
		},
		capture: func(ctx context.Context, c *remote.Client) (*remote.HostKey, error) {
			e.call("capture " + c.Target)
			if e.capture != nil {
				return e.capture(c)
			}
			line := e.hostKey
			if line == "" {
				line = edgeTestHostKey
			}
			return fakeCapture(c, line)
		},
		public: func(ctx context.Context, cfg *config.Settings, p project.Progress) { e.call("public") },
	}
}

func (e *edgeHarness) post(path string, form url.Values) *httptest.ResponseRecorder {
	e.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set(csrfField, e.csrfToken)
	return e.request("POST", path, e.token, form)
}

// postOp posts an action that starts an operation, and waits for it.
func (e *edgeHarness) postOp(path string, form url.Values) *opRun {
	e.t.Helper()
	w := e.post(path, form)
	if w.Code != http.StatusSeeOther {
		e.t.Fatalf("%s: %d\n%s", path, w.Code, w.Body)
	}
	e.s.ops.wg.Wait()
	e.s.ops.mu.Lock()
	defer e.s.ops.mu.Unlock()
	if e.s.ops.cur == nil {
		e.t.Fatalf("%s started no operation", path)
	}
	r := *e.s.ops.cur
	r.Lines = slices.Clone(r.Lines)
	return &r
}

func (e *edgeHarness) page(query string) string {
	e.t.Helper()
	w := e.get("/edge"+query, e.token)
	if w.Code != http.StatusOK {
		e.t.Fatalf("/edge%s: %d\n%s", query, w.Code, w.Body)
	}
	for _, p := range inlineProblems(w.Body.String()) {
		e.t.Errorf("/edge%s: %s", query, p)
	}
	return w.Body.String()
}

func (e *edgeHarness) readFile(rel string) string {
	data, err := os.ReadFile(filepath.Join(e.dir, filepath.FromSlash(rel)))
	if err != nil && !os.IsNotExist(err) {
		e.t.Fatal(err)
	}
	return string(data)
}

func (e *edgeHarness) stale() []string {
	e.t.Helper()
	bundle, err := e.s.readEdgeFiles()
	if err != nil {
		e.t.Fatal(err)
	}
	return e.s.edgeStale(bundle)
}

func (e *edgeHarness) bundleHash() string {
	e.t.Helper()
	bundle, err := e.s.readEdgeFiles()
	if err != nil {
		e.t.Fatal(err)
	}
	return bundle.Hash()
}

func (e *edgeHarness) savedState() *state.State {
	e.t.Helper()
	st, err := e.s.ops.project().LoadState()
	if err != nil {
		e.t.Fatal(err)
	}
	return st
}

// ---------------------------------------------------------------------------

// The edge files the page lists are the renderer's, with its modes.
func TestEdgeFilesMatchTheRenderer(t *testing.T) {
	e := newEdgeHarness(t, false)
	pd, err := e.s.ops.compute()
	if err != nil {
		t.Fatal(err)
	}
	edge := pd.plan.Files.WithPrefix(render.EdgePrefix)
	var want, got []string
	for _, p := range edge.Paths() {
		want = append(want, p+" "+edge[p].Mode.String())
	}
	for _, f := range edgeFiles {
		got = append(got, f.Path+" "+f.Mode.String())
	}
	slices.Sort(got)
	wantStrings(t, "edge files", got, want)
	// What the wizard kept is what Apply renders now.
	kept, err := e.s.readEdgeFiles()
	if err != nil || kept.Hash() != edge.Hash() {
		t.Errorf("edge-applied.json differs from the render: %v", err)
	}
}

// setApplied replaces one kept edge file, as a new Apply would.
func (e *edgeHarness) setApplied(path string, content []byte) {
	e.t.Helper()
	files, err := e.s.readEdgeFiles()
	if err != nil {
		e.t.Fatal(err)
	}
	all := render.Files{}
	for p, f := range files {
		all[render.EdgePrefix+p] = f
	}
	all[render.EdgePrefix+path] = render.File{Content: content, Mode: render.EdgeFileMode}
	if err := e.s.saveEdgeApplied(all); err != nil {
		e.t.Fatal(err)
	}
}

// Plan A Verification: the edge file view hides keys by default.
func TestEdgeKeysHiddenByDefault(t *testing.T) {
	e := newEdgeHarness(t, false)
	st := e.savedState()
	secrets := []string{htmlText(st.EdgePrivate), htmlText(st.Preshared), htmlText(st.HomePrivate)}
	for _, q := range []string{"", "?file=wireguard/wg0.conf", "?file=compose.yml&keys=1", "?keys=1"} {
		body := e.page(q)
		for _, k := range secrets {
			if strings.Contains(body, k) {
				t.Errorf("/edge%s shows a key", q)
			}
		}
	}
	body := e.page("?file=wireguard/wg0.conf")
	if !strings.Contains(body, "PrivateKey = &lt;redacted") || !strings.Contains(body, "Show the keys") {
		t.Errorf("wg0.conf isn't shown redacted with a Show the keys link:\n%s", body)
	}
	body = e.page("?file=wireguard/wg0.conf&keys=1")
	if !strings.Contains(body, htmlText(st.EdgePrivate)) || !strings.Contains(body, htmlText(st.Preshared)) {
		t.Error("Show the keys doesn't show the edge's keys")
	}
	if strings.Contains(body, htmlText(st.HomePrivate)) {
		t.Error("the home private key is shown")
	}
	if w := e.get("/edge?file=wireguard/wg0.conf&keys=1", e.token); w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control %q", w.Header().Get("Cache-Control"))
	}
	// A file name from the request reaches nothing but the allowlist.
	if body := e.page("?file=../state.json&keys=1"); strings.Contains(body, htmlText(st.HomePrivate)) || strings.Contains(body, "fileb") {
		t.Error("an unknown file was opened")
	}
	// Without a session: sign in first, keys or not.
	for _, p := range []string{"/edge?file=wireguard/wg0.conf&keys=1", "/edge/bundle"} {
		wantRedirect(t, e.get(p, ""), "/login")
	}
}

// The download is project.BundleEdge of the kept edge files: the four files
// at their modes, under their directories.
func TestEdgeBundleIsTheKeptFiles(t *testing.T) {
	e := newEdgeHarness(t, false)
	w := e.get("/edge/bundle", e.token)
	wantStatus(t, w, http.StatusOK)
	if ct, cd := w.Header().Get("Content-Type"), w.Header().Get("Content-Disposition"); ct != "application/gzip" || !strings.Contains(cd, `filename="hearthgate-edge.tar.gz"`) {
		t.Errorf("headers %q %q", ct, cd)
	}
	pd, err := e.s.ops.compute()
	if err != nil {
		t.Fatal(err)
	}
	want, err := project.BundleEdge(pd.plan.Files, e.s.now())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.Body.Bytes(), want) {
		t.Errorf("the download (%d bytes) differs from BundleEdge (%d bytes)", w.Body.Len(), len(want))
	}
}

// Plan A Verification: edge-copied.json marks exactly the files that changed.
func TestEdgeCopiedMarksExactlyTheChangedFiles(t *testing.T) {
	e := newEdgeHarness(t, false)
	all := []string{"compose.yml", "wireguard/wg0.conf", "wireguard/edge-noflush.rules", "nginx/nginx.conf"}
	wantStrings(t, "never copied", e.stale(), all)
	if body := e.page(""); !strings.Contains(body, "The edge needs updating") || !strings.Contains(body, "docker compose up -d --remove-orphans") {
		t.Errorf("a first install doesn't say the edge needs updating, with up -d:\n%s", body)
	}

	// A form from before a change marks nothing.
	old := e.bundleHash()
	files, _ := e.s.readEdgeFiles()
	orig := files["nginx/nginx.conf"].Content
	e.setApplied("nginx/nginx.conf", append(append([]byte(nil), orig...), "# changed\n"...))
	wantRedirect(t, e.post("/edge/copied", url.Values{"hash": {old}}), "/edge?msg=moved")
	wantStrings(t, "after a stale form", e.stale(), all)

	wantRedirect(t, e.post("/edge/copied", url.Values{"hash": {e.bundleHash()}}), "/edge?msg=copied")
	wantStrings(t, "after Mark it done", e.stale(), nil)
	var rec edgeCopied
	if data, err := os.ReadFile(filepath.Join(e.s.state.Name(), fileEdgeCopied)); err != nil || json.Unmarshal(data, &rec) != nil || len(rec.Files) != 4 {
		t.Fatalf("edge-copied.json: %v %+v", err, rec)
	}
	if body := e.page(""); strings.Contains(body, "Changed: copy it") || strings.Contains(body, "The edge needs updating") {
		t.Error("the page still shows a changed file")
	}

	// One file changes: exactly that one is marked, with its commands.
	e.setApplied("nginx/nginx.conf", orig)
	wantStrings(t, "after nginx.conf changed", e.stale(), []string{"nginx/nginx.conf"})
	body := e.page("")
	if strings.Count(body, "Changed: copy it") != 1 || !strings.Contains(body, "1 edge file changed") ||
		!strings.Contains(body, "docker compose exec -T nginx nginx -s reload") || strings.Contains(body, "docker compose up -d") {
		t.Errorf("the page doesn't mark exactly one file with its commands:\n%s", body)
	}

	// Hostile content in edge-copied.json is ignored, not trusted.
	os.WriteFile(filepath.Join(e.s.state.Name(), fileEdgeCopied), []byte(`{"files":{"../x":{"sha256":"zz"}}}`), 0o600)
	wantStrings(t, "after a corrupt record", e.stale(), all)
	// A damaged edge-applied.json is no edge files, and says so.
	os.WriteFile(filepath.Join(e.s.state.Name(), fileEdgeApplied), []byte(`{"edge_hash":"x","files":{}}`), 0o600)
	if _, err := e.s.readEdgeFiles(); !errors.Is(err, errEdgeAppliedDamaged) || e.s.lastEdgeHash() != "" {
		t.Errorf("a damaged record: %v", err)
	}
}

// Plan A: SSH turns on only after a passed "Test connection" whose host key
// the user confirmed.
func TestEdgeSSHNeedsAPassedTest(t *testing.T) {
	e := newEdgeHarness(t, false)
	sshOf := func() string {
		cfg, err := readConfig(e.dir)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.SSHTarget()
	}

	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?setup=1&msg=test-first")
	if sshOf() != "" {
		t.Fatal("SSH turned on without a test")
	}

	// The setup opens with the key made at start, and the command that
	// authorises it.
	wantRedirect(t, e.post("/edge/ssh/setup", nil), "/edge?setup=1")
	k, err := e.s.readDeployKey()
	if err != nil {
		t.Fatal(err)
	}
	if body := e.page("?setup=1&user=ubuntu"); !strings.Contains(body, htmlText(k.Line)) || !strings.Contains(withoutSpans(body), "ssh ubuntu@198.51.100.7 &#39;umask 077") ||
		!strings.Contains(body, `name="host" value="198.51.100.7"`) || !strings.Contains(body, `name="port" value="22"`) {
		t.Errorf("the setup doesn't show the authorized_keys command and the defaults:\n%s", body)
	}

	// A user, host or port outside the grammar never reaches SSH or the file,
	// and each reports the field that failed.
	for _, tc := range []struct {
		form url.Values
		msg  string
	}{
		{url.Values{"user": {"root -oProxyCommand=x"}}, "bad-user"},
		{url.Values{"user": {"ubuntu@203.0.113.9"}}, "bad-user"},
		{url.Values{"user": {"a\nb"}}, "bad-user"},
		{url.Values{"user": {""}}, "bad-user"},
		{url.Values{"user": {"ubuntu"}, "host": {"-oProxyCommand=x"}}, "bad-host"},
		{url.Values{"user": {"ubuntu"}, "host": {"vps example"}}, "bad-host"},
		{url.Values{"user": {"ubuntu"}, "host": {"fe80::1%eth0"}}, "bad-host"},
		{url.Values{"user": {"ubuntu"}, "port": {"0"}}, "bad-port"},
		{url.Values{"user": {"ubuntu"}, "port": {"70000"}}, "bad-port"},
		{url.Values{"user": {"ubuntu"}, "port": {"22 -v"}}, "bad-port"},
	} {
		wantRedirect(t, e.post("/edge/ssh/test", tc.form), "/edge?setup=1&msg="+tc.msg)
	}
	wantAll(t, "bad-host note", e.page("?setup=1&msg=bad-host"), "isn’t an address SSH can reach")
	wantAll(t, "bad-port note", e.page("?setup=1&msg=bad-port"), "isn’t an SSH port")
	if len(e.callList()) > 0 {
		t.Fatalf("ssh ran: %v", e.callList())
	}

	// First contact: the test pins the host key the VPS presents, shows it as
	// information, and signs in with it in the same run. A failed preflight
	// doesn't let SSH on.
	e.preflight = func(c *remote.Client) []project.Finding {
		return []project.Finding{{Status: project.StatusFail, Message: "the VPS is not ready"}}
	}
	if r := e.postOp("/edge/ssh/test", url.Values{"user": {"ubuntu"}}); r.OK {
		t.Error("a failed test ended OK")
	}
	if c := e.callList(); !slices.Equal(c, []string{"capture " + edgeTestTarget, "preflight " + edgeTestTarget}) {
		t.Errorf("calls %v", c)
	}
	if got := e.knownHosts(); got != edgeTestHostKey+"\n" {
		t.Errorf("known_hosts: %q", got)
	}
	fp := fpOf(t, edgeTestHostKey)
	if body := e.page(""); !strings.Contains(body, "Pinned the VPS’s host key <span class=\"mono wrap\">"+htmlText(fp)) ||
		strings.Contains(body, "It matches: trust it") || strings.Contains(body, "/edge/ssh/trust") {
		t.Errorf("the pinned key isn't shown as information, or a trust step is:\n%s", body)
	}
	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?setup=1&msg=test-first")

	// With the key pinned, the test signs in, strictly, with Hearthgate's
	// key and known_hosts from its data folder.
	e.preflight = func(c *remote.Client) []project.Finding {
		if c.KnownHosts != e.s.knownHostsPath() {
			t.Errorf("the test's client: %q", c.KnownHosts)
		}
		if c.KeyDir != e.s.state.Name() || c.Target != edgeTestTarget || c.Port != 22 {
			t.Errorf("client %q %q %d", c.KeyDir, c.Target, c.Port)
		}
		return []project.Finding{{Status: project.StatusOK, Message: "ssh works"}}
	}
	if r := e.postOp("/edge/ssh/test", url.Values{"user": {"ubuntu"}}); !r.OK {
		t.Fatalf("test: %+v", r.Result)
	}

	// Too old a test no longer counts.
	e.advance(sshTestValid + time.Minute)
	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?setup=1&msg=test-first")
	e.advance(-sshTestValid - time.Minute)

	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?msg=ssh-on")
	if sshOf() != edgeTestTarget {
		t.Fatalf("edge.ssh %q", sshOf())
	}
	doc := e.readFile("hearthgate.yml")
	if !strings.Contains(doc, "# where the edge lives on the VPS") || !strings.Contains(doc, "photos.example.net: immich-server:2283") || strings.Contains(doc, "port:") {
		t.Errorf("hearthgate.yml lost its content, or gained a default port:\n%s", doc)
	}
	if body := e.page(""); !strings.Contains(body, "Remote control") || !strings.Contains(body, htmlText(fp)) || strings.Contains(body, "Locked") ||
		!strings.Contains(body, htmlText(k.Line)) {
		t.Errorf("the panel isn't live:\n%s", body)
	}

	// Off removes edge.ssh, keeps the key; on again needs a new test.
	wantRedirect(t, e.post("/edge/ssh/off", nil), "/edge?msg=ssh-off")
	if sshOf() != "" {
		t.Fatal("SSH is still on")
	}
	if _, err := e.s.readDeployKey(); err != nil {
		t.Error("turning SSH off removed the key")
	}
	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?setup=1&msg=test-first")
}

// The SSH host and port can differ from the VPS address and 22; what was
// tested is what is written, and the host key is pinned as [host]:port.
func TestEdgeSSHOtherHostAndPort(t *testing.T) {
	e := newEdgeHarness(t, false)
	e.hostKey = edgeTestHostKey
	q := url.Values{"user": {"admin"}, "host": {"ssh.example.net"}, "port": {"2222"}}
	if r := e.postOp("/edge/ssh/test", q); !r.OK {
		t.Fatalf("test: %+v", r.Result)
	}
	if body := e.page("?setup=1&user=admin&host=ssh.example.net&port=2222"); !strings.Contains(withoutSpans(body), "ssh -p 2222 admin@ssh.example.net") {
		t.Errorf("the command for the other host and port:\n%s", body)
	}
	_, rest, _ := strings.Cut(edgeTestHostKey, " ")
	if got := e.knownHosts(); got != "[ssh.example.net]:2222 "+rest+"\n" {
		t.Errorf("known_hosts %q", got)
	}
	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?msg=ssh-on")
	cfg, err := readConfig(e.dir)
	if err != nil || cfg.SSHTarget() != "admin@ssh.example.net" || cfg.SSHPort() != 2222 || cfg.Edge.Address != "198.51.100.7" {
		t.Errorf("config %+v, %v", cfg, err)
	}
}

// htmlText is s as html/template writes it in text.
func htmlText(s string) string { return strings.ReplaceAll(s, "+", "&#43;") }

// withoutSpans drops the span tags, which mark the parts of the SSH command
// that follow the fields as they are typed, so a test can read the command.
func withoutSpans(s string) string { return spanTag.ReplaceAllString(s, "") }

var spanTag = regexp.MustCompile(`</?span[^>]*>`)

// Plan A Verification: edge logs with HTML, ANSI and huge lines render
// escaped and capped.
func TestEdgeHostileLogLinesRenderInert(t *testing.T) {
	e := newEdgeHarness(t, true)
	e.logLines = []string{
		`<script>alert(1)</script><img src=x onerror=alert(2)>`,
		"\x1b[31mred\x1b[0m and \x1b]8;;https://evil.example/\x07a link\x1b]8;;\x07",
		"nul\x00bell\x07back\bspace\r\x9b2J",
		"[31mleft by remote.Clean[0m",
		strings.Repeat("A", 10000),
		"\xff\xfe broken utf-8",
	}
	wantRedirect(t, e.post("/edge/logs", url.Values{"service": {"redis"}}), "/edge?msg=no-service")
	r := e.postOp("/edge/logs", url.Values{"service": {"wireguard"}})
	if !r.OK {
		t.Fatalf("logs: %+v", r.Result)
	}
	wantStrings(t, "calls", e.callList(), []string{"logs wireguard"})
	body := e.page("")
	start := strings.Index(body, `<pre class="term">`)
	end := strings.Index(body[start:], "</pre>")
	if start < 0 || end < 0 {
		t.Fatalf("no logs shown:\n%s", body)
	}
	logs := body[start+len(`<pre class="term">`) : start+end]
	if !strings.Contains(logs, "&lt;script&gt;alert(1)&lt;/script&gt;&lt;img src=x onerror=alert(2)&gt;") {
		t.Errorf("HTML isn't escaped:\n%s", logs)
	}
	for _, bad := range []string{"<script", "<img", "\x1b", "\x00", "\x07", "\b", "\r", "\x9b", "[31m", "[0m", "evil.example", "\xff"} {
		if strings.Contains(logs, bad) {
			t.Errorf("the logs contain %q:\n%q", bad, logs)
		}
	}
	for _, want := range []string{"red and a link", "nulbellbackspace", "left by remote.Clean"} {
		if !strings.Contains(logs, want) {
			t.Errorf("the logs lost %q:\n%q", want, logs)
		}
	}
	for _, l := range strings.Split(logs, "\n") {
		if n := utf8.RuneCountInString(l); n > opMaxLineRune {
			t.Errorf("a line of %d runes", n)
		}
	}
	// Nothing in the strip's output is HTML either.
	for _, l := range r.Lines {
		if strings.Contains(l.Text, "<script") && !l.Edge {
			t.Errorf("an edge line not marked as edge text: %q", l.Text)
		}
	}
}

// Every edge action runs as an operation, with a client of its own, and
// the stop needs its confirmation.
func TestEdgeActionsRunAsOperations(t *testing.T) {
	e := newEdgeHarness(t, true)
	if r := e.postOp("/edge/restart", nil); r.Kind != "edge-restart" || !r.OK {
		t.Errorf("restart: %+v", r)
	}
	if r := e.postOp("/edge/up", nil); r.Kind != "edge-up" || !r.OK {
		t.Errorf("up: %+v", r)
	}
	wantRedirect(t, e.post("/edge/down", nil), "/edge?confirm=stop&msg=stop-first#stop")
	if body := e.page("?confirm=stop"); !strings.Contains(body, "Every published hostname goes offline: <strong>photos.example.net</strong>") {
		t.Errorf("the stop confirmation doesn't name the hostnames:\n%s", body)
	}
	if r := e.postOp("/edge/down", url.Values{"confirm": {"stop"}}); r.Kind != "edge-down" || !r.OK {
		t.Errorf("down: %+v", r)
	}
	wantStrings(t, "calls", e.callList(), []string{"compose restart " + edgeTestTarget, "compose up " + edgeTestTarget, "compose down " + edgeTestTarget})

	// Install the edge files: the kept files, then the marks.
	e.calls = nil
	if r := e.postOp("/edge/push", nil); !r.OK || r.Kind != "edge-push" {
		t.Fatalf("push: %+v", r)
	}
	wantStrings(t, "calls", e.callList(), []string{"send push " + edgeTestTarget, "wait-tunnel"})
	if len(e.pushed) != 4 {
		t.Errorf("pushed %v", e.pushed.Paths())
	}
	wantStrings(t, "stale after a push", e.stale(), nil)

	// The checks with SSH: configuration, DNS and endpoints, the edge, the
	// home firewall.
	e.calls = nil
	e.edgeState = &project.EdgeState{Installed: true, Running: map[string]bool{"wireguard": true},
		Files: map[string]string{}, HandshakeRaw: "<b>junk</b>"}
	r := e.postOp("/edge/check", nil)
	if r.OK || r.Kind != "check" {
		t.Errorf("checks with a stopped proxy passed: %+v", r)
	}
	wantStrings(t, "calls", e.callList(), []string{"public", "query", "probe-home"})
	body := e.page("")
	for _, want := range []string{"nginx container is not running", "the edge differs from what Hearthgate wrote: 4 files differ", "&lt;b&gt;junk&lt;/b&gt;"} {
		if !strings.Contains(body, want) {
			t.Errorf("the status lacks %q", want)
		}
	}
	if strings.Contains(body, "<b>junk") {
		t.Error("edge text unescaped in the status")
	}

	// One operation at a time.
	gate := make(chan struct{})
	e.s.edge().steps.compose = func(ctx context.Context, c *remote.Client, cfg *config.Settings, p project.Progress, a string) error {
		<-gate
		return nil
	}
	wantRedirect(t, e.post("/edge/restart", nil), "/edge#edge-state")
	wantStatus(t, e.post("/edge/up", nil), http.StatusConflict)
	close(gate)
	e.s.ops.wg.Wait()
}

// Without SSH, the SSH-only actions are refused and the checks skip the
// edge.
func TestEdgeWithoutSSH(t *testing.T) {
	e := newEdgeHarness(t, false)
	for _, p := range []string{"/edge/up", "/edge/down", "/edge/restart", "/edge/push", "/edge/status", "/edge/logs", "/edge/ssh/off"} {
		wantStatus(t, e.post(p, url.Values{"confirm": {"stop"}, "service": {"wireguard"}}), http.StatusConflict)
	}
	body := e.page("")
	for _, want := range []string{"Locked: needs SSH access", "Set up SSH access", "Edge files", "Download all four as a .tar.gz",
		"mkdir -p ~/hearthgate &amp;&amp; chmod 700 ~/hearthgate &amp;&amp; mkdir -p -m 755 ~/hearthgate/wireguard ~/hearthgate/nginx", "tar -xpzf hearthgate-edge.tar.gz -C ~/hearthgate"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	r := e.postOp("/edge/check", nil)
	wantStrings(t, "calls", e.callList(), []string{"public"})
	var skipped bool
	for _, l := range r.Lines {
		skipped = skipped || strings.Contains(l.Text, "SSH access is off, so the edge itself isn't inspected")
	}
	if !skipped {
		t.Errorf("the edge isn't reported skipped: %+v", r.Lines)
	}
	if len(e.store.events) == 0 || e.store.events[len(e.store.events)-1].Operation != "check" {
		t.Errorf("events: %+v", e.store.events)
	}
	// "Mark it done and run the checks" marks the files, then checks.
	r = e.postOp("/edge/copied", url.Values{"hash": {e.bundleHash()}, "check": {"1"}})
	if r.Kind != "check" {
		t.Errorf("ran %q", r.Kind)
	}
	wantStrings(t, "stale", e.stale(), nil)
}

// Decision 18: "Update the edge to match" when the edge runs older images.
func TestEdgeOutdatedImages(t *testing.T) {
	e := newEdgeHarness(t, true)
	if strings.Contains(e.page(""), "Update the edge to match") {
		t.Error("offered without a poll")
	}
	e.store.edge = monitor.EdgeSample{Installed: true, Containers: []monitor.EdgeContainer{
		{Service: "nginx", Running: true, Image: "nginx:9.98-alpine"},
		{Service: "wireguard", Running: true, Image: "linuxserver/wireguard:1.0.20250521"},
	}}
	e.store.hasEdg = true
	body := e.page("")
	if !strings.Contains(body, "Update the edge to match") || !strings.Contains(body, "linuxserver/wireguard:1.0.20250521") || strings.Count(body, "<tr><td><strong>") != 1 {
		t.Errorf("the update offer is wrong:\n%s", body)
	}
	if r := e.postOp("/edge/push", url.Values{"update": {"1"}}); r.Kind != "edge-update" || !r.OK {
		t.Errorf("update: %+v", r)
	}
}

func TestWithEdgeSSH(t *testing.T) {
	doc := []byte(edgeTestConfig)
	out, cfg, err := withEdgeSSH(doc, &config.SSHSettings{User: "ubuntu"})
	if err != nil || cfg.SSHTarget() != edgeTestTarget {
		t.Fatalf("%v %+v", err, cfg)
	}
	if !strings.Contains(string(out), "  ssh:\n    user: ubuntu\n") || !strings.Contains(string(out), "# Hearthgate configuration") || !strings.Contains(string(out), "# where the edge lives on the VPS") {
		t.Errorf("set:\n%s", out)
	}
	withPort, cfg, err := withEdgeSSH(out, &config.SSHSettings{User: "ubuntu", Port: 2222})
	if err != nil || cfg.SSHPort() != 2222 || !strings.Contains(string(withPort), "  ssh:\n    port: 2222\n    user: ubuntu\n") {
		t.Errorf("port: %v\n%s", err, withPort)
	}
	if back, cfg, err := withEdgeSSH(withPort, &config.SSHSettings{User: "ubuntu", Port: 22}); err != nil || cfg.SSHPort() != 22 || strings.Contains(string(back), "port:") {
		t.Errorf("port back to 22: %v\n%s", err, back)
	}
	back, cfg, err := withEdgeSSH(out, nil)
	if err != nil || cfg.Edge.SSH != nil || strings.Contains(string(back), "ssh:") {
		t.Errorf("removed: %v\n%s", err, back)
	}
	for _, bad := range []*config.SSHSettings{
		{User: "root", Host: "host -oProxyCommand=x"},
		{User: "root", Host: "198.51.100.7\nevil: 1"},
		{User: "-oProxyCommand=x"},
		{User: ""},
		{User: "u", Host: "-vps"},
		{User: "u", Dir: "../etc"},
		{User: "ubuntu", Port: -1},
		{User: "ubuntu", Port: 65536},
	} {
		if _, _, err := withEdgeSSH(doc, bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	// Flow style is fine too.
	if _, cfg, err := withEdgeSSH([]byte("edge: {address: 1.2.3.4}\npublish: {a.example.com: app:80}\n"), &config.SSHSettings{User: "u"}); err != nil || cfg.SSHTarget() != "u@1.2.3.4" {
		t.Errorf("flow: %v", err)
	}
}

func TestTopBarControlStaleEdgeFiles(t *testing.T) {
	e := newEdgeHarness(t, false)
	e.s.store = nil
	body := e.get("/hostnames", e.token).Body.String()
	n := len(edgeFiles)
	// The Edge nav badge is gone; the amber top-bar control is the only signal.
	if strings.Contains(body, `class="badge"`) {
		t.Errorf("Edge nav badge should be removed: %q", body)
	}
	wantAll(t, "copy control", body, `class="sync sync-copy"`, `<span>`+plural(n, "file")+` to copy</span>`)

	bundle, err := e.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}
	e.s.markEdgeCopied(bundle, bundle.Paths()[:1], markedByPush)
	wantAll(t, "one copied", e.get("/hostnames", e.token).Body.String(), `<span>`+plural(n-1, "file")+` to copy</span>`)

	e.s.markEdgeCopied(bundle, bundle.Paths(), markedByPush)
	if body := e.get("/hostnames", e.token).Body.String(); strings.Contains(body, `sync-copy`) {
		t.Errorf("copy control with nothing to copy: %q", body)
	}

	// With SSH on, a push installs the files: no copy control.
	s := newEdgeHarness(t, true)
	s.s.store = nil
	if body := s.get("/hostnames", s.token).Body.String(); strings.Contains(body, `sync-copy`) || strings.Contains(body, `class="badge"`) {
		t.Error("copy control or badge with edge.ssh set")
	}
}
