package project

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
)

func TestParseEdgeState(t *testing.T) {
	st := ParseEdgeState("::absent\n")
	if st.Installed || len(st.Files) != 0 || len(st.Running) != 0 {
		t.Errorf("absent edge = %+v", st)
	}

	// CRLF, a binary-mode "*" marker, a line that is not a checksum, a
	// service the edge does not run, and a section the parser does not know.
	st = ParseEdgeState("::files\nabc123  docker-compose.yml\r\ndef456 *nginx.conf\nXYZ  evil.conf\n" +
		"::running\nwireguard\nmalware\n::later\nnginx\n::tunnel\nKEY=\t1700000000\nnow\n1700000042\n")
	if !st.Installed || !st.Running["wireguard"] || st.Running["nginx"] || st.Running["malware"] {
		t.Errorf("running = %v", st.Running)
	}
	if len(st.Files) != 2 || st.Files["docker-compose.yml"] != "abc123" || st.Files["nginx.conf"] != "def456" {
		t.Errorf("files = %v", st.Files)
	}
	if age, err := st.HandshakeAge(); err != nil || age != 42*time.Second {
		t.Errorf("handshake age = %v, %v", age, err)
	}
	if _, err := (&EdgeState{HandshakeRaw: "garbage"}).HandshakeAge(); err == nil {
		t.Error("garbage handshake output was accepted")
	}
	if _, err := (&EdgeState{}).HandshakeAge(); err == nil {
		t.Error("a wireguard container that did not answer counted as connected")
	}
}

func TestEdgeStateScript(t *testing.T) {
	s, err := EdgeStateScript("hearthgate-edge", []string{"compose.yml", "wireguard/wg0.conf"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"cd \"hearthgate-edge\" 2>/dev/null || { echo ::absent; exit 0; }\n",
		"test -f compose.yml || { echo ::absent; exit 0; }\n",
		"sha256sum /dev/null compose.yml wireguard/wg0.conf 2>/dev/null\n",
		"docker compose exec -T wireguard sh -c",
		"date +%s",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "tunnel sh") || strings.Contains(s, "docker-compose.yml") {
		t.Errorf("script still names the old stack:\n%s", s)
	}
}

// CH3: no value reaches the poll's shell line unchecked. A hostile edge.dir
// or bundle path makes no script, and the fake edge runs nothing.
func TestEdgeStateScriptRefusesHostile(t *testing.T) {
	for _, dir := range []string{"", "a b", "x;reboot", "$(id)", "`id`", "a\"b", "a'b", "-rf", "../etc", "a/../b", "a\nb", strings.Repeat("a", 129)} {
		if s, err := EdgeStateScript(dir, nil); err == nil {
			t.Errorf("dir %q made a script:\n%s", dir, s)
		}
		f := &fakeEdge{}
		cfg := &config.Config{SSH: "me@198.51.100.7", EdgeDir: dir}
		if _, err := PollEdge(context.Background(), f, cfg, nil); err == nil || len(f.scripts) != 0 {
			t.Errorf("PollEdge with dir %q: %v, ran %q", dir, err, f.scripts)
		}
	}
	for _, p := range []string{"", "a b", "x;reboot", "$(id)", "`id`", "-n", "/etc/shadow", "../x", "a/../../x", "a\nb", "a|b", "*", strings.Repeat("a", 256)} {
		if s, err := EdgeStateScript("hearthgate-edge", []string{"compose.yml", p}); err == nil {
			t.Errorf("path %q made a script:\n%s", p, s)
		}
		f := &fakeEdge{}
		cfg := &config.Config{SSH: "me@198.51.100.7", EdgeDir: "hearthgate-edge"}
		if _, err := QueryEdge(context.Background(), f, cfg, []string{p}); err == nil || len(f.scripts) != 0 {
			t.Errorf("QueryEdge with path %q: %v, ran %q", p, err, f.scripts)
		}
	}
	for _, p := range []string{"compose.yml", "nginx/nginx.conf", "wireguard/edge-noflush.rules", "a.b/c_d-e"} {
		if _, err := EdgeStateScript("dir/sub.d_x-y", []string{p}); err != nil {
			t.Errorf("path %q refused: %v", p, err)
		}
	}
}

func TestDiffering(t *testing.T) {
	bundle := render.Files{"a": {Content: []byte("abc")}, "b": {Content: []byte("x")}}
	sums := map[string]string{"a": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "b": "wrong"}
	if got := Differing(bundle, sums); len(got) != 1 || got[0] != "b" {
		t.Errorf("Differing = %v", got)
	}
	if got := Differing(bundle, nil); len(got) != 2 || got[0] != "a" {
		t.Errorf("Differing with nothing on the edge = %v", got)
	}
}

// fakeEdge answers QueryEdge without ssh.
type fakeEdge struct {
	out     string
	scripts []string
}

func (f *fakeEdge) Run(_ context.Context, script string, _ io.Reader) ([]byte, error) {
	f.scripts = append(f.scripts, script)
	return []byte(f.out), nil
}

func (f *fakeEdge) Compose(context.Context, string) ([]byte, error) {
	return nil, errors.New("not expected")
}

func TestQueryEdge(t *testing.T) {
	cfg := &config.Config{SSH: "me@198.51.100.7", EdgeDir: "hearthgate"}
	f := &fakeEdge{out: "::files\n::running\nnginx\nproxy\n"}
	st, err := QueryEdge(context.Background(), f, cfg, []string{"compose.yml"})
	if err != nil || !st.Installed || !st.Running["nginx"] || st.Running["proxy"] {
		t.Fatalf("QueryEdge = %+v, %v", st, err)
	}
	if want, _ := EdgeStateScript("hearthgate", []string{"compose.yml"}); len(f.scripts) != 1 || f.scripts[0] != want {
		t.Errorf("ran %q", f.scripts)
	}

	// Without edge.ssh nothing runs.
	f = &fakeEdge{}
	if _, err := QueryEdge(context.Background(), f, &config.Config{EdgeDir: "hearthgate"}, nil); err == nil || len(f.scripts) != 0 {
		t.Errorf("QueryEdge without edge.ssh: %v, ran %q", err, f.scripts)
	}
}

// The service and line count reach the remote shell, so anything but the
// two services and a bounded number is refused before it gets there.
func TestValidateLogs(t *testing.T) {
	for _, ok := range []struct {
		service string
		tail    int
	}{{"", 0}, {"wireguard", 50}, {"nginx", MaxLogTail}} {
		if err := ValidateLogs(ok.service, ok.tail); err != nil {
			t.Errorf("ValidateLogs(%q, %d) = %v", ok.service, ok.tail, err)
		}
	}
	for _, bad := range []struct {
		service string
		tail    int
	}{{"nginx; rm -rf /", 5}, {"tunnel", 5}, {"proxy", 5}, {"wireguard ", 5}, {"caddy", 5}, {"", -1}, {"", MaxLogTail + 1}} {
		if err := ValidateLogs(bad.service, bad.tail); err == nil {
			t.Errorf("ValidateLogs(%q, %d) accepted", bad.service, bad.tail)
		}
	}
	err := EdgeLogs(context.Background(), nil, &config.Config{SSH: "me@198.51.100.7"}, "x; reboot", 5, false, nil)
	if err == nil || !strings.Contains(err.Error(), "unknown service") {
		t.Errorf("EdgeLogs with a bad service = %v", err)
	}
}

func TestEdgeOperationsNeedSSH(t *testing.T) {
	cfg := &config.Config{EdgeDir: "hearthgate"}
	var events []Event
	p := Progress(func(e Event) { events = append(events, e) })
	ctx := context.Background()
	for name, err := range map[string]error{
		"up":      EdgeUp(ctx, nil, cfg, p),
		"down":    EdgeDown(ctx, nil, cfg, p),
		"restart": EdgeRestart(ctx, nil, cfg, p),
		"logs":    EdgeLogs(ctx, nil, cfg, "", 5, false, p),
		"push":    Push(ctx, nil, cfg, render.Files{}, p),
		"wait":    WaitForTunnel(ctx, nil, cfg, time.Second, p),
	} {
		if !errors.Is(err, errEdgeNoSSH) {
			t.Errorf("%s without edge.ssh = %v", name, err)
		}
	}
	if len(events) != 0 {
		t.Errorf("operations that could not run reported %v", events)
	}
}

func TestEventWriter(t *testing.T) {
	var got []Event
	w := &eventWriter{p: func(e Event) { got = append(got, e) }, step: "push"}
	io.WriteString(w, "Permission denied\nhalf a \x1b[2Jline")
	if len(got) != 1 {
		t.Fatalf("events before flush = %v", got)
	}
	w.flush()
	want := []Event{
		{Kind: EventLog, Step: "push", Text: "Permission denied", Edge: true},
		{Kind: EventLog, Step: "push", Text: "half a [2Jline", Edge: true},
	}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("events = %+v\nwant %+v", got, want)
	}
}

func TestClientKeySources(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{SSH: "me@198.51.100.7", SSHPort: 2222, EdgeDir: "hearthgate"}
	keys := KeySource{KeyDir: "/data/web", KeyDirName: "web-data"}
	c := (&Project{Dir: dir}).Client(cfg, keys, nil)
	defer c.Close()
	if c.Target != cfg.SSH || c.Port != 2222 || c.Dir != "hearthgate" ||
		c.KnownHosts != filepath.Join(dir, "generated", "known_hosts") ||
		c.KeyDir != keys.KeyDir || c.KeyDirName != keys.KeyDirName || c.Stderr != nil {
		t.Errorf("client = %+v", c)
	}
	// The web UI's known_hosts is in its data folder.
	keys.KnownHosts = "/data/known_hosts"
	if c := (&Project{Dir: dir}).Client(cfg, keys, nil); c.KnownHosts != keys.KnownHosts {
		t.Errorf("known_hosts = %q", c.KnownHosts)
	}
}

func TestBundle(t *testing.T) {
	files := render.Files{
		render.EdgeDir + "docker-compose.yml": {Content: []byte("services: {}\n"), Mode: 0o644},
		render.EdgeDir + "tunnel/wg0.conf":    {Content: []byte("[Interface]\n"), Mode: 0o600},
		render.HomeDir + "Caddyfile":          {Content: []byte("home only\n"), Mode: 0o644},
	}
	data, err := Bundle(files, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	again, _ := Bundle(files, time.Unix(1700000000, 0))
	if !bytes.Equal(data, again) {
		t.Error("the same files bundled twice differ")
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, hdr.Name)
	}
	if strings.Join(names, " ") != "docker-compose.yml tunnel/wg0.conf" {
		t.Errorf("bundle holds %v, want only the edge files relative to %s", names, render.EdgeDir)
	}
}
