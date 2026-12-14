package project

// CH2: SendEdge against a fake client: for every combination of changed
// files, what is sent, the archive's names and modes, and the command
// sequence; the first install; nothing to send; a failing nginx -t; and an
// edge directory that fails its grammar never reaching a command line. The
// script also runs under a real sh, with a fake docker.

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/render"
)

// fakeSender answers the checksum query with query and records each
// script, and the archive RunStream got. stream, when set, plays the edge's
// output and result.
//
// The listing of the edge directory is answered apart, with dir, and kept in
// lists rather than calls; an empty dir answers that this Hearthgate
// installed there.
type fakeSender struct {
	query   string
	dir     string
	lists   []string
	calls   []string
	archive []byte
	stream  func(onLine func(string)) error
}

// testOwner is the EdgeOwner the tests send as.
var testOwner = EdgeOwner{ID: "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"}

// ourDir is the listing of an edge directory testOwner installed.
var ourDir = "name:" + EdgeOwnerFile + "\x00name:compose.yml\x00name:nginx\x00name:wireguard\x00total:4\x00owner:" + testOwner.ID + "\x00"

func (f *fakeSender) Run(_ context.Context, script string, _ io.Reader) ([]byte, error) {
	if strings.Contains(script, "printf 'total:") {
		f.lists = append(f.lists, script)
		if f.dir == "" {
			return []byte(ourDir), nil
		}
		return []byte(f.dir), nil
	}
	f.calls = append(f.calls, "run "+script)
	return []byte(f.query), nil
}

func (f *fakeSender) Compose(_ context.Context, args string) ([]byte, error) {
	f.calls = append(f.calls, "compose "+args)
	return nil, nil
}

func (f *fakeSender) RunStream(_ context.Context, script string, stdin io.Reader, onLine func(string)) error {
	f.calls = append(f.calls, "stream "+script)
	f.archive, _ = io.ReadAll(stdin)
	if f.stream != nil {
		return f.stream(onLine)
	}
	copied, _, _ := edgeMarkers(extractSendNonce(script))
	onLine(copied)
	return nil
}

// extractSendNonce reads the per-run nonce embedded in a SendEdge script (SR6).
func extractSendNonce(script string) string {
	for _, l := range strings.Split(script, "\n") {
		if rest, ok := strings.CutPrefix(l, "echo hearthgate:"); ok {
			if nonce, ok := strings.CutSuffix(rest, ":copied"); ok {
				return nonce
			}
		}
	}
	return ""
}

// sendFiles are edge files with distinct content.
func sendFiles() render.Files {
	out := render.Files{}
	for _, p := range EdgeFilePaths {
		out[p] = render.File{Content: []byte("content of " + p + "\n"), Mode: render.EdgeFileMode}
	}
	return out
}

func sumOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// queryAnswer is an installed edge's answer: the right checksum for every
// file but those in changed, which have another one (or none).
func queryAnswer(files render.Files, changed []string) string {
	var b strings.Builder
	b.WriteString("::files\n")
	for i, p := range EdgeFilePaths {
		switch {
		case !slices.Contains(changed, p):
			fmt.Fprintf(&b, "%s  %s\n", sumOf(files[p].Content), p)
		case i%2 == 0:
			fmt.Fprintf(&b, "%s  %s\n", sumOf([]byte("hand edit")), p)
		}
	}
	b.WriteString("::running\nwireguard\nnginx\n")
	return b.String()
}

// untar lists an archive's entries as "name mode", with each file's
// content.
func untar(t *testing.T, data []byte) ([]string, map[string]string) {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(data))
	var names []string
	content := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names, content
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, fmt.Sprintf("%s %#o", h.Name, h.Mode))
		b, _ := io.ReadAll(tr)
		if h.Typeflag == tar.TypeReg {
			content[h.Name] = string(b)
		}
	}
}

// commandLines are the docker commands the script runs after the move,
// without the markers and nginx.conf's rollback around `nginx -t`.
func commandLines(script string) []string {
	copied, _, _ := edgeMarkers(extractSendNonce(script))
	_, after, _ := strings.Cut(script, "echo "+copied+"\n")
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(after), "\n") {
		if strings.HasPrefix(l, "docker ") {
			out = append(out, l)
		} else if c, ok := strings.CutPrefix(l, "if ! "); ok {
			out = append(out, strings.TrimSuffix(c, "; then"))
		}
	}
	return out
}

func TestSendEdgeEachCombination(t *testing.T) {
	cfg := parse(t, sshConfig)
	files := sendFiles()
	// What each file needs, written out rather than taken from render.
	needs := map[string][]string{
		"compose.yml":                  {"docker compose up -d --remove-orphans"},
		"wireguard/wg0.conf":           {"docker compose restart wireguard"},
		"wireguard/edge-noflush.rules": {"docker compose restart wireguard"},
		"nginx/nginx.conf":             {"docker compose exec -T nginx nginx -t", "docker compose exec -T nginx nginx -s reload"},
	}
	order := []string{"docker compose up -d --remove-orphans", "docker compose restart wireguard",
		"docker compose exec -T nginx nginx -t", "docker compose exec -T nginx nginx -s reload"}
	for mask := 1; mask < 1<<len(EdgeFilePaths); mask++ {
		var changed []string
		for i, p := range EdgeFilePaths {
			if mask&(1<<i) != 0 {
				changed = append(changed, p)
			}
		}
		t.Run(strings.Join(changed, "+"), func(t *testing.T) {
			f := &fakeSender{query: queryAnswer(files, changed)}
			res, err := SendEdge(context.Background(), f, cfg, files, testOwner, "push", nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(f.calls) != 2 || !strings.HasPrefix(f.calls[0], "run ") || !strings.HasPrefix(f.calls[1], "stream ") {
				t.Fatalf("calls: %q", f.calls)
			}
			if !slices.Equal(res.Sent, changed) || res.Install || !res.Copied || len(res.Same)+len(res.Sent) != 4 {
				t.Errorf("result: %+v", res)
			}
			if !slices.Equal(res.Has(), append(slices.Clone(res.Same), res.Sent...)) {
				t.Errorf("has %v", res.Has())
			}
			script := strings.TrimPrefix(f.calls[1], "stream ")
			if !strings.HasPrefix(script, "set -eu\nexec 2>&1\numask 077\n[ ! -L \"hearthgate\" ]\nmkdir -p \"hearthgate\"\nchmod 0700 \"hearthgate\"\ncd \"hearthgate\"\n"+
				"rm -rf .incoming\nmkdir -m 0700 .incoming\ntar -x -f - -C .incoming\n") {
				t.Errorf("script starts:\n%s", script)
			}
			// One move per sent file, and nothing else moved.
			var moved []string
			for _, l := range strings.Split(script, "\n") {
				if rest, ok := strings.CutPrefix(l, "mv -f .incoming/"); ok {
					moved = append(moved, rest)
				}
			}
			var wantMoved []string
			for _, p := range changed {
				wantMoved = append(wantMoved, p+" "+p)
			}
			if !slices.Equal(moved, wantMoved) {
				t.Errorf("moved %q, want %q", moved, wantMoved)
			}
			// The smallest set of actions, each once, in order.
			var want []string
			for _, cmd := range order {
				for _, p := range changed {
					if slices.Contains(needs[p], cmd) && !slices.Contains(want, cmd) {
						want = append(want, cmd)
					}
				}
			}
			if got := commandLines(script); !slices.Equal(got, want) {
				t.Errorf("commands %q, want %q", got, want)
			}
			// The archive holds exactly the sent files, from the fixed list.
			names, content := untar(t, f.archive)
			for _, p := range changed {
				if content[p] != string(files[p].Content) || !slices.Contains(names, p+" 0644") {
					t.Errorf("%s not sent as it is: %q", p, names)
				}
			}
			if len(content) != len(changed) {
				t.Errorf("archive %q", names)
			}
			for _, n := range names {
				if strings.HasSuffix(n, "/ 0755") || strings.HasSuffix(n, " 0644") {
					continue
				}
				t.Errorf("entry %q", n)
			}
		})
	}
}

// One script in full: wg0.conf and nginx.conf changed.
func TestEdgeSendScript(t *testing.T) {
	got, err := edgeSendScript("/srv/hg-edge", []string{"wireguard/wg0.conf", "nginx/nginx.conf"},
		[]render.Action{render.ActionEdgeRestartWireGuard, render.ActionEdgeNginxReload}, testOwner.ID, "testnonce")
	if err != nil {
		t.Fatal(err)
	}
	want := `set -eu
exec 2>&1
umask 077
[ ! -L "/srv/hg-edge" ]
mkdir -p "/srv/hg-edge"
chmod 0700 "/srv/hg-edge"
cd "/srv/hg-edge"
rm -rf .incoming
mkdir -m 0700 .incoming
tar -x -f - -C .incoming
[ ! -L wireguard ]
[ ! -e wireguard ] || [ -d wireguard ]
[ ! -L nginx ]
[ ! -e nginx ] || [ -d nginx ]
mkdir -p wireguard nginx
chmod 0755 wireguard nginx
[ ! -d wireguard/wg0.conf ]
chmod 0644 .incoming/wireguard/wg0.conf
mv -f .incoming/wireguard/wg0.conf wireguard/wg0.conf
rm -f .nginx.conf.old
if [ -f nginx/nginx.conf ] && [ ! -L nginx/nginx.conf ]; then cp -p nginx/nginx.conf .nginx.conf.old; fi
[ ! -d nginx/nginx.conf ]
chmod 0644 .incoming/nginx/nginx.conf
mv -f .incoming/nginx/nginx.conf nginx/nginx.conf
rm -rf .incoming
rm -f .hearthgate-owner
printf '%s\n' 'SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8' > .hearthgate-owner
chmod 0644 .hearthgate-owner
echo hearthgate:testnonce:copied
echo hearthgate:testnonce:action 3.0
docker compose restart wireguard
echo hearthgate:testnonce:action 4.0
if ! docker compose exec -T nginx nginx -t; then
  if [ -f .nginx.conf.old ]; then mv -f .nginx.conf.old nginx/nginx.conf; echo hearthgate:testnonce:restored; fi
  exit 1
fi
rm -f .nginx.conf.old
echo hearthgate:testnonce:action 4.1
docker compose exec -T nginx nginx -s reload
`
	if got != want {
		t.Errorf("script:\n%s", got)
	}
	if _, err := edgeSendScript("hearthgate", []string{"../x"}, nil, testOwner.ID, "testnonce"); err == nil {
		t.Error("a path outside the edge file list was put in a script")
	}
	if _, err := EdgeArchive(sendFiles(), []string{"compose.yml", "../../etc/passwd"}, testTime); err == nil {
		t.Error("a path outside the edge file list was put in an archive")
	}
}

var testTime = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

func TestSendEdgeFirstInstallAndNothingToSend(t *testing.T) {
	cfg := parse(t, sshConfig)
	files := sendFiles()

	// No compose.yml there: every file goes, and `up -d` alone runs.
	f := &fakeSender{query: "::absent\n"}
	res, err := SendEdge(context.Background(), f, cfg, files, testOwner, "push", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Install || !slices.Equal(res.Sent, EdgeFilePaths) || !res.RestartsTunnel() {
		t.Errorf("install: %+v", res)
	}
	if got := commandLines(strings.TrimPrefix(f.calls[1], "stream ")); !slices.Equal(got, []string{"docker compose up -d --remove-orphans"}) {
		t.Errorf("install runs %q", got)
	}

	// Everything there already: one query, nothing sent.
	f = &fakeSender{query: queryAnswer(files, nil)}
	res, err = SendEdge(context.Background(), f, cfg, files, testOwner, "push", nil)
	if err != nil || len(res.Sent) != 0 || len(f.calls) != 1 || res.RestartsTunnel() || len(res.Has()) != 4 {
		t.Errorf("nothing to send: %+v %v, calls %q", res, err, f.calls)
	}

	// Only nginx.conf: a reload, no tunnel restart.
	f = &fakeSender{query: queryAnswer(files, []string{"nginx/nginx.conf"})}
	if res, err = SendEdge(context.Background(), f, cfg, files, testOwner, "push", nil); err != nil || res.RestartsTunnel() {
		t.Errorf("nginx only: %+v %v", res, err)
	}
}

func TestSendEdgeFailures(t *testing.T) {
	cfg := parse(t, sshConfig)
	files := sendFiles()
	changed := []string{"compose.yml", "nginx/nginx.conf"}

	// nginx -t refuses: the files are in place, the reload never ran, and
	// the old nginx.conf is back, so the edge isn't marked as having the
	// new one.
	var f *fakeSender
	markers := func() (copied, restored, actionPrefix string) {
		return edgeMarkers(extractSendNonce(strings.TrimPrefix(f.calls[len(f.calls)-1], "stream ")))
	}
	f = &fakeSender{query: queryAnswer(files, changed), stream: func(on func(string)) error {
		copied, restored, ap := markers()
		on(copied)
		on(actionMarkerWith(ap, render.ActionEdgeUp, 0))
		on(actionMarkerWith(ap, render.ActionEdgeNginxReload, 0))
		on("nginx: [emerg] unexpected \"}\"")
		on(restored)
		return errors.New("exit status 1")
	}}
	var lines []string
	res, err := SendEdge(context.Background(), f, cfg, files, testOwner, "push", func(e Event) { lines = append(lines, e.Text) })
	if !errors.Is(err, ErrNginxRefused) || !strings.Contains(err.Error(), "the previous nginx.conf is back in place") ||
		!res.Copied || !res.Restored || len(res.Has()) != 3 || slices.Contains(res.Has(), "nginx/nginx.conf") {
		t.Errorf("nginx -t: %+v %v", res, err)
	}
	if !slices.Contains(lines, "docker compose exec -T nginx nginx -t ...") ||
		!slices.Contains(lines, "The edge's previous nginx.conf is back in place.") {
		t.Errorf("progress %q", lines)
	}

	// The restored line counts only after nginx -t's marker, and if an earlier
	// action fails before nginx -t runs, Has() excludes untested nginx.conf (SR6).
	f.stream = func(on func(string)) error {
		copied, restored, ap := markers()
		on(copied)
		on(restored)
		on(actionMarkerWith(ap, render.ActionEdgeUp, 0))
		return errors.New("exit status 1")
	}
	if res, _ = SendEdge(context.Background(), f, cfg, files, testOwner, "push", nil); res.Restored || len(res.Has()) != 3 || slices.Contains(res.Has(), "nginx/nginx.conf") {
		t.Errorf("early restored line: %+v has=%v", res, res.Has())
	}

	// `up -d` fails after the move (without nginx -t running, nginx.conf is not marked).
	f.stream = func(on func(string)) error {
		copied, _, ap := markers()
		on(copied)
		on(actionMarkerWith(ap, render.ActionEdgeUp, 0))
		return errors.New("exit status 1")
	}
	res, err = SendEdge(context.Background(), f, cfg, files, testOwner, "push", nil)
	if err == nil || !strings.Contains(err.Error(), "the edge has its new files, but docker compose up -d --remove-orphans failed") || !res.Copied || slices.Contains(res.Has(), "nginx/nginx.conf") {
		t.Errorf("up: %+v %v has=%v", res, err, res.Has())
	}

	// SR6: static (un-nonced) markers from untrusted container output cannot
	// spoof Copied or Restored.
	f.stream = func(on func(string)) error {
		on("hearthgate:copied")
		on("hearthgate:restored")
		return errors.New("exit status 1")
	}
	res, err = SendEdge(context.Background(), f, cfg, files, testOwner, "push", nil)
	if err == nil || res.Copied || res.Restored {
		t.Errorf("spoofed static markers accepted: %+v %v", res, err)
	}

	// SR6: when nginx is stopped on an installed edge, sending nginx.conf uses
	// `docker compose up -d --remove-orphans` instead of failing `exec -T nginx`.
	stoppedQuery := strings.Replace(queryAnswer(files, []string{"nginx/nginx.conf"}), "nginx\n", "", 1)
	fStopped := &fakeSender{query: stoppedQuery}
	res, err = SendEdge(context.Background(), fStopped, cfg, files, testOwner, "push", nil)
	if err != nil {
		t.Fatalf("stopped nginx send: %v", err)
	}
	if got := commandLines(strings.TrimPrefix(fStopped.calls[1], "stream ")); !slices.Equal(got, []string{"docker compose up -d --remove-orphans"}) {
		t.Errorf("stopped nginx ran %q, want [docker compose up -d --remove-orphans]", got)
	}

	// The archive never arrives: only what was there already counts.
	f.stream = func(func(string)) error { return errors.New("ssh: connection lost") }
	res, err = SendEdge(context.Background(), f, cfg, files, testOwner, "push", nil)
	if err == nil || !strings.HasPrefix(err.Error(), "the edge didn't take its new files") || res.Copied ||
		!slices.Equal(res.Has(), []string{"wireguard/wg0.conf", "wireguard/edge-noflush.rules"}) {
		t.Errorf("lost: %+v %v", res, err)
	}
}

// The edge directory passes its grammar, and names a directory of its own,
// before it reaches any command line: otherwise nothing runs at all.
func TestSendEdgeRefusesABadDir(t *testing.T) {
	cfg := parse(t, sshConfig)
	for _, dir := range []string{`x"; rm -rf ~; "`, "$(id)", "`id`", "../etc", "a/../../b", "-rf", "a b", "a\nb", "", ".", "/", "./", "//"} {
		cfg.Edge.SSH.Dir = dir
		f := &fakeSender{query: "::absent\n"}
		if _, err := SendEdge(context.Background(), f, cfg, sendFiles(), testOwner, "push", nil); err == nil || len(f.calls) != 0 {
			t.Errorf("dir %q: err %v, calls %q", dir, err, f.calls)
		}
		if _, err := edgeSendScript(dir, []string{"compose.yml"}, nil, testOwner.ID, "testnonce"); err == nil {
			t.Errorf("dir %q made a script", dir)
		}
	}
	cfg.Edge.SSH = nil
	if f := (&fakeSender{}); func() error {
		_, err := SendEdge(context.Background(), f, cfg, sendFiles(), testOwner, "push", nil)
		return err
	}() == nil || len(f.calls) != 0 {
		t.Error("sent without edge.ssh")
	}
}

// The script under a real sh, in a temporary edge directory, with a docker
// that logs its arguments and refuses `nginx -t` when told to.
func TestEdgeSendScriptRuns(t *testing.T) {
	for _, tool := range []string{"sh", "tar"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	home := t.TempDir()
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(home, "docker.log")
	docker := "#!/bin/sh\necho \"$*\" >> " + log + "\ncase \"$*\" in *'nginx -t'*) test -e " + filepath.Join(home, "refuse") + " && exit 1;; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(docker), 0o755); err != nil {
		t.Fatal(err)
	}
	files := sendFiles()
	run := func(sent []string, actions []render.Action) error {
		script, err := edgeSendScript("edge", sent, actions, testOwner.ID, "testnonce")
		if err != nil {
			t.Fatal(err)
		}
		archive, err := EdgeArchive(files, sent, testTime)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", script)
		cmd.Dir = home
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		cmd.Stdin = bytes.NewReader(archive)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, out)
		}
		return nil
	}
	if err := run(EdgeFilePaths, EdgeSendActions(EdgeFilePaths, true)); err != nil {
		t.Fatal(err)
	}
	mode := func(rel string) os.FileMode {
		st, err := os.Stat(filepath.Join(home, "edge", rel))
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode().Perm()
	}
	if m := mode("."); m != 0o700 {
		t.Errorf("edge dir %v", m)
	}
	for _, d := range []string{"wireguard", "nginx"} {
		if m := mode(d); m != 0o755 {
			t.Errorf("%s %v", d, m)
		}
	}
	for _, p := range EdgeFilePaths {
		got, _ := os.ReadFile(filepath.Join(home, "edge", p))
		if string(got) != string(files[p].Content) || mode(p) != 0o644 {
			t.Errorf("%s: %q %v", p, got, mode(p))
		}
	}
	if _, err := os.Stat(filepath.Join(home, "edge", render.EdgeIncomingDir)); !os.IsNotExist(err) {
		t.Errorf(".incoming left: %v", err)
	}

	// An update of nginx.conf whose nginx -t fails: the file is moved, the
	// reload never runs, the old file is put back and the script fails.
	old := files["nginx/nginx.conf"].Content
	kept := filepath.Join(home, "edge", edgeNginxKept)
	files["nginx/nginx.conf"] = render.File{Content: []byte("bad\n"), Mode: render.EdgeFileMode}
	os.Remove(log)
	if err := os.WriteFile(filepath.Join(home, "refuse"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	sent := []string{"nginx/nginx.conf"}
	_, restoredMark, _ := edgeMarkers("testnonce")
	err := run(sent, EdgeSendActions(sent, false))
	if err == nil {
		t.Error("a failing nginx -t passed")
	} else if !strings.Contains(err.Error(), restoredMark) {
		t.Errorf("no restored line: %v", err)
	}
	got, _ := os.ReadFile(log)
	if string(got) != "compose exec -T nginx nginx -t\n" {
		t.Errorf("docker ran %q", got)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "edge", "nginx/nginx.conf")); string(b) != string(old) || mode("nginx/nginx.conf") != 0o644 {
		t.Errorf("nginx.conf %q", b)
	}
	if _, err := os.Stat(kept); !os.IsNotExist(err) {
		t.Errorf("kept copy left after a refusal: %v", err)
	}

	// The same update when nginx -t passes: the new file stays, nginx is
	// reloaded, the kept copy is gone.
	files["nginx/nginx.conf"] = render.File{Content: []byte("good\n"), Mode: render.EdgeFileMode}
	os.Remove(log)
	os.Remove(filepath.Join(home, "refuse"))
	if err := run(sent, EdgeSendActions(sent, false)); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(log)
	if string(got) != "compose exec -T nginx nginx -t\ncompose exec -T nginx nginx -s reload\n" {
		t.Errorf("docker ran %q", got)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "edge", "nginx/nginx.conf")); string(b) != "good\n" {
		t.Errorf("nginx.conf %q", b)
	}
	if _, err := os.Stat(kept); !os.IsNotExist(err) {
		t.Errorf("kept copy left after a pass: %v", err)
	}

	// SR6: a symlinked edge directory is refused by `[ ! -L ]`.
	other := filepath.Join(home, "elsewhere")
	if err := os.Mkdir(other, 0o755); err != nil {
		t.Fatal(err)
	}
	runIn := func(dirName string, sentFiles []string, actions []render.Action) (string, error) {
		script, err := edgeSendScript(dirName, sentFiles, actions, testOwner.ID, "testnonce")
		if err != nil {
			t.Fatal(err)
		}
		archive, err := EdgeArchive(files, sentFiles, testTime)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", script)
		cmd.Dir = home
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
		cmd.Stdin = bytes.NewReader(archive)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if err := os.Symlink(other, filepath.Join(home, "edge-link")); err == nil {
		if out, err := runIn("edge-link", sent, EdgeSendActions(sent, false)); err == nil {
			t.Errorf("symlinked edge dir succeeded:\n%s", out)
		}
	}

	// SC1: symlinked subdir, regular file at subdir, and directory at target file are refused.
	if err := os.Mkdir(filepath.Join(home, "edge-sublink"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(home, "edge-sublink", "nginx")); err != nil {
		t.Fatal(err)
	}
	if out, err := runIn("edge-sublink", sent, EdgeSendActions(sent, false)); err == nil {
		t.Errorf("symlinked subdir succeeded:\n%s", out)
	}

	if err := os.Mkdir(filepath.Join(home, "edge-subfile"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "edge-subfile", "nginx"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runIn("edge-subfile", sent, EdgeSendActions(sent, false)); err == nil {
		t.Errorf("regular file at subdir succeeded:\n%s", out)
	}

	if err := os.MkdirAll(filepath.Join(home, "edge-filedir", "nginx", "nginx.conf"), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := runIn("edge-filedir", sent, EdgeSendActions(sent, false)); err == nil {
		t.Errorf("directory at target file succeeded:\n%s", out)
	}

	// SC1: a symlink at nginx/nginx.conf is not copied to .nginx.conf.old on rollback.
	secret := filepath.Join(home, "secret-outside")
	if err := os.WriteFile(secret, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "edge-conflink", "nginx"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(home, "edge-conflink", "nginx", "nginx.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "refuse"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runIn("edge-conflink", sent, EdgeSendActions(sent, false))
	os.Remove(filepath.Join(home, "refuse"))
	if err == nil {
		t.Errorf("expected nginx -t failure on edge-conflink")
	}
	if strings.Contains(out, restoredMark) {
		t.Errorf("symlinked nginx.conf was copied and restored:\n%s", out)
	}
	if b, _ := os.ReadFile(filepath.Join(home, "edge-conflink", "nginx", "nginx.conf")); string(b) == "secret\n" {
		t.Errorf("symlinked nginx.conf kept secret content")
	}

	// SC1: a failure writing .hearthgate-owner aborts before printing copiedMark.
	copiedMark, _, _ := edgeMarkers("testnonce")
	if err := os.MkdirAll(filepath.Join(home, "edge-ownerdir", EdgeOwnerFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := runIn("edge-ownerdir", []string{"compose.yml"}, EdgeSendActions([]string{"compose.yml"}, true)); err == nil || strings.Contains(out, copiedMark) {
		t.Errorf("owner write failure: err=%v out=%q (must fail before copiedMark)", err, out)
	}
}
