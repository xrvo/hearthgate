package monitor_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
)

// edgePollFakeSSH stands in for ssh. It records one line per call:
// "exit <target> <port>" for `ssh -O exit`, else "poll mux|plain <target>
// <port>", and a poll's full arguments in lastargs. What a poll answers
// depends on the file mode:
//
//	ok      prints the file out
//	nobind  fails as ssh does when the control socket cannot be created,
//	        when given ControlPath; else as ok
//	fail    fails as when the VPS drops the connection
//	hang    never answers
//	flood   prints 2 MB
const edgePollFakeSSH = `#!/bin/sh
d="$EDGE_FAKE_DIR"
mux=plain; isexit=no; prev=; port=; n=$#; i=0
for a; do
	i=$((i+1))
	case "$a" in ControlPath=*) mux=mux ;; esac
	[ "$prev" = "-O" ] && [ "$a" = exit ] && isexit=yes
	[ "$prev" = "-p" ] && port=$a
	[ $i -eq $((n-1)) ] && pen=$a
	prev=$a
	last=$a
done
if [ $isexit = yes ]; then
	echo "exit $last $port" >> "$d/calls"
	exit 0
fi
echo "poll $mux $pen $port" >> "$d/calls"
printf '%s\n' "$@" > "$d/lastargs"
case "$(cat "$d/mode")" in
ok) cat "$d/out" ;;
nobind)
	if [ $mux = mux ]; then
		echo "unix_listener: cannot bind to path /tmp/hg/0123456789abcdef.XYZ: Read-only file system" >&2
		exit 255
	fi
	cat "$d/out" ;;
fail)
	echo "Connection closed by 198.51.100.7 port 22" >&2
	exit 255 ;;
hang) exec sleep 30 ;;
flood) head -c 2000000 /dev/zero | tr '\0' A ;;
esac
exit 0
`

// The edge's answer: well-formed sections, with hostile lines mixed in. Only
// the numbers and enums may come out of it.
const edgePollAnswer = "::files\n" +
	"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  docker-compose.yml\n" +
	"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  ../../etc/passwd\n" +
	"abc123  tunnel/wg0.conf\n" +
	"::running\ntunnel\n<script>alert(1)</script>\n" +
	"::tunnel\nKEY=\t1700000000\nnow\n1700000042\n" +
	"::containers\n" +
	"proxy true 2026-11-20T10:00:00Z 3 nginx:1.30-alpine\n" +
	"tunnel false 0001-01-01T00:00:00Z 0 \x1b]0;pwned\x07<img/src=x>\n" +
	"evil true 2026-11-20T10:00:00Z 0 nginx:1\n" +
	"::loadavg\n0.50 0.25 0.10 1/99 123\n" +
	"::meminfo\nMemTotal: 1000 kB\nMemAvailable: 400 kB\n" +
	"::df\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 2000 500 1500 25% /\n" +
	"\x1b[2J\x1b[31m" + "<b>bold</b>\n"

type edgePollEnv struct {
	rec     string
	proj    *project.Project
	keys    string
	ctlDir  string
	lock    *monitor.OpLock
	poller  *monitor.EdgePoller
	cfg     *config.Config
	logMu   sync.Mutex
	logs    []string
	started time.Time
}

func newEdgePollEnv(t *testing.T, mode string) *edgePollEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake ssh is a shell script")
	}
	bin, rec, keys, dir := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(edgePollFakeSSH), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keys, "id_ed25519"), []byte("not really a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "generated"), 0o755); err != nil {
		t.Fatal(err)
	}
	// A short socket directory, as in production (remote.MaxControlDir).
	base, err := os.MkdirTemp("", "hg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })
	e := &edgePollEnv{
		rec: rec, keys: keys, ctlDir: filepath.Join(base, "ssh"),
		proj:    &project.Project{Dir: dir},
		lock:    &monitor.OpLock{},
		cfg:     &config.Config{SSH: "me@198.51.100.7", SSHPort: 22, EdgeDir: "hearthgate"},
		started: time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC),
	}
	e.write(t, "mode", mode)
	e.write(t, "out", edgePollAnswer)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("EDGE_FAKE_DIR", rec)
	e.poller = monitor.NewEdgePoller(monitor.EdgePollConfig{
		Project:    e.proj,
		Keys:       project.KeySource{KeyDir: keys},
		Lock:       e.lock,
		Clock:      fake.NewClock(e.started),
		ControlDir: e.ctlDir,
		Logf: func(format string, args ...any) {
			e.logMu.Lock()
			defer e.logMu.Unlock()
			e.logs = append(e.logs, format)
		},
	})
	t.Cleanup(func() { e.poller.Close(context.Background()) })
	return e
}

func (e *edgePollEnv) write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(e.rec, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// calls returns the fake's calls so far and forgets them.
func (e *edgePollEnv) calls(t *testing.T) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.rec, "calls"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(e.rec, "calls"))
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func (e *edgePollEnv) poll(t *testing.T) (monitor.EdgeSample, error) {
	t.Helper()
	return e.poller.Poll(context.Background(), e.cfg, []string{"docker-compose.yml", "tunnel/wg0.conf"})
}

func wantCalls(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("ssh calls:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestEdgePollSample(t *testing.T) {
	e := newEdgePollEnv(t, "ok")
	s, err := e.poll(t)
	if err != nil {
		t.Fatal(err)
	}
	wantCalls(t, e.calls(t), "poll mux me@198.51.100.7 22")

	if !s.At.Equal(e.started) || !s.Installed {
		t.Errorf("at %v, installed %v", s.At, s.Installed)
	}
	// Only requested paths with a full checksum.
	if len(s.Files) != 1 || s.Files["docker-compose.yml"] == "" {
		t.Errorf("files = %v", s.Files)
	}
	want := []monitor.EdgeContainer{
		{Service: "proxy", Running: true, Started: time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC), Restarts: 3, Image: "nginx:1.30-alpine"},
		{Service: "tunnel"},
	}
	if len(s.Containers) != 2 || s.Containers[0] != want[0] || s.Containers[1] != want[1] {
		t.Errorf("containers = %+v", s.Containers)
	}
	if !s.HasHandshake || s.HandshakeAge != 42*time.Second {
		t.Errorf("handshake = %v %v", s.HasHandshake, s.HandshakeAge)
	}
	if s.Load1 != 0.5 || s.Load5 != 0.25 || s.Load15 != 0.1 {
		t.Errorf("load = %v %v %v", s.Load1, s.Load5, s.Load15)
	}
	if s.MemTotal != 1000*1024 || s.MemAvailable != 400*1024 || s.DiskTotal != 2000*1024 || s.DiskAvailable != 1500*1024 {
		t.Errorf("mem %d/%d, disk %d/%d", s.MemAvailable, s.MemTotal, s.DiskAvailable, s.DiskTotal)
	}

	// The poll's command line: the six multiplexing options, and one
	// remote command that is the poll script.
	data, err := os.ReadFile(filepath.Join(e.rec, "lastargs"))
	if err != nil {
		t.Fatal(err)
	}
	args := string(data)
	for _, opt := range []string{"ControlMaster=auto", "ControlPath=" + e.ctlDir + "/%C", "ControlPersist=20m",
		"ServerAliveInterval=5", "ServerAliveCountMax=2", "BatchMode=yes"} {
		if !strings.Contains(args, "\n"+opt+"\n") {
			t.Errorf("poll lacks -o %s", opt)
		}
	}
	if !strings.HasSuffix(args, project.EdgePollScript("hearthgate", []string{"docker-compose.yml", "tunnel/wg0.conf"})+"\n") {
		t.Errorf("poll did not run the poll script:\n%s", args)
	}
	info, err := os.Stat(e.ctlDir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("control directory: %v, %v", info, err)
	}

	// The connection is reused: the next poll ends nothing first.
	if _, err := e.poll(t); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, e.calls(t), "poll mux me@198.51.100.7 22")
}

func TestEdgePollNotInstalled(t *testing.T) {
	e := newEdgePollEnv(t, "ok")
	e.write(t, "out", "::absent\n::loadavg\n1 1 1\n")
	s, err := e.poll(t)
	if err != nil || s.Installed || s.Files != nil || s.Load1 != 0 || !s.At.Equal(e.started) {
		t.Errorf("not installed = %+v, %v", s, err)
	}
}

func TestEdgePollNeedsSSH(t *testing.T) {
	e := newEdgePollEnv(t, "ok")
	if _, err := e.poller.Poll(context.Background(), &config.Config{EdgeDir: "hearthgate"}, nil); !errors.Is(err, monitor.ErrNoSSH) {
		t.Errorf("err = %v", err)
	}
	if _, err := e.poller.Poll(context.Background(), nil, nil); !errors.Is(err, monitor.ErrNoSSH) {
		t.Errorf("nil config: err = %v", err)
	}
	wantCalls(t, e.calls(t))
	if _, err := os.Stat(e.ctlDir); err == nil {
		t.Error("the control directory was made without edge.ssh")
	}
}

// The poll waits while an operation holds the lock, and runs nothing until
// it gets it.
func TestEdgePollWaitsForOpLock(t *testing.T) {
	e := newEdgePollEnv(t, "ok")
	if err := e.lock.Lock(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := e.poller.Poll(ctx, e.cfg, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("poll with the lock held: %v", err)
	}
	wantCalls(t, e.calls(t))

	done := make(chan error, 1)
	go func() {
		_, err := e.poller.Poll(context.Background(), e.cfg, nil)
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("poll finished while the lock was held: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	wantCalls(t, e.calls(t))
	e.lock.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	wantCalls(t, e.calls(t), "poll mux me@198.51.100.7 22")
	// And it let go of the lock.
	if !e.lock.TryLock() {
		t.Fatal("the poll kept the lock")
	}
	e.lock.Unlock()
}

// When ssh cannot create the control socket it runs nothing; the poll tries
// once more without the Control options, and keeps polling that way, saying
// so once.
func TestEdgePollMultiplexUnavailable(t *testing.T) {
	e := newEdgePollEnv(t, "nobind")
	if _, err := e.poll(t); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, e.calls(t), "poll mux me@198.51.100.7 22", "poll plain me@198.51.100.7 22")
	if _, err := e.poll(t); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, e.calls(t), "poll plain me@198.51.100.7 22")
	if len(e.logs) != 1 {
		t.Errorf("logged %q", e.logs)
	}
}

// A directory the socket cannot go in means plain connections from the start.
func TestEdgePollControlDirUnusable(t *testing.T) {
	e := newEdgePollEnv(t, "ok")
	if err := os.WriteFile(e.ctlDir, nil, 0o600); err != nil { // a file where the directory should be
		t.Fatal(err)
	}
	if _, err := e.poll(t); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, e.calls(t), "poll plain me@198.51.100.7 22")
	if len(e.logs) != 1 {
		t.Errorf("logged %q", e.logs)
	}
}

// A failed poll ends the shared connection and is not retried; the next
// poll starts afresh.
func TestEdgePollFailureEndsMaster(t *testing.T) {
	e := newEdgePollEnv(t, "fail")
	if _, err := e.poll(t); err == nil {
		t.Fatal("failed poll returned no error")
	}
	wantCalls(t, e.calls(t), "poll mux me@198.51.100.7 22", "exit me@198.51.100.7 22")
	e.write(t, "mode", "ok")
	if _, err := e.poll(t); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, e.calls(t), "poll mux me@198.51.100.7 22")
}

// The control socket's name hashes host, port and user but not the key or
// known_hosts, so a change to any login input ends the old master first,
// addressed as it was.
func TestEdgePollLoginChangeEndsMaster(t *testing.T) {
	e := newEdgePollEnv(t, "ok")
	if _, err := e.poll(t); err != nil {
		t.Fatal(err)
	}
	e.calls(t)

	// A rotated key.
	if err := os.WriteFile(filepath.Join(e.keys, "id_ed25519"), []byte("a new key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.poll(t)
	wantCalls(t, e.calls(t), "exit me@198.51.100.7 22", "poll mux me@198.51.100.7 22")

	// known_hosts rewritten by "trust the new key".
	kh := filepath.Join(e.proj.Dir, "generated", "known_hosts")
	if err := os.WriteFile(kh, []byte("198.51.100.7 ssh-ed25519 AAAA\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.poll(t)
	wantCalls(t, e.calls(t), "exit me@198.51.100.7 22", "poll mux me@198.51.100.7 22")

	// A new address and port: the old master is ended where it was.
	e.cfg = &config.Config{SSH: "me@203.0.113.9", SSHPort: 2222, EdgeDir: "hearthgate"}
	e.poll(t)
	wantCalls(t, e.calls(t), "exit me@198.51.100.7 22", "poll mux me@203.0.113.9 2222")

	// Nothing changed: no exit.
	e.poll(t)
	wantCalls(t, e.calls(t), "poll mux me@203.0.113.9 2222")

	// Close ends it too (shutdown, or SSH switched off).
	if err := e.poller.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantCalls(t, e.calls(t), "exit me@203.0.113.9 2222")
}

// The poll's deadline is 40 s from when it holds the lock; at the deadline
// ssh is stopped, the poll fails and the master is ended.
func TestEdgePollDeadline(t *testing.T) {
	if monitor.EdgePollTimeout != 40*time.Second {
		t.Errorf("EdgePollTimeout = %v", monitor.EdgePollTimeout)
	}
	e := newEdgePollEnv(t, "hang")
	if got := monitor.EdgePollTimeoutOf(e.poller); got != 40*time.Second {
		t.Errorf("poller deadline = %v", got)
	}
	monitor.SetEdgePollTimeout(e.poller, 200*time.Millisecond)
	start := time.Now()
	_, err := e.poll(t)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("hung poll: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("hung poll took %v", d)
	}
	wantCalls(t, e.calls(t), "poll mux me@198.51.100.7 22", "exit me@198.51.100.7 22")
}

// An edge that floods the poll is cut off.
func TestEdgePollOutputCapped(t *testing.T) {
	e := newEdgePollEnv(t, "flood")
	if _, err := e.poll(t); !errors.Is(err, remote.ErrTooMuchOutput) {
		t.Errorf("flood: %v", err)
	}
}
