package monitor_test

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/remote/remotetest"
)

// The edge's answer: well-formed sections, with hostile lines mixed in. Only
// the numbers and enums may come out of it.
const edgePollAnswer = "::files\n" +
	"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  compose.yml\n" +
	"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  ../../etc/passwd\n" +
	"abc123  wireguard/wg0.conf\n" +
	"::running\nwireguard\n<script>alert(1)</script>\n" +
	"::tunnel\nKEY=\t1700000000\nnow\n1700000042\n" +
	"::containers\n" +
	"nginx true 2026-11-20T10:00:00Z 3 nginx:1.30-alpine\n" +
	"wireguard false 0001-01-01T00:00:00Z 0 \x1b]0;pwned\x07<img/src=x>\n" +
	"evil true 2026-11-20T10:00:00Z 0 nginx:1\n" +
	"::loadavg\n0.50 0.25 0.10 1/99 123\n" +
	"::meminfo\nMemTotal: 1000 kB\nMemAvailable: 400 kB\n" +
	"::df\nFilesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 2000 500 1500 25% /\n" +
	"\x1b[2J\x1b[31m" + "<b>bold</b>\n"

type edgePollEnv struct {
	srv     *remotetest.Server
	proj    *project.Project
	keys    string
	known   string
	lock    *monitor.OpLock
	poller  *monitor.EdgePoller
	cfg     *config.Settings
	started time.Time
	mode    string        // ok, fail, hang or flood; read by the handler
	hang    chan struct{} // a hanging command waits for this, closed when the test ends
}

// edgePollHandler answers the poll as the edge would, by e.mode:
//
//	ok     prints out
//	fail   exits 1 with a message
//	hang   never answers until the client gives up
//	flood  prints 2 MB
func (e *edgePollEnv) handler(out string) remotetest.Handler {
	return func(_ string, stdin io.Reader, stdout, stderr io.Writer) int {
		switch e.mode {
		case "fail":
			io.WriteString(stderr, "something broke\n")
			return 1
		case "hang":
			<-e.hang
			return 0
		case "flood":
			io.WriteString(stdout, strings.Repeat("A", 2000000))
			return 0
		}
		io.WriteString(stdout, out)
		return 0
	}
}

func newEdgePollEnv(t *testing.T, mode string) *edgePollEnv {
	t.Helper()
	dir, keys := t.TempDir(), t.TempDir()
	e := &edgePollEnv{
		keys: keys, known: filepath.Join(keys, "known_hosts"), mode: mode, hang: make(chan struct{}),
		proj:    &project.Project{Dir: dir},
		lock:    &monitor.OpLock{},
		started: time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC),
	}
	remotetest.WriteClientKey(t, keys)
	t.Cleanup(func() { close(e.hang) })
	e.srv = remotetest.New(t, e.handler(edgePollAnswer), remotetest.Options{})
	e.srv.WriteKnownHosts(t, e.known, nil)
	_, host, _ := strings.Cut(e.srv.Target("me"), "@")
	e.cfg = &config.Settings{Edge: config.EdgeSettings{Address: host, SSH: &config.SSHSettings{User: "me", Port: e.srv.Port, Dir: "hearthgate"}}}
	e.poller = monitor.NewEdgePoller(monitor.EdgePollConfig{
		Project: e.proj,
		Keys:    project.KeySource{KeyDir: keys, KnownHosts: e.known},
		Lock:    e.lock,
		Clock:   fake.NewClock(e.started),
	})
	t.Cleanup(func() { e.poller.Close(context.Background()) })
	return e
}

func (e *edgePollEnv) poll(t *testing.T) (monitor.EdgeSample, error) {
	t.Helper()
	return e.poller.Poll(context.Background(), e.cfg, []string{"compose.yml", "wireguard/wg0.conf"})
}

func wantPolls(t *testing.T, srv *remotetest.Server, n int) {
	t.Helper()
	cmds := srv.Commands()
	want, err := project.EdgePollScript("hearthgate", []string{"compose.yml", "wireguard/wg0.conf"})
	if err != nil {
		t.Fatal(err)
	}
	if len(cmds) != n {
		t.Fatalf("%d commands ran, want %d", len(cmds), n)
	}
	for _, c := range cmds {
		if c != want {
			t.Errorf("ran %q, not the poll script", c)
		}
	}
}

func TestEdgePollSample(t *testing.T) {
	e := newEdgePollEnv(t, "ok")
	s, err := e.poll(t)
	if err != nil {
		t.Fatal(err)
	}
	wantPolls(t, e.srv, 1)

	if !s.At.Equal(e.started) || !s.Installed {
		t.Errorf("at %v, installed %v", s.At, s.Installed)
	}
	// Only requested paths with a full checksum.
	if len(s.Files) != 1 || s.Files["compose.yml"] == "" {
		t.Errorf("files = %v", s.Files)
	}
	want := []monitor.EdgeContainer{
		{Service: "nginx", Running: true, Started: time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC), Restarts: 3, Image: "nginx:1.30-alpine"},
		{Service: "wireguard"},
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

	// The connection is reused: the next poll logs in no more.
	if _, err := e.poll(t); err != nil {
		t.Fatal(err)
	}
	wantPolls(t, e.srv, 1)
	if n := e.srv.Logins(); n != 1 {
		t.Errorf("%d logins for two polls", n)
	}
}

func TestEdgePollNotInstalled(t *testing.T) {
	e := newEdgePollEnv(t, "ok")
	e.srv.SetHandler(e.handler("::absent\n::loadavg\n1 1 1\n"))
	s, err := e.poll(t)
	if err != nil || s.Installed || s.Files != nil || s.Load1 != 0 || !s.At.Equal(e.started) {
		t.Errorf("not installed = %+v, %v", s, err)
	}
}

func TestEdgePollNeedsSSH(t *testing.T) {
	e := newEdgePollEnv(t, "ok")
	if _, err := e.poller.Poll(context.Background(), &config.Settings{Edge: config.EdgeSettings{Address: "127.0.0.1"}}, nil); !errors.Is(err, monitor.ErrNoSSH) {
		t.Errorf("err = %v", err)
	}
	if _, err := e.poller.Poll(context.Background(), nil, nil); !errors.Is(err, monitor.ErrNoSSH) {
		t.Errorf("nil config: err = %v", err)
	}
	if n := e.srv.Logins(); n != 0 {
		t.Errorf("%d logins without edge.ssh", n)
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
	if n := len(e.srv.Commands()); n != 0 {
		t.Fatalf("%d commands ran while the lock was held", n)
	}
	e.lock.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n := len(e.srv.Commands()); n != 1 {
		t.Errorf("%d commands after the lock was let go", n)
	}
	// And it let go of the lock.
	if !e.lock.TryLock() {
		t.Fatal("the poll kept the lock")
	}
	e.lock.Unlock()
}

// A failed command keeps the connection; one the VPS dropped is replaced by
// a new login on the next poll.
func TestEdgePollFailureAndDrop(t *testing.T) {
	e := newEdgePollEnv(t, "fail")
	if _, err := e.poll(t); err == nil {
		t.Fatal("failed poll returned no error")
	}
	e.mode = "ok"
	if _, err := e.poll(t); err != nil {
		t.Fatal(err)
	}
	if n := e.srv.Logins(); n != 1 {
		t.Errorf("%d logins after a failed command", n)
	}
	e.srv.DropConnections()
	if _, err := e.poll(t); err != nil {
		t.Fatalf("poll after the VPS dropped the connection: %v", err)
	}
	if n := e.srv.Logins(); n != 2 {
		t.Errorf("%d logins after a drop, want 2", n)
	}
}

// A new key or known_hosts ends the old connection: the next poll logs in
// afresh. Close ends it too.
func TestEdgePollLoginChangeEndsConnection(t *testing.T) {
	e := newEdgePollEnv(t, "ok")
	logins := func(want int) {
		t.Helper()
		if _, err := e.poll(t); err != nil {
			t.Fatal(err)
		}
		if n := e.srv.Logins(); n != want {
			t.Errorf("%d logins, want %d", n, want)
		}
	}
	logins(1)
	remotetest.WriteClientKey(t, e.keys) // a rotated key
	logins(2)
	// known_hosts rewritten by "trust": the same key, one more line.
	data, _ := os.ReadFile(e.known)
	os.WriteFile(e.known, append(data, "# trusted again\n"...), 0o600)
	logins(3)
	logins(3) // nothing changed
	if err := e.poller.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	logins(4)

	// A new address: the old connection is ended where it was.
	other := remotetest.New(t, e.handler(edgePollAnswer), remotetest.Options{})
	data, _ = os.ReadFile(e.known)
	os.WriteFile(e.known, append(data, other.KnownHostsLine(nil)+"\n"...), 0o600)
	logins(5) // known_hosts changed
	first := e.cfg
	_, otherHost, _ := strings.Cut(other.Target("me"), "@")
	e.cfg = &config.Settings{Edge: config.EdgeSettings{Address: otherHost, SSH: &config.SSHSettings{User: "me", Port: other.Port, Dir: "hearthgate"}}}
	if _, err := e.poll(t); err != nil || other.Logins() != 1 {
		t.Fatalf("poll of the new address: %v, %d logins", err, other.Logins())
	}
	e.cfg = first
	logins(6)
}

// The poll's deadline is 40 s from when it holds the lock; at the deadline
// the command is stopped and the poll fails.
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
}

// An edge that floods the poll is cut off.
func TestEdgePollOutputCapped(t *testing.T) {
	e := newEdgePollEnv(t, "flood")
	if _, err := e.poll(t); !errors.Is(err, remote.ErrTooMuchOutput) {
		t.Errorf("flood: %v", err)
	}
}
