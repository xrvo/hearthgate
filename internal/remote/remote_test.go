package remote

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/xrvo/hearthgate/internal/remote/remotetest"
	"github.com/xrvo/hearthgate/internal/render"
)

func TestArchiveRoundTrip(t *testing.T) {
	bundle := render.Files{
		"docker-compose.yml": {Content: []byte("services: {}\n"), Mode: 0o644},
		"tunnel/wg0.conf":    {Content: []byte("[Interface]\n"), Mode: 0o600},
	}
	data, err := Archive(bundle, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		want, ok := bundle[hdr.Name]
		if !ok {
			t.Fatalf("unexpected entry %q", hdr.Name)
		}
		body, _ := io.ReadAll(tr)
		if !bytes.Equal(body, want.Content) {
			t.Errorf("%s content = %q", hdr.Name, body)
		}
		if hdr.Mode != int64(want.Mode) {
			t.Errorf("%s mode = %o, want %o", hdr.Name, hdr.Mode, want.Mode)
		}
		seen[hdr.Name] = true
	}
	if len(seen) != len(bundle) {
		t.Errorf("archive has %d entries, want %d", len(seen), len(bundle))
	}
}

// echoHandler answers each command with its own text, and the length of
// what came on standard input.
func echoHandler(cmd string, stdin io.Reader, stdout, stderr io.Writer) int {
	n, _ := io.Copy(io.Discard, stdin)
	io.WriteString(stdout, cmd+"\n")
	if n > 0 {
		io.WriteString(stdout, "stdin "+itoa(int(n))+"\n")
	}
	return 0
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// setup is a server, a key it accepts and a client that trusts the
// server's ED25519 key.
func setup(t *testing.T, h remotetest.Handler, opt remotetest.Options) (*remotetest.Server, *Client) {
	t.Helper()
	dir := t.TempDir()
	pub := remotetest.WriteClientKey(t, dir)
	if opt.Authorized == nil {
		opt.Authorized = pub
	}
	srv := remotetest.New(t, h, opt)
	c := &Client{
		Target: srv.Target("me"), Port: srv.Port, Dir: "hearthgate",
		KnownHosts: filepath.Join(dir, "known_hosts"), KeyDir: dir,
	}
	srv.WriteKnownHosts(t, c.KnownHosts, nil)
	t.Cleanup(c.Disconnect)
	return srv, c
}

// setTiming shortens the connection's timing for one test.
func setTiming(t *testing.T, connect, idle, keepalive time.Duration, misses int) {
	t.Helper()
	old := timing
	timing.connect, timing.idle, timing.keepalive, timing.misses = connect, idle, keepalive, misses
	t.Cleanup(func() { timing = old })
}

// Commands share one login: in turn, in parallel, and while one streams.
func TestCommandsShareOneConnection(t *testing.T) {
	srv, c := setup(t, echoHandler, remotetest.Options{})
	ctx := context.Background()
	out, err := c.Run(ctx, "first", nil)
	if err != nil || string(out) != "first\n" {
		t.Fatalf("Run = %q, %v", out, err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A Client is one operation's; parallel ones have their own.
			cc := *c
			if out, err := cc.Run(ctx, "parallel", nil); err != nil || string(out) != "parallel\n" {
				t.Errorf("parallel Run = %q, %v", out, err)
			}
		}()
	}
	var lines []string
	if err := c.ComposeStream(ctx, "logs", func(l string) { lines = append(lines, l) }); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if len(lines) != 1 || lines[0] != `cd "hearthgate" && docker compose logs 2>&1` {
		t.Errorf("streamed %q", lines)
	}
	// 1 MiB on standard input, as the bundle push sends.
	out, err = c.Run(ctx, "cat > f", bytes.NewReader(make([]byte, 1<<20)))
	if err != nil || !strings.Contains(string(out), "stdin 1048576") {
		t.Errorf("stdin: %q, %v", out, err)
	}
	if n := srv.Logins(); n != 1 {
		t.Errorf("%d logins, want 1", n)
	}
}

// CS4's first pitfall: a host offering RSA as well as its pinned ED25519
// key connects, because the handshake asks only for what is pinned. Left to
// x/crypto's own order, the same host looks changed.
func TestPinnedED25519WithRSAOffered(t *testing.T) {
	srv, c := setup(t, echoHandler, remotetest.Options{RSA: true})
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatalf("pinned ED25519, RSA offered too: %v", err)
	}

	l := c.readLogin()
	pinned := PinnedKeys(l.known, srv.Host, srv.Port)
	cl, err := c.dial(context.Background(), l, pinnedCallback(pinned), nil)
	var keyErr *knownhosts.KeyError
	if cl != nil {
		cl.Close()
	}
	if !errors.As(err, &keyErr) || len(keyErr.Want) == 0 {
		t.Errorf("the default algorithm order: %v (the test no longer shows the pitfall)", err)
	}

	// A pinned RSA key is asked for with SHA-2 signatures and works too.
	c.Disconnect()
	srv.WriteKnownHosts(t, c.KnownHosts, srv.RSAKey)
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Errorf("pinned RSA: %v", err)
	}
}

// First contact captures the key without trusting it: ED25519 first, its
// fingerprint and the command that shows it on the VPS, and no login.
func TestCaptureHostKey(t *testing.T) {
	srv, c := setup(t, echoHandler, remotetest.Options{RSA: true})
	os.Remove(c.KnownHosts)
	hk, err := c.CaptureHostKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if hk.Type != "ED25519" || hk.Fingerprint != ssh.FingerprintSHA256(srv.HostKey) ||
		hk.KeygenCmd != "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub" || hk.Line != srv.KnownHostsLine(nil) {
		t.Errorf("captured %+v", hk)
	}
	if !strings.HasPrefix(hk.Fingerprint, "SHA256:") {
		t.Errorf("fingerprint %q", hk.Fingerprint)
	}
	if srv.Logins() != 0 || len(srv.Commands()) != 0 {
		t.Error("first contact signed in")
	}
	if _, err := os.Stat(c.KnownHosts); err == nil {
		t.Error("first contact wrote known_hosts")
	}
	// Strict clients refuse the host until the key is pinned.
	if _, err := c.Run(context.Background(), "true", nil); !errors.Is(err, ErrHostKeyUnknown) {
		t.Errorf("unpinned host: %v", err)
	}
	if err := os.WriteFile(c.KnownHosts, []byte(HostKeyLine(srv.Host, srv.Port, hk.Key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Errorf("after pinning: %v", err)
	}
	if got := HostKeyLine("vps.example", 22, hk.Key); !strings.HasPrefix(got, "vps.example ssh-ed25519 ") {
		t.Errorf("port 22 line %q", got)
	}
}

// Capture asks for what known_hosts pins: with RSA pinned on a host that
// also has ED25519, it sees the RSA key and says it is pinned; a key that
// differs from the pinned one comes back unpinned, for the user to compare.
func TestCapturePinned(t *testing.T) {
	srv, c := setup(t, echoHandler, remotetest.Options{RSA: true})
	hk, err := c.CaptureHostKey(context.Background())
	if err != nil || !hk.Pinned || hk.Type != "ED25519" {
		t.Errorf("pinned ED25519: %+v, %v", hk, err)
	}
	srv.WriteKnownHosts(t, c.KnownHosts, srv.RSAKey)
	hk, err = c.CaptureHostKey(context.Background())
	if err != nil || !hk.Pinned || hk.Type != "RSA" || hk.KeygenCmd != "ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub" {
		t.Errorf("pinned RSA: %+v, %v", hk, err)
	}
	other := remotetest.WriteClientKey(t, t.TempDir())
	srv.WriteKnownHosts(t, c.KnownHosts, other)
	hk, err = c.CaptureHostKey(context.Background())
	if err != nil || hk.Pinned || hk.Fingerprint != ssh.FingerprintSHA256(srv.HostKey) {
		t.Errorf("changed key: %+v, %v", hk, err)
	}
	if srv.Logins() != 0 {
		t.Error("capture signed in")
	}
}

// A changed host key is refused before signing in.
func TestChangedHostKeyRefused(t *testing.T) {
	srv, c := setup(t, echoHandler, remotetest.Options{})
	other := remotetest.WriteClientKey(t, t.TempDir()) // any other ed25519 key
	srv.WriteKnownHosts(t, c.KnownHosts, other)
	_, err := c.Run(context.Background(), "true", nil)
	if !errors.Is(err, ErrHostKeyChanged) || !strings.Contains(err.Error(), "Nothing was sent") {
		t.Errorf("changed key: %v", err)
	}
	if srv.Logins() != 0 {
		t.Error("signed in to a host with a changed key")
	}
}

// ctl's accept-new pins the key on first use and says so, even without
// Stderr.
func TestAcceptNew(t *testing.T) {
	srv, c := setup(t, echoHandler, remotetest.Options{})
	os.Remove(c.KnownHosts)
	c.HostKeys = HostKeysAcceptNew
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(c.KnownHosts)
	if string(data) != srv.KnownHostsLine(nil)+"\n" {
		t.Errorf("known_hosts %q", data)
	}
	os.Remove(c.KnownHosts)
	c.Disconnect()
	var stderr bytes.Buffer
	c.Stderr = &stderr
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	wantAll(t, stderr.String(), "saved its ED25519 host key", ssh.FingerprintSHA256(srv.HostKey), "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub")
}

// CS4's second pitfall: a server that accepts TCP and never answers fails
// within the handshake deadline, and the hint says what that means.
func TestSilentServerFailsWithinDeadline(t *testing.T) {
	setTiming(t, 300*time.Millisecond, IdleTimeout, KeepaliveInterval, KeepaliveMisses)
	_, c := setup(t, echoHandler, remotetest.Options{Silent: true})
	start := time.Now()
	_, err := c.Run(context.Background(), "true", nil)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
	if err == nil || !strings.Contains(err.Error(), "sent no SSH greeting") {
		t.Errorf("silent server: %v", err)
	}
	start = time.Now()
	_, err = c.CaptureHostKey(context.Background())
	if err == nil || time.Since(start) > 5*time.Second || !strings.Contains(err.Error(), "sent no SSH greeting") {
		t.Errorf("first contact with a silent server: %v", err)
	}
}

func TestRefusedAndAuth(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	c := &Client{Target: "me@127.0.0.1", Port: port, KnownHosts: filepath.Join(t.TempDir(), "known_hosts")}
	if _, err := c.Run(context.Background(), "true", nil); err == nil || !strings.Contains(err.Error(), "nothing accepts SSH connections") {
		t.Errorf("closed port: %v", err)
	}

	other := remotetest.WriteClientKey(t, t.TempDir())
	_, c = setup(t, echoHandler, remotetest.Options{Authorized: other})
	_, err = c.Run(context.Background(), "true", nil)
	if !errors.Is(err, ErrAuthRefused) || !strings.Contains(err.Error(), "id_ed25519") {
		t.Errorf("unauthorised key: %v", err)
	}
}

// A new key or a rewritten known_hosts ends the old connection; nothing
// changed keeps it.
func TestLoginChangeReconnects(t *testing.T) {
	srv, c := setup(t, echoHandler, remotetest.Options{})
	ctx := context.Background()
	run := func() {
		t.Helper()
		if _, err := c.Run(ctx, "true", nil); err != nil {
			t.Fatal(err)
		}
	}
	run()
	first := c.connected()
	run()
	if c.connected() != first || srv.Logins() != 1 {
		t.Fatalf("unchanged login reconnected (%d logins)", srv.Logins())
	}
	// known_hosts rewritten (the Trust step appends).
	f, _ := os.OpenFile(c.KnownHosts, os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString("# trusted later\n")
	f.Close()
	run()
	if srv.Logins() != 2 {
		t.Errorf("known_hosts change: %d logins", srv.Logins())
	}
	if _, _, err := first.SendRequest("keepalive@openssh.com", true, nil); err == nil {
		t.Error("the old connection is still open")
	}
	// A new key, which this server does not accept: the old login must
	// not be reused for it.
	_, c2 := setup(t, echoHandler, remotetest.Options{})
	if _, err := c2.Run(ctx, "true", nil); err != nil {
		t.Fatal(err)
	}
	remotetest.WriteClientKey(t, c2.KeyDir)
	if _, err := c2.Run(ctx, "true", nil); err == nil {
		t.Error("a key the server doesn't accept worked: the old login was reused")
	}
}

func TestIdleConnectionCloses(t *testing.T) {
	setTiming(t, ConnectTimeout, 100*time.Millisecond, KeepaliveInterval, KeepaliveMisses)
	_, c := setup(t, echoHandler, remotetest.Options{})
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return c.connected() == nil }, "the idle connection to close")
}

// A connection whose keepalives go unanswered is closed, and the next
// command logs in again. A frozen proxy stands in for a VPS that stopped.
func TestDeadKeepaliveDrops(t *testing.T) {
	setTiming(t, ConnectTimeout, IdleTimeout, 50*time.Millisecond, 2)
	srv, c := setup(t, echoHandler, remotetest.Options{})
	p := newFreezer(t, srv.Port)
	line := srv.KnownHostsLine(nil)
	c.Port = p.port
	os.WriteFile(c.KnownHosts, []byte(strings.Replace(line, itoa(srv.Port), itoa(p.port), 1)+"\n"), 0o600)
	t.Cleanup(c.Disconnect)
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if c.connected() == nil {
		t.Fatal("a healthy connection was dropped")
	}
	p.frozen.Store(true)
	waitFor(t, func() bool { return c.connected() == nil }, "the dead connection to be dropped")
	p.frozen.Store(false)
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Errorf("after the drop: %v", err)
	}
	if srv.Logins() != 2 {
		t.Errorf("%d logins", srv.Logins())
	}
}

// A connection the VPS closed is replaced on the next command.
func TestClosedConnectionReplaced(t *testing.T) {
	srv, c := setup(t, echoHandler, remotetest.Options{})
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Fatal(err)
	}
	srv.DropConnections()
	time.Sleep(50 * time.Millisecond)
	if _, err := c.Run(context.Background(), "true", nil); err != nil {
		t.Errorf("after the VPS closed the connection: %v", err)
	}
	c.Disconnect()
	if c.connected() != nil {
		t.Error("Disconnect left the connection")
	}
}

func TestRemoteFailureExplained(t *testing.T) {
	_, c := setup(t, func(cmd string, _ io.Reader, _, stderr io.Writer) int {
		io.WriteString(stderr, "sh: 1: docker: not found\n")
		return 127
	}, remotetest.Options{})
	var shown bytes.Buffer
	c.Stderr = &shown
	_, err := c.Compose(context.Background(), "ps")
	if err == nil || !strings.Contains(err.Error(), "no `docker` command") {
		t.Errorf("err = %v", err)
	}
	if shown.String() != "sh: 1: docker: not found\n" {
		t.Errorf("stderr shown: %q", shown.String())
	}
}

func TestOutputCappedAndCancel(t *testing.T) {
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	_, c := setup(t, func(cmd string, _ io.Reader, stdout, _ io.Writer) int {
		if cmd == "hang" {
			<-stop
			return 0
		}
		chunk := bytes.Repeat([]byte("A"), 64<<10)
		for i := 0; i < 32; i++ {
			if _, err := stdout.Write(chunk); err != nil {
				return 1
			}
		}
		return 0
	}, remotetest.Options{})
	c.MaxOutput = 1 << 20
	start := time.Now()
	if _, err := c.Run(context.Background(), "flood", nil); !errors.Is(err, ErrTooMuchOutput) {
		t.Errorf("flood: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := c.Run(ctx, "hang", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("hang: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
	// The connection still serves the next command.
	if _, err := c.Run(context.Background(), "flood-small", nil); !errors.Is(err, ErrTooMuchOutput) {
		t.Errorf("after: %v", err)
	}
}

func waitFor(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("waited 5 s for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// freezer is a TCP proxy to a local port that stops passing bytes, both
// ways, while frozen is set.
type freezer struct {
	port   int
	frozen atomic.Bool
}

func newFreezer(t *testing.T, to int) *freezer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &freezer{port: ln.Addr().(*net.TCPAddr).Port}
	var mu sync.Mutex
	var open []net.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range open {
			c.Close()
		}
		mu.Unlock()
	})
	pipe := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			for f.frozen.Load() {
				time.Sleep(10 * time.Millisecond)
			}
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				dst.Close()
				return
			}
		}
	}
	go func() {
		for {
			a, err := ln.Accept()
			if err != nil {
				return
			}
			b, err := net.Dial("tcp", "127.0.0.1:"+itoa(to))
			if err != nil {
				a.Close()
				continue
			}
			mu.Lock()
			open = append(open, a, b)
			mu.Unlock()
			go pipe(a, b)
			go pipe(b, a)
		}
	}()
	return f
}

// Hearthgate runs no outside program (plan C decision 9): nothing in this
// package imports os/exec, tests included.
func TestRunsNoProgram(t *testing.T) {
	for _, dir := range []string{".", "remotetest"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("%s: %v", dir, err)
		}
		for _, f := range files {
			ast, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range ast.Imports {
				if imp.Path.Value == `"os/exec"` {
					t.Errorf("%s imports os/exec", f)
				}
			}
		}
	}
}
