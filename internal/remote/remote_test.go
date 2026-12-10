package remote

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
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
)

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
		// A Client is one operation's; parallel ones have their own, copied
		// here, before c's own command below writes to it.
		cc := *c
		go func() {
			defer wg.Done()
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

// SR1: PinnedKeys skips malformed lines, honors @revoked, normalizes
// [host]:22 and IPv6 literals, and oversized known_hosts fails closed.
func TestPinnedKeysEdgeCases(t *testing.T) {
	srv, c := setup(t, echoHandler, remotetest.Options{RSA: true})
	k1 := srv.HostKey
	k2 := srv.RSAKey
	data := strings.Join([]string{
		"not a valid known_hosts line at all",
		HostKeyLine(srv.Host, srv.Port, k1),
		"still-broken",
		HostKeyLine(srv.Host, srv.Port, k2),
		"@revoked " + HostKeyLine(srv.Host, srv.Port, k1),
		"[vps.example]:22 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k1))),
		"[2001:DB8::1]:2222 " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k2))),
	}, "\n") + "\n"

	got := PinnedKeys([]byte(data), srv.Host, srv.Port)
	if len(got) != 1 || !bytes.Equal(got[0].Marshal(), k2.Marshal()) {
		t.Fatalf("got %d keys (%v), want only non-revoked RSA key", len(got), got)
	}
	if p22 := PinnedKeys([]byte(data), "vps.example", 22); len(p22) != 1 || !bytes.Equal(p22[0].Marshal(), k1.Marshal()) {
		t.Errorf("[vps.example]:22 not normalized: %v", p22)
	}
	if v6 := PinnedKeys([]byte(data), "2001:db8::1", 2222); len(v6) != 1 || !bytes.Equal(v6[0].Marshal(), k2.Marshal()) {
		t.Errorf("IPv6 canonicalization failed: %v", v6)
	}
	// Oversized known_hosts fails closed instead of silently truncating.
	big := bytes.Repeat([]byte("#x\n"), maxKnownHosts/3+10)
	if err := os.WriteFile(c.KnownHosts, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Run(context.Background(), "true", nil); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized known_hosts: %v", err)
	}
	if _, err := c.CaptureHostKey(context.Background()); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized known_hosts capture: %v", err)
	}
}

// SR1: CaptureHostKey falls back to firstContactAlgorithms if a reinstalled
// VPS dropped the previously pinned key algorithm, and passes no client key.
func TestCaptureHostKeyFallbackAlgorithm(t *testing.T) {
	// Server offers ONLY ED25519, while known_hosts pins an unrelated RSA key.
	srv, c := setup(t, echoHandler, remotetest.Options{})
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, err := ssh.NewPublicKey(&rsaPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	srv.WriteKnownHosts(t, c.KnownHosts, rsaPub)
	hk, err := c.CaptureHostKey(context.Background())
	if err != nil {
		t.Fatalf("CaptureHostKey failed when server changed algorithm: %v", err)
	}
	if hk.Pinned || hk.Type != "ED25519" || hk.Fingerprint != ssh.FingerprintSHA256(srv.HostKey) {
		t.Errorf("captured %+v", hk)
	}
	if srv.Logins() != 0 {
		t.Error("CaptureHostKey signed in")
	}
}

// SR1: MaxOutput == 0 defaults to DefaultMaxOutput so callers that omit it
// cannot be OOM-killed by a flooding VPS.
func TestDefaultMaxOutputCapsFlood(t *testing.T) {
	_, c := setup(t, func(cmd string, _ io.Reader, stdout, _ io.Writer) int {
		chunk := bytes.Repeat([]byte("A"), 64<<10)
		for range (DefaultMaxOutput / (64 << 10)) + 4 {
			if _, err := stdout.Write(chunk); err != nil {
				return 1
			}
		}
		return 0
	}, remotetest.Options{})
	if c.MaxOutput != 0 {
		t.Fatalf("MaxOutput = %d, want 0", c.MaxOutput)
	}
	if _, err := c.Run(context.Background(), "flood", nil); !errors.Is(err, ErrTooMuchOutput) {
		t.Errorf("Run flood with default MaxOutput: %v", err)
	}
	if err := c.RunStream(context.Background(), "flood", nil, func(string) {}); !errors.Is(err, ErrTooMuchOutput) {
		t.Errorf("RunStream flood with default MaxOutput: %v", err)
	}
}

// SR1: cl.NewSession() honors ctx.Done() and timing.connect even when a
// compromised VPS answers keepalives but never replies to channel open.
func TestNewSessionHonorsContextAndTimeout(t *testing.T) {
	setTiming(t, 250*time.Millisecond, IdleTimeout, 50*time.Millisecond, 10)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, _ ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil },
	}
	cfg.AddHostKey(hostSigner)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				// Answer keepalives so watch() never drops the connection,
				// while intentionally never reading/answering chans!
				go ssh.DiscardRequests(reqs)
				_ = chans
				<-done
			}(nc)
		}
	}()

	dir := t.TempDir()
	remotetest.WriteClientKey(t, dir)
	port := ln.Addr().(*net.TCPAddr).Port
	kh := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(kh, []byte(HostKeyLine("127.0.0.1", port, hostSigner.PublicKey())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Client{Target: "me@127.0.0.1", Port: port, Dir: "hearthgate", KnownHosts: kh, KeyDir: dir}
	t.Cleanup(c.Disconnect)

	// Caller ctx expires first -> returns context.DeadlineExceeded promptly.
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Run(ctx, "true", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("caller deadline during stalled NewSession: got %v, want DeadlineExceeded", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("stalled NewSession took %v", d)
	}

	// No caller deadline -> timing.connect bounds NewSession and drops cl.
	start = time.Now()
	if _, err := c.Run(context.Background(), "true", nil); err == nil || !strings.Contains(err.Error(), "sent no SSH greeting") {
		t.Errorf("connect timeout during stalled NewSession: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("stalled NewSession without ctx deadline took %v", d)
	}
	if c.connected() != nil {
		t.Error("wedged connection was not dropped")
	}
}

// SR1: RunStream/Stderr callbacks are serialized so concurrent stdout and
// stderr output never races in project.Progress.
func TestRunSerializesStdoutAndStderrCallbacks(t *testing.T) {
	_, c := setup(t, func(_ string, _ io.Reader, stdout, stderr io.Writer) int {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 200 {
				io.WriteString(stdout, "out line\n")
			}
		}()
		go func() {
			defer wg.Done()
			for range 200 {
				io.WriteString(stderr, "err line\n")
			}
		}()
		wg.Wait()
		return 0
	}, remotetest.Options{})
	var active atomic.Bool
	var raced atomic.Bool
	check := func() {
		if !active.CompareAndSwap(false, true) {
			raced.Store(true)
			return
		}
		time.Sleep(10 * time.Microsecond)
		active.Store(false)
	}
	c.Stderr = writerFunc(func(p []byte) (int, error) {
		check()
		return len(p), nil
	})
	if err := c.RunStream(context.Background(), "both", nil, func(string) { check() }); err != nil {
		t.Fatal(err)
	}
	if raced.Load() {
		t.Error("stdout and stderr callbacks ran concurrently")
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// SR1: idle timer firing concurrently with acquire never closes an active
// command's connection.
func TestIdleExpireDoesNotKillActiveCommand(t *testing.T) {
	setTiming(t, ConnectTimeout, 5*time.Millisecond, KeepaliveInterval, KeepaliveMisses)
	_, c := setup(t, echoHandler, remotetest.Options{})
	if _, err := c.Run(context.Background(), "prime", nil); err != nil {
		t.Fatal(err)
	}
	s := conns.entry(c.poolKey())
	l := c.readLogin()
	cl, release, err := c.acquire(context.Background(), l)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a stale idleExpire callback arriving while cl is busy.
	s.idleExpire(cl, s.idleGen)
	if c.connected() != cl {
		t.Fatal("idleExpire closed an active connection")
	}
	release()
	for range 20 {
		time.Sleep(4 * time.Millisecond)
		if out, err := c.Run(context.Background(), "ok", nil); err != nil || string(out) != "ok\n" {
			t.Fatalf("Run during short idle timeout: %q, %v", out, err)
		}
	}
}

// SR1: caller context.DeadlineExceeded during dial is preserved, not
// swallowed into an unwrapped generic timeout error.
func TestConnErrorPreservesCallerDeadline(t *testing.T) {
	setTiming(t, 5*time.Second, IdleTimeout, KeepaliveInterval, KeepaliveMisses)
	_, c := setup(t, echoHandler, remotetest.Options{Silent: true})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.Run(ctx, "true", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, want context.DeadlineExceeded", err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	if _, err := c.CaptureHostKey(ctx2); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("CaptureHostKey got %v, want context.DeadlineExceeded", err)
	}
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
