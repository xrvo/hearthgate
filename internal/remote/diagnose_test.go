package remote

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		output string
		want   problem
	}{
		{"sh: 5: docker: not found", problemNoDocker},
		{"bash: line 5: docker: command not found", problemNoDocker},
		{"permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock", problemDockerDenied},
		{"Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?", problemDockerDown},
		{" Container hearthgate-edge-tunnel-1 Error dependency tunnel failed to start\ndependency failed to start: container hearthgate-edge-tunnel-1 is unhealthy", problemUnhealthy},
		{"sh: 1: cd: can't cd to hearthgate", problemNotInstalled},
		{"bash: line 1: cd: hearthgate: No such file or directory", problemNotInstalled},
		{"no configuration file provided: not found", problemNotInstalled},
		{"docker: 'compose' is not a docker command.\nSee 'docker --help'", problemNoCompose},
		{"unknown shorthand flag: 'd' in -d", problemNoCompose},
		{"validating docker-compose.yml: services.proxy.depends_on.tunnel Additional property restart is not allowed", problemOldCompose},
		{"Error response from daemon: driver failed programming external connectivity on endpoint x: Bind for 0.0.0.0:443 failed: port is already allocated", problemPortInUse},
		{"Error response from daemon: failed to listen on TCP socket: listen tcp4 0.0.0.0:80: bind: address already in use", problemPortInUse},
		{"failed to create network hearthgate-edge: Error response from daemon: invalid pool request: Pool overlaps with other one on this address space", problemSubnetOverlap},
		{"error while removing network: network hearthgate-edge id 1f2 has active endpoints", problemNetworkBusy},
		// A remote command's output is never taken for a connection problem.
		{"Permission denied (publickey).", problemUnknown},
		{"Host key verification failed.", problemUnknown},
		{"Error response from daemon: no such image", problemUnknown},
	}
	for _, c := range cases {
		if got := classify(c.output); got != c.want {
			t.Errorf("classify(%q) = %d, want %d", c.output, got, c.want)
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// Each SSH failure diagnose names is told from the error's type, not its text.
func TestClassifyConn(t *testing.T) {
	op := func(err error) error {
		return &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: err}}
	}
	cases := []struct {
		err  error
		want problem
	}{
		{fmt.Errorf("ssh: handshake failed: %w", &knownhosts.KeyError{}), problemHostKeyUnknown},
		{fmt.Errorf("ssh: handshake failed: %w", &knownhosts.KeyError{Want: []knownhosts.KnownKey{{}}}), problemHostKeyChanged},
		{fmt.Errorf("%w: %w", errHandshakeTimeout, timeoutErr{}), problemNoAnswer},
		{&net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "vps.example", IsNotFound: true}}, problemUnresolved},
		{op(syscall.ECONNREFUSED), problemRefused},
		{op(syscall.EHOSTUNREACH), problemNoRoute},
		{op(syscall.ENETUNREACH), problemNoRoute},
		{&net.OpError{Op: "dial", Err: timeoutErr{}}, problemTimeout},
		{errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none publickey], no supported methods remain"), problemAuth},
		{fmt.Errorf("ssh: handshake failed: %w", io.EOF), problemClosed},
		{op(syscall.ECONNRESET), problemClosed},
		{errors.New("something new"), problemUnknown},
	}
	for _, c := range cases {
		if got := classifyConn(c.err); got != c.want {
			t.Errorf("classifyConn(%v) = %d, want %d", c.err, got, c.want)
		}
	}
}

func TestLineWriter(t *testing.T) {
	var got []string
	w := &lineWriter{fn: func(l string) { got = append(got, l) }}
	for _, chunk := range []string{"Pulling ima", "ge\r\n\x1b[2J\x1b]0;owned\x07Started\x9b31m\n", "last"} {
		w.Write([]byte(chunk))
	}
	w.Flush()
	want := []string{"Pulling image", "[2J]0;ownedStarted31m", "last"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

// A newline-free stream is split at maxLineBytes so lineWriter never
// buffers unboundedly.
func TestLineWriterCapsNewlineFreeFlood(t *testing.T) {
	var got []string
	w := &lineWriter{fn: func(l string) { got = append(got, l) }}
	payload := strings.Repeat("x", maxLineBytes*3+17)
	if n, err := w.Write([]byte(payload)); err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if len(w.buf) > maxLineBytes {
		t.Fatalf("buf grew to %d > %d", len(w.buf), maxLineBytes)
	}
	w.Flush()
	if len(got) != 4 {
		t.Fatalf("got %d chunks, want 4", len(got))
	}
	for i, chunk := range got {
		if len(chunk) > maxLineBytes {
			t.Errorf("chunk %d length %d > %d", i, len(chunk), maxLineBytes)
		}
	}
	if strings.Join(got, "") != payload {
		t.Error("reassembled content differs")
	}
}

// A directory or target outside the grammar never reaches a command.
func TestHostileClientRefused(t *testing.T) {
	ctx := context.Background()
	for _, c := range []*Client{
		{Target: "me@vps.example", Port: 22, Dir: "x; rm -rf ~"},
		{Target: "me@vps.example", Port: 22, Dir: "$(id)"},
		{Target: "me@vps.example", Port: 22, Dir: "../etc"},
		{Target: "me@vps.example", Port: 22, Dir: "-rf"},
		{Target: "me@vps.example", Port: 22, Dir: `a"b`},
		{Target: "me@vps.example", Port: 22, Dir: ""},
		{Target: "-oProxyCommand=x@vps", Port: 22, Dir: "hearthgate"},
		{Target: "me@-vps", Port: 22, Dir: "hearthgate"},
		{Target: "me@vps example", Port: 22, Dir: "hearthgate"},
		{Target: "me@fe80::1%eth0", Port: 22, Dir: "hearthgate"},
		{Target: "me@vps..example", Port: 22, Dir: "hearthgate"},
		{Target: "m e@vps.example", Port: 22, Dir: "hearthgate"},
		{Target: "me$(id)@vps.example", Port: 22, Dir: "hearthgate"},
		{Target: "vps.example", Port: 22, Dir: "hearthgate"},
		{Target: "me@vps.example", Port: 0, Dir: "hearthgate"},
	} {
		dialled := false
		old := DialContext
		DialContext = func(context.Context, string, string) (net.Conn, error) {
			dialled = true
			return nil, errors.New("no")
		}
		_, err := c.Compose(ctx, "ps")
		DialContext = old
		if err == nil || dialled {
			t.Errorf("%q %d %q: err %v, dialled %v", c.Target, c.Port, c.Dir, err, dialled)
		}
	}
}

func wantAll(t *testing.T, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("message lacks %q:\n%s", w, got)
		}
	}
}

func TestExplainAuth(t *testing.T) {
	dir := t.TempDir()
	c := &Client{Target: "ubuntu@203.0.113.5", Port: 22, KeyDir: dir, KeyDirName: "the hearthgate volume"}
	l := c.readLogin()
	wantAll(t, c.explain(problemAuth, "", l.auth), `refused the sign-in as "ubuntu"`, "had no key it could offer", "the key folder the hearthgate volume is empty", "SSH setup on the Edge page")

	writeTestClientKey(t, dir)
	l = c.readLogin()
	if len(l.signers) != 1 {
		t.Fatalf("signers = %d", len(l.signers))
	}
	wantAll(t, c.explain(problemAuth, "", l.auth), "Hearthgate offered:", "id_ed25519 from the hearthgate volume", "id_ed25519.pub in the hearthgate volume", "authorized_keys", `user "ubuntu"`)

	os.WriteFile(filepath.Join(dir, "id_ed25519"), []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnot a key\n-----END OPENSSH PRIVATE KEY-----\n"), 0o600)
	wantAll(t, c.explain(problemAuth, "", c.readLogin().auth), "could not read id_ed25519: not a private key")
}

func TestExplainOtherProblems(t *testing.T) {
	c := &Client{Target: "ubuntu@vps.example", Port: 2222, KnownHosts: "/data/known_hosts"}
	cases := map[problem][]string{
		problemTimeout:        {"Could not reach vps.example on port 2222", "edge.ssh (ubuntu@vps.example, port 2222)", "security group"},
		problemNoAnswer:       {"accepted a connection on port 2222 but sent no SSH greeting within 15 seconds", "not another service"},
		problemRefused:        {"nothing accepts SSH connections on port 2222", "edge.ssh (ubuntu@vps.example, port 2222)"},
		problemUnresolved:     {`"vps.example" could not be resolved`, "~/.ssh/config"},
		problemHostKeyChanged: {"different host key from the one Hearthgate trusts", "turn SSH access", "intercepting"},
		problemHostKeyUnknown: {"no trusted host key", "connection test on the Edge page"},
		problemClosed:         {"closed it before signing in", "fail2ban"},
		problemDropped:        {"dropped while the command ran"},
		problemNoDocker:       {"no `docker` command", "docs.docker.com"},
		problemDockerDenied:   {"not allowed to use Docker", "sudo usermod -aG docker ubuntu"},
		problemDockerDown:     {"daemon is not running", "systemctl"},
		problemNoCompose:      {"no Compose plugin", "docker-compose-plugin"},
		problemUnhealthy:      {"wireguard container did not come up", "WireGuard"},
		problemNotInstalled:   {"not installed on vps.example yet"},
		problemOldCompose:     {"too old", "2.17"},
		problemSubnetOverlap:  {"hearthgate-edge", "overlapping address range"},
		problemNetworkBusy:    {"still attached", "docker network inspect hearthgate-edge"},
	}
	for p, wants := range cases {
		wantAll(t, c.explain(p, "", nil), wants...)
	}
	wantAll(t, c.explain(problemPortInUse, "Bind for 0.0.0.0:443 failed: port is already allocated", nil), "port 443 is already in use", "grep ':443 '")
	wantAll(t, c.explain(problemPortInUse, "listen tcp4 0.0.0.0:51820: bind: address already in use", nil), "port 51820 is already in use", "grep ':51820 '")
	wantAll(t, c.explain(problemPortInUse, "address already in use", nil), "a port it needs is already in use")
	// rePortInUse caps port digits at 5 so a compromised edge cannot inject huge digit strings.
	huge := "Bind for 0.0.0.0:" + strings.Repeat("9", 64) + " failed: port is already allocated"
	if got := c.explain(problemPortInUse, huge, nil); !strings.Contains(got, "a port it needs is already in use") || strings.Contains(got, "999999") {
		t.Errorf("oversized port in use not rejected:\n%s", got)
	}
	if got := c.explain(problemPortInUse, "Bind for 0.0.0.0:123456 failed: port is already allocated", nil); !strings.Contains(got, "a port it needs is already in use") {
		t.Errorf("6-digit port in use not rejected:\n%s", got)
	}
	if msg := c.explain(problemUnknown, "", nil); msg != "" {
		t.Errorf("explain(unknown) = %q", msg)
	}
}

func TestExplainErrWrapsSentinels(t *testing.T) {
	c := &Client{Target: "ubuntu@vps.example", Port: 2222, KnownHosts: "/data/known_hosts", KeyDir: t.TempDir()}
	for _, tc := range []struct {
		p    problem
		want error
	}{
		{problemAuth, ErrAuthRefused},
		{problemHostKeyChanged, ErrHostKeyChanged},
		{problemHostKeyUnknown, ErrHostKeyUnknown},
	} {
		err := c.explainErr(tc.p, "", nil)
		if !errors.Is(err, tc.want) {
			t.Errorf("problem %d: err = %v, want %v", tc.p, err, tc.want)
			continue
		}
		if err.Error() != c.explain(tc.p, "", nil) {
			t.Errorf("problem %d: message changed", tc.p)
		}
	}
	err := c.explainErr(problemTimeout, "", nil)
	if err == nil || errors.Is(err, ErrAuthRefused) || errors.Is(err, ErrHostKeyChanged) || errors.Is(err, ErrHostKeyUnknown) {
		t.Errorf("timeout err = %v", err)
	}
	if c.explainErr(problemUnknown, "", nil) != nil {
		t.Error("unknown problem explained")
	}
}

func writeTestClientKey(t *testing.T, dir string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "id_ed25519"), pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Test hooks compiled only for package remote tests so remote_test.go (in
// package remote_test) can import remotetest without a cycle.

const MaxKnownHostsForTest = maxKnownHosts

func SetTimingForTest(connect, idle, keepalive time.Duration, misses int) func() {
	old := timing
	timing.connect, timing.idle, timing.keepalive, timing.misses = connect, idle, keepalive, misses
	return func() { timing = old }
}

func SetCloseGraceForTest(d time.Duration) func() {
	old := closeGrace
	closeGrace = d
	return func() { closeGrace = old }
}

func DialDefaultOrderForTest(ctx context.Context, c *Client, host string, port int) (*ssh.Client, error) {
	l := c.readLogin()
	pinned := PinnedKeys(l.known, host, port)
	return c.dial(ctx, l, pinnedCallback(pinned), nil)
}

func ConnectedForTest(c *Client) *ssh.Client { return c.connected() }

func AcquireAndIdleExpireForTest(ctx context.Context, c *Client) (*ssh.Client, func(), error) {
	s := conns.entry(c.poolKey())
	l := c.readLogin()
	cl, release, err := c.acquire(ctx, l)
	if err != nil {
		return nil, nil, err
	}
	s.idleExpire(cl, s.idleGen)
	return cl, release, nil
}

func ConnErrorForTest(c *Client, err error) error { return c.connError(context.Background(), err, nil) }

func NewTailForTest(max int) *tailBuffer { return &tailBuffer{max: max} }
