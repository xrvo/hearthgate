package main

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/remote/remotetest"
)

// fakeEdgeAddr is where TestMain's dialer sends 198.51.100.7:22; "" refuses.
var fakeEdgeAddr string

// fakeEdge is the edge for ctl's SSH tests: an SSH server in the test that
// answers by what the remote script asks for: the preflight, the edge state,
// a push (reading the bundle from standard input) or a compose command.
// Compose output carries an escape sequence, as a hostile edge could send.
type fakeEdge struct {
	srv   *remotetest.Server
	mu    sync.Mutex
	stdin int // bytes a push sent
}

// edgeFakeSSH starts the fake edge with state as its answer to the state
// query, puts a key in the key folder ctl reads, and pins the fake's host key
// in dir's generated/known_hosts, as a first push would have.
func edgeFakeSSH(t *testing.T, dir, state string) *fakeEdge {
	t.Helper()
	keys := t.TempDir()
	e := &fakeEdge{}
	e.srv = remotetest.New(t, func(cmd string, stdin io.Reader, stdout, _ io.Writer) int {
		switch {
		case strings.Contains(cmd, "echo ::docker"):
			io.WriteString(stdout, "::docker\n27.0.1\n::compose\n2.29.1\n::listen\ntcp 0.0.0.0:22\nudp 0.0.0.0:68\n")
		case strings.Contains(cmd, "echo ::files"):
			io.WriteString(stdout, state)
		case strings.Contains(cmd, "tar -xzf"):
			n, _ := io.Copy(io.Discard, stdin)
			e.mu.Lock()
			e.stdin += int(n)
			e.mu.Unlock()
			io.WriteString(stdout, " Network edge_default  Created\nhearthgate:copied\n Container edge-tunnel-1  \033[32mStarted\033[0m\n")
		default:
			io.WriteString(stdout, "line one\n\033[31mred\033[0m\n")
		}
		return 0
	}, remotetest.Options{})
	remotetest.WriteClientKey(t, keys)
	if err := os.MkdirAll(filepath.Join(dir, "generated"), 0o755); err != nil {
		t.Fatal(err)
	}
	line := knownhosts.Line([]string{"198.51.100.7"}, e.srv.HostKey) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "generated", "known_hosts"), []byte(line), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeEdgeAddr = net.JoinHostPort(e.srv.Host, strconv.Itoa(e.srv.Port))
	t.Cleanup(func() {
		fakeEdgeAddr = ""
		(&remote.Client{Target: "me@198.51.100.7", Port: 22}).Disconnect()
	})
	t.Setenv("HEARTHGATE_SSH_DIR", keys)
	t.Setenv("HEARTHGATE_SSH_DIR_HOST", "")
	return e
}

// calls returns the remote commands run so far, one after another, and
// forgets them.
func (e *fakeEdge) calls() string {
	var b strings.Builder
	for _, c := range e.srv.Commands() {
		b.WriteString(c + "\n")
	}
	return b.String()
}

const edgeTestConfig = `
edge:
  address: 198.51.100.7
  ssh: me@198.51.100.7
publish:
  photos.example.net: immich-server:2283
agents:
  beszel: beszel-agent:45876
`

// The ssh command line ctl builds, and what it prints from the edge, stay
// exactly as they were before the edge operations moved to internal/project.
func TestEdgeCommandsOverSSH(t *testing.T) {
	dir := project(t, edgeTestConfig)
	edge := edgeFakeSSH(t, dir, "")

	for _, tc := range []struct {
		args   []string
		code   int
		out    string
		remote string
	}{
		{[]string{"edge", "restart"}, 0, `Restarting the edge stack on me@198.51.100.7 ...
  edge | line one
  edge | [31mred[0m
The edge restarted. Home reconnects on its own within about half a minute.

Next:
  docker compose run --rm ctl check  # verify the tunnel, certificates and firewall
`, "cd \"hearthgate\" && docker compose restart 2>&1\n"},
		{[]string{"edge", "up"}, 0, `Starting the edge stack on me@198.51.100.7 ...
  edge | line one
  edge | [31mred[0m
The edge is up.

Next:
  docker compose run --rm ctl check  # verify the tunnel, certificates and firewall
`, "cd \"hearthgate\" && docker compose up -d --remove-orphans 2>&1\n"},
		{[]string{"edge", "down", "-yes"}, 0, `This stops the edge stack on me@198.51.100.7. Every published hostname goes offline and the
tunnel closes until you start it again. Nothing is deleted: files, keys and containers stay.
Stopping the edge stack on me@198.51.100.7 ...
  edge | line one
  edge | [31mred[0m
The edge is stopped. It stays stopped, also after the VPS reboots, until you start it.

Next:
  docker compose run --rm ctl edge up  # bring the edge back
`, "cd \"hearthgate\" && docker compose stop 2>&1\n"},
		{[]string{"edge", "logs", "-tail", "5", "nginx"}, 0, "line one\n[31mred[0m\n",
			"cd \"hearthgate\" && docker compose logs --no-color --tail 5 nginx 2>&1\n"},
	} {
		code, out := ctl(t, dir, "", tc.args...)
		if code != tc.code || out != tc.out {
			t.Errorf("%v: code %d, output:\n%s\nwant code %d, output:\n%s", tc.args, code, out, tc.code, tc.out)
		}
		if got := edge.calls(); got != tc.remote {
			t.Errorf("%v: the edge ran:\n%s\nwant:\n%s", tc.args, got, tc.remote)
		}
	}
	if n := edge.srv.Logins(); n != 1 {
		t.Errorf("%d logins for %d commands; the connection is shared", n, 4)
	}
}

func TestPushAndStatusOverSSH(t *testing.T) {
	dir := project(t, edgeTestConfig)
	edge := edgeFakeSSH(t, dir, "::files\nabc  docker-compose.yml\n::running\nwireguard\n\033[2Jnginx\n::tunnel\nKEY=\t1700000000\nnow\n1700000042\n")
	if code, out := ctl(t, dir, "", "init"); code != 0 {
		t.Fatalf("init failed:\n%s", out)
	}

	code, out := ctl(t, dir, "", "push")
	want := `Connecting to me@198.51.100.7 (port 22) ...
  edge |  Network edge_default  Created
Copied 5 files to me@198.51.100.7:hearthgate. Starting the edge stack ...
  edge |  Container edge-tunnel-1  [32mStarted[0m
The edge is running this configuration.

Next:
  docker compose up -d               # start the home gateway, or restart it after a change
  docker compose run --rm ctl check  # verify the tunnel, certificates and firewall
`
	if code != 0 || out != want {
		t.Errorf("push: code %d, output:\n%s\nwant:\n%s", code, out, want)
	}
	calls := edge.calls()
	if !strings.HasPrefix(calls, "set -eu\nmkdir -p \"hearthgate\" && cd \"hearthgate\" && tar -xzf -\n") || !strings.HasSuffix(calls, "\necho hearthgate:copied\ndocker compose up -d --remove-orphans 2>&1\n") {
		t.Errorf("push ran:\n%s", calls)
	}
	if edge.stdin == 0 {
		t.Error("push sent no bundle")
	}

	code, out = ctl(t, dir, "", "edge", "status")
	want = `Edge (me@198.51.100.7)
  ok    wireguard container is running
  FAIL  nginx container is not running
        - start the edge: docker compose run --rm ctl edge up
        - if it stops again, see why: docker compose run --rm ctl edge logs
  FAIL  the edge is out of date: 5 files differ there from generated/edge (docker-compose.yml, proxy/nginx.conf, tunnel-init/90-hearthgate-boot, tunnel/firewall.sh, tunnel/wg0.conf)
        - send it the current configuration: docker compose run --rm ctl push
  ok    tunnel: home is connected, last handshake 42s ago

2 problems found. Fix the first one and look again: later ones often follow from it.
`
	if code != 1 || out != want {
		t.Errorf("edge status: code %d, output:\n%s\nwant:\n%s", code, out, want)
	}
	calls = "\n" + edge.calls()
	if !strings.Contains(calls, "\ncd \"hearthgate\" 2>/dev/null || { echo ::absent; exit 0; }\n") ||
		!strings.Contains(calls, "\nsha256sum /dev/null docker-compose.yml proxy/nginx.conf tunnel-init/90-hearthgate-boot tunnel/firewall.sh tunnel/wg0.conf 2>/dev/null\n") {
		t.Errorf("edge status ran:\n%s", calls)
	}
}

// Deploy with nothing to change pushes, then waits for home; a handshake that
// is too old ends the wait.
func TestDeployWaitsForTunnel(t *testing.T) {
	stubDNS(t, map[string][]string{"photos.example.net": {"198.51.100.7"}})
	dir := project(t, edgeTestConfig)
	edge := edgeFakeSSH(t, dir, "::files\n::running\nwireguard\nnginx\n::tunnel\nKEY=\t1700000000\nnow\n1700009000\n")
	if code, out := ctl(t, dir, "", "init"); code != 0 {
		t.Fatalf("init failed:\n%s", out)
	}
	code, out := ctl(t, dir, "", "deploy", "-yes", "-wait", "0")
	want := `Before deploying
  ok    DNS: photos.example.net points at the edge
  ok    ssh to me@198.51.100.7 works
  ok    Docker 27.0.1 and Compose 2.29.1 on the VPS
  ok    ports 443/tcp, 80/tcp, 51820/udp are free on the VPS

Generated files already match hearthgate.yml.
Connecting to me@198.51.100.7 (port 22) ...
  edge |  Network edge_default  Created
Copied 5 files to me@198.51.100.7:hearthgate. Starting the edge stack ...
  edge |  Container edge-tunnel-1  [32mStarted[0m
The edge is running this configuration.

Waiting for home to connect to the edge (up to 0s) ...
Home has not connected. The edge is installed and running, so this is about the home side or the path to it:
        - if the home stack is not running, start it: docker compose up -d (` + "`docker compose ps`" + ` shows whether the gateway is healthy)
        - open 51820/udp in the VPS firewall and in the provider's security group: home dials out to that port
        - check edge.address (198.51.100.7) in hearthgate.yml: it is the address home connects to

Next:
  docker compose up -d               # start the home gateway, if it is not running
  docker compose run --rm ctl check  # verify once it is up
`
	if code != 1 || out != want {
		t.Errorf("deploy: code %d, output:\n%s\nwant:\n%s", code, out, want)
	}
	if calls := edge.calls(); strings.Count(calls, "echo ::files") != 1 {
		t.Errorf("deploy asked the edge for its state %d times, want 1:\n%s", strings.Count(calls, "echo ::files"), calls)
	}
}
