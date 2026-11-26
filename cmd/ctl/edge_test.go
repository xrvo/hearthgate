package main

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// edgeFakeSSHScript stands in for the ssh client. It records its arguments
// and the agent socket it was given, and answers by what the remote script
// asks for: the preflight, the edge state, a push (reading the bundle from
// standard input) or a compose command. Compose output carries an escape
// sequence, as a hostile edge could send.
const edgeFakeSSHScript = `#!/bin/sh
d="$EDGE_FAKE_DIR"
printf '%s\n' "$@" >> "$d/args"
echo "${SSH_AUTH_SOCK-unset}" >> "$d/agent"
for last; do :; done
case "$last" in
*"echo ::docker"*)
	printf '::docker\n27.0.1\n::compose\n2.29.1\n::listen\ntcp 0.0.0.0:22\nudp 0.0.0.0:68\n' ;;
*"echo ::files"*)
	cat "$d/state" ;;
*"tar -xzf"*)
	cat > "$d/stdin"
	printf ' Network edge_default  Created\nhearthgate:copied\n Container edge-tunnel-1  \033[32mStarted\033[0m\n' ;;
*)
	printf 'line one\n\033[31mred\033[0m\n' ;;
esac
exit 0
`

// edgeFakeSSH puts the fake ssh first on PATH and a key in the key folder
// ctl reads, and returns the directory where the fake records its calls.
func edgeFakeSSH(t *testing.T, state string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake ssh is a shell script")
	}
	bin, rec, keys := t.TempDir(), t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "ssh"), []byte(edgeFakeSSHScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rec, "state"), []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(keys, "id_ed25519"), []byte("not really a key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("EDGE_FAKE_DIR", rec)
	t.Setenv("HEARTHGATE_SSH_DIR", keys)
	t.Setenv("HEARTHGATE_SSH_DIR_HOST", "")
	t.Setenv("SSH_AUTH_SOCK", filepath.Join(keys, "not-a-socket"))
	return rec
}

var reKeyCopy = regexp.MustCompile(`-i \S*/hearthgate-ssh-[^/\s]+/`)

// edgeFakeCalls returns what the fake ssh was called with, one argument per
// line, with the private copy of the key shown as <tmp>/.
func edgeFakeCalls(t *testing.T, rec string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(rec, "args"))
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(rec, "args"))
	return reKeyCopy.ReplaceAllString(strings.ReplaceAll(string(data), "\n-i\n", "\n-i "), "-i <tmp>/")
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
	rec := edgeFakeSSH(t, "")
	dir := project(t, edgeTestConfig)
	sshArgs := "-F\n/dev/null\n-p\n22\n-o\nStrictHostKeyChecking=accept-new\n-o\nUserKnownHostsFile=" +
		filepath.Join(dir, "generated", "known_hosts") + "\n-o\nConnectTimeout=15\n-i <tmp>/id_ed25519\nme@198.51.100.7\n"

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
`, "cd hearthgate && docker compose restart 2>&1\n"},
		{[]string{"edge", "up"}, 0, `Starting the edge stack on me@198.51.100.7 ...
  edge | line one
  edge | [31mred[0m
The edge is up.

Next:
  docker compose run --rm ctl check  # verify the tunnel, certificates and firewall
`, "cd hearthgate && docker compose up -d --remove-orphans 2>&1\n"},
		{[]string{"edge", "down", "-yes"}, 0, `This stops the edge stack on me@198.51.100.7. Every published hostname goes offline and the
tunnel closes until you start it again. Nothing is deleted: files, keys and containers stay.
Stopping the edge stack on me@198.51.100.7 ...
  edge | line one
  edge | [31mred[0m
The edge is stopped. It stays stopped, also after the VPS reboots, until you start it.

Next:
  docker compose run --rm ctl edge up  # bring the edge back
`, "cd hearthgate && docker compose stop 2>&1\n"},
		{[]string{"edge", "logs", "-tail", "5", "proxy"}, 0, "line one\n[31mred[0m\n",
			"cd hearthgate && docker compose logs --no-color --tail 5 proxy 2>&1\n"},
	} {
		code, out := ctl(t, dir, "", tc.args...)
		if code != tc.code || out != tc.out {
			t.Errorf("%v: code %d, output:\n%s\nwant code %d, output:\n%s", tc.args, code, out, tc.code, tc.out)
		}
		if got, want := edgeFakeCalls(t, rec), sshArgs+tc.remote; got != want {
			t.Errorf("%v: ssh was called with:\n%s\nwant:\n%s", tc.args, got, want)
		}
	}
	agent, _ := os.ReadFile(filepath.Join(rec, "agent"))
	if strings.TrimSpace(strings.ReplaceAll(string(agent), "unset\n", "")) != "" {
		t.Errorf("ssh was given an agent socket that is not one:\n%s", agent)
	}
}

func TestPushAndStatusOverSSH(t *testing.T) {
	rec := edgeFakeSSH(t, "::files\nabc  docker-compose.yml\n::running\ntunnel\n\033[2Jproxy\n::tunnel\nKEY=\t1700000000\nnow\n1700000042\n")
	dir := project(t, edgeTestConfig)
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
	calls := edgeFakeCalls(t, rec)
	if !strings.Contains(calls, "\nset -eu\nmkdir -p hearthgate && cd hearthgate && tar -xzf - && ") || !strings.HasSuffix(calls, "\necho hearthgate:copied\ndocker compose up -d --remove-orphans 2>&1\n") {
		t.Errorf("push ran:\n%s", calls)
	}
	if st, err := os.Stat(filepath.Join(rec, "stdin")); err != nil || st.Size() == 0 {
		t.Errorf("push sent no bundle: %v", err)
	}

	code, out = ctl(t, dir, "", "edge", "status")
	want = `Edge (me@198.51.100.7)
  ok    tunnel container is running
  FAIL  proxy container is not running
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
	calls = edgeFakeCalls(t, rec)
	if !strings.Contains(calls, "\ncd hearthgate 2>/dev/null || { echo ::absent; exit 0; }\n") ||
		!strings.Contains(calls, "\nsha256sum /dev/null docker-compose.yml proxy/nginx.conf tunnel-init/90-hearthgate-boot tunnel/firewall.sh tunnel/wg0.conf 2>/dev/null\n") {
		t.Errorf("edge status ran:\n%s", calls)
	}
}

// Deploy with nothing to change pushes, then waits for home; a handshake that
// is too old ends the wait.
func TestDeployWaitsForTunnel(t *testing.T) {
	stubDNS(t, map[string][]string{"photos.example.net": {"198.51.100.7"}})
	rec := edgeFakeSSH(t, "::files\n::running\ntunnel\nproxy\n::tunnel\nKEY=\t1700000000\nnow\n1700009000\n")
	dir := project(t, edgeTestConfig)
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
        - after ` + "`ctl rotate`" + ` the tunnel is down until the edge has the new keys: docker compose run --rm ctl push (home reloads its own keys by itself)

Next:
  docker compose up -d               # start the home gateway, if it is not running
  docker compose run --rm ctl check  # verify once it is up
`
	if code != 1 || out != want {
		t.Errorf("deploy: code %d, output:\n%s\nwant:\n%s", code, out, want)
	}
	if calls := edgeFakeCalls(t, rec); strings.Count(calls, "echo ::files") != 1 {
		t.Errorf("deploy asked the edge for its state %d times, want 1:\n%s", strings.Count(calls, "echo ::files"), calls)
	}
}
