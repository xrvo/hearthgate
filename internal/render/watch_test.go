package render_test

// These tests run the gateway's watcher, which docker-compose.yml defines
// inline, under sh with stubs for ip, wg, iptables-restore, nc and the clock.
// They need a POSIX sh, awk and coreutils (busybox in CI's golang:alpine).

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/keys"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

const watchConfig = `
edge:
  address: 203.0.113.5
publish:
  photos.example.com: immich-server:2283
agents:
  beszel: beszel-agent:45876
  web: {target: some-agent:80, listen: 18080}
`

const start = 1795583000 // the stub clock's first second

// composeConfigs returns the inline configs of docker-compose.yml as the
// shell sees them, and fails if one holds a $ that compose would substitute.
func composeConfigs(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Configs map[string]struct{ Content string }
	}
	if err := yaml.Unmarshal(data, &compose); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for name, c := range compose.Configs {
		if strings.Contains(strings.ReplaceAll(c.Content, "$$", ""), "$") {
			t.Errorf("config %s has a $ that compose would substitute; write $$", name)
		}
		out[name] = strings.ReplaceAll(c.Content, "$$", "$")
	}
	for _, name := range []string{"gateway-init", "gateway-watch"} {
		if out[name] == "" {
			t.Fatalf("docker-compose.yml has no config %s", name)
		}
	}
	return out
}

type rig struct {
	t                *testing.T
	dir, in, out, rn string
	script           string
	st               *state.State
	files            render.Files
	env              []string
}

var stubs = map[string]string{
	"ip": `echo "ip $*" | grep -v 'link show' >>"$T/calls"
case "$*" in
"link show wg0") [ -e "$T/wg0" ] ;;
"-o link show wg0") [ -e "$T/wg0" ] && echo "7: wg0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN" ;;
"link add wg0 type wireguard") : >"$T/wg0" ;;
"link del wg0") rm -f "$T/wg0" ;;
"route show default") cat "$T/route" 2>/dev/null; true ;;
"route add "*) echo "$*" >"$T/route" ;;
esac`,
	// Every way to ask wg for state prints key material in column 1, the
	// way the real one does; anything but the two the watcher may use
	// prints the private and preshared keys, as dump does.
	"wg": `case "$*" in
"show wg0 latest-handshakes") printf '%s\t1795582990\n' "$PEER_KEY" ;;
"show wg0 transfer") printf '%s\t364\t692\n' "$PEER_KEY" ;;
show*) echo "wg $*" >>"$T/calls"; printf '%s\t%s\t%s\t51820\n' "$PRIVATE_KEY" "$PEER_KEY" "$PRIVATE_KEY" ;;
*) echo "wg $*" >>"$T/calls"; n=$(ls "$T" | grep -c '^wgconf-'); cat >"$T/wgconf-$n-$1" ;;
esac`,
	"iptables-restore":  `echo iptables-restore >>"$T/calls"; cat >"$T/rules-loaded"; exit "$(cat "$T/iptables-fail" 2>/dev/null || echo 0)"`,
	"ip6tables-restore": `echo ip6tables-restore >>"$T/calls"; cat >/dev/null`,
	"iptables":          `[ "$*" = "-S INPUT" ] && printf -- '-P INPUT DROP\n-A INPUT -i lo -j ACCEPT\n'`,
	"nc":                `echo "nc $*" >>"$T/calls"; [ -e "$T/open-$4-$5" ]`,
	"s6-rc":             `echo svc-wireguard`,
	"date":              `cat "$T/now"`,
	// Each poll advances the clock, runs the test's hook for that tick, and
	// stops the watcher after the last one.
	"sleep": `n=$(($(cat "$T/ticks") + 1)); echo $n >"$T/ticks"
echo $(($(cat "$T/now") + $1)) >"$T/now"
if [ -f "$T/hook-$n" ]; then . "$T/hook-$n"; fi
/bin/sleep 0.03
if [ "$n" -ge "$(cat "$T/max")" ]; then kill -TERM "$PPID"; fi`,
	// Run if anything executes a tunnel file: as its #! interpreter, or as
	// the first word of a line of wg0.conf, firewall.rules or agent-ports
	// run as shell.
	"exec-marker": `touch "$T/executed"`,
	"Address":     `touch "$T/executed"`,
	"PrivateKey":  `touch "$T/executed"`,
	"COMMIT":      `touch "$T/executed"`,
	"18080":       `touch "$T/executed"`,
	"45876":       `touch "$T/executed"`,
}

func newRig(t *testing.T, cfgYAML string) *rig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the watcher runs under a POSIX sh")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	cfg, err := config.Parse([]byte(cfgYAML))
	if err != nil {
		t.Fatal(err)
	}
	st, err := state.New()
	if err != nil {
		t.Fatal(err)
	}
	files, err := render.Render(cfg, st, render.Images{WireGuard: "w", Nginx: "n"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	r := &rig{t: t, dir: dir, in: filepath.Join(dir, "in"), out: filepath.Join(dir, "out"), rn: filepath.Join(dir, "run"), st: st, files: files}
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{r.in, r.out, r.rn, bin} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range stubs {
		r.write(filepath.Join(bin, name), "#!/bin/sh\n"+body+"\n", 0o755)
	}
	for p, f := range files.WithPrefix(render.HomeDir + "tunnel/") {
		r.write(filepath.Join(r.in, p), string(f.Content), f.Mode)
	}
	r.write(filepath.Join(r.rn, "hearthgate-default-route"), "default via 10.211.1.1 dev eth0\n", 0o644)
	r.write(filepath.Join(dir, "ticks"), "0", 0o644)
	r.write(filepath.Join(dir, "now"), strconv.Itoa(start), 0o644)

	script := composeConfigs(t)["gateway-watch"]
	for _, s := range []struct{ line, with string }{
		{"IN=/etc/hearthgate", "IN=" + r.in},
		{"OUT=/run/hearthgate", "OUT=" + r.out},
		{"RUN=/run", "RUN=" + r.rn},
		{"PATH=/command:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "PATH=" + bin + ":" + os.Getenv("PATH")},
	} {
		if !strings.Contains(script, "\n"+s.line+"\n") {
			t.Fatalf("the watcher has no line %q", s.line)
		}
		script = strings.Replace(script, "\n"+s.line+"\n", "\n"+s.with+"\n", 1)
	}
	r.script = filepath.Join(dir, "watch.sh")
	r.write(r.script, script, 0o644)

	edgePub, _ := keys.Public(st.EdgePrivate)
	r.env = append(os.Environ(), "T="+dir, "PEER_KEY="+edgePub, "PRIVATE_KEY="+st.HomePrivate,
		"HEARTHGATE_DMZ_SUBNET=10.210.1.0/24", "HEARTHGATE_DMZ_RANGE=10.210.1.128/25", "HEARTHGATE_WEB_PORT=8484")
	return r
}

func (r *rig) write(path, content string, mode os.FileMode) {
	r.t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) read(name string) string {
	data, _ := os.ReadFile(filepath.Join(r.dir, name))
	return string(data)
}

func (r *rig) tunnelFile(name string) string {
	return string(r.files[render.HomeDir+"tunnel/"+name].Content)
}

// hook runs a shell snippet at the given poll; $IN is the tunnel directory.
func (r *rig) hook(tick int, sh string) {
	r.write(filepath.Join(r.dir, "hook-"+strconv.Itoa(tick)), "IN="+r.in+"\n"+sh+"\n", 0o644)
}

// run runs the watcher for the given number of polls and returns its log.
func (r *rig) run(polls int) string {
	r.t.Helper()
	r.write(filepath.Join(r.dir, "max"), strconv.Itoa(polls), 0o644)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", r.script)
	cmd.Env = r.env
	out, _ := cmd.CombinedOutput()
	if ctx.Err() != nil {
		r.t.Fatalf("the watcher did not stop:\n%s", out)
	}
	if fileExists(filepath.Join(r.dir, "executed")) {
		r.t.Errorf("a file from the tunnel directory was executed; log:\n%s", out)
	}
	return string(out)
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func (r *rig) calls() []string {
	return strings.Split(strings.TrimSpace(r.read("calls")), "\n")
}

// wantCalls checks that want appears in calls in this order, with any other
// calls in between.
func wantCalls(t *testing.T, calls []string, want ...string) {
	t.Helper()
	i := 0
	for _, c := range calls {
		if i < len(want) && c == want[i] {
			i++
		}
	}
	if i < len(want) {
		t.Errorf("calls lack %q (in order after %q):\n%s", want[i], want[:i], strings.Join(calls, "\n"))
	}
}

// The watcher sets wg0 up from the files with ip and wg only, firewall first;
// it reloads a peer change in place, and recreates wg0 for an MTU change.
func TestWatcherAppliesAndReloads(t *testing.T) {
	r := newRig(t, watchConfig)
	r.hook(3, `sed -i 's/PersistentKeepalive = 25/PersistentKeepalive = 20/' "$IN/wg0.conf"`)
	r.hook(6, `sed -i 's/MTU = 1420/MTU = 1380/' "$IN/wg0.conf"`)
	log := r.run(9)

	wantCalls(t, r.calls(),
		"ip route add default via 10.211.1.1 dev eth0", // at start: the image deleted it
		"iptables-restore", "ip6tables-restore",
		"ip link add wg0 type wireguard", "wg setconf wg0 /dev/stdin",
		"ip -4 address add 10.210.0.2/32 dev wg0", "ip link set wg0 mtu 1420 up", "ip -4 route add 10.210.0.1/32 dev wg0",
		// The keepalive change: same interface, so firewall then syncconf.
		"iptables-restore", "wg syncconf wg0 /dev/stdin",
		// The MTU change: wg0 is recreated.
		"iptables-restore", "ip link del wg0", "ip link add wg0 type wireguard", "wg setconf wg0 /dev/stdin",
		"ip link set wg0 mtu 1380 up")
	if n := strings.Count(log, "applied the firewall and tunnel config"); n != 3 {
		t.Errorf("applied %d times, want 3:\n%s", n, log)
	}

	edgePub, _ := keys.Public(r.st.EdgePrivate)
	want := "[Interface]\nPrivateKey = " + r.st.HomePrivate + "\n[Peer]\nPublicKey = " + edgePub +
		"\nPresharedKey = " + r.st.Preshared + "\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 10.210.0.1/32\nPersistentKeepalive = 25\n"
	if got := r.read("wgconf-0-setconf"); got != want {
		t.Errorf("wg setconf got:\n%s\nwant:\n%s", got, want)
	}
	if got := r.read("wgconf-1-syncconf"); got != strings.Replace(want, "= 25", "= 20", 1) {
		t.Errorf("wg syncconf got:\n%s", got)
	}
	if got := r.read("rules-loaded"); got != r.tunnelFile("firewall.rules") {
		t.Errorf("iptables-restore got:\n%s\nwant firewall.rules:\n%s", got, r.tunnelFile("firewall.rules"))
	}
}

// A file the watcher refuses leaves the firewall and the tunnel untouched,
// and nothing in it runs.
func TestWatcherRunsNothingFromTunnel(t *testing.T) {
	t.Run("executable files with a #! line are still only read", func(t *testing.T) {
		r := newRig(t, watchConfig)
		for _, name := range []string{"wg0.conf", "firewall.rules", "agent-ports"} {
			r.write(filepath.Join(r.in, name), "#!"+filepath.Join(r.dir, "bin", "exec-marker")+"\n"+r.tunnelFile(name), 0o755)
		}
		log := r.run(3)
		wantCalls(t, r.calls(), "iptables-restore", "ip link add wg0 type wireguard")
		if !strings.Contains(log, "applied the firewall and tunnel config") {
			t.Errorf("valid files were not applied:\n%s", log)
		}
	})

	marker := func(r *rig) string { return "touch " + filepath.Join(r.dir, "executed") }
	for _, c := range []struct {
		name, file string
		edit       func(r *rig, s string) string
		logs       string
	}{
		{"PreUp", "wg0.conf", func(r *rig, s string) string {
			return strings.Replace(s, "MTU = 1420\n", "MTU = 1420\nPreUp = "+marker(r)+"\n", 1)
		}, "wg0.conf: line 7 is not"},
		{"PreUp, one word", "wg0.conf", func(r *rig, s string) string {
			return strings.Replace(s, "MTU = 1420\n", "MTU = 1420\nPreUp = "+filepath.Join(r.dir, "bin", "exec-marker")+"\n", 1)
		}, "PreUp is not a key Hearthgate reads"},
		{"PostUp in the peer", "wg0.conf", func(r *rig, s string) string {
			return s + "PostUp = " + marker(r) + "\n"
		}, "wg0.conf: line 15 is not"},
		{"Table", "wg0.conf", func(r *rig, s string) string {
			return strings.Replace(s, "MTU = 1420\n", "MTU = 1420\nTable = off\n", 1)
		}, "Table is not a key"},
		{"a truncated config", "wg0.conf", func(r *rig, s string) string {
			return s[:strings.Index(s, "[Peer]")]
		}, "needs Address, PrivateKey, PublicKey and AllowedIPs"},
		{"a config of comments", "wg0.conf", func(r *rig, s string) string { return "# nothing\n" }, "needs Address"},
		{"a repeated key", "wg0.conf", func(r *rig, s string) string {
			return strings.Replace(s, "MTU = 1420\n", "MTU = 1420\nMTU = 1500\n", 1)
		}, "MTU repeats"},
		{"a value with a command", "wg0.conf", func(r *rig, s string) string {
			return strings.Replace(s, "MTU = 1420\n", "MTU = $(reboot)\n", 1)
		}, "MTU is not a key Hearthgate reads there, or its value is malformed"},
		{"modprobe", "firewall.rules", func(r *rig, s string) string {
			return strings.Replace(s, "COMMIT\n", "-A INPUT -M "+filepath.Join(r.dir, "bin", "exec-marker")+" -m foo -j ACCEPT\nCOMMIT\n", 1)
		}, "firewall.rules has a line Hearthgate does not load"},
		{"another table", "firewall.rules", func(r *rig, s string) string {
			return s + "*nat\n-A PREROUTING -j DNAT --to-destination 10.0.0.1\nCOMMIT\n"
		}, "firewall.rules has a line"},
		{"an open policy", "firewall.rules", func(r *rig, s string) string {
			return strings.Replace(s, ":INPUT DROP", ":INPUT ACCEPT", 1)
		}, "firewall.rules has a line"},
		{"no policy", "firewall.rules", func(r *rig, s string) string {
			return strings.Replace(s, ":INPUT DROP [0:0]\n", "", 1)
		}, "firewall.rules has a line"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, watchConfig)
			r.write(filepath.Join(r.in, c.file), c.edit(r, r.tunnelFile(c.file)), 0o755)
			log := r.run(4)
			for _, call := range r.calls() {
				if call == "iptables-restore" || strings.HasPrefix(call, "ip link") || strings.HasPrefix(call, "wg ") {
					t.Errorf("a refused %s still led to %q", c.file, call)
				}
			}
			if !strings.Contains(log, c.logs) || !strings.Contains(log, "could not apply the config") {
				t.Errorf("log lacks %q:\n%s", c.logs, log)
			}
			if strings.Contains(log, r.st.HomePrivate) || strings.Contains(log, r.st.Preshared) {
				t.Errorf("the log shows a key:\n%s", log)
			}
		})
	}

	t.Run("malformed agent ports only stop the probes", func(t *testing.T) {
		r := newRig(t, watchConfig)
		r.write(filepath.Join(r.in, "agent-ports"), "18080; "+marker(r)+"\n45876\n", 0o755)
		log := r.run(4)
		wantCalls(t, r.calls(), "iptables-restore", "ip link add wg0 type wireguard")
		if !strings.Contains(log, "agent-ports is malformed; not probing agents") {
			t.Errorf("log:\n%s", log)
		}
		for _, call := range r.calls() {
			if strings.HasPrefix(call, "nc ") && !strings.HasSuffix(call, " 8484") {
				t.Errorf("probed %q from a malformed agent-ports", call)
			}
		}
	})

	// The watcher only ever names the tunnel directory to read it.
	script := composeConfigs(t)["gateway-watch"]
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, "$IN") && !strings.HasPrefix(strings.TrimSpace(line), "#") && !strings.Contains(line, `[ -f "$IN/$1" ] && [ ! -L "$IN/$1" ] && timeout 5 head -c "$MAX_BYTES" "$IN/$1"`) {
			t.Errorf("the watcher uses the tunnel directory other than through read_in: %s", line)
		}
	}
}

var keyShaped = regexp.MustCompile(`[A-Za-z0-9+/]{43}=`)

// The status file follows formats.md, and no key reaches it even though
// every wg command the stub answers prints one.
func TestWatcherStatusFile(t *testing.T) {
	r := newRig(t, watchConfig)
	r.write(filepath.Join(r.dir, "open-10.210.0.1-18080"), "", 0o644)
	log := r.run(8)

	data, err := os.ReadFile(filepath.Join(r.out, "status"))
	if err != nil {
		t.Fatalf("no status file: %v\n%s", err, log)
	}
	s := string(data)
	if keyShaped.MatchString(s) {
		t.Errorf("the status file holds something key-shaped:\n%s", s)
	}
	for _, k := range []string{r.st.HomePrivate, r.st.EdgePrivate, r.st.Preshared} {
		if strings.Contains(s, k) {
			t.Errorf("the status file holds a key:\n%s", s)
		}
	}
	for _, c := range r.calls() {
		if strings.HasPrefix(c, "wg show") {
			t.Errorf("the watcher ran %q, which prints keys", c)
		}
	}
	if fileExists(filepath.Join(r.out, "status.tmp")) {
		t.Error("status.tmp was left behind")
	}
	if fi, err := os.Stat(filepath.Join(r.out, "status")); err == nil && fi.Mode().Perm() != 0o644 {
		t.Errorf("status mode %o, want 644 so the web UI can read it", fi.Mode().Perm())
	}
	now, _ := strconv.Atoi(strings.TrimSpace(r.read("now")))
	written := regexp.MustCompile(`(?m)^time (\d+)$`).FindStringSubmatch(s)
	if !strings.HasPrefix(s, "version 1\n") || written == nil {
		t.Fatalf("status file:\n%s", s)
	}
	w, _ := strconv.Atoi(written[1])
	if w <= start || w > now {
		t.Errorf("time %d not within the run (%d..%d)", w, start, now)
	}

	got, err := monitor.ParseGatewayStatus(data, time.Unix(int64(w), 0), []int{18080, 45876})
	if err != nil {
		t.Fatalf("the parser rejects the status file: %v\n%s", err, s)
	}
	if !got.WG0Up || !got.FirewallLoaded || !got.HasHandshake || got.HandshakeAge != time.Duration(w-1795582990)*time.Second ||
		got.RxBytes != 364 || got.TxBytes != 692 || got.AgentsAt.IsZero() {
		t.Errorf("parsed %+v from:\n%s", got, s)
	}
	if !slices.Equal(got.Agents, []monitor.AgentPort{{Port: 18080, Open: true}, {Port: 45876, Open: false}}) {
		t.Errorf("agents %+v from:\n%s", got.Agents, s)
	}
	wantCalls(t, r.calls(), "nc -z -w 3 10.210.0.1 18080", "nc -z -w 3 10.210.0.1 45876")
}

func TestWatcherStatusWithoutAgentsOrTunnel(t *testing.T) {
	r := newRig(t, "edge: {address: 203.0.113.5}\npublish: {a.example.com: app:80}\n")
	r.write(filepath.Join(r.dir, "iptables-fail"), "1", 0o644) // the firewall never loads, so wg0 stays down
	log := r.run(3)
	data, err := os.ReadFile(filepath.Join(r.out, "status"))
	if err != nil {
		t.Fatalf("no status file: %v\n%s", err, log)
	}
	want := "version 1\ntime " + strconv.Itoa(start) + "\nwg0_up 0\nfirewall 1\nhandshake 0\nrx_bytes 0\ntx_bytes 0\nagents_time 0\n"
	if string(data) != want {
		t.Errorf("status:\n%s\nwant:\n%s", data, want)
	}
	if !strings.Contains(log, "the firewall did not load; kept the old rules and tunnel") {
		t.Errorf("log:\n%s", log)
	}
	if _, err := monitor.ParseGatewayStatus(data, time.Unix(start, 0), nil); err != nil {
		t.Errorf("the parser rejects it: %v", err)
	}
}

// Before setup there is no wg0.conf, and so no status file.
func TestWatcherWaitsForSetup(t *testing.T) {
	r := newRig(t, watchConfig)
	for _, name := range []string{"wg0.conf", "firewall.rules", "agent-ports"} {
		os.Remove(filepath.Join(r.in, name))
	}
	r.hook(3, `echo "the files arrive"`)
	r.run(3)
	if fileExists(filepath.Join(r.out, "status")) {
		t.Error("a status file was written before setup")
	}
	if c := r.read("calls"); strings.Contains(c, "iptables-restore") || strings.Contains(c, "ip link add") {
		t.Errorf("acted before setup:\n%s", c)
	}
}

// The startup probe: a warning naming DOCKER-USER when the web UI answers on
// the host's address on the dmz bridge, silence when it doesn't.
func TestWatcherWarnsAboutDMZPath(t *testing.T) {
	for _, open := range []bool{true, false} {
		r := newRig(t, watchConfig)
		if open {
			r.write(filepath.Join(r.dir, "open-10.210.1.128-8484"), "", 0o644)
		}
		log := r.run(4)
		wantCalls(t, r.calls(), "nc -z -w 3 10.210.1.1 8484", "nc -z -w 3 10.210.1.128 8484")
		warned := strings.Contains(log, "WARNING: the web UI's port answers at 10.210.1.128:8484") &&
			strings.Contains(log, "iptables -I DOCKER-USER -s 10.210.1.0/24 -p tcp -m conntrack --ctorigdstport 8484 --ctdir ORIGINAL -j DROP")
		if warned != open {
			t.Errorf("open=%v, warned=%v:\n%s", open, warned, log)
		}
	}
}

// The init script closes the firewall before anything else starts, and the
// healthcheck needs only that, so caddy and stream start before setup.
func TestGatewayInitAndHealthcheck(t *testing.T) {
	init := composeConfigs(t)["gateway-init"]
	for _, want := range []string{
		"ip route show default >/run/hearthgate-default-route",
		`printf '*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n-A INPUT -i lo -j ACCEPT\nCOMMIT\n' | iptables-restore`,
	} {
		if !strings.Contains(init, want) {
			t.Errorf("gateway-init lacks %q", want)
		}
	}
	data, _ := os.ReadFile("../../docker-compose.yml")
	compose := string(data)
	for _, want := range []string{
		`test: ["CMD-SHELL", "iptables -S INPUT 2>/dev/null | grep -q -- '-P INPUT DROP'"]`,
		"      - source: gateway-init\n        target: /custom-cont-init.d/hearthgate\n        mode: 0755\n",
		"      - source: gateway-watch\n        target: /custom-services.d/hearthgate-watch\n",
		"      - gateway-status:/run/hearthgate ",
	} {
		if !strings.Contains(compose, want) {
			t.Errorf("docker-compose.yml lacks %q", want)
		}
	}
	if strings.Contains(compose, "HEARTHGATE_CONFIG_HASH") {
		t.Error("docker-compose.yml still restarts the gateway by config hash")
	}
}
