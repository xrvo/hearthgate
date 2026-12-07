package render

import (
	"bytes"
	"encoding/base64"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/keys"
	"github.com/xrvo/hearthgate/internal/state"
)

// go test ./internal/render -run TestEdgeGolden -args -update-edge-golden
var updateEdgeGolden = flag.Bool("update-edge-golden", false, "rewrite testdata/s3-edge/*")

const edgeTestYAML = `edge:
  address: vps.example.com
  wireguard_port: 51821
  ssh:
    user: hearthgate
publish:
  photos.example.com: immich-server:2283
  docs.example.com: paperless:8000
agents:
  beszel:
    target: beszel-agent:45876
    port: 45800
  node:
    target: host:9100
    port: 45801
tls:
  email: you@example.com
`

// edgeTestKey is a fixed, canonical 32-byte key: every byte b.
func edgeTestKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func edgeTestInput(t *testing.T) Input {
	t.Helper()
	s, err := config.ParseSettings([]byte(edgeTestYAML))
	if err != nil {
		t.Fatal(err)
	}
	return Input{
		Settings: s,
		State:    &state.State{Version: 1, HomePrivate: edgeTestKey(1), EdgePrivate: edgeTestKey(2), Preshared: edgeTestKey(3)},
		EdgeIP:   netip.MustParseAddr("203.0.113.7"),
		Images:   testImages,
	}
}

func renderEdgeFiles(t *testing.T, in Input, edgeHash string) Files {
	t.Helper()
	files, err := RenderEdgeTunnel(in)
	if err != nil {
		t.Fatal(err)
	}
	nginx, err := RenderEdgeNginx(in, edgeHash)
	if err != nil {
		t.Fatal(err)
	}
	for k, f := range nginx {
		files[k] = f
	}
	return files
}

func TestEdgeGolden(t *testing.T) {
	files := renderEdgeFiles(t, edgeTestInput(t), "")
	if want := []string{EdgeNginxConf, EdgeRules, EdgeWireGuardConf}; strings.Join(files.Paths(), " ") != strings.Join(want, " ") {
		t.Fatalf("keys %v, want %v", files.Paths(), want)
	}
	for _, key := range files.Paths() {
		f := files[key]
		if f.Mode != EdgeFileMode {
			t.Errorf("%s: mode %o, want %o", key, f.Mode, EdgeFileMode)
		}
		golden := filepath.Join("testdata", "s3-edge", filepath.Base(key))
		if *updateEdgeGolden {
			if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(golden, f.Content, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(f.Content, want) {
			t.Errorf("%s differs from %s:\n%s", key, golden, f.Content)
		}
	}
}

func TestEdgeRenderIsDeterministic(t *testing.T) {
	in := edgeTestInput(t)
	a := renderEdgeFiles(t, in, "")
	for i := 0; i < 5; i++ {
		b := renderEdgeFiles(t, in, "")
		for _, k := range a.Paths() {
			if !bytes.Equal(a[k].Content, b[k].Content) {
				t.Fatalf("%s changed between renders", k)
			}
		}
	}
}

// The rules file holds no value from the settings or the state: other keys
// and other settings render it byte for byte the same.
func TestEdgeRulesAreStatic(t *testing.T) {
	a := renderEdgeFiles(t, edgeTestInput(t), "")
	in := edgeTestInput(t)
	in.State = &state.State{Version: 1, HomePrivate: edgeTestKey(9), EdgePrivate: edgeTestKey(8), Preshared: edgeTestKey(7)}
	s, err := config.ParseSettings([]byte("edge:\n  address: 198.51.100.4\n"))
	if err != nil {
		t.Fatal(err)
	}
	in.Settings = s
	b := renderEdgeFiles(t, in, strings.Repeat("ab", 32))
	if !bytes.Equal(a[EdgeRules].Content, b[EdgeRules].Content) {
		t.Errorf("%s depends on the settings or the state", EdgeRules)
	}
	// CM1: nginx.conf depends on the agents and the edge hash, and on nothing else.
	in.Settings.Agents = edgeTestInput(t).Settings.Agents
	if c := renderEdgeFiles(t, in, ""); !bytes.Equal(a[EdgeNginxConf].Content, c[EdgeNginxConf].Content) {
		t.Errorf("%s depends on more than the agents and the hash", EdgeNginxConf)
	}
	if bytes.Equal(a[EdgeWireGuardConf].Content, b[EdgeWireGuardConf].Content) {
		t.Error("wg0.conf ignores the keys")
	}
}

func TestEdgeWireGuardConf(t *testing.T) {
	in := edgeTestInput(t)
	conf := edgeNoComments(renderEdgeFiles(t, in, "")[EdgeWireGuardConf].Content)
	homePub, err := keys.Public(in.State.HomePrivate)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"\nPostUp = iptables-restore --noflush " + EdgeRulesInContainer + "\n",
		"\nPrivateKey = " + in.State.EdgePrivate + "\n",
		"\nPublicKey = " + homePub + "\n",
		"\nPresharedKey = " + in.State.Preshared + "\n",
		"\nAddress = " + config.TunnelEdgeIP + "/30\n",
		"\nListenPort = " + strconv.Itoa(config.DefaultWireGuardPort) + "\n",
		"\nAllowedIPs = " + config.TunnelHomeIP + "/32\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("wg0.conf lacks %q", want)
		}
	}
	if strings.Count(conf, "PostUp") != 1 {
		t.Error("wg0.conf has more than one PostUp")
	}
	for _, bad := range []string{"PreUp", "PostDown", "PreDown", "Endpoint", "SaveConfig", in.State.HomePrivate} {
		if strings.Contains(conf, bad) {
			t.Errorf("wg0.conf has %q", bad)
		}
	}
	// SR3: checkEdgePostUp enforces the exact PostUp line and refuses any
	// extra wg-quick hooks, matching checkHomePostUp.
	if err := checkEdgePostUp(renderEdgeFiles(t, in, "")[EdgeWireGuardConf].Content); err != nil {
		t.Errorf("checkEdgePostUp on rendered edge wg0.conf: %v", err)
	}
	for _, bad := range []string{
		"PostUp = x",
		"PostUp = " + EdgePostUp + "; id",
		"PostDown = id",
		"PreUp = id",
		"postup = " + EdgePostUp,
		"PostUp = " + EdgePostUp + "\nPostUp = " + EdgePostUp,
		"",
	} {
		if checkEdgePostUp([]byte(bad+"\n")) == nil {
			t.Errorf("checkEdgePostUp accepted %q", bad)
		}
	}
}

// edgeNoComments drops the # comment lines, which may name what the
// directives must not use.
func edgeNoComments(content []byte) string {
	var keep []string
	for _, line := range strings.Split(string(content), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			keep = append(keep, line)
		}
	}
	return strings.Join(keep, "\n")
}

func TestEdgeNginxConf(t *testing.T) {
	conf := edgeNoComments(renderEdgeFiles(t, edgeTestInput(t), "")[EdgeNginxConf].Content)
	server := "\tserver {\n\t\tlisten 443;\n\t\tproxy_pass " + config.EdgeWireGuardIP + ":443;\n\t\tproxy_protocol on;\n\t}\n"
	if !strings.Contains(conf, "\nstream {\n") || !strings.Contains(conf, server) {
		t.Errorf("nginx.conf lacks the 443 pass-through:\n%s", conf)
	}
	// Read-only nginx (S3 sketch): /etc/nginx holds only this file, and
	// only /tmp and /var/cache/nginx are writable.
	for _, bad := range []string{"include", "http {", "access_log /", "ssl"} {
		if strings.Contains(conf, bad) {
			t.Errorf("nginx.conf has %q", bad)
		}
	}
	for _, p := range regexp.MustCompile(`(?m)^\s*[a-z_]+\s+(/\S*)`).FindAllStringSubmatch(conf, -1) {
		if !strings.HasPrefix(p[1], "/tmp/") && !strings.HasPrefix(p[1], "/var/cache/nginx/") {
			t.Errorf("nginx.conf writes outside the tmpfs: %s", p[0])
		}
	}
	if !strings.Contains(conf, "\npid /tmp/nginx.pid;\n") || !strings.Contains(conf, "\nerror_log stderr ") {
		t.Error("nginx.conf's pid or error log isn't on the tmpfs or stderr")
	}
}

func TestEdgeRulesShape(t *testing.T) {
	rules := edgeNoComments(renderEdgeFiles(t, edgeTestInput(t), "")[EdgeRules].Content)
	for _, want := range []string{":INPUT DROP [0:0]\n", ":FORWARD DROP [0:0]\n", ":OUTPUT ACCEPT [0:0]\n",
		"-A PREROUTING -j " + ChainPre + "\n", "-A POSTROUTING -j " + ChainPost + "\n"} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules lack %q", want)
		}
	}
	if strings.Contains(rules, "eth") {
		t.Error("rules name an eth interface")
	}
	for _, line := range strings.Split(rules, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "-A" {
			continue
		}
		for i, w := range f {
			if (w == "-i" || w == "-o") && f[i+1] != "wg0" && f[i+1] != "lo" {
				t.Errorf("rule matches interface %s: %s", f[i+1], line)
			}
		}
		switch f[1] {
		case "PREROUTING", "POSTROUTING":
			if len(f) != 4 {
				t.Errorf("built-in nat chain does more than jump: %s", line)
			}
		case "FORWARD":
			if strings.HasSuffix(line, "-j ACCEPT") && !strings.Contains(line, "--ctstate ESTABLISHED,RELATED") &&
				!strings.Contains(line, "-m conntrack --ctstate DNAT") {
				t.Errorf("FORWARD accepts a flow our DNAT didn't create: %s", line)
			}
		}
	}
}

// edgeFW is a tiny model of the edge rules: enough of iptables to follow a
// new connection through HG-PRE, the routing and the filter chains.
type edgeFWRule struct {
	chain, src, dst, in, notIn, out, proto, target, to string
	ports                                              [2]int
	ctstate                                            string
}

type edgeFW struct {
	rules    []edgeFWRule
	policies map[string]string
}

func parseEdgeFW(t *testing.T, text string) edgeFW {
	t.Helper()
	fw := edgeFW{policies: map[string]string{}}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 3 && strings.HasPrefix(f[0], ":") && f[1] != "-":
			fw.policies[f[0][1:]] = f[1]
		case len(f) > 0 && f[0] == "-A":
			r := edgeFWRule{chain: f[1]}
			for i := 2; i < len(f); i++ {
				next := func() string { i++; return f[i] }
				switch f[i] {
				case "-s":
					r.src = next()
				case "-d":
					r.dst = next()
				case "-i":
					r.in = next()
				case "!":
					if next() != "-i" {
						t.Fatalf("unknown negation in %s", line)
					}
					r.notIn = next()
				case "-o":
					r.out = next()
				case "-p":
					r.proto = next()
				case "-j":
					r.target = next()
				case "--to-destination", "--to-source":
					r.to = next()
				case "--ctstate":
					r.ctstate = next()
				case "-m":
					next()
				case "--dport":
					lo, hi, _ := strings.Cut(next(), ":")
					r.ports[0], _ = strconv.Atoi(lo)
					r.ports[1] = r.ports[0]
					if hi != "" {
						r.ports[1], _ = strconv.Atoi(hi)
					}
				default:
					t.Fatalf("the model doesn't know %q in %s", f[i], line)
				}
			}
			fw.rules = append(fw.rules, r)
		}
	}
	return fw
}

type edgePacket struct {
	src, dst netip.Addr
	in       string // "wg0" or "eth"
	proto    string
	port     int
}

func (p edgePacket) String() string {
	return fmt.Sprintf("%s %s -> %s:%d in on %s", p.proto, p.src, p.dst, p.port, p.in)
}

func edgeAddrMatch(spec string, a netip.Addr) bool {
	if spec == "" {
		return true
	}
	if p, err := netip.ParsePrefix(spec); err == nil {
		return p.Contains(a)
	}
	return netip.MustParseAddr(spec) == a
}

func (r edgeFWRule) match(p edgePacket, out string, dnat bool) bool {
	return edgeAddrMatch(r.src, p.src) && edgeAddrMatch(r.dst, p.dst) &&
		(r.in == "" || r.in == p.in) && (r.notIn == "" || r.notIn != p.in) && (r.out == "" || r.out == out) &&
		(r.proto == "" || r.proto == p.proto) &&
		(r.ports[0] == 0 || p.port >= r.ports[0] && p.port <= r.ports[1]) &&
		(r.ctstate == "" || r.ctstate == "DNAT" && dnat) // a new connection is never ESTABLISHED
}

// verdict follows a new connection: it returns the filter chain that judged
// it, its verdict, where it went, and the interface it leaves by.
func (fw edgeFW) verdict(p edgePacket) (chain, verdict string, dst netip.AddrPort, out string) {
	dnat := false
	for _, r := range fw.rules {
		if r.chain == ChainPre && r.target == "DNAT" && r.match(p, "", false) {
			to, err := netip.ParseAddrPort(r.to)
			if err != nil {
				to = netip.AddrPortFrom(netip.MustParseAddr(r.to), uint16(p.port))
			}
			p.dst, p.port, dnat = to.Addr(), int(to.Port()), true
			break
		}
	}
	chain = "FORWARD"
	if p.dst == netip.MustParseAddr(config.EdgeWireGuardIP) || p.dst == netip.MustParseAddr(config.TunnelEdgeIP) {
		chain = "INPUT"
	} else if netip.MustParsePrefix(config.TunnelSubnet).Contains(p.dst) {
		out = "wg0"
	} else {
		out = "eth"
	}
	verdict = fw.policies[chain]
	for _, r := range fw.rules {
		if r.chain == chain && r.match(p, out, dnat) {
			verdict = r.target
			break
		}
	}
	return chain, verdict, netip.AddrPortFrom(p.dst, uint16(p.port)), out
}

func TestEdgeRulesForwardOnlyNginxAndTheAgentRange(t *testing.T) {
	fw := parseEdgeFW(t, string(renderEdgeFiles(t, edgeTestInput(t), "")[EdgeRules].Content))
	ip := netip.MustParseAddr
	nginx, wg, home, edge := ip(config.EdgeNginxIP), ip(config.EdgeWireGuardIP), ip(config.TunnelHomeIP), ip(config.TunnelEdgeIP)
	agent, host, internet := ip("10.211.0.130"), ip(config.EdgeHostIP), ip("203.0.113.9")

	type want struct {
		verdict string
		to      string // where an accepted forward goes
	}
	cases := []struct {
		name string
		p    edgePacket
		want want
	}{
		{"nginx to home 443", edgePacket{nginx, wg, "eth", "tcp", 443}, want{"ACCEPT", "10.210.0.2:443"}},
		{"nginx to home 80", edgePacket{nginx, wg, "eth", "tcp", 80}, want{"ACCEPT", "10.210.0.2:80"}},
		{"home to the first agent port", edgePacket{home, edge, "wg0", "tcp", 45800}, want{"ACCEPT", "10.211.0.3:45800"}},
		{"home to an agent port", edgePacket{home, edge, "wg0", "tcp", 45850}, want{"ACCEPT", "10.211.0.3:45850"}},
		{"home to the edge hash port", edgePacket{home, edge, "wg0", "tcp", 45899}, want{"ACCEPT", "10.211.0.3:45899"}},
		{"the VPS's WireGuard port", edgePacket{internet, wg, "eth", "udp", 51820}, want{"ACCEPT", ""}},

		{"WireGuard's port from the tunnel", edgePacket{home, edge, "wg0", "udp", 51820}, want{"DROP", ""}},
		{"nginx to another port", edgePacket{nginx, wg, "eth", "tcp", 22}, want{"DROP", ""}},
		{"nginx to home without DNAT", edgePacket{nginx, home, "eth", "tcp", 443}, want{"DROP", ""}},
		{"nginx to home 22", edgePacket{nginx, home, "eth", "tcp", 22}, want{"DROP", ""}},
		{"nginx to the tunnel address", edgePacket{nginx, edge, "eth", "tcp", 443}, want{"DROP", ""}},
		{"an agent to 443", edgePacket{agent, wg, "eth", "tcp", 443}, want{"DROP", ""}},
		{"an agent to 80", edgePacket{agent, wg, "eth", "tcp", 80}, want{"DROP", ""}},
		{"nginx to home 80 without DNAT", edgePacket{nginx, home, "eth", "tcp", 80}, want{"DROP", ""}},
		{"udp from nginx to 80", edgePacket{nginx, wg, "eth", "udp", 80}, want{"DROP", ""}},
		{"an agent to home", edgePacket{agent, home, "eth", "tcp", 443}, want{"DROP", ""}},
		{"the VPS host to 443", edgePacket{host, wg, "eth", "tcp", 443}, want{"DROP", ""}},
		{"a client straight to WireGuard 443", edgePacket{internet, wg, "eth", "tcp", 443}, want{"DROP", ""}},
		{"home below the range", edgePacket{home, edge, "wg0", "tcp", 45799}, want{"DROP", ""}},
		{"home above the range", edgePacket{home, edge, "wg0", "tcp", 45900}, want{"DROP", ""}},
		{"home to 22", edgePacket{home, edge, "wg0", "tcp", 22}, want{"DROP", ""}},
		{"home straight to an agent", edgePacket{home, agent, "wg0", "tcp", 80}, want{"DROP", ""}},
		{"home straight to nginx", edgePacket{home, nginx, "wg0", "tcp", 45800}, want{"DROP", ""}},
		{"home's address from outside the tunnel", edgePacket{home, edge, "eth", "tcp", 45800}, want{"DROP", ""}},
		{"udp to the agent range", edgePacket{home, edge, "wg0", "udp", 45800}, want{"DROP", ""}},
	}
	for _, c := range cases {
		_, v, to, _ := fw.verdict(c.p)
		if v != c.want.verdict {
			t.Errorf("%s: %s, want %s", c.name, v, c.want.verdict)
		}
		if c.want.to != "" && to.String() != c.want.to {
			t.Errorf("%s: goes to %s, want %s", c.name, to, c.want.to)
		}
	}

	// Nothing on the edge network or outside can send anything into wg0 but
	// nginx's 443 and 80, and the tunnel reaches only nginx's agent range.
	for _, src := range []netip.Addr{nginx, agent, host, internet, wg} {
		for _, dst := range []netip.Addr{wg, home, edge, nginx, agent, ip("10.210.1.3"), ip("10.210.2.2")} {
			for _, proto := range []string{"tcp", "udp"} {
				for _, port := range []int{22, 53, 80, 443, 8080, 45800, 45899, 51820} {
					p := edgePacket{src, dst, "eth", proto, port}
					chain, v, to, out := fw.verdict(p)
					if chain == "FORWARD" && v == "ACCEPT" && (out != "wg0" || src != nginx || dst != wg || proto != "tcp" || (port != 443 && port != 80)) {
						t.Errorf("%v forwarded to %s via %s", p, to, out)
					}
					if chain == "INPUT" && v == "ACCEPT" && (proto != "udp" || port != 51820) {
						t.Errorf("%v accepted by edge WireGuard", p)
					}
				}
			}
		}
	}
	for _, dst := range []netip.Addr{edge, wg, nginx, agent, host} {
		for port := 1; port < 65536; port += 97 {
			p := edgePacket{home, dst, "wg0", "tcp", port}
			chain, v, to, _ := fw.verdict(p)
			if v != "ACCEPT" {
				continue
			}
			inRange := dst == edge && port >= config.ForwardPortFirst && port <= config.ForwardPortLast
			if chain != "FORWARD" || !inRange || to.Addr() != nginx {
				t.Errorf("%v from the tunnel accepted (%s to %s)", p, chain, to)
			}
		}
	}
}

func TestEdgeRenderersRefuseHostileInput(t *testing.T) {
	type mutate func(in *Input)
	settings := func(f func(s *config.Settings)) mutate { return func(in *Input) { f(in.Settings) } }
	keysOf := func(f func(s *state.State)) mutate { return func(in *Input) { f(in.State) } }
	cases := map[string]mutate{
		"no settings":             func(in *Input) { in.Settings = nil },
		"no state":                func(in *Input) { in.State = nil },
		"address with a newline":  settings(func(s *config.Settings) { s.Edge.Address = "vps.example.com\nPostUp = sh" }),
		"address with #":          settings(func(s *config.Settings) { s.Edge.Address = "vps#x" }),
		"address with ;":          settings(func(s *config.Settings) { s.Edge.Address = "vps;reboot" }),
		"address with a space":    settings(func(s *config.Settings) { s.Edge.Address = "vps example.com" }),
		"wireguard port -1":       settings(func(s *config.Settings) { s.Edge.WireGuardPort = -1 }),
		"wireguard port 65536":    settings(func(s *config.Settings) { s.Edge.WireGuardPort = 65536 }),
		"ssh user with a newline": settings(func(s *config.Settings) { s.Edge.SSH.User = "u\nx" }),
		"ssh dir with ..":         settings(func(s *config.Settings) { s.Edge.SSH.Dir = "../x" }),
		"ssh port -1":             settings(func(s *config.Settings) { s.Edge.SSH.Port = -1 }),
		"agent name with ;":       settings(func(s *config.Settings) { s.Agents[0].Name = "a;b" }),
		"agent target with }":     settings(func(s *config.Settings) { s.Agents[0].Target.Host = "x}" }),
		"agent target with a space": settings(func(s *config.Settings) {
			s.Agents[0].Target.Host = "x y"
		}),
		"agent target port 0":       settings(func(s *config.Settings) { s.Agents[0].Target.Port = 0 }),
		"agent port 45899":          settings(func(s *config.Settings) { s.Agents[0].Port = config.EdgeHashPort }),
		"agent port out of range":   settings(func(s *config.Settings) { s.Agents[0].Port = 443 }),
		"publish host with newline": settings(func(s *config.Settings) { s.Publish[0].Hostname = "a.example.com\n" }),
		"edge key with a newline":   keysOf(func(s *state.State) { s.EdgePrivate = s.EdgePrivate[:20] + "\n" + s.EdgePrivate[20:] }),
		"edge key with a PostUp":    keysOf(func(s *state.State) { s.EdgePrivate += "\nPostUp = sh -c id" }),
		"edge key with #":           keysOf(func(s *state.State) { s.EdgePrivate = "#" + s.EdgePrivate[1:] }),
		"edge key too short":        keysOf(func(s *state.State) { s.EdgePrivate = s.EdgePrivate[:40] }),
		"edge key with a space":     keysOf(func(s *state.State) { s.EdgePrivate = " " + s.EdgePrivate }),
		"home key not canonical":    keysOf(func(s *state.State) { s.HomePrivate = s.HomePrivate[:42] + "B=" }),
		"preshared key with ;":      keysOf(func(s *state.State) { s.Preshared = s.Preshared[:43] + ";" }),
		"preshared key empty":       keysOf(func(s *state.State) { s.Preshared = "" }),
	}
	for name, m := range cases {
		in := edgeTestInput(t)
		m(&in)
		if files, err := RenderEdgeTunnel(in); err == nil || files != nil {
			t.Errorf("%s: RenderEdgeTunnel rendered", name)
		}
		if files, err := RenderEdgeNginx(in, ""); err == nil || files != nil {
			t.Errorf("%s: RenderEdgeNginx rendered", name)
		}
	}
	for _, hash := range []string{"x", strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("a", 65),
		strings.Repeat("a", 63) + "\n", strings.Repeat("a", 60) + "\";}#", strings.Repeat("g", 64)} {
		if files, err := RenderEdgeNginx(edgeTestInput(t), hash); err == nil || files != nil {
			t.Errorf("hash %q: rendered", hash)
		}
	}
	if _, err := RenderEdgeNginx(edgeTestInput(t), strings.Repeat("0f", 32)); err != nil {
		t.Errorf("a valid hash: %v", err)
	}
}

// The edge bundle never carries home's private key.
func TestEdgeFilesHoldNoHomeSecret(t *testing.T) {
	in := edgeTestInput(t)
	for k, f := range renderEdgeFiles(t, in, "") {
		if bytes.Contains(f.Content, []byte(in.State.HomePrivate)) {
			t.Errorf("%s holds home's private key", k)
		}
	}
}
