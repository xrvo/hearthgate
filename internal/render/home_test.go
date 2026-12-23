package render

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/state"
)

// Throwaway keys (the DNAT spike's): homeTestEdgePublic is the public key of
// homeTestEdgePrivate.
const (
	homeTestHomePrivate = "4LgnJxde5q6PMt+goxoZyGnNhnnOTEbAXjlrD/TLg3U="
	homeTestEdgePrivate = "cA/UOYEYjCf89AGthbKxDFOyCkujIqSwImifIRI/6GU="
	homeTestEdgePublic  = "1R47g9ZuVkY/6oPOVvHA7f/5adMyktHI9xkToCVw/BE="
	homeTestPreshared   = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
)

// homeTestInput is a typical config: a hostname for the VPS, resolved to
// 203.0.113.7, with a site and an agent (neither reaches the home tunnel).
func homeTestInput() Input {
	return Input{
		Settings: &config.Settings{
			Edge:    config.EdgeSettings{Address: "vps.example.com", WireGuardPort: 51820},
			Publish: []config.Published{{Hostname: "photos.example.com", Target: config.Target{Host: "immich-server", Port: 2283}}},
			Agents:  []config.EdgeAgent{{Name: "beszel", Target: config.Target{Host: "beszel-agent", Port: 45876}, Port: 45800}},
			TLS:     config.TLSSettings{CA: "letsencrypt"},
		},
		State: &state.State{Version: 1, HomePrivate: homeTestHomePrivate, EdgePrivate: homeTestEdgePrivate,
			Preshared: homeTestPreshared},
		EdgeIP: netip.MustParseAddr("203.0.113.7"),
	}
}

func checkHomeGolden(t *testing.T, files Files, key, golden string) {
	t.Helper()
	want, err := os.ReadFile(filepath.Join("testdata", golden))
	if err != nil {
		t.Fatal(err)
	}
	f, ok := files[key]
	if !ok {
		t.Fatalf("%s not rendered", key)
	}
	if !bytes.Equal(f.Content, want) {
		t.Errorf("%s differs from testdata/%s; got:\n%s", key, golden, f.Content)
	}
	if f.Mode != HomeFileMode {
		t.Errorf("%s mode %o, want %o", key, f.Mode, HomeFileMode)
	}
}

func TestHomeTunnelGolden(t *testing.T) {
	files, err := RenderHomeTunnel(homeTestInput())
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("rendered %v, want wg0.conf and the rules", files.Paths())
	}
	checkHomeGolden(t, files, HomeWireGuardConf, "home-wg0.conf.golden")
	checkHomeGolden(t, files, HomeRules, "home-noflush.rules.golden")
	for k := range files {
		if FileAction[k] != ActionHomeWireGuard {
			t.Errorf("%s: action %d", k, FileAction[k])
		}
	}
}

// The firewall loads from PreUp, which wg-quick runs before wg0 is up, and
// nothing else runs.
func TestHomeTunnelHookIsFixed(t *testing.T) {
	if HomePreUp != "iptables-restore --noflush /config/wg_confs/home-noflush.rules" {
		t.Fatalf("HomePreUp = %q", HomePreUp)
	}
	files, err := RenderHomeTunnel(homeTestInput())
	if err != nil {
		t.Fatal(err)
	}
	hook := regexp.MustCompile(`(?i)^\s*(pre|post)(up|down)|^\s*saveconfig`)
	var hooks []string
	for _, line := range strings.Split(string(files[HomeWireGuardConf].Content), "\n") {
		if hook.MatchString(line) {
			hooks = append(hooks, line)
		}
	}
	good := "PreUp = " + HomePreUp
	if len(hooks) != 1 || hooks[0] != good {
		t.Fatalf("hook lines %q, want only %q", hooks, good)
	}
	if err := checkHomeHook([]byte("[Interface]\n" + good + "\n")); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"", "PreUp = x", good + "; id", good + "\n" + good, "preup = " + HomePreUp, "PREUP = " + HomePreUp,
		" " + good, "PreUp=" + HomePreUp, "PostUp = " + HomePreUp,
		good + "\npreup = id", good + "\nPostUp = " + HomePreUp, good + "\npostup = id", good + "\n\tPostUp\t= id",
		good + "\nPreDown = id", good + "\nPostDown = id", good + "\nPOSTDOWN=id", good + "\nSaveConfig = true",
	} {
		if checkHomeHook([]byte(bad+"\n")) == nil {
			t.Errorf("checkHomeHook accepted %q", bad)
		}
	}
}

// Only the resolved IP, the WireGuard port and the keys reach wg0.conf:
// nothing else in the settings changes either file, the VPS's hostname (even
// a hostile one) never appears, and the rules never change at all.
func TestHomeTunnelReadsOnlyEndpointAndKeys(t *testing.T) {
	base, err := RenderHomeTunnel(homeTestInput())
	if err != nil {
		t.Fatal(err)
	}
	in := homeTestInput()
	in.Settings.Edge.Address = "evil.example\nPostUp = id"
	in.Settings.Edge.SSH = &config.SSHSettings{Host: "x;id", Port: 22, User: "root", Dir: "a b"}
	in.Settings.Publish = nil
	in.Settings.Agents = nil
	in.Settings.TLS = config.TLSSettings{CA: "internal", Email: "a@b.cd"}
	in.Images = Images{}
	other, err := RenderHomeTunnel(in)
	if err != nil {
		t.Fatal(err)
	}
	for k := range base {
		if !bytes.Equal(base[k].Content, other[k].Content) {
			t.Errorf("%s depends on settings it doesn't use", k)
		}
	}

	in = homeTestInput()
	in.EdgeIP = netip.MustParseAddr("2001:db8::7")
	in.Settings.Edge.WireGuardPort = 443
	in.State = &state.State{Version: state.Version, HomePrivate: homeTestEdgePrivate, EdgePrivate: homeTestHomePrivate, Preshared: homeTestPreshared}
	v6, err := RenderHomeTunnel(in)
	if err != nil {
		t.Fatal(err)
	}
	conf := string(v6[HomeWireGuardConf].Content)
	for _, want := range []string{"Endpoint = [2001:db8::7]:443\n", "PrivateKey = " + homeTestEdgePrivate + "\n"} {
		if !strings.Contains(conf, want) {
			t.Errorf("wg0.conf lacks %q:\n%s", want, conf)
		}
	}
	if !bytes.Equal(v6[HomeRules].Content, base[HomeRules].Content) {
		t.Error("the rules changed with the input; they must be static")
	}
}

func TestHomeTunnelIsDeterministic(t *testing.T) {
	a, err := RenderHomeTunnel(homeTestInput())
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		b, err := RenderHomeTunnel(homeTestInput())
		if err != nil {
			t.Fatal(err)
		}
		for k := range a {
			if !bytes.Equal(a[k].Content, b[k].Content) {
				t.Fatalf("%s differs between renders", k)
			}
		}
	}
}

// Hostile keys, addresses and ports fail before any output.
func TestHomeTunnelRefusesHostileInput(t *testing.T) {
	hostile := []string{"\n", "\nPostUp = id", "#", ";id", " ", "\r"}
	type tc struct {
		name string
		mod  func(*Input)
	}
	var cases []tc
	for _, h := range hostile {
		cases = append(cases,
			tc{"home key " + h, func(in *Input) { in.State.HomePrivate += h }},
			tc{"edge key " + h, func(in *Input) { in.State.EdgePrivate += h }},
			tc{"preshared " + h, func(in *Input) { in.State.Preshared = h + in.State.Preshared }},
			tc{"key cut " + h, func(in *Input) { in.State.HomePrivate = in.State.HomePrivate[:20] + h + in.State.HomePrivate[20:] }},
		)
	}
	cases = append(cases,
		tc{"empty key", func(in *Input) { in.State.EdgePrivate = "" }},
		tc{"short key", func(in *Input) { in.State.Preshared = "AAAA" }},
		tc{"non-canonical key", func(in *Input) { in.State.Preshared = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=" }},
		tc{"no state", func(in *Input) { in.State = nil }},
		tc{"no settings", func(in *Input) { in.Settings = nil }},
		tc{"unresolved hostname", func(in *Input) { in.EdgeIP = netip.Addr{} }},
		tc{"zone with newline", func(in *Input) {
			in.EdgeIP = netip.MustParseAddr("fe80::1").WithZone("eth0\nPostUp = id")
		}},
		tc{"zone", func(in *Input) { in.EdgeIP = netip.MustParseAddr("fe80::1").WithZone("eth0") }},
		tc{"unspecified", func(in *Input) { in.EdgeIP = netip.MustParseAddr("0.0.0.0") }},
		tc{"unspecified v6", func(in *Input) { in.EdgeIP = netip.MustParseAddr("::") }},
		tc{"loopback", func(in *Input) { in.EdgeIP = netip.MustParseAddr("127.0.0.1") }},
		tc{"loopback v6", func(in *Input) { in.EdgeIP = netip.MustParseAddr("::1") }},
		tc{"multicast", func(in *Input) { in.EdgeIP = netip.MustParseAddr("224.0.0.1") }},
		tc{"port 0", func(in *Input) { in.Settings.Edge.WireGuardPort = 0 }},
		tc{"port -1", func(in *Input) { in.Settings.Edge.WireGuardPort = -1 }},
		tc{"port 65536", func(in *Input) { in.Settings.Edge.WireGuardPort = 65536 }},
		tc{"port wraps uint16", func(in *Input) { in.Settings.Edge.WireGuardPort = 65536 + 51820 }},
	)
	for _, c := range cases {
		in := homeTestInput()
		c.mod(&in)
		files, err := RenderHomeTunnel(in)
		if err == nil || files != nil {
			t.Errorf("%q: rendered (err %v)", c.name, err)
		}
	}
}

// The rules allow only the two paths home needs.
func TestHomeRulesAllowOnlyTheTwoPaths(t *testing.T) {
	files, err := RenderHomeTunnel(homeTestInput())
	if err != nil {
		t.Fatal(err)
	}
	var table string
	var accepts, dnats, forwards []string
	policies := map[string]string{}
	for _, line := range strings.Split(string(files[HomeRules].Content), "\n") {
		switch {
		case line == "" || strings.HasPrefix(line, "#") || line == "COMMIT":
			continue
		case strings.HasPrefix(line, "*"):
			table = line[1:]
			continue
		case strings.HasPrefix(line, ":"):
			f := strings.Fields(line[1:])
			policies[table+" "+f[0]] = f[1]
			continue
		}
		if regexp.MustCompile(`\beth\d|-[io] (?:eth|en)|\bicmp\b|echo`).MatchString(line) {
			t.Errorf("%s: %q matches an interface name or ICMP", table, line)
		}
		if !strings.HasPrefix(line, "-A ") {
			t.Errorf("%s: %q is not an append", table, line)
		}
		if table == "filter" && strings.HasSuffix(line, "-j ACCEPT") {
			accepts = append(accepts, line)
		}
		if strings.HasPrefix(line, "-A FORWARD ") {
			forwards = append(forwards, line)
		}
		if strings.Contains(line, "-j DNAT") {
			dnats = append(dnats, line)
		}
	}
	for k, want := range map[string]string{
		"nat HG-PRE": "-", "nat HG-POST": "-",
		"filter INPUT": "DROP", "filter FORWARD": "DROP", "filter OUTPUT": "ACCEPT",
	} {
		if policies[k] != want {
			t.Errorf("%s policy %q, want %q", k, policies[k], want)
		}
	}
	if len(policies) != 5 {
		t.Errorf("chains %v", policies)
	}
	wantAccepts := []string{
		"-A INPUT -i lo -j ACCEPT",
		"-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-A FORWARD -i wg0 -s 10.210.0.1 -d 10.210.1.3 -p tcp --dport 443 -m conntrack --ctstate DNAT -j ACCEPT",
		"-A FORWARD -i wg0 -s 10.210.0.1 -d 10.210.1.3 -p tcp --dport 80 -m conntrack --ctstate DNAT -j ACCEPT",
		"-A FORWARD -o wg0 -s 10.210.2.0/24 -d 10.210.0.1 -p tcp --dport 45800:45899 -m conntrack --ctstate DNAT -j ACCEPT",
		"-A OUTPUT -o wg0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
	}
	if strings.Join(accepts, "\n") != strings.Join(wantAccepts, "\n") {
		t.Errorf("filter accepts:\n%s\nwant:\n%s", strings.Join(accepts, "\n"), strings.Join(wantAccepts, "\n"))
	}
	// A connection opened from the tunnel is one our DNAT created: decided
	// before anything in FORWARD accepts.
	if want := "-A FORWARD -i wg0 -p tcp --syn -m conntrack --ctdir REPLY -j DROP"; len(forwards) == 0 || forwards[0] != want {
		t.Errorf("FORWARD rules %q, want %q first", forwards, want)
	}
	if len(dnats) != 3 ||
		!strings.Contains(dnats[0], "-s "+config.TunnelEdgeIP+" -d "+config.TunnelHomeIP+" -p tcp --dport 443 ") ||
		!strings.HasSuffix(dnats[0], "--to-destination "+config.DMZCaddyIP+":443") ||
		!strings.Contains(dnats[1], "-s "+config.TunnelEdgeIP+" -d "+config.TunnelHomeIP+" -p tcp --dport 80 ") ||
		!strings.HasSuffix(dnats[1], "--to-destination "+config.DMZCaddyIP+":80") ||
		!strings.Contains(dnats[2], "-s "+config.MgmtSubnet+" -d "+config.MgmtHomeIP+" -p tcp --dport 45800:45899 ") ||
		!strings.HasSuffix(dnats[2], "--to-destination "+config.TunnelEdgeIP) {
		t.Errorf("DNATs %q", dnats)
	}
	if !strings.HasSuffix(string(files[HomeRules].Content), "-A OUTPUT -o wg0 -j DROP\nCOMMIT\n") {
		t.Error("OUTPUT on wg0 must end in DROP and the file in COMMIT and a newline")
	}
}
