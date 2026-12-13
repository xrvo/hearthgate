package render

import (
	"bytes"
	"encoding/base64"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/state"
	"gopkg.in/yaml.v3"
)

var updateAllGolden = flag.Bool("update-all-golden", false, "rewrite testdata/s3-all/*")

// allTestYAML is a full configuration: SSH, two hostnames, an agent and a
// non-default WireGuard port. edge.address is a name; the IP comes resolved.
const allTestYAML = `edge:
  address: vps.example.com
  wireguard_port: 51900
  ssh:
    user: hearthgate
publish:
  photos.example.com: immich-server:2283
  docs.example.com: paperless:8000
agents:
  beszel:
    target: beszel-agent:45876
    port: 45800
tls:
  ca: letsencrypt
  email: you@example.com
`

func allTestInput(t *testing.T) Input {
	t.Helper()
	s, err := config.ParseSettings([]byte(allTestYAML))
	if err != nil {
		t.Fatal(err)
	}
	key := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	return Input{
		Settings: s,
		State:    &state.State{Version: 1, HomePrivate: key(1), EdgePrivate: key(2), Preshared: key(3)},
		EdgeIP:   netip.MustParseAddr("203.0.113.7"),
		Images:   testImages,
		// UX14: as with the compose file's caddy-logs volume
		CaddyTLSLog: true,
	}
}

// The whole file set for a full configuration, byte for byte, with CC1's
// modes. Run with -args -update-all-golden to rewrite.
func TestRenderAllGolden(t *testing.T) {
	files, err := RenderAll(allTestInput(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != len(FileAction) {
		t.Errorf("rendered %v, want the %d keys of FileAction", files.Paths(), len(FileAction))
	}
	for key := range FileAction {
		f, ok := files[key]
		if !ok {
			t.Errorf("%s was not rendered", key)
			continue
		}
		want := EdgeFileMode
		if strings.HasPrefix(key, HomePrefix) {
			want = HomeFileMode
		}
		if f.Mode != want {
			t.Errorf("%s mode %04o, want %04o", key, f.Mode, want)
		}
		golden := filepath.Join("testdata", "s3-all", filepath.FromSlash(key))
		if *updateAllGolden {
			os.MkdirAll(filepath.Dir(golden), 0o755)
			if err := os.WriteFile(golden, f.Content, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		g, err := os.ReadFile(golden)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(g, f.Content) {
			t.Errorf("%s differs from %s:\n%s", key, golden, f.Content)
		}
	}
}

// The VPS's name never reaches a file: home's Endpoint holds the IP.
func TestRenderAllPutsTheIPInEndpoint(t *testing.T) {
	in := allTestInput(t)
	files, err := RenderAll(in)
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, "home wg0.conf", content(t, files, HomeWireGuardConf), "\nEndpoint = 203.0.113.7:51900\n")
	for _, p := range files.Paths() {
		if strings.Contains(string(files[p].Content), in.Settings.Edge.Address) {
			t.Errorf("%s holds the VPS's name", p)
		}
	}
	in.EdgeIP = netip.MustParseAddr("2001:db8::7")
	files, err = RenderAll(in)
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, "home wg0.conf", content(t, files, HomeWireGuardConf), "\nEndpoint = [2001:db8::7]:51900\n")
}

// Without a usable resolved IP nothing is rendered.
func TestRenderAllRefusesAnUnresolvedIP(t *testing.T) {
	for _, ip := range []netip.Addr{{}, netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("127.0.0.1"),
		netip.MustParseAddr("224.0.0.1"), netip.MustParseAddr("fe80::1%eth0")} {
		in := allTestInput(t)
		in.EdgeIP = ip
		if files, err := RenderAll(in); err == nil || files != nil {
			t.Errorf("EdgeIP %v: rendered %v, err %v", ip, files.Paths(), err)
		}
	}
}

// nginx.conf is rendered with the hash of the four edge files, itself
// rendered with an empty hash (the 45899 server that returns it is CM1's).
func TestRenderAllEdgeHash(t *testing.T) {
	in := allTestInput(t)
	files, err := RenderAll(in)
	if err != nil {
		t.Fatal(err)
	}
	edge := Files{}
	for _, k := range []string{EdgeCompose, EdgeWireGuardConf, EdgeRules} {
		edge[k] = files[k]
	}
	empty, err := RenderEdgeNginx(in, "")
	if err != nil {
		t.Fatal(err)
	}
	edge[EdgeNginxConf] = empty[EdgeNginxConf]
	hash := EdgeHash(edge)
	withHash, err := RenderEdgeNginx(in, hash)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(files[EdgeNginxConf].Content, withHash[EdgeNginxConf].Content) {
		t.Errorf("RenderAll's nginx.conf is not RenderEdgeNginx(in, %s)", hash)
	}
	again, _ := RenderAll(in)
	for _, p := range files.Paths() {
		if !bytes.Equal(files[p].Content, again[p].Content) {
			t.Errorf("%s is not deterministic", p)
		}
	}
}

// What reaches the edge compose file passes its grammar first.
func TestEdgeComposeRefusesBadInput(t *testing.T) {
	for name, mod := range map[string]func(*Input){
		"image with a newline": func(in *Input) { in.Images.Nginx = "nginx:1\n    privileged: true" },
		"image with a space":   func(in *Input) { in.Images.WireGuard = "w x" },
		"no image":             func(in *Input) { in.Images.WireGuard = "" },
		"port 0":               func(in *Input) { in.Settings.Edge.WireGuardPort = 0 },
		"port 70000":           func(in *Input) { in.Settings.Edge.WireGuardPort = 70000 },
		"no settings":          func(in *Input) { in.Settings = nil },
	} {
		in := allTestInput(t)
		mod(&in)
		if files, err := RenderEdgeCompose(in); err == nil {
			t.Errorf("%s: rendered\n%s", name, files[EdgeCompose].Content)
		}
	}
}

// Plan C decision 12: nothing renders a .env, and no file names PUID or PGID.
func TestRenderAllNoEnvNoOwner(t *testing.T) {
	files, err := RenderAll(allTestInput(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range files.Paths() {
		for _, bad := range []string{"PUID", "PGID", ".env"} {
			if strings.Contains(string(files[p].Content), bad) {
				t.Errorf("%s mentions %s", p, bad)
			}
		}
	}
}

// The S3 edge services drop every capability but what they need, run
// read-only and can't gain privileges.
func TestEdgeComposeIsHardened(t *testing.T) {
	files, err := RenderEdgeCompose(allTestInput(t))
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Services map[string]struct {
			CapAdd   []string `yaml:"cap_add"`
			CapDrop  []string `yaml:"cap_drop"`
			SecOpt   []string `yaml:"security_opt"`
			ReadOnly bool     `yaml:"read_only"`
			Ports    []string `yaml:"ports"`
			Volumes  []string `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(files[EdgeCompose].Content, &c); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct{ add, ports, vols []string }{
		"wireguard": {[]string{"NET_ADMIN"}, []string{"51900:51820/udp"}, []string{"./wireguard:/config/wg_confs:ro"}},
		"nginx":     {[]string{"CHOWN", "SETUID", "SETGID"}, []string{"80:80", "443:443"}, []string{"./nginx:/etc/nginx:ro"}},
	} {
		s, ok := c.Services[name]
		if !ok {
			t.Fatalf("no %s service", name)
		}
		if !slices.Equal(s.CapDrop, []string{"ALL"}) || !slices.Equal(s.CapAdd, want.add) ||
			!slices.Equal(s.SecOpt, []string{"no-new-privileges:true"}) || !s.ReadOnly {
			t.Errorf("%s is not hardened: %+v", name, s)
		}
		if !slices.Equal(s.Ports, want.ports) || !slices.Equal(s.Volumes, want.vols) {
			t.Errorf("%s ports %v, volumes %v", name, s.Ports, s.Volumes)
		}
	}
	if len(c.Services) != 2 {
		t.Errorf("services: %d, want wireguard and nginx", len(c.Services))
	}
}
