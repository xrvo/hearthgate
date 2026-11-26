package render

import (
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type composeFile struct {
	Services map[string]struct {
		Volumes  []any    `yaml:"volumes"`
		CapAdd   []string `yaml:"cap_add"`
		CapDrop  []string `yaml:"cap_drop"`
		Networks any      `yaml:"networks"`
		Tmpfs    []string `yaml:"tmpfs"`
		Init     bool     `yaml:"init"`
		ReadOnly bool     `yaml:"read_only"`
		Entry    []string `yaml:"entrypoint"`
	} `yaml:"services"`
	Volumes  map[string]any `yaml:"volumes"`
	Networks map[string]any `yaml:"networks"`
}

func loadCompose(t *testing.T) composeFile {
	t.Helper()
	data, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var c composeFile
	if err := yaml.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// mount is a short-syntax volume: source:target[:mode].
type mount struct{ src, dst, mode string }

func mounts(t *testing.T, svc string, vols []any) []mount {
	t.Helper()
	var out []mount
	for _, v := range vols {
		s, ok := v.(string)
		if !ok {
			t.Fatalf("%s: use the short volume syntax, which this test reads: %v", svc, v)
		}
		parts := strings.SplitN(s, ":", 3)
		if len(parts) < 2 {
			t.Fatalf("%s: volume %q has no target", svc, s)
		}
		m := mount{src: parts[0], dst: parts[1]}
		if len(parts) == 3 {
			m.mode = parts[2]
		}
		out = append(out, m)
	}
	return out
}

func isBind(src string) bool {
	return strings.HasPrefix(src, ".") || strings.HasPrefix(src, "/") || strings.HasPrefix(src, "$")
}

// The web UI mounts the project read-only and only generated/ read-write, and
// it mounts again every directory another container binds from generated/:
// Docker follows a symlink in a bind source, so a UI that could rename one
// could point the next `docker compose up -d` at any host directory (S3).
func TestWebUIMountsPinWhatOthersBind(t *testing.T) {
	c := loadCompose(t)
	ui, ok := c.Services["hearthgate"]
	if !ok {
		t.Fatal("docker-compose.yml has no hearthgate service")
	}
	uiMounts := mounts(t, "hearthgate", ui.Volumes)
	pinned := func(src string) bool {
		want := mount{src: src, dst: "/work/" + strings.TrimPrefix(src, "./")}
		return slices.Contains(uiMounts, want)
	}
	for name, svc := range c.Services {
		if name == "hearthgate" {
			continue
		}
		for _, m := range mounts(t, name, svc.Volumes) {
			if strings.HasPrefix(m.src, "./generated/") && !pinned(strings.TrimSuffix(m.src, "/")) {
				t.Errorf("%s binds %s, which hearthgate does not mount again read-write at /work/%s", name, m.src, strings.TrimPrefix(m.src, "./"))
			}
		}
	}

	if !slices.Contains(uiMounts, mount{".", "/work", "ro"}) {
		t.Error("hearthgate must mount the project as .:/work:ro")
	}
	for _, m := range uiMounts {
		if !isBind(m.src) {
			continue
		}
		if m.src == "." && m.mode == "ro" {
			continue
		}
		if m.src != "./generated" && !strings.HasPrefix(m.src, "./generated/") {
			t.Errorf("hearthgate mounts %s:%s from outside generated/", m.src, m.dst)
		}
		if m.mode != "" || m.dst != "/work/"+strings.TrimPrefix(m.src, "./") {
			t.Errorf("hearthgate mounts %s:%s:%s; under generated/ it takes the same path under /work, read-write", m.src, m.dst, m.mode)
		}
	}
	for _, p := range []string{"./generated/home", "./generated/home/tunnel", "./generated/home/caddy", "./generated/home/stream"} {
		if !pinned(p) {
			t.Errorf("hearthgate does not pin %s", p)
		}
	}
}

// The UI reads the gateway's status file and Caddy's access log through named
// volumes that other services write, so it mounts both read-only.
func TestWebUIReadsStatusAndLogsReadOnly(t *testing.T) {
	c := loadCompose(t)
	ui := mounts(t, "hearthgate", c.Services["hearthgate"].Volumes)
	for _, want := range []mount{
		{"gateway-status", "/run/hearthgate", "ro"},
		{"caddy-logs", "/var/log/hearthgate", "ro"},
		{"web-data", "/var/lib/hearthgate-web", ""},
	} {
		if !slices.Contains(ui, want) {
			t.Errorf("hearthgate lacks the mount %v", want)
		}
		if _, ok := c.Volumes[want.src]; !ok {
			t.Errorf("volume %s is not declared at the top level", want.src)
		}
	}
	for svc, want := range map[string]mount{
		"gateway": {"gateway-status", "/run/hearthgate", ""},
		"caddy":   {"caddy-logs", "/var/log/hearthgate", ""},
	} {
		if !slices.Contains(mounts(t, svc, c.Services[svc].Volumes), want) {
			t.Errorf("%s should mount %v read-write: it is the writer", svc, want)
		}
	}
}

func TestWebUIServiceIsHardened(t *testing.T) {
	c := loadCompose(t)
	ui := c.Services["hearthgate"]
	if !ui.Init || !ui.ReadOnly || !slices.Equal(ui.Tmpfs, []string{"/tmp"}) {
		t.Errorf("hearthgate needs init, read_only and tmpfs /tmp: %+v", ui)
	}
	if !slices.Equal(ui.CapDrop, []string{"ALL"}) || !slices.Equal(ui.CapAdd, []string{"CHOWN", "SETUID", "SETGID"}) {
		t.Errorf("hearthgate capabilities: drop %v, add %v", ui.CapDrop, ui.CapAdd)
	}
	if n, _ := ui.Networks.([]any); len(n) != 1 || n[0] != "web" {
		t.Errorf("hearthgate must join only the web network, not %v", ui.Networks)
	}
	if _, ok := c.Networks["web"]; !ok {
		t.Error("the web network is not declared")
	}
	if !slices.Equal(c.Services["ctl"].Entry, []string{"ctl"}) {
		t.Errorf("ctl must set its own entrypoint, since the image starts the web UI: %v", c.Services["ctl"].Entry)
	}
}

// The proxies share a tunnel's network, not its privileges: each drops every
// capability but the few its program needs, is read-only apart from memory and
// its volumes, and cannot gain privileges. (E2.)
func TestProxiesAreHardened(t *testing.T) {
	files, _ := mustRender(t, "edge: {address: 203.0.113.5}\npublish: {a.example.com: app:80}\n")
	type hardened struct {
		CapAdd   []string `yaml:"cap_add"`
		CapDrop  []string `yaml:"cap_drop"`
		SecOpt   []string `yaml:"security_opt"`
		ReadOnly bool     `yaml:"read_only"`
		Tmpfs    []string `yaml:"tmpfs"`
	}
	read := func(t *testing.T, text, svc string) hardened {
		var f struct {
			Services map[string]hardened `yaml:"services"`
		}
		if err := yaml.Unmarshal([]byte(text), &f); err != nil {
			t.Fatal(err)
		}
		return f.Services[svc]
	}
	home, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, text, svc string
		add, tmpfs      []string
	}{
		{"home caddy", string(home), "caddy", []string{"NET_BIND_SERVICE"}, []string{"/tmp", "/config"}},
		{"home stream", string(home), "stream", []string{"NET_BIND_SERVICE", "SETUID", "SETGID"}, []string{"/tmp"}},
		{"edge proxy", content(t, files, EdgeDir+"docker-compose.yml"), "proxy", []string{"CHOWN", "NET_BIND_SERVICE", "SETGID", "SETUID"}, []string{"/tmp", "/var/cache/nginx"}},
	}
	for _, tc := range cases {
		s := read(t, tc.text, tc.svc)
		if !slices.Equal(s.CapDrop, []string{"ALL"}) || !slices.Equal(s.CapAdd, tc.add) {
			t.Errorf("%s capabilities: drop %v, add %v; want drop [ALL], add %v", tc.name, s.CapDrop, s.CapAdd, tc.add)
		}
		if !slices.Equal(s.SecOpt, []string{"no-new-privileges:true"}) {
			t.Errorf("%s security_opt = %v", tc.name, s.SecOpt)
		}
		if !s.ReadOnly || !slices.Equal(s.Tmpfs, tc.tmpfs) {
			t.Errorf("%s: read_only %v, tmpfs %v; want true, %v", tc.name, s.ReadOnly, s.Tmpfs, tc.tmpfs)
		}
	}
}
