package render

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The two compose files: the home
// file users download, and the edge file Hearthgate renders. Both are read the
// same way, and composeProblems holds both to the same rules: stock
// images by tag, one hardened Hearthgate container, one volume per consumer.

type composeService struct {
	Image       string            `yaml:"image"`
	Restart     string            `yaml:"restart"`
	Command     []string          `yaml:"command"`
	Entrypoint  any               `yaml:"entrypoint"`
	Configs     any               `yaml:"configs"`
	User        string            `yaml:"user"`
	CapAdd      []string          `yaml:"cap_add"`
	CapDrop     []string          `yaml:"cap_drop"`
	SecOpt      []string          `yaml:"security_opt"`
	ReadOnly    bool              `yaml:"read_only"`
	Tmpfs       []string          `yaml:"tmpfs"`
	PidsLimit   int               `yaml:"pids_limit"`
	Volumes     []string          `yaml:"volumes"`
	Environment map[string]string `yaml:"environment"`
	DNSSearch   []string          `yaml:"dns_search"`
	DNSOpt      []string          `yaml:"dns_opt"`
	Ports       []string          `yaml:"ports"`
	Networks    map[string]struct {
		IPv4    string   `yaml:"ipv4_address"`
		Aliases []string `yaml:"aliases"`
	} `yaml:"networks"`
	DependsOn map[string]struct {
		Condition string `yaml:"condition"`
	} `yaml:"depends_on"`
	Healthcheck struct {
		Test []string `yaml:"test"`
	} `yaml:"healthcheck"`
	Logging struct {
		Driver  string            `yaml:"driver"`
		Options map[string]string `yaml:"options"`
	} `yaml:"logging"`
}

type composeDoc struct {
	Name     string                    `yaml:"name"`
	Services map[string]composeService `yaml:"services"`
	Networks map[string]struct {
		Name string `yaml:"name"`
		Ipam struct {
			Config []struct {
				Subnet  string `yaml:"subnet"`
				IPRange string `yaml:"ip_range"`
			} `yaml:"config"`
		} `yaml:"ipam"`
	} `yaml:"networks"`
	Volumes map[string]any `yaml:"volumes"`
}

func homeComposeText(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func parseCompose(t *testing.T, text string) composeDoc {
	t.Helper()
	var c composeDoc
	if err := yaml.Unmarshal([]byte(text), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// edgeComposeText renders the edge compose file with the images the home file
// passes to Hearthgate, as the running app does.
func edgeComposeText(t *testing.T) string {
	t.Helper()
	env := parseCompose(t, homeComposeText(t)).Services["hearthgate"].Environment
	in := allTestInput(t)
	in.Images = Images{WireGuard: env["HEARTHGATE_WIREGUARD_IMAGE"], Nginx: env["HEARTHGATE_NGINX_IMAGE"]}
	files, err := RenderEdgeCompose(in)
	if err != nil {
		t.Fatal(err)
	}
	return content(t, files, EdgeCompose)
}

// The volumes Hearthgate writes, and where each consumer may mount them: read
// only, and (for a named volume) at a path its image doesn't have, or Docker
// would seed the empty volume from the image. Edge binds are
// directories Hearthgate writes over SSH.
var hearthgateVolumes = map[string]string{
	"wireguard":   "/config/wg_confs",
	"caddy":       "/etc/hearthgate",
	"hearthgate":  "", // Hearthgate's own: no other container mounts it
	"./wireguard": "/config/wg_confs",
	"./nginx":     "/etc/nginx",
}

// The one volume another container writes for Hearthgate to read:
// Caddy's TLS log, read-write in Caddy only, read only in Hearthgate.
var caddyLogMounts = map[string]string{
	"caddy":      "caddy-logs:/logs",
	"hearthgate": "caddy-logs:/caddy-logs:ro",
}

var pinnedImage = regexp.MustCompile(`^[a-z0-9][a-z0-9./-]*:[A-Za-z0-9][A-Za-z0-9._-]*$`)

// composeProblems lists every way text breaks the rules both compose files
// follow. guards_test.go adds the per-line comment rule.
func composeProblems(text string) []string {
	var out []string
	bad := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }

	var root yaml.Node
	if err := yaml.Unmarshal([]byte(text), &root); err != nil {
		return []string{err.Error()}
	}
	var walk func(n *yaml.Node)
	walk = func(n *yaml.Node) {
		if n.Anchor != "" || n.Kind == yaml.AliasNode || n.Tag == "!!merge" {
			bad("line %d: a YAML anchor, alias or merge (every line is spelled out)", n.Line)
		}
		for _, c := range n.Content {
			walk(c)
		}
	}
	walk(&root)
	if strings.Contains(text, "${") {
		bad("a ${…} variable: nothing in the compose file is configured from outside it")
	}
	var c composeDoc
	if err := yaml.Unmarshal([]byte(text), &c); err != nil {
		return append(out, err.Error())
	}
	if len(c.Services) == 0 {
		bad("no services")
	}
	names := make([]string, 0, len(c.Services))
	for n := range c.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		s := c.Services[name]
		if !slices.Equal(s.CapDrop, []string{"ALL"}) {
			bad("%s: cap_drop %v, want [ALL]", name, s.CapDrop)
		}
		if slices.Contains(s.CapAdd, "NET_ADMIN") && name != "wireguard" {
			bad("%s: NET_ADMIN, which only WireGuard gets", name)
		}
		if !s.ReadOnly {
			bad("%s: not read_only", name)
		}
		if !slices.Equal(s.SecOpt, []string{"no-new-privileges:true"}) {
			bad("%s: security_opt %v, want [no-new-privileges:true]", name, s.SecOpt)
		}
		if s.PidsLimit <= 0 {
			bad("%s: no pids_limit", name)
		}
		if l := s.Logging; l.Driver != "json-file" || l.Options["max-size"] != "10m" || l.Options["max-file"] != "3" || len(l.Options) != 2 {
			bad("%s: logging %+v, want json-file, max-size 10m, max-file 3", name, l)
		}
		if !pinnedImage.MatchString(s.Image) || strings.HasSuffix(s.Image, ":latest") {
			bad("%s: image %q is not pinned by a version tag", name, s.Image)
		}
		for _, v := range s.Volumes {
			parts := strings.Split(v, ":")
			if len(parts) < 2 || len(parts) > 3 {
				bad("%s: volume %q is not source:target[:ro]", name, v)
				continue
			}
			src, dst, ro := parts[0], parts[1], len(parts) == 3 && parts[2] == "ro"
			if src == "." || strings.HasPrefix(src, "/") || strings.HasPrefix(src, "~") || strings.HasPrefix(src, "../") {
				bad("%s: binds %s from the host", name, src)
			}
			if src == "caddy-logs" && caddyLogMounts[name] != v {
				bad("%s: mounts caddy-logs as %q; only %v", name, v, caddyLogMounts)
			}
			want, ours := hearthgateVolumes[src]
			if !ours || name == "hearthgate" {
				continue
			}
			if !ro {
				bad("%s: mounts Hearthgate's %s writable", name, src)
			}
			if dst != want {
				bad("%s: mounts Hearthgate's %s at %s; only %q is a path its image doesn't have", name, src, dst, want)
			}
		}
	}
	return out
}

func TestComposeFilesFollowTheRules(t *testing.T) {
	for name, text := range map[string]string{"docker-compose.yml": homeComposeText(t), "edge compose": edgeComposeText(t)} {
		for _, p := range composeProblems(text) {
			t.Errorf("%s: %s", name, p)
		}
	}
}

// Each rule catches what it is for: a copy of the home file with one break.
func TestComposeRulesCatchBreaks(t *testing.T) {
	home := homeComposeText(t)
	for _, tc := range []struct{ name, old, new, want string }{
		{"NET_ADMIN elsewhere", "    cap_drop: [ALL]                           # hardening: needs no root powers", "    cap_add: [NET_ADMIN]\n    cap_drop: [ALL]                           # hardening: needs no root powers", "caddy: NET_ADMIN"},
		{"no cap_drop", "    cap_drop: [ALL]                           # hardening: no root powers\n", "", "hearthgate: cap_drop"},
		{"not read_only", "    read_only: true                           # hardening: the image's files can't be changed\n    tmpfs: [/tmp]                             # needed: scratch space on a read-only image\n    pids_limit: 256                           # hardening: a runaway process can't exhaust the host's PIDs\n    logging: { driver: json-file, options: { max-size: 10m, max-file: \"3\" } }   # hardening: at most 30 MB of log on the host's disk\n    healthcheck:", "    healthcheck:", "hearthgate: not read_only"},
		{"no no-new-privileges", "    security_opt: [no-new-privileges:true]    # hardening: setuid programs can't raise privileges\n    read_only: true                           # hardening: the image's files can't be changed\n    tmpfs: [\"/run:exec\"", "    read_only: true                           # hardening: the image's files can't be changed\n    tmpfs: [\"/run:exec\"", "wireguard: security_opt"},
		{"writable consumer", "caddy:/etc/hearthgate:ro", "caddy:/etc/hearthgate", "caddy: mounts Hearthgate's caddy writable"},
		{"path the image has", "caddy:/etc/hearthgate:ro", "caddy:/etc/caddy:ro", "only \"/etc/hearthgate\""},
		{"writable caddy log in hearthgate", "caddy-logs:/caddy-logs:ro", "caddy-logs:/caddy-logs", "hearthgate: mounts caddy-logs"},
		{"caddy log elsewhere", "      - wireguard:/config/wg_confs:ro", "      - wireguard:/config/wg_confs:ro\n      - caddy-logs:/logs:ro", "wireguard: mounts caddy-logs"},
		{"unpinned image", "image: caddy:2.11-alpine", "image: caddy", "caddy: image"},
		{"latest", "image: caddy:2.11-alpine", "image: caddy:latest", "caddy: image"},
		{"anchor", "  caddy:\n    image: caddy:2.11-alpine", "  caddy:\n    image: &c caddy:2.11-alpine", "YAML anchor"},
		{"variable", "\"8484:8484\"", "\"${PORT:-8484}:8484\"", "variable"},
		{"project bind", "      - hearthgate:/data ", "      - .:/work:ro\n      - hearthgate:/data ", "binds . from the host"},
		{"no log cap", "max-file: \"3\" } }   # hardening: at most 30 MB of log on the host's disk\n    volumes:\n      - caddy:", "max-file: \"4\" } }   # hardening: at most 30 MB of log on the host's disk\n    volumes:\n      - caddy:", "caddy: logging"},
	} {
		if !strings.Contains(home, tc.old) {
			t.Fatalf("%s: docker-compose.yml lacks %q", tc.name, tc.old)
		}
		got := strings.Join(composeProblems(strings.Replace(home, tc.old, tc.new, 1)), "\n")
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: want a problem with %q, got:\n%s", tc.name, tc.want, got)
		}
	}
}

// What the compose files keep: three services at home and two on the edge, with
// nothing left of the old gateway, stream, ctl or the project bind.
func TestComposeServicesAndLeftovers(t *testing.T) {
	home, edge := homeComposeText(t), edgeComposeText(t)
	for name, tc := range map[string]struct {
		text string
		want []string
	}{
		"docker-compose.yml": {home, []string{"caddy", "hearthgate", "wireguard"}},
		"edge compose":       {edge, []string{"nginx", "wireguard"}},
	} {
		c := parseCompose(t, tc.text)
		got := make([]string, 0, len(c.Services))
		for s := range c.Services {
			got = append(got, s)
		}
		sort.Strings(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: services %v, want %v", name, got, tc.want)
		}
		for _, gone := range []string{"gateway-init", "gateway-watch", "configs:", "/work", "SSH_AUTH_SOCK",
			"PUID", "PGID", ".env", "\nx-", "profiles:", "entrypoint:", "  stream:", "  ctl:", "  gateway:", "CHOWN, SETUID, SETGID]          # needed: run workers"} {
			if name == "edge compose" && strings.HasPrefix(gone, "CHOWN") {
				continue // edge nginx is the one service that keeps these
			}
			if strings.Contains(tc.text, gone) {
				t.Errorf("%s still has %q", name, gone)
			}
		}
	}
	if strings.Contains(home, "CHOWN") || strings.Contains(home, "SETUID") || strings.Contains(home, "NET_BIND_SERVICE") {
		t.Error("docker-compose.yml gives back a capability besides WireGuard's NET_ADMIN")
	}
}

// The Hearthgate service: one hardened container, its volumes and its fixed
// networks.
func TestHearthgateService(t *testing.T) {
	c := parseCompose(t, homeComposeText(t))
	hg := c.Services["hearthgate"]
	if hg.User != "65532:0" || len(hg.CapAdd) != 0 {
		t.Errorf("hearthgate runs as %q with cap_add %v; want 65532:0 and none", hg.User, hg.CapAdd)
	}
	if !slices.Equal(hg.Tmpfs, []string{"/tmp"}) {
		t.Errorf("hearthgate tmpfs %v", hg.Tmpfs)
	}
	if !slices.Equal(hg.Healthcheck.Test, []string{"CMD", "hearthgate", "health"}) {
		t.Errorf("hearthgate healthcheck %v, want [CMD hearthgate health]", hg.Healthcheck.Test)
	}
	if c.Services["caddy"].DependsOn["hearthgate"].Condition != "service_healthy" {
		t.Error("caddy must wait for hearthgate to be healthy: the first caddy.json is written then")
	}
	if !slices.Equal(hg.Volumes, []string{"hearthgate:/data", "wireguard:/out/wireguard", "caddy:/out/caddy", "caddy-logs:/caddy-logs:ro"}) {
		t.Errorf("hearthgate volumes %v", hg.Volumes)
	}
	if !slices.Contains(c.Services["caddy"].Volumes, caddyLogMounts["caddy"]) {
		t.Errorf("caddy volumes %v lack %s", c.Services["caddy"].Volumes, caddyLogMounts["caddy"])
	}
	if _, ok := c.Volumes["caddy-logs"]; !ok {
		t.Error("volume caddy-logs is not declared")
	}
	for v := range hearthgateVolumes {
		if _, ok := c.Volumes[v]; !strings.HasPrefix(v, "./") && !ok {
			t.Errorf("volume %s is not declared", v)
		}
	}
	if !slices.Equal(hg.Ports, []string{"8484:8484"}) {
		t.Errorf("hearthgate ports %v", hg.Ports)
	}
	if _, ok := hg.Networks["lan"]; len(hg.Networks) != 2 || !ok {
		t.Errorf("hearthgate networks %+v, want lan and mgmt", hg.Networks)
	}
	if _, ok := hg.Networks["mgmt"]; !ok {
		t.Error("hearthgate must join mgmt to probe the agents")
	}
	// No gw_priority or interface_name, which need Docker 28.1 and a
	// recent Compose. Docker takes the default route and published port from
	// the network whose name sorts first, so lan's must sort before mgmt's;
	// Hearthgate checks its route at start (cmd/web/routecheck.go).
	if raw := homeComposeText(t); strings.Contains(raw, "gw_priority") || strings.Contains(raw, "interface_name") {
		t.Error("docker-compose.yml uses gw_priority or interface_name, which older Docker and Compose refuse")
	}
	if lan, mgmt := c.Networks["lan"].Name, c.Networks["mgmt"].Name; lan >= mgmt {
		t.Errorf("network %q must sort before %q: Docker gives Hearthgate its default route from the first", lan, mgmt)
	}
	if lan := c.Networks["lan"].Name; lan != "hearthgate-lan" {
		t.Errorf("the UI's network is %q, want hearthgate-lan", lan)
	}
}

// Fixed networks and addresses; no user-changeable subnets.
func TestComposeNetworks(t *testing.T) {
	c := parseCompose(t, homeComposeText(t))
	for n, want := range map[string][3]string{
		"dmz":  {"hearthgate-dmz", "10.210.1.0/24", "10.210.1.128/25"},
		"mgmt": {"hearthgate-mgmt", "10.210.2.0/24", "10.210.2.128/25"},
	} {
		net := c.Networks[n]
		if net.Name != want[0] || len(net.Ipam.Config) != 1 || net.Ipam.Config[0].Subnet != want[1] || net.Ipam.Config[0].IPRange != want[2] {
			t.Errorf("network %s = %+v, want %v", n, net, want)
		}
	}
	wg, caddy := c.Services["wireguard"].Networks, c.Services["caddy"].Networks
	if wg["dmz"].IPv4 != "10.210.1.2" || wg["mgmt"].IPv4 != "10.210.2.2" || !slices.Equal(wg["mgmt"].Aliases, []string{"gateway"}) {
		t.Errorf("wireguard networks %+v", wg)
	}
	if caddy["dmz"].IPv4 != "10.210.1.3" || len(caddy) != 1 {
		t.Errorf("caddy networks %+v", caddy)
	}
	// Both, or neither works: Docker answers a name without a dot itself only
	// when ndots is set, and ndots alone puts the host's search domain first.
	if s := c.Services["caddy"]; !slices.Equal(s.DNSSearch, []string{"."}) || !slices.Equal(s.DNSOpt, []string{"ndots:1"}) {
		t.Errorf("caddy dns_search %q, dns_opt %q; want [.] and [ndots:1], so an app's name is looked up on hearthgate-dmz only", s.DNSSearch, s.DNSOpt)
	}
	e := parseCompose(t, edgeComposeText(t))
	if e.Services["wireguard"].Networks["edge"].IPv4 != "10.211.0.2" || e.Services["nginx"].Networks["edge"].IPv4 != "10.211.0.3" ||
		e.Networks["edge"].Name != "hearthgate-edge" {
		t.Errorf("edge networks: %+v %+v", e.Services, e.Networks)
	}
}

// Images by version tag at the level where upstream ships only fixes (see
// "Upstream versions" in CONTRIBUTING.md), never by digest; Hearthgate's own
// by its exact release. The edge runs the home file's images.
func TestUpstreamImagesPinnedByVersionTag(t *testing.T) {
	home := homeComposeText(t)
	dockerfile, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"docker-compose.yml": home, "Dockerfile": string(dockerfile)} {
		if strings.Contains(text, "sha256:") {
			t.Errorf("%s pins an image by digest", name)
		}
	}
	c := parseCompose(t, home)
	for svc, pattern := range map[string]string{
		"wireguard":  `^linuxserver/wireguard:1\.0\.\d{8}$`,
		"caddy":      `^caddy:2\.\d+-alpine$`,
		"hearthgate": `^ghcr\.io/xrvo/hearthgate:\d+\.\d+\.\d+$`,
	} {
		if img := c.Services[svc].Image; !regexp.MustCompile(pattern).MatchString(img) {
			t.Errorf("%s image %q does not match %s", svc, img, pattern)
		}
	}
	env := c.Services["hearthgate"].Environment
	if env["HEARTHGATE_WIREGUARD_IMAGE"] != c.Services["wireguard"].Image {
		t.Errorf("the edge's WireGuard image %q differs from home's %q", env["HEARTHGATE_WIREGUARD_IMAGE"], c.Services["wireguard"].Image)
	}
	if !regexp.MustCompile(`^nginx:1\.\d*[02468]-alpine$`).MatchString(env["HEARTHGATE_NGINX_IMAGE"]) {
		t.Errorf("the edge's nginx image %q is not nginx's stable branch (an even minor)", env["HEARTHGATE_NGINX_IMAGE"])
	}
	if !regexp.MustCompile(`(?m)^FROM --platform=\$BUILDPLATFORM golang:1\.\d+-alpine AS build$`).Match(dockerfile) {
		t.Error("Dockerfile should build on a Go minor release, e.g. golang:1.27-alpine")
	}
	if strings.Contains(home, "build:") {
		t.Error("docker-compose.yml needs a source checkout to build")
	}
}

// The image: FROM scratch, one static binary with the
// time zone database built in, CA certificates, and the three directories
// Hearthgate writes owned 65532:0 0750, so empty volumes are seeded for it.
func TestDockerfileIsScratch(t *testing.T) {
	data, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	d := string(data)
	froms := regexp.MustCompile(`(?m)^FROM .*$`).FindAllString(d, -1)
	if len(froms) == 0 || froms[len(froms)-1] != "FROM scratch" {
		t.Errorf("the final stage is %v, want FROM scratch", froms)
	}
	_, final, _ := strings.Cut(d, "\nFROM scratch\n")
	for _, want := range []string{
		"CGO_ENABLED=0", `-tags "timetzdata `, "-o /rootfs/usr/local/bin/hearthgate ./cmd/web",
		"chown 65532:0 /rootfs/data /rootfs/out/wireguard /rootfs/out/caddy",
		"chmod 0750 /rootfs/data /rootfs/out/wireguard /rootfs/out/caddy",
		"/etc/ssl/certs/ca-certificates.crt",
	} {
		if !strings.Contains(d, want) {
			t.Errorf("Dockerfile lacks %q", want)
		}
	}
	for _, want := range []string{"USER 65532:0", `ENTRYPOINT ["hearthgate"]`, `CMD ["hearthgate", "health"]`} {
		if !strings.Contains(final, want) {
			t.Errorf("the final stage lacks %q", want)
		}
	}
	for _, bad := range []string{"RUN ", "apk", "openssh", "ctl", "/bin/sh"} {
		if strings.Contains(final, bad) {
			t.Errorf("the final stage has %q: the image has no shell, ssh or ctl", bad)
		}
	}
	if strings.Contains(d, "./cmd/ctl") {
		t.Error("the image still builds ctl")
	}
}

// Home WireGuard applies a changed wg0.conf by itself. The watcher is the
// wireguard service's command, fixed text in the compose file: not a config
// (Compose refuses content configs on a read_only service), a file beside it, a
// volume or the environment, so no value from settings reaches it. It keeps
// the service's hardening, and reads the volume as data only.
func watcherProblems(text string) []string {
	var out []string
	bad := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	var c composeDoc
	if err := yaml.Unmarshal([]byte(text), &c); err != nil {
		return []string{err.Error()}
	}
	wg := c.Services["wireguard"]
	if !wg.ReadOnly || !slices.Equal(wg.CapDrop, []string{"ALL"}) || !slices.Equal(wg.CapAdd, []string{"NET_ADMIN"}) ||
		!slices.Equal(wg.SecOpt, []string{"no-new-privileges:true"}) {
		bad("wireguard: read_only %v, cap_drop %v, cap_add %v, security_opt %v; want true, [ALL], [NET_ADMIN], [no-new-privileges:true]",
			wg.ReadOnly, wg.CapDrop, wg.CapAdd, wg.SecOpt)
	}
	if wg.Restart != "unless-stopped" {
		bad("wireguard: restart %q; the watcher applies a change by exiting, so Docker must start it again", wg.Restart)
	}
	if wg.Entrypoint != nil || wg.Configs != nil || len(wg.Environment) != 0 {
		bad("wireguard: an entrypoint, configs or environment; the watcher is the command, fixed text in this file")
	}
	if !slices.Contains(wg.Tmpfs, "/tmp") {
		bad("wireguard: tmpfs %v; the watcher dates the container's start by its empty /tmp", wg.Tmpfs)
	}
	if !slices.Equal(wg.Volumes, []string{"wireguard:/config/wg_confs:ro"}) {
		bad("wireguard: volumes %v, want only wireguard:/config/wg_confs:ro", wg.Volumes)
	}
	if len(wg.Command) != 3 || wg.Command[0] != "/bin/sh" || wg.Command[1] != "-c" {
		bad("wireguard: command %q, want [/bin/sh -c <the watcher>]", wg.Command)
		return out
	}
	script := wg.Command[2]
	for _, want := range []string{"[hearthgate-watch]", "POLL=2", `while sleep "$$POLL"`, `"$$h" = "$$seen"`,
		`wg syncconf wg0 /dev/stdin`, "exit 0", `-newer /tmp ! -newer "$$RUN/scanned"`,
		`[ -f "$$1" ] && [ ! -L "$$1" ]`, `wc -c`, `-gt "$$MAX_BYTES"`, `skipping $$oversize: exceeds $$MAX_BYTES bytes`,
		`rm -f "$$RUN/wg0.conf"`, `printf '%s\n' "$$rest"`} {
		if !strings.Contains(script, want) {
			bad("the watcher lacks %q", want)
		}
	}
	if strings.Contains(strings.ReplaceAll(script, "$$", ""), "$") {
		bad("the watcher has a single unescaped $ (Compose would interpolate it)")
	}
	// Data only: nothing from the volume is sourced, evaluated or run; POSIX printf instead of echo.
	for _, line := range strings.Split(script, "\n") {
		code, _, _ := strings.Cut(strings.TrimSpace(line), "# ")
		for _, no := range []string{"eval", "source ", ". /", ". \"", "sh /", "bash", "wg-quick up", "wg-quick down", "iptables", "curl", "wget", "echo "} {
			if strings.HasPrefix(code, no) || strings.Contains(code, " "+no) || strings.Contains(code, "|"+no) {
				bad("the watcher runs %q: %s", no, strings.TrimSpace(line))
			}
		}
	}
	if !strings.Contains(text, "# A stopgap, and an ugly one") || !strings.Contains(text, "over an API, with no polling and no restart, is on the roadmap") {
		bad("the compose file no longer says the watcher is a stopgap and that an API is on the roadmap")
	}
	return out
}

func TestWireGuardWatcher(t *testing.T) {
	home := homeComposeText(t)
	for _, p := range watcherProblems(home) {
		t.Error(p)
	}
	script := strings.ReplaceAll(parseCompose(t, home).Services["wireguard"].Command[2], "$$", "$")
	cmd := exec.Command("/bin/sh", "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n on watcher script failed: %v\n%s", err, out)
	}
}

// TestWireGuardWatcherBehavior runs the watcher's functions in /bin/sh to check
// that oversized files fail closed (without truncation) and strip_conf removes
// its temporary wg0.conf copy on both success and failure.
func TestWireGuardWatcherBehavior(t *testing.T) {
	script := strings.ReplaceAll(parseCompose(t, homeComposeText(t)).Services["wireguard"].Command[2], "$$", "$")
	defs, _, ok := strings.Cut(script, "\nmkdir -p \"$RUN\"\n")
	if !ok {
		t.Fatal("watcher script lacks the expected setup marker")
	}
	dir := t.TempDir()
	inDir := filepath.Join(dir, "in")
	runDir := filepath.Join(dir, "run")
	binDir := filepath.Join(dir, "bin")
	for _, d := range []string{inDir, runDir, binDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	stub := "#!/bin/sh\nif [ \"$STRIP_FAIL\" = \"1\" ]; then exit 1; fi\nprintf 'stripped\\n'\n"
	if err := os.WriteFile(filepath.Join(binDir, "wg-quick"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	// Exact MAX_BYTES (65536) succeeds; MAX_BYTES+1 (65537) fails closed.
	exact := strings.Repeat("a", 65536)
	over := strings.Repeat("a", 65537)
	if err := os.WriteFile(filepath.Join(inDir, "wg0.conf"), []byte(exact), 0o600); err != nil {
		t.Fatal(err)
	}
	harness := defs + fmt.Sprintf(`
PATH=%q:"$PATH"
IN=%q
RUN=%q
scan
[ -z "$oversize" ] || { echo "exact size flagged oversize: $oversize" >&2; exit 1; }
[ -n "$conf" ] || { echo "exact size returned empty conf" >&2; exit 1; }
export STRIP_FAIL=0
out=$(strip_conf) || { echo "strip_conf failed on success stub" >&2; exit 1; }
[ "$out" = "stripped" ] || { echo "unexpected strip_conf output: $out" >&2; exit 1; }
[ ! -e "$RUN/wg0.conf" ] || { echo "temp wg0.conf left after strip_conf success" >&2; exit 1; }
export STRIP_FAIL=1
if out=$(strip_conf 2>/dev/null); then echo "strip_conf succeeded on failing stub" >&2; exit 1; fi
[ ! -e "$RUN/wg0.conf" ] || { echo "temp wg0.conf left after strip_conf failure" >&2; exit 1; }
`, binDir, inDir, runDir)
	cmd := exec.Command("/bin/sh", "-c", harness)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("exact/strip_conf check failed: %v\n%s", err, out)
	}

	if err := os.WriteFile(filepath.Join(inDir, "wg0.conf"), []byte(over), 0o600); err != nil {
		t.Fatal(err)
	}
	overHarness := defs + fmt.Sprintf(`
IN=%q
RUN=%q
scan
[ "$oversize" = "$IN/wg0.conf" ] || { echo "oversize wg0.conf not detected: [$oversize]" >&2; exit 1; }
[ -z "$conf" ] || { echo "oversize wg0.conf did not clear conf" >&2; exit 1; }
`, inDir, runDir)
	cmd = exec.Command("/bin/sh", "-c", overHarness)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("oversize wg0.conf check failed: %v\n%s", err, out)
	}

	// Normal wg0.conf + oversized sidecar file also fails closed.
	if err := os.WriteFile(filepath.Join(inDir, "wg0.conf"), []byte("[Interface]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inDir, "rules.v4"), []byte(over), 0o600); err != nil {
		t.Fatal(err)
	}
	sidecarHarness := defs + fmt.Sprintf(`
IN=%q
RUN=%q
scan
[ "$oversize" = "$IN/rules.v4" ] || { echo "oversize sidecar not detected: [$oversize]" >&2; exit 1; }
[ -z "$conf" ] || { echo "oversize sidecar did not clear conf" >&2; exit 1; }
`, inDir, runDir)
	cmd = exec.Command("/bin/sh", "-c", sidecarHarness)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("oversize sidecar check failed: %v\n%s", err, out)
	}
}

// Each watcher rule catches what it is for: a copy of the home file with one break.
func TestWireGuardWatcherCatchesBreaks(t *testing.T) {
	home := homeComposeText(t)
	for _, tc := range []struct{ name, old, new, want string }{
		{"writable", "    read_only: true                           # hardening: the image's files can't be changed\n    tmpfs: [\"/run:exec\"", "    tmpfs: [\"/run:exec\"", "read_only false"},
		{"another cap", "cap_add: [NET_ADMIN]   ", "cap_add: [NET_ADMIN, SYS_ADMIN]   ", "cap_add [NET_ADMIN SYS_ADMIN]"},
		{"no restart", "    restart: unless-stopped                   # needed: also starts", "    restart: \"no\"                   # needed: also starts", "restart \"no\""},
		{"from a config", "    command:                                  # needed: the watcher", "    configs: [{ source: w, target: /w }]\n    command:                                  # needed: the watcher", "configs"},
		{"from the volume", "      - /bin/sh\n      - -c\n", "      - /bin/sh\n      - /config/wg_confs/watch.sh\n", "want [/bin/sh -c"},
		{"runs a file", "        mkdir -p \"$$RUN\"\n", "        mkdir -p \"$$RUN\"\n        . /config/wg_confs/extra\n", "runs \". /\""},
		{"evaluates", "        mkdir -p \"$$RUN\"\n", "        mkdir -p \"$$RUN\"\n        eval \"$$conf\"\n", "runs \"eval\""},
		{"uses echo", `printf '%s\n' "$$rest"`, `echo "$$rest"`, `runs "echo "`},
		{"no temp cleanup", "          rm -f \"$$RUN/wg0.conf\"\n          return \"$$rc\"", "          return \"$$rc\"", `the watcher lacks "rm -f`},
		{"no oversize guard", `-gt "$$MAX_BYTES"`, `-lt 0`, `the watcher lacks "-gt`},
		{"unescaped dollar", `POLL=2`, `POLL=$2`, "single unescaped $"},
		{"no start guard", `-newer /tmp ! -newer "$$RUN/scanned"`, `-newer /run ! -newer "$$RUN/scanned"`, "the watcher lacks"},
		{"no /tmp", `tmpfs: ["/run:exec", /tmp]`, `tmpfs: ["/run:exec"]`, "dates the container's start"},
		{"no stopgap note", "# A stopgap, and an ugly one", "# A watcher", "stopgap"},
	} {
		if !strings.Contains(home, tc.old) {
			t.Fatalf("%s: docker-compose.yml lacks %q", tc.name, tc.old)
		}
		got := strings.Join(watcherProblems(strings.Replace(home, tc.old, tc.new, 1)), "\n")
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: want a problem with %q, got:\n%s", tc.name, tc.want, got)
		}
	}
}
