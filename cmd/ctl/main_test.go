package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
)

const testConfig = `
edge:
  address: 198.51.100.7
publish:
  photos.example.net: immich-server:2283
agents:
  beszel: beszel-agent:45876
`

// testWireGuard and testNginx stand in for the images docker-compose.yml
// passes to ctl.
const (
	testWireGuard = "linuxserver/wireguard:9.9.99999999"
	testNginx     = "nginx:9.98-alpine"
)

func TestMain(m *testing.M) {
	// The home compose file sets these for every ctl run.
	os.Setenv("HEARTHGATE_WIREGUARD_IMAGE", testWireGuard)
	os.Setenv("HEARTHGATE_NGINX_IMAGE", testNginx)
	os.Exit(m.Run())
}

// The edge runs the images that the home compose file names; without them ctl
// stops and says how to run it, rather than guessing a version.
func TestEdgeImagesComeFromCompose(t *testing.T) {
	images, err := edgeImages()
	if err != nil || images.WireGuard != testWireGuard || images.Nginx != testNginx {
		t.Fatalf("edgeImages() = %+v, %v", images, err)
	}
	for _, name := range []string{"HEARTHGATE_WIREGUARD_IMAGE", "HEARTHGATE_NGINX_IMAGE"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "nginx:1.30 ; rm -rf /")
			if _, err := edgeImages(); err == nil {
				t.Error("an invalid image reference was accepted")
			}
			t.Setenv(name, "")
			_, err := edgeImages()
			if err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "docker compose run --rm ctl") {
				t.Errorf("a missing image should be named, with how to run ctl through compose; got %v", err)
			}
		})
	}
}

func ctl(t *testing.T, dir, stdin string, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	args = append(args[:1:1], append([]string{"-dir", dir}, args[1:]...)...)
	code := run(context.Background(), args, strings.NewReader(stdin), &out, &out)
	return code, out.String()
}

func project(t *testing.T, cfg string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hearthgate.yml"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func read(t *testing.T, dir, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestInitThenApply(t *testing.T) {
	dir := project(t, testConfig)

	if code, out := ctl(t, dir, "", "init"); code != 0 {
		t.Fatalf("init failed:\n%s", out)
	}
	for _, f := range []string{
		"generated/state.json", ".env",
		"generated/home/caddy/Caddyfile", "generated/home/stream/nginx.conf",
		"generated/home/tunnel/wg0.conf", "generated/home/tunnel/firewall.rules", "generated/home/tunnel/agent-ports",
		"generated/edge/docker-compose.yml", "generated/edge/proxy/nginx.conf",
		"generated/edge/tunnel/wg0.conf", "generated/edge/tunnel/firewall.sh",
	} {
		read(t, dir, f)
	}

	// A second init must not replace the keys. It reports where things stand.
	stateBefore := read(t, dir, "generated/state.json")
	code, out := ctl(t, dir, "", "init")
	if code != 0 || !strings.Contains(out, "Already set up") || !strings.Contains(out, "docker compose run --rm ctl check") {
		t.Errorf("second init: code %d\n%s", code, out)
	}
	if read(t, dir, "generated/state.json") != stateBefore {
		t.Error("second init replaced the keys")
	}

	if code, out := ctl(t, dir, "", "apply"); code != 0 || !strings.Contains(out, "Nothing to change") {
		t.Errorf("apply with no changes: code %d\n%s", code, out)
	}

	// Change a published target: declined first, then accepted.
	edgeBefore := read(t, dir, "generated/edge/docker-compose.yml")
	os.WriteFile(filepath.Join(dir, "hearthgate.yml"), []byte(strings.Replace(testConfig, "2283", "3000", 1)), 0o644)

	if _, out := ctl(t, dir, "", "init"); !strings.Contains(out, "hearthgate.yml has changed") || !strings.Contains(out, "ctl apply") {
		t.Errorf("init with a pending change does not point at apply:\n%s", out)
	}
	code, out = ctl(t, dir, "n\n", "apply")
	if code == 0 || !strings.Contains(out, "+ 	reverse_proxy immich-server:3000") {
		t.Errorf("declined apply: code %d\n%s", code, out)
	}
	if !strings.Contains(out, "Cancelled; nothing was written.") || strings.Contains(out, "error:") {
		t.Errorf("declining is reported as an error:\n%s", out)
	}
	if !strings.Contains(out, "This changes 1 generated file:") || !strings.Contains(out, "  home  1 file. Home reloads them by itself") || strings.Contains(out, "  edge  ") {
		t.Errorf("summary does not say which side changes:\n%s", out)
	}
	if strings.Contains(read(t, dir, "generated/home/caddy/Caddyfile"), "3000") {
		t.Error("declined apply still wrote files")
	}

	code, out = ctl(t, dir, "y\n", "apply")
	if code != 0 || !strings.Contains(out, "Home reloads its new files by itself") || strings.Contains(out, "docker compose up -d") {
		t.Errorf("accepted apply: code %d\n%s", code, out)
	}
	if !strings.Contains(read(t, dir, "generated/home/caddy/Caddyfile"), "immich-server:3000") {
		t.Error("accepted apply did not update the Caddyfile")
	}
	if !strings.Contains(out, "Next:") || !strings.Contains(out, "docker compose run --rm ctl check") {
		t.Errorf("apply does not end with the next commands:\n%s", out)
	}
	if strings.Contains(out, "edge bundle changed") || read(t, dir, "generated/edge/docker-compose.yml") != edgeBefore {
		t.Errorf("home-only change touched the edge:\n%s", out)
	}
}

// A terminal on standard input means someone is there to be pointed at the web UI.
func TestInitPointsAtWebUI(t *testing.T) {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		if tty, err = os.Open("/dev/null"); err != nil {
			t.Skip("no character device to stand in for a terminal")
		}
	}
	defer tty.Close()
	dir := t.TempDir()
	var out bytes.Buffer
	code := run(context.Background(), []string{"init", "-dir", dir}, tty, &out, &out)
	for _, want := range []string{"https://<this server>:8484", "docker compose logs hearthgate"} {
		if code != 0 || !strings.Contains(out.String(), want) {
			t.Errorf("init on a terminal: code %d, output lacks %q:\n%s", code, want, out.String())
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("init on a terminal wrote files: %v", entries)
	}
}

// Without a terminal, init writes the example config; with one, it generates.
func TestInitWritesStartingConfig(t *testing.T) {
	dir := t.TempDir()
	code, out := ctl(t, dir, "", "init")
	if code != 0 || !strings.Contains(out, "edit hearthgate.yml") {
		t.Fatalf("first init: code %d\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "generated", "state.json")); err == nil {
		t.Error("first init generated keys before the config was edited")
	}
	// The example is generated/hearthgate.yml, behind the top-level link.
	if target, err := os.Readlink(filepath.Join(dir, "hearthgate.yml")); err != nil || target != "generated/hearthgate.yml" {
		t.Errorf("hearthgate.yml is not the link to generated/hearthgate.yml: %q, %v", target, err)
	}

	// The example must be edited first: keys for a made-up VPS are no use.
	code, out = ctl(t, dir, "", "init")
	if code == 0 || !strings.Contains(out, "still has values from the example") {
		t.Fatalf("init with the unedited example: code %d\n%s", code, out)
	}
	for _, want := range []string{"address: 203.0.113.5", "ssh: ubuntu@203.0.113.5", "photos.example.com: immich-server:2283"} {
		if !strings.Contains(out, want) {
			t.Errorf("message does not point at %q:\n%s", want, out)
		}
	}
	if strings.Count(out, "line ") != 3 {
		t.Errorf("message should name exactly the three lines to edit, comments excluded:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "generated", "state.json")); err == nil {
		t.Error("init generated keys for the example's placeholder values")
	}

	// Once its placeholders are replaced, the example is a working config.
	edited := strings.NewReplacer("203.0.113.5", "198.51.100.7", "photos.example.com", "photos.example.net").Replace(read(t, dir, "hearthgate.yml"))
	os.WriteFile(filepath.Join(dir, "hearthgate.yml"), []byte(edited), 0o644)
	if code, out := ctl(t, dir, "", "init"); code != 0 || !strings.Contains(out, "Generated the tunnel keys") {
		t.Fatalf("init with the edited example: code %d\n%s", code, out)
	}
}

func TestPlaceholdersMatchWholeValues(t *testing.T) {
	for _, cfg := range []string{
		"edge: {address: 203.0.113.50}\npublish: {myphotos.example.com: app:80}\n",
		"edge: {address: 203.0.113.5.nip.io}\npublish: {a.example.com: app:80}\n",
		"edge: {address: 198.51.100.7}  # was 203.0.113.5\npublish: {a.example.com: app:80}\n",
	} {
		if got := placeholders([]byte(cfg)); len(got) != 0 {
			t.Errorf("placeholders(%q) = %q", cfg, got)
		}
	}
}

func TestNoTerminal(t *testing.T) {
	dir := project(t, testConfig)
	ctl(t, dir, "", "init")
	os.WriteFile(filepath.Join(dir, "hearthgate.yml"), []byte(strings.Replace(testConfig, "2283", "3000", 1)), 0o644)
	for _, cmd := range []string{"apply", "rotate"} {
		code, out := ctl(t, dir, "", cmd)
		if code == 0 || !strings.Contains(out, "no terminal to ask on") || !strings.Contains(out, "add -yes") {
			t.Errorf("%s with no terminal: code %d\n%s", cmd, code, out)
		}
	}
	if strings.Contains(read(t, dir, "generated/home/caddy/Caddyfile"), "3000") {
		t.Error("apply wrote files without an answer")
	}
}

func TestSubnetChangeIsFlagged(t *testing.T) {
	dir := project(t, testConfig)
	ctl(t, dir, "", "init")

	os.WriteFile(filepath.Join(dir, "hearthgate.yml"), []byte(testConfig+"networks: {dmz: 10.99.1.0/24}\n"), 0o644)
	_, out := ctl(t, dir, "n\n", "apply")
	if !strings.Contains(out, "changes the addresses of hearthgate-dmz at home") || !strings.Contains(out, "docker compose down") {
		t.Errorf("dmz subnet change not flagged:\n%s", out)
	}
	if strings.Contains(out, "hearthgate-mgmt") || strings.Contains(out, "hearthgate-agents on the edge") {
		t.Errorf("unchanged networks flagged:\n%s", out)
	}

	os.WriteFile(filepath.Join(dir, "hearthgate.yml"), []byte(testConfig+"networks: {agents: 10.99.3.0/24}\n"), 0o644)
	_, out = ctl(t, dir, "n\n", "apply")
	if !strings.Contains(out, "changes the subnet of hearthgate-agents on the edge") || strings.Contains(out, "at home") {
		t.Errorf("agents subnet change not flagged on its own:\n%s", out)
	}

	// An ordinary change carries no such note.
	os.WriteFile(filepath.Join(dir, "hearthgate.yml"), []byte(strings.Replace(testConfig, "2283", "3000", 1)), 0o644)
	if _, out := ctl(t, dir, "n\n", "apply"); strings.Contains(out, "subnet") || strings.Contains(out, "addresses of") {
		t.Errorf("ordinary change flagged:\n%s", out)
	}
}

// Installs from before the address ranges existed have networks without one.
// Adding it means recreating both networks, so the upgrade must say so.
func TestAddedRangeIsFlagged(t *testing.T) {
	dir := project(t, testConfig)
	if _, out := ctl(t, dir, "", "init"); strings.Contains(out, "addresses of") {
		t.Errorf("first run flagged a network change:\n%s", out)
	}

	env := filepath.Join(dir, ".env")
	data, err := os.ReadFile(env)
	if err != nil {
		t.Fatal(err)
	}
	var old []string
	for _, l := range strings.Split(string(data), "\n") {
		if !strings.Contains(l, "_RANGE=") {
			old = append(old, l)
		}
	}
	os.WriteFile(env, []byte(strings.Join(old, "\n")), 0o644)

	_, out := ctl(t, dir, "n\n", "apply")
	if !strings.Contains(out, "changes the addresses of hearthgate-dmz and hearthgate-mgmt at home") {
		t.Errorf("added ranges not flagged:\n%s", out)
	}
}

// A push that fails after the files were written must not leave the user
// with "Nothing to change" and a stale edge.
func TestFailedPushIsNotForgotten(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no ssh client: every push fails
	withSSH := strings.Replace(testConfig, "address: 198.51.100.7", "address: 198.51.100.7\n  ssh: me@198.51.100.7", 1)
	dir := project(t, withSSH)
	ctl(t, dir, "", "init")

	os.WriteFile(filepath.Join(dir, "hearthgate.yml"), []byte(strings.Replace(withSSH, "45876", "45877", 1)), 0o644)
	code, out := ctl(t, dir, "", "apply", "-yes")
	if code == 0 {
		t.Fatalf("apply succeeded without ssh:\n%s", out)
	}
	for _, want := range []string{"the edge was not updated", "the edge still runs the previous\nconfiguration", "docker compose run --rm ctl push"} {
		if !strings.Contains(out, want) {
			t.Errorf("failed apply lacks %q:\n%s", want, out)
		}
	}
	code, out = ctl(t, dir, "", "apply")
	if code != 0 || !strings.Contains(out, "Nothing to change") || !strings.Contains(out, "has not pushed this configuration to the edge") {
		t.Errorf("apply after a failed push: code %d\n%s", code, out)
	}

	code, out = ctl(t, dir, "", "rotate", "-yes")
	if code == 0 || !strings.Contains(out, "the edge still has the old ones") || !strings.Contains(out, "the tunnel is down until the edge has the new") {
		t.Errorf("failed rotate: code %d\n%s", code, out)
	}

	// Without edge.ssh ctl never pushes, so it has nothing to remind about.
	manual := project(t, testConfig)
	ctl(t, manual, "", "init")
	if _, out := ctl(t, manual, "", "apply"); strings.Contains(out, "has not pushed") {
		t.Errorf("reminder shown without edge.ssh:\n%s", out)
	}
}

func TestPermissionHelp(t *testing.T) {
	err := withPermissionHelp(&os.PathError{Op: "open", Path: "generated/state.json", Err: os.ErrPermission})
	for _, want := range []string{"generated/state.json", ":/work:z", "chown"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("permission message lacks %q:\n%v", want, err)
		}
	}
	if other := errors.New("x"); withPermissionHelp(other) != other {
		t.Error("an unrelated error was changed")
	}
}

func TestApplyNeverPrintsSecrets(t *testing.T) {
	dir := project(t, testConfig)
	ctl(t, dir, "", "init")
	state := read(t, dir, "generated/state.json")

	code, out := ctl(t, dir, "", "rotate", "-yes")
	if code != 0 {
		t.Fatalf("rotate failed:\n%s", out)
	}
	newState := read(t, dir, "generated/state.json")
	if newState == state {
		t.Error("rotate did not change the keys")
	}
	if !strings.Contains(out, "<redacted") {
		t.Errorf("rotate diff does not show redacted key changes:\n%s", out)
	}
	for _, s := range []string{state, newState} {
		for _, line := range strings.Split(s, "\n") {
			parts := strings.Split(line, `"`)
			if len(parts) >= 4 && strings.HasSuffix(parts[1], "_key") && strings.Contains(out, parts[3]) {
				t.Errorf("output contains secret %s", parts[1])
			}
		}
	}
	// With no edge.ssh the user must be told to install the bundle by hand.
	if !strings.Contains(out, "install the edge bundle on the VPS") || !strings.Contains(out, "ctl bundle | ssh") {
		t.Errorf("rotate did not explain the manual edge install:\n%s", out)
	}
}

func TestErrors(t *testing.T) {
	empty := t.TempDir()
	if code, out := ctl(t, empty, "", "apply"); code == 0 || !strings.Contains(out, "run `ctl init`") {
		t.Errorf("apply without config: code %d\n%s", code, out)
	}

	dir := project(t, testConfig)
	if code, out := ctl(t, dir, "", "apply"); code == 0 || !strings.Contains(out, "ctl init") {
		t.Errorf("apply before init: code %d\n%s", code, out)
	}
	if code, out := ctl(t, dir, "", "push"); code == 0 || !strings.Contains(out, "edge.ssh is not set") {
		t.Errorf("push without ssh: code %d\n%s", code, out)
	}
	if code, _ := ctl(t, dir, "", "bogus"); code != 2 {
		t.Errorf("unknown command: code %d", code)
	}

	bad := project(t, "edge: {address: ''}\npublish: {}\n")
	if code, out := ctl(t, bad, "", "init"); code == 0 || !strings.Contains(out, "edge.address is required") {
		t.Errorf("init with invalid config: code %d\n%s", code, out)
	}
}

func TestBundle(t *testing.T) {
	dir := project(t, testConfig)
	if code, out := ctl(t, dir, "", "bundle"); code == 0 || !strings.Contains(out, "ctl init") {
		t.Errorf("bundle before init: code %d\n%s", code, out)
	}
	if code, out := ctl(t, dir, "", "init"); code != 0 {
		t.Fatalf("init failed:\n%s", out)
	}

	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"bundle", "-dir", dir}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("bundle failed:\n%s", stderr.String())
	}
	gz, err := gzip.NewReader(&stdout)
	if err != nil {
		t.Fatalf("bundle output is not gzip: %v", err)
	}
	got := map[string]string{}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tr)
		got[hdr.Name] = string(body)
	}
	for _, f := range []string{"docker-compose.yml", "proxy/nginx.conf", "tunnel-init/90-hearthgate-boot", "tunnel/firewall.sh", "tunnel/wg0.conf"} {
		if got[f] != read(t, dir, "generated/edge/"+f) {
			t.Errorf("bundle entry %s differs from generated/edge/%s", f, f)
		}
	}
	if len(got) != 5 {
		t.Errorf("bundle has %d entries, want 5", len(got))
	}

	// A stale bundle must not be handed out.
	os.WriteFile(filepath.Join(dir, "hearthgate.yml"), []byte(strings.Replace(testConfig, "45876", "45877", 1)), 0o644)
	if code, out := ctl(t, dir, "", "bundle"); code == 0 || !strings.Contains(out, "ctl apply") {
		t.Errorf("bundle with pending changes: code %d\n%s", code, out)
	}
}

func TestBundleRefusesTerminal(t *testing.T) {
	tty, err := os.OpenFile("/dev/tty", os.O_WRONLY, 0)
	if err != nil {
		if tty, err = os.OpenFile("/dev/null", os.O_WRONLY, 0); err != nil {
			t.Skip("no character device to stand in for a terminal")
		}
	}
	defer tty.Close()
	if !isTerminal(tty) {
		t.Error("a character device is not seen as a terminal")
	}
	if isTerminal(&bytes.Buffer{}) {
		t.Error("a buffer is seen as a terminal")
	}
}

func TestManualInstallCommand(t *testing.T) {
	dir := project(t, strings.Replace(testConfig, "address: 198.51.100.7", "address: 198.51.100.7\n  ssh_port: 2222", 1))
	_, out := ctl(t, dir, "", "push")
	want := "docker compose run --rm -T ctl bundle | ssh -p 2222 <user>@198.51.100.7 'mkdir -p hearthgate && cd hearthgate && tar -xzf - && { echo HEARTHGATE_PUID=$(id -u); echo HEARTHGATE_PGID=$(id -g); } > .env && docker compose up -d --remove-orphans'"
	if !strings.Contains(out, want) || strings.Count(out, "'") != 2 {
		t.Errorf("manual install command is wrong or not safely quoted:\n%s", out)
	}
}

func TestEdgeCommandParsing(t *testing.T) {
	dir := project(t, testConfig)
	for _, args := range [][]string{
		{"edge"}, {"edge", "bogus"}, {"edge", "up", "extra"}, {"edge", "logs", "caddy"},
		{"edge", "logs", "proxy", "extra"}, {"edge", "logs", "-tail", "-1"},
	} {
		code, out := ctl(t, dir, "", args...)
		if code != 2 || !strings.Contains(out, "Usage: ctl edge") {
			t.Errorf("%v: code %d\n%s", args, code, out)
		}
	}
	// Without edge.ssh there is nothing to reach, whatever the command.
	for _, args := range [][]string{{"edge", "up"}, {"edge", "down", "-yes"}, {"edge", "logs", "-f", "-tail", "5", "tunnel"}, {"edge", "status"}} {
		code, out := ctl(t, dir, "", args...)
		if code != 1 || !strings.Contains(out, "edge.ssh is not set") {
			t.Errorf("%v: code %d\n%s", args, code, out)
		}
	}
	code, out := ctl(t, dir, "", "status")
	if code != 1 || !strings.Contains(out, "run `ctl init` first") {
		t.Errorf("status before init: code %d\n%s", code, out)
	}
	ctl(t, dir, "", "init")
	code, out = ctl(t, dir, "", "status")
	if code != 0 || !strings.Contains(out, "generated files match") || !strings.Contains(out, "skip  edge.ssh is not set") {
		t.Errorf("status without edge.ssh: code %d\n%s", code, out)
	}
}

func TestEdgeDownAsksFirst(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no ssh client: reaching the edge fails
	dir := project(t, strings.Replace(testConfig, "address: 198.51.100.7", "address: 198.51.100.7\n  ssh: me@198.51.100.7", 1))
	code, out := ctl(t, dir, "n\n", "edge", "down")
	if code != 1 || !strings.Contains(out, "Every published hostname goes offline") || !strings.Contains(out, "Cancelled") || strings.Contains(out, "Stopping") {
		t.Errorf("declined down: code %d\n%s", code, out)
	}
	if code, out := ctl(t, dir, "", "edge", "down"); code != 1 || !strings.Contains(out, "add -yes") {
		t.Errorf("down with no terminal: code %d\n%s", code, out)
	}
	if code, out := ctl(t, dir, "", "edge", "down", "-yes"); code != 1 || !strings.Contains(out, "Stopping the edge stack on me@198.51.100.7") {
		t.Errorf("down -yes: code %d\n%s", code, out)
	}
}

func TestColor(t *testing.T) {
	changes := []change{{path: "generated/edge/proxy/nginx.conf", lines: []string{"- old", "+ new"}}}
	var plain, coloured bytes.Buffer
	(&app{out: &plain}).printChanges(changes)
	(&app{out: &coloured, color: true}).printChanges(changes)
	if strings.Contains(plain.String(), "\x1b") {
		t.Errorf("escape codes without a terminal:\n%q", plain.String())
	}
	for _, want := range []string{"\x1b[32m+ new\x1b[0m", "\x1b[31m- old\x1b[0m", "  edge  1 file."} {
		if !strings.Contains(coloured.String(), want) {
			t.Errorf("coloured diff lacks %q:\n%q", want, coloured.String())
		}
	}

	tty, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Skip("no character device to stand in for a terminal")
	}
	defer tty.Close()
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "")
	if !useColor(tty) {
		t.Error("no colour on a terminal")
	}
	t.Setenv("NO_COLOR", "1")
	if useColor(tty) || useColor(&plain) {
		t.Error("colour despite NO_COLOR, or without a terminal")
	}
}

func TestNextAlignsCommands(t *testing.T) {
	var out bytes.Buffer
	long := strings.Repeat("x", 80)
	(&app{out: &out}).next(step{"short", "one"}, step{long, "two"}, step{"a longer one", "three"})
	want := "\nNext:\n  short         # one\n  # two\n    " + long + "\n  a longer one  # three\n"
	if out.String() != want {
		t.Errorf("next printed:\n%q\nwant:\n%q", out.String(), want)
	}
}

func TestCheckHints(t *testing.T) {
	cfg, err := config.Parse([]byte(testConfig))
	if err != nil {
		t.Fatal(err)
	}
	report := func(err error) string {
		var out bytes.Buffer
		r := &reporter{app: &app{out: &out}}
		tlsFailure(r, cfg, "photos.example.net", "198.51.100.7:443", err)
		if r.failed != 1 {
			t.Errorf("failures = %d", r.failed)
		}
		return out.String()
	}
	dial := report(&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")})
	if !strings.Contains(dial, "cannot connect to the edge") || !strings.Contains(dial, "open 443/tcp") || !strings.Contains(dial, "ctl push") {
		t.Errorf("unreachable edge:\n%s", dial)
	}
	silent := report(io.EOF)
	if !strings.Contains(silent, "no TLS answer came back from home") || !strings.Contains(silent, "docker compose up -d") || !strings.Contains(silent, "DNS for photos.example.net must point at 198.51.100.7") {
		t.Errorf("silent home:\n%s", silent)
	}
	cert := report(x509.UnknownAuthorityError{})
	if !strings.Contains(cert, "is not valid") || !strings.Contains(cert, "docker compose logs caddy") {
		t.Errorf("untrusted certificate:\n%s", cert)
	}
}

func TestParseProbe(t *testing.T) {
	got := parseProbe("22 closed\n443 open\nnoise line here\n45876 closed\n")
	if got[22] != "closed" || got[443] != "open" || got[45876] != "closed" || len(got) != 3 {
		t.Errorf("parseProbe = %v", got)
	}
}

func TestFilesDiffer(t *testing.T) {
	for n, want := range map[int]string{1: "1 file differs", 2: "2 files differ", 4: "4 files differ"} {
		if got := filesDiffer(n); got != want {
			t.Errorf("filesDiffer(%d) = %q, want %q", n, got, want)
		}
	}
}

// Spike S3: hearthgate.yml lives in generated/, behind a top-level link that
// only ctl makes; -config still names any file, used as given.
func TestConfigLinkAndFlag(t *testing.T) {
	t.Run("0.1.x file is moved behind the link", func(t *testing.T) {
		dir := project(t, testConfig)
		if code, out := ctl(t, dir, "", "init"); code != 0 {
			t.Fatalf("init: code %d\n%s", code, out)
		}
		if target, err := os.Readlink(filepath.Join(dir, "hearthgate.yml")); err != nil || target != "generated/hearthgate.yml" {
			t.Errorf("hearthgate.yml is not the link: %q, %v", target, err)
		}
		if read(t, dir, "generated/hearthgate.yml") != testConfig {
			t.Error("generated/hearthgate.yml does not hold the moved file")
		}
	})
	t.Run("a link elsewhere is refused", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "elsewhere.yml"), []byte(testConfig), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("elsewhere.yml", filepath.Join(dir, "hearthgate.yml")); err != nil {
			t.Fatal(err)
		}
		code, out := ctl(t, dir, "", "init")
		if code == 0 || !strings.Contains(out, "is a link to") {
			t.Errorf("init with a foreign link: code %d\n%s", code, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "generated")); err == nil {
			t.Error("ctl wrote generated/ despite refusing")
		}
	})
	t.Run("-config is used as given", func(t *testing.T) {
		dir := t.TempDir()
		custom := filepath.Join(dir, "custom.yml")
		if err := os.WriteFile(custom, []byte(testConfig), 0o644); err != nil {
			t.Fatal(err)
		}
		if code, out := ctl(t, dir, "", "init", "-config", custom); code != 0 {
			t.Fatalf("init -config: code %d\n%s", code, out)
		}
		if info, err := os.Lstat(custom); err != nil || !info.Mode().IsRegular() {
			t.Error("-config file was moved or replaced")
		}
		if _, err := os.Lstat(filepath.Join(dir, "hearthgate.yml")); err == nil {
			t.Error("ctl made a top-level hearthgate.yml although -config was given")
		}
		if _, err := os.Stat(filepath.Join(dir, "generated", "state.json")); err != nil {
			t.Errorf("init -config generated no keys: %v", err)
		}
	})
}

// The .env file is counted on its own: it needs docker compose up -d, and
// home does not reload it by itself.
func TestSummarizeCountsEnvSeparately(t *testing.T) {
	var out bytes.Buffer
	(&app{out: &out}).summarize([]change{{path: ".env"}, {path: "generated/home/caddy/Caddyfile"}})
	got := out.String()
	for _, want := range []string{"This changes 1 generated file:", "home  1 file. Home reloads", ".env  changed, and compose reads it only on docker compose up -d"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary lacks %q:\n%s", want, got)
		}
	}
}

// An apply that failed partway leaves the edge files written and the edge
// without them; the rerun, which only has home files left to write, must
// still push.
func TestRerunAfterPartialApplyStillPushes(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no ssh client: every push fails
	withSSH := strings.Replace(testConfig, "address: 198.51.100.7", "address: 198.51.100.7\n  ssh: me@198.51.100.7", 1)
	dir := project(t, withSSH)
	ctl(t, dir, "", "init")
	if code, _ := ctl(t, dir, "", "apply", "-yes"); code != 0 {
		t.Fatal("apply with nothing to change failed")
	}

	rules := filepath.Join(dir, "generated", "home", "tunnel", "firewall.rules")
	old, err := os.ReadFile(rules)
	if err != nil {
		t.Fatal(err)
	}
	stale := func() { os.WriteFile(rules, append(old, "# stale\n"...), 0o644) }
	pending := filepath.Join(dir, "generated", "edge.pending")

	// An edge nobody pushed to (installed by hand) is left alone by a
	// home-only change.
	stale()
	if code, out := ctl(t, dir, "", "apply", "-yes"); code != 0 || strings.Contains(out, "edge was not updated") {
		t.Errorf("a home-only change pushed to an edge installed by hand: code %d\n%s", code, out)
	}
	// An apply that wrote new edge files and failed before its push leaves
	// edge.pending: the rerun, with only home files left, still pushes.
	os.WriteFile(pending, []byte("owed\n"), 0o644)
	stale()
	code, out := ctl(t, dir, "", "apply", "-yes")
	if code == 0 || !strings.Contains(out, "the edge was not updated") {
		t.Errorf("a rerun with only home files left did not push: code %d\n%s", code, out)
	}
	stale()
	if code, out := ctl(t, dir, "", "apply", "-yes", "-no-push"); code != 0 || strings.Contains(out, "edge was not updated") {
		t.Errorf("-no-push still pushed: code %d\n%s", code, out)
	}
}

// An apply that changes the edge files writes edge.pending before it writes
// them, so a push that fails leaves the push owed.
func TestFailedPushLeavesThePushOwed(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no ssh client: every push fails
	withSSH := strings.Replace(testConfig, "address: 198.51.100.7", "address: 198.51.100.7\n  ssh: me@198.51.100.7", 1)
	dir := project(t, withSSH)
	ctl(t, dir, "", "init")
	conf := filepath.Join(dir, "hearthgate.yml")
	data, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	// A new hostname changes the edge's bundle? Not necessarily; an HTTPS
	// port does.
	os.WriteFile(conf, []byte(strings.Replace(string(data), "address: 198.51.100.7", "address: 198.51.100.7\n  https_port: 8443", 1)), 0o644)
	if code, out := ctl(t, dir, "", "apply", "-yes"); code == 0 {
		t.Fatalf("the push should have failed (no ssh client):\n%s", out)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "generated", "edge.pending"))
	if strings.TrimSpace(string(got)) == "" {
		t.Error("a failed push left no edge.pending")
	}
}

// markPushed (a successful push, or a check that finds the edge current)
// removes the old keys a rotation kept as state.json.bak.
func TestMarkPushedRemovesTheKeyBackup(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "generated"), 0o755)
	bak := filepath.Join(dir, "generated", "state.json.bak")
	os.WriteFile(bak, []byte("old keys"), 0o600)
	a := &app{dir: dir, errw: &bytes.Buffer{}}
	a.markPushed(render.Files{})
	if _, err := os.Stat(bak); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state.json.bak after markPushed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "generated", "edge.pushed")); err != nil {
		t.Error(err)
	}
}
