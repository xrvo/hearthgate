package project

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
)

const applyTestConfig = `
edge:
  address: 198.51.100.7
publish:
  photos.example.net: immich-server:2283
agents:
  beszel: beszel-agent:45876
`

// applyTestProject is a project directory holding applyTestConfig, with the edge images
// set as the home compose file sets them for ctl.
func applyTestProject(t *testing.T) (*Project, *config.Config) {
	t.Helper()
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "linuxserver/wireguard:9.9.99999999")
	t.Setenv("HEARTHGATE_NGINX_IMAGE", "nginx:9.98-alpine")
	p := &Project{Dir: t.TempDir()}
	if err := p.WriteConfig([]byte(applyTestConfig)); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(applyTestConfig))
	if err != nil {
		t.Fatal(err)
	}
	return p, cfg
}

func TestProjectPaths(t *testing.T) {
	p := &Project{Dir: "work"}
	if got, want := p.Config(), filepath.Join("work", "hearthgate.yml"); got != want {
		t.Errorf("Config() = %q, want %q", got, want)
	}
	if got, want := p.StatePath(), filepath.Join("work", "generated", "state.json"); got != want {
		t.Errorf("StatePath() = %q, want %q", got, want)
	}
	p.ConfigPath = filepath.Join("elsewhere", "my.yml")
	if got := p.Config(); got != p.ConfigPath {
		t.Errorf("Config() with ConfigPath = %q", got)
	}
}

func TestWriteConfigUsesConfigPath(t *testing.T) {
	dir := t.TempDir()
	p := &Project{Dir: dir, ConfigPath: filepath.Join(dir, "other.yml")}
	if err := p.WriteConfig([]byte(applyTestConfig)); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(p.ConfigPath); err != nil || string(data) != applyTestConfig {
		t.Fatalf("read back %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "hearthgate.yml")); err == nil {
		t.Error("WriteConfig also wrote the default path")
	}
}

func TestAnswersSSH(t *testing.T) {
	for _, c := range []struct{ user, want string }{
		{"", ""},
		{"ubuntu", "ubuntu@198.51.100.7"},
		{"deploy@vps.example.net", "deploy@vps.example.net"},
	} {
		w := Answers{Address: "198.51.100.7", SSHUser: c.user}
		if got := w.SSH(); got != c.want {
			t.Errorf("SSH() with user %q = %q, want %q", c.user, got, c.want)
		}
	}
}

func TestAnswersProblem(t *testing.T) {
	good := Answers{Address: "198.51.100.7", SSHUser: "root", Host: "photos.example.net", Target: "immich-server:2283"}
	if p := good.Problem(""); p != "" {
		t.Fatalf("valid answers: %s", p)
	}
	for _, c := range []struct {
		name  string
		edit  func(*Answers)
		field string
	}{
		{"address", func(w *Answers) { w.Address = "not an address!" }, "edge.address"},
		{"host", func(w *Answers) { w.Host = "Bad_Host" }, "publish"},
		{"target", func(w *Answers) { w.Target = "noport" }, "publish"},
		// A value cannot break out of its place in the document.
		{"injection", func(w *Answers) { w.Target = "a:1\nedge:\n  address: 203.0.113.9" }, "publish"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := good
			c.edit(&w)
			if w.Problem(c.field) == "" || w.Problem("") == "" {
				t.Errorf("%+v: no problem reported for %s", w, c.field)
			}
		})
	}
	// Problems are limited to the field asked about.
	w := good
	w.Address = "not an address!"
	if p := w.Problem("publish"); p != "" {
		t.Errorf("a bad address is reported under publish: %s", p)
	}
}

func TestAnswersDocument(t *testing.T) {
	for _, user := range []string{"", "ubuntu"} {
		w := Answers{Address: "198.51.100.7", SSHUser: user, Host: "photos.example.net", Target: "immich-server:2283"}
		doc := w.Document()
		cfg, err := config.Parse(doc)
		if err != nil {
			t.Fatalf("Document() does not parse: %v\n%s", err, doc)
		}
		if cfg.EdgeAddress != w.Address || cfg.SSH != w.SSH() || len(cfg.Publish) != 1 || cfg.Publish[0].Hostname != w.Host {
			t.Errorf("Document() does not hold the answers: %+v", cfg)
		}
		if !strings.Contains(string(doc), "# Optional settings") {
			t.Error("Document() lost the example's optional settings")
		}
	}
}

func TestEdgeImagesComeFromEnvironment(t *testing.T) {
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "linuxserver/wireguard:1.0.1")
	t.Setenv("HEARTHGATE_NGINX_IMAGE", "nginx:1.30-alpine")
	images, err := EdgeImages()
	if err != nil || images.WireGuard != "linuxserver/wireguard:1.0.1" || images.Nginx != "nginx:1.30-alpine" {
		t.Fatalf("EdgeImages() = %+v, %v", images, err)
	}
	t.Setenv("HEARTHGATE_NGINX_IMAGE", "nginx:1.30 ; rm -rf /")
	if _, err := EdgeImages(); err == nil {
		t.Error("an invalid image reference was accepted")
	}
	t.Setenv("HEARTHGATE_NGINX_IMAGE", "")
	if _, err := EdgeImages(); err == nil || !strings.Contains(err.Error(), "HEARTHGATE_NGINX_IMAGE") {
		t.Errorf("a missing image is not named: %v", err)
	}
}
