package project

import (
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
	if got, want := p.StatePath(), filepath.Join("work", "state.json"); got != want {
		t.Errorf("StatePath() = %q, want %q", got, want)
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
