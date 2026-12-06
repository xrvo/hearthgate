package render

import (
	"os"
	"strings"
	"testing"
)

var testImages = Images{WireGuard: "linuxserver/wireguard:9.9.99999999", Nginx: "nginx:9.98-alpine"}

func content(t *testing.T, files Files, path string) string {
	t.Helper()
	f, ok := files[path]
	if !ok {
		t.Fatalf("%s was not rendered; have %v", path, files.Paths())
	}
	return string(f.Content)
}

func wantAll(t *testing.T, name, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("%s is missing %q:\n%s", name, w, got)
		}
	}
}

// A mount that fails when the user has no ~/.ssh would stop `up -d` on a
// fresh install. Settings that only the end-to-end test needs belong in its
// override file.
func TestHomeComposeHasNoInstallTraps(t *testing.T) {
	data, err := os.ReadFile("../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"create_host_path: false", "host.docker.internal"} {
		if strings.Contains(string(data), bad) {
			t.Errorf("docker-compose.yml contains %q", bad)
		}
	}
}
