package project

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func mustNotExist(t *testing.T, path, why string) {
	t.Helper()
	if _, err := os.Lstat(path); err == nil {
		t.Errorf("%s exists: %s", path, why)
	}
}

// Reads are confined too: a planted state.json or hearthgate.yml link must
// not lead a read out of the data directory.
func TestReadsStayInTheDataDir(t *testing.T) {
	p, _ := applyTestProject(t)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlink(t, secret, filepath.Join(p.Dir, "state.json"))
	if _, err := p.LoadState(); err == nil || strings.Contains(err.Error(), "corrupt") {
		t.Errorf("LoadState read through a link out of the data directory: %v", err)
	}
	if _, err := loadStateAt(p.StatePath()); err == nil || strings.Contains(err.Error(), "corrupt") {
		t.Errorf("loadStateAt read through a link out of the data directory: %v", err)
	}
	if err := os.Remove(filepath.Join(p.Dir, "hearthgate.yml")); err != nil {
		t.Fatal(err)
	}
	symlink(t, secret, filepath.Join(p.Dir, "hearthgate.yml"))
	if data, err := p.ReadConfig(); err == nil {
		t.Errorf("ReadConfig read through a link out of the data directory: %q", data)
	}
	if p.HasConfig() {
		t.Error("HasConfig counted a link")
	}
}
