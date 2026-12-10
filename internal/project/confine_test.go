package project

import (
	"context"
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
	if err := os.Remove(filepath.Join(p.Dir, "hearthgate.yml")); err != nil {
		t.Fatal(err)
	}
	symlink(t, secret, filepath.Join(p.Dir, "hearthgate.yml"))
	if data, err := p.readData(ConfigName); err == nil {
		t.Errorf("readData read through a link out of the data directory: %q", data)
	}
	if p.HasConfig() {
		t.Error("HasConfig counted a link")
	}
}

// Lock keeps .lock directly in p.Dir (no generated/ directory) and refuses
// symlinks at p.Dir or p.Dir/.lock.
func TestLockStaysInTheDataDirWithoutGenerated(t *testing.T) {
	p, cfg := applyTestProject(t)
	p.Out = t.TempDir()
	for _, sub := range []string{"wireguard", "caddy"} {
		if err := os.MkdirAll(filepath.Join(p.Out, sub), 0o750); err != nil {
			t.Fatal(err)
		}
	}

	unlock, err := p.Lock(context.Background())
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}
	unlock()
	if _, err := os.Lstat(filepath.Join(p.Dir, lockName)); err != nil {
		t.Errorf("Lock did not create %s in p.Dir: %v", lockName, err)
	}
	mustNotExist(t, filepath.Join(p.Dir, "generated"), "Lock must not create generated/")

	// Setup also writes .lock in p.Dir and creates no generated/ directory.
	if _, err := p.Setup(context.Background(), cfg, nil); err != nil {
		t.Fatalf("Setup: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(p.Dir, lockName)); err != nil {
		t.Errorf("Setup did not leave %s in p.Dir: %v", lockName, err)
	}
	mustNotExist(t, filepath.Join(p.Dir, "generated"), "Setup must not create generated/")

	// A symlinked p.Dir is refused by OpenDir.
	linkDir := filepath.Join(t.TempDir(), "linked-data")
	symlink(t, p.Dir, linkDir)
	if unlock, err := (&Project{Dir: linkDir}).Lock(context.Background()); err == nil {
		unlock()
		t.Error("Lock accepted a symlinked p.Dir")
	}

	// A symlinked .lock pointing outside p.Dir is refused by os.Root.
	p2 := &Project{Dir: t.TempDir()}
	outside := filepath.Join(t.TempDir(), "outside-lock")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	symlink(t, outside, filepath.Join(p2.Dir, lockName))
	if unlock, err := p2.Lock(context.Background()); err == nil {
		unlock()
		t.Error("Lock followed a symlinked .lock out of p.Dir")
	}
}
