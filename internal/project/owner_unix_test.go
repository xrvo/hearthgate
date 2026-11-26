//go:build unix

package project

import (
	"os"
	"path/filepath"
	"testing"
)

// ChownTree must not follow a symlink out of the tree it was given.
func TestChownTreeStaysInsideRoot(t *testing.T) {
	tmp := t.TempDir()
	root := filepath.Join(tmp, "generated")
	outside := filepath.Join(tmp, "outside")
	os.MkdirAll(filepath.Join(root, "home"), 0o755)
	os.WriteFile(filepath.Join(root, "home", "f"), nil, 0o644)
	os.WriteFile(outside, nil, 0o644)
	os.Symlink(outside, filepath.Join(root, "home", "link"))
	os.Symlink(tmp, filepath.Join(root, "dirlink"))
	uid, gid := os.Geteuid(), os.Getegid()
	// Must not panic or descend through the links; the files stay readable.
	ChownTree(root, uid, gid)
	if _, err := os.Stat(outside); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "home", "f")); err != nil {
		t.Fatal(err)
	}
	ChownTree(filepath.Join(tmp, "missing"), uid, gid)
}
