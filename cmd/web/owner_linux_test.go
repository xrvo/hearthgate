//go:build linux

package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const owner = 1000

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (run in the golang container)")
	}
}

func ownerOf(t *testing.T, path string) int {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return int(info.Sys().(*syscall.Stat_t).Uid)
}

func mustWrite(t *testing.T, path string) {
	t.Helper()
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Spike S3: the first start hands root-owned entries under generated/ to the
// project owner without following links, so a link planted in generated/
// can't make web chown something outside it.
func TestChownRootOwnedFollowsNoLinks(t *testing.T) {
	needRoot(t)
	base := t.TempDir()
	gen := filepath.Join(base, "generated")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{gen, outside, filepath.Join(gen, "home", "tunnel"), filepath.Join(outside, "dir")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite(t, filepath.Join(gen, "home", "tunnel", "wg0.conf"))
	mustWrite(t, filepath.Join(outside, "secret"))
	mustWrite(t, filepath.Join(outside, "dir", "file"))
	mustWrite(t, filepath.Join(outside, "hard"))
	mustWrite(t, filepath.Join(gen, "theirs"))
	if err := os.Chown(filepath.Join(gen, "theirs"), 2000, 2000); err != nil {
		t.Fatal(err)
	}
	links := map[string]string{
		"file-link":  filepath.Join(outside, "secret"),
		"dir-link":   filepath.Join(outside, "dir"),
		"up-link":    "../outside/secret",
		"home/bad":   "/etc/passwd",
		"home/dirup": "..",
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(gen, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Link(filepath.Join(outside, "hard"), filepath.Join(gen, "hard")); err != nil {
		t.Fatal(err)
	}
	passwd := ownerOf(t, "/etc/passwd")

	err := chownRootOwned(gen, owner, owner)
	if err == nil || !strings.Contains(err.Error(), "hard links") {
		t.Errorf("error %v, want one about the hard link", err)
	}

	for _, p := range []string{"", "home", "home/tunnel", "home/tunnel/wg0.conf", "file-link", "dir-link", "up-link", "home/bad", "home/dirup"} {
		if got := ownerOf(t, filepath.Join(gen, p)); got != owner {
			t.Errorf("generated/%s owned by %d, want %d", p, got, owner)
		}
	}
	if got := ownerOf(t, filepath.Join(gen, "theirs")); got != 2000 {
		t.Errorf("a file not owned by root changed hands: %d", got)
	}
	for _, p := range []string{outside, filepath.Join(outside, "secret"), filepath.Join(outside, "dir"), filepath.Join(outside, "dir", "file"), filepath.Join(outside, "hard")} {
		if got := ownerOf(t, p); got != 0 {
			t.Errorf("followed a link: %s owned by %d", p, got)
		}
	}
	if got := ownerOf(t, "/etc/passwd"); got != passwd {
		t.Errorf("/etc/passwd now owned by %d", got)
	}
}

func TestChownRootOwnedMissingDir(t *testing.T) {
	if err := chownRootOwned(filepath.Join(t.TempDir(), "none"), owner, owner); err != nil {
		t.Errorf("missing generated/: %v", err)
	}
}

// generated/ itself a link (an old install, or something planted): it is not
// descended into.
func TestChownRootOwnedDirIsLink(t *testing.T) {
	needRoot(t)
	base := t.TempDir()
	target := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(target, "f"))
	gen := filepath.Join(base, "generated")
	if err := os.Symlink(target, gen); err != nil {
		t.Fatal(err)
	}
	if err := chownRootOwned(gen, owner, owner); err == nil {
		t.Error("no error for a generated/ that is a link")
	}
	for _, p := range []string{target, filepath.Join(target, "f")} {
		if got := ownerOf(t, p); got != 0 {
			t.Errorf("followed generated/ as a link: %s owned by %d", p, got)
		}
	}
}

func TestRootMapsToHostRoot(t *testing.T) {
	for in, want := range map[string]bool{
		"         0          0 4294967295\n":  true,  // no user namespace
		"         0       1000          1\n":  false, // rootless Docker / Podman
		"         0     100000      65536\n":  false,
		"      1000       1000          1\n":  true, // root not mapped: not rootless root
		"":                                    true,
		"garbage\n0 0\n":                      true,
		"      1000 1000 1\n0 231072 65536\n": false,
	} {
		if got := rootMapsToHostRoot(strings.NewReader(in)); got != want {
			t.Errorf("%q: %v, want %v", in, got, want)
		}
	}
}

// The drop changes the whole process, so it runs in a child: the test binary
// again, with helperEnv set.
const helperEnv = "HEARTHGATE_WEB_OWNER_HELPER"

func TestMain(m *testing.M) {
	if dir := os.Getenv(helperEnv); dir != "" {
		os.Exit(ownerHelper(dir))
	}
	os.Exit(m.Run())
}

// ownerHelper runs becomeOwner on dir/project and dir/state, then reports
// who it is and what it can still do.
func ownerHelper(dir string) int {
	var log bytes.Buffer
	if err := becomeOwner(filepath.Join(dir, "project"), filepath.Join(dir, "state"), &log); err != nil {
		fmt.Printf("error: %v\n", err)
		return 3
	}
	fmt.Printf("uid=%d euid=%d gid=%d egid=%d\n", os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid())
	if err := os.WriteFile(filepath.Join(dir, "project", "generated", "home", "written"), []byte("x"), 0o644); err != nil {
		fmt.Printf("write generated: %v\n", err)
	}
	if _, err := os.ReadFile(filepath.Join(dir, "root-only")); err == nil {
		fmt.Println("read root-only")
	}
	if err := syscall.Setuid(0); err == nil {
		fmt.Println("became root again")
	}
	return 0
}

func runHelper(t *testing.T, dir string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"="+dir)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return out.String(), code
}

func TestBecomeOwnerHandsOverThenDrops(t *testing.T) {
	needRoot(t)
	if !hostRoot() {
		t.Skip("in a user namespace: becomeOwner keeps uid 0 by design")
	}
	dir := t.TempDir()
	// The helper, once uid 1000, must reach dir; t.TempDir's are 0700.
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := os.Chmod(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	project := filepath.Join(dir, "project")
	for _, d := range []string{filepath.Join(project, "generated", "home"), filepath.Join(dir, "state")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chown(project, owner, owner+1); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "state", "tls.key"))
	if err := os.WriteFile(filepath.Join(dir, "root-only"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	out, code := runHelper(t, dir)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	want := fmt.Sprintf("uid=%d euid=%d gid=%d egid=%d\n", owner, owner, owner+1, owner+1)
	if out != want {
		t.Errorf("helper said %q, want %q (anything more is something it could still do)", out, want)
	}
	for _, p := range []string{"project/generated", "project/generated/home", "project/generated/home/written", "state", "state/tls.key"} {
		if got := ownerOf(t, filepath.Join(dir, p)); got != owner {
			t.Errorf("%s owned by %d", p, got)
		}
	}
}

func TestBecomeOwnerRefusesRootProject(t *testing.T) {
	needRoot(t)
	if !hostRoot() {
		t.Skip("in a user namespace a root-owned project is the host user's")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "project", "generated"), 0o755); err != nil {
		t.Fatal(err)
	}
	out, code := runHelper(t, dir)
	if code != 3 || !strings.Contains(out, "won't run as root") || !strings.Contains(out, "chown") {
		t.Errorf("exit %d: %s", code, out)
	}
	if got := ownerOf(t, filepath.Join(dir, "project", "generated")); got != 0 {
		t.Errorf("generated/ handed to %d", got)
	}
}

func TestBecomeOwnerNotRootChangesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("covered by the helper tests when root")
	}
	if err := becomeOwner("/nonexistent", "/nonexistent", io.Discard); err != nil {
		t.Errorf("as uid %d: %v", os.Getuid(), err)
	}
}
