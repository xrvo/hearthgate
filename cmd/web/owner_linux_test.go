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

func accountFixture(t *testing.T) (dir, base string) {
	t.Helper()
	base = t.TempDir()
	mustWriteString(t, filepath.Join(base, "passwd.base"), "root:x:0:0:root:/root:/bin/ash\nnobody:x:99999:99999:nobody:/:/sbin/nologin")
	mustWriteString(t, filepath.Join(base, "group.base"), "root:x:0:root\nnogroup:x:99999:\n")
	return filepath.Join(t.TempDir(), "etc"), base
}

func mustWriteString(t *testing.T, path, s string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readString(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// ssh needs the owner's uid in passwd: prepareAccount adds a line for a uid
// the base lacks (even when the base file has no final newline), a group for
// a gid it lacks, and a HOME that exists.
func TestPrepareAccountAddsMissingEntries(t *testing.T) {
	dir, base := accountFixture(t)
	home := filepath.Join(t.TempDir(), "home")
	uid, gid := 4242, 4243 // chown needs root; otherwise use our own ids
	if os.Geteuid() != 0 {
		uid, gid = os.Getuid(), os.Getgid()
	}
	t.Setenv("HOME", "/nonexistent")
	if err := prepareAccount(dir, base, home, uid, gid); err != nil {
		t.Fatal(err)
	}
	passwd := readString(t, filepath.Join(dir, "passwd"))
	want := fmt.Sprintf("nobody:x:99999:99999:nobody:/:/sbin/nologin\nhearthgate:x:%d:%d:Hearthgate:%s:/sbin/nologin\n", uid, gid, home)
	if !strings.HasPrefix(passwd, "root:x:0:0:") || !strings.HasSuffix(passwd, want) {
		t.Errorf("passwd = %q, want base plus %q", passwd, want)
	}
	if group := readString(t, filepath.Join(dir, "group")); !strings.HasSuffix(group, fmt.Sprintf("hearthgate:x:%d:\n", gid)) {
		t.Errorf("group = %q", group)
	}
	for _, f := range []string{"passwd", "group"} {
		info, err := os.Stat(filepath.Join(dir, f))
		if err != nil || info.Mode().Perm() != 0o644 {
			t.Errorf("%s: %v %v, want 0644", f, info, err)
		}
	}
	if info, err := os.Stat(home); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("home: %v %v, want a 0700 directory", info, err)
	}
	if got := os.Getenv("HOME"); got != home {
		t.Errorf("HOME = %q, want %q", got, home)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Errorf("%d files in %s, want passwd and group only", len(entries), dir)
	}
}

// A uid and gid the image already knows get no second entry, and the second
// start replaces a link left at the path instead of following it.
func TestPrepareAccountKeepsKnownIDsAndReplacesLinks(t *testing.T) {
	dir, base := accountFixture(t)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	mustWriteString(t, victim, "keep")
	if err := os.Symlink(victim, filepath.Join(dir, "passwd")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", "/nonexistent")
	home := filepath.Join(t.TempDir(), "home")
	if err := prepareAccount(dir, base, home, 99999, 99999); err != nil {
		t.Fatal(err)
	}
	if got := readString(t, filepath.Join(dir, "passwd")); got != readString(t, filepath.Join(base, "passwd.base")) {
		t.Errorf("passwd = %q, want the base unchanged", got)
	}
	if got := readString(t, filepath.Join(dir, "group")); strings.Contains(got, "hearthgate") {
		t.Errorf("group = %q, want the base unchanged", got)
	}
	if got := readString(t, victim); got != "keep" {
		t.Errorf("a link was followed: %q", got)
	}
	if _, err := os.Stat(home); err == nil {
		t.Error("made a home for a uid that has an entry")
	}
	if got := os.Getenv("HOME"); got != "/nonexistent" {
		t.Errorf("HOME = %q, want it untouched", got)
	}
}

func TestPrepareAccountNeedsTheBaseFiles(t *testing.T) {
	if err := prepareAccount(t.TempDir(), t.TempDir(), t.TempDir(), 1000, 1000); err == nil {
		t.Error("no error without passwd.base")
	}
}
