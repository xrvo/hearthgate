//go:build linux

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// becomeOwner makes the process the project's owner. The container starts
// as root with only CHOWN, SETUID and SETGID. As root, web first hands the
// root-owned entries of generated/ (Docker creates the bind sources as root
// on a first `docker compose up -d`) and of web-data to the owner of the
// project directory, then drops to that user and group for good.
//
// Started as another user (compose's `user:`), it changes nothing. It never
// leaves the process running as root, with one exception: in a user
// namespace whose root is not the host's (rootless Docker or Podman), a
// project owned by uid 0 belongs to the host user, and dropping to any other
// uid would lose access to it.
func becomeOwner(dir, state string, log io.Writer) error {
	if os.Geteuid() != 0 && os.Getuid() != 0 {
		return nil
	}
	uid, gid, err := dirOwner(dir)
	if err != nil {
		return err
	}
	if uid == 0 || gid == 0 {
		if hostRoot() {
			return fmt.Errorf(`the project directory (%s) belongs to root (uid %d, gid %d), and the web UI won't run as root.
Give the project to the user who runs Hearthgate, then start the UI again:
  sudo chown -R "$(id -u):$(id -g)" .
  docker compose up -d`, dir, uid, gid)
		}
		fmt.Fprintln(log, "web: running as uid 0 of a user namespace (rootless Docker or Podman), which is the project's owner on the host")
		return nil
	}
	for _, d := range []string{filepath.Join(dir, "generated"), state} {
		if err := chownRootOwned(d, uid, gid); err != nil {
			fmt.Fprintf(log, "web: handing %s to uid %d: %v\n", d, uid, err)
		}
	}
	if err := prepareAccount(accountsDir, accountsBase, accountHome, uid, gid); err != nil {
		fmt.Fprintf(log, "web: giving uid %d a passwd entry (ssh needs one): %v\n", uid, err)
	}
	return dropPrivileges(uid, gid)
}

// OpenSSH's client refuses to run as a uid with no passwd entry ("No user
// exists for uid"), and the owner of /work is any uid the host happens to
// use. The image's /etc/passwd and /etc/group are symlinks into accountsDir
// (on the web service's tmpfs /tmp), because its root filesystem is
// read-only; the Dockerfile keeps the original files as /etc/passwd.base and
// /etc/group.base, and bakes copies into /tmp/etc so a container without a
// tmpfs (ctl) finds working files behind the links.
const (
	accountsDir  = "/tmp/etc"
	accountsBase = "/etc"
	accountHome  = "/tmp/home"
	accountName  = "hearthgate"
)

// prepareAccount, still as root and before the drop, writes dir's passwd and
// group as the base files (baseDir/passwd.base, group.base) plus an entry for
// uid:gid unless the base already has one. For a new passwd entry it makes
// home (0700, the uid's) and points HOME at it so ssh doesn't look in /. The
// files are 0644 and root's: the dropped process can read but not change them.
func prepareAccount(dir, baseDir, home string, uid, gid int) error {
	base, err := os.ReadFile(filepath.Join(baseDir, "passwd.base"))
	if err != nil {
		return err
	}
	groups, err := os.ReadFile(filepath.Join(baseDir, "group.base"))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if !hasID(base, uid) {
		if err := os.MkdirAll(home, 0o700); err != nil {
			return err
		}
		// Chmod first: after the chown root, with no CAP_FOWNER, may not.
		if err := os.Chmod(home, 0o700); err != nil {
			return err
		}
		if err := os.Chown(home, uid, gid); err != nil {
			return err
		}
		line := fmt.Sprintf("%s:x:%d:%d:Hearthgate:%s:/sbin/nologin\n", accountName, uid, gid, home)
		base = append(withNewline(base), line...)
		os.Setenv("HOME", home)
	}
	if !hasID(groups, gid) {
		groups = append(withNewline(groups), fmt.Sprintf("%s:x:%d:\n", accountName, gid)...)
	}
	if err := replaceFile(filepath.Join(dir, "passwd"), base); err != nil {
		return err
	}
	return replaceFile(filepath.Join(dir, "group"), groups)
}

// hasID reports whether a passwd or group file has a line whose id, field 2
// (a passwd line's uid, a group line's gid), is id.
func hasID(file []byte, id int) bool {
	want := strconv.Itoa(id)
	for _, line := range strings.Split(string(file), "\n") {
		if f := strings.Split(line, ":"); len(f) > 2 && f[2] == want {
			return true
		}
	}
	return false
}

func withNewline(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] != '\n' {
		b = append(b, '\n')
	}
	return b
}

// replaceFile writes data as a root-owned 0644 file by renaming a new one
// over path, so a link at path is replaced, never followed.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".new-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func dirOwner(dir string) (uid, gid int, err error) {
	info, err := os.Stat(dir)
	if err != nil {
		return 0, 0, fmt.Errorf("the project directory: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("the project directory: no owner")
	}
	return int(st.Uid), int(st.Gid), nil
}

// chownRootOwned gives every root-owned entry under dir, dir included, to
// uid:gid. It never follows a link: links are not descended into, and
// Lchown changes a link itself. Everything is reached through an os.Root on
// dir, so even a directory swapped for a link during the walk can't lead
// outside it. A regular file with more than one link is skipped: it may be a
// hard link to a file elsewhere on the same filesystem.
func chownRootOwned(dir string, uid, gid int) error {
	// os.OpenRoot would follow dir itself if it were a link.
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("not a directory (%v), left alone", info.Mode().Type())
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var errs []error
	fs.WalkDir(root.FS(), ".", func(name string, _ fs.DirEntry, err error) error {
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		info, err := root.Lstat(name)
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return nil
		}
		if info.Mode().IsRegular() && st.Nlink > 1 {
			errs = append(errs, fmt.Errorf("%s: skipped, it has %d hard links", name, st.Nlink))
			return nil
		}
		if err := root.Lchown(name, uid, gid); err != nil {
			errs = append(errs, err)
		}
		return nil
	})
	return errors.Join(errs...)
}

// dropPrivileges switches every thread to uid:gid with no supplementary
// groups, then checks that root can't be had back.
func dropPrivileges(uid, gid int) error {
	if err := syscall.Setgroups(nil); err != nil {
		return fmt.Errorf("dropping supplementary groups: %w", err)
	}
	if err := syscall.Setresgid(gid, gid, gid); err != nil {
		return fmt.Errorf("switching to gid %d: %w", gid, err)
	}
	if err := syscall.Setresuid(uid, uid, uid); err != nil {
		return fmt.Errorf("switching to uid %d: %w", uid, err)
	}
	groups, err := syscall.Getgroups()
	if err != nil {
		return err
	}
	for _, g := range groups {
		if g != gid {
			return fmt.Errorf("still in group %d after dropping privileges", g)
		}
	}
	if os.Getuid() != uid || os.Geteuid() != uid || os.Getgid() != gid || os.Getegid() != gid {
		return fmt.Errorf("dropping privileges left uid %d/%d gid %d/%d", os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid())
	}
	if syscall.Setresuid(0, 0, 0) == nil {
		return errors.New("could become root again after dropping privileges")
	}
	return nil
}

// hostRoot reports whether uid 0 here is uid 0 on the host: true unless
// /proc/self/uid_map maps it to another uid.
func hostRoot() bool {
	f, err := os.Open("/proc/self/uid_map")
	if err != nil {
		return true
	}
	defer f.Close()
	return rootMapsToHostRoot(f)
}

func rootMapsToHostRoot(uidMap io.Reader) bool {
	sc := bufio.NewScanner(uidMap)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) != 3 {
			continue
		}
		inside, err1 := strconv.ParseUint(f[0], 10, 32)
		outside, err2 := strconv.ParseUint(f[1], 10, 32)
		count, err3 := strconv.ParseUint(f[2], 10, 32)
		if err1 != nil || err2 != nil || err3 != nil {
			continue
		}
		if inside == 0 && count > 0 {
			return outside == 0
		}
	}
	return true
}
