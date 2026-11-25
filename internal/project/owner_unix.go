//go:build unix

package project

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// DirOwner returns the owner of the project directory. Inside the ctl
// container that is the host user who checked the project out.
func DirOwner(dir string) (uid, gid int, ok bool) {
	info, err := os.Stat(dir)
	if err != nil {
		return 0, 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

// FileOwner returns the user and group that end up owning the files ctl
// writes: the project owner when ctl runs as root and hands them back (see
// Project.Write), and otherwise ctl itself.
func FileOwner(dir string) (uid, gid int, ok bool) {
	if uid, gid, ok := DirOwner(dir); ok && uid != 0 && os.Geteuid() == 0 {
		return uid, gid, true
	}
	return os.Geteuid(), os.Getegid(), true
}

// ChownTree hands generated files back to the project owner. Failures are
// ignored: ownership is a convenience, not something the stacks depend on.
func ChownTree(root string, uid, gid int) {
	filepath.WalkDir(root, func(path string, _ fs.DirEntry, err error) error {
		if err == nil {
			os.Lchown(path, uid, gid)
		}
		return nil
	})
}
