package project

// Confined writes. Everything Hearthgate writes stays in its volumes: the
// data directory (Project.Dir, DataDir in the container) and the /out
// volumes (volume.go). Until CB7 renders S3's files, the old rendered tree
// lives under Dir/generated/. A link planted there
// (generated/edge/docker-compose.yml -> ../../compose.override.yaml) must not
// let a write land outside it, so everything under generated/ is opened
// through an os.Root, which refuses any path or link that leaves it.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/xrvo/hearthgate/internal/render"
)

// GeneratedDir is the directory, relative to the project, that holds
// everything ctl and the web UI generate.
const GeneratedDir = "generated"

// openGenerated opens generated/ as an os.Root. With create, a missing
// generated/ is made first. It refuses a generated/ that is a link or not a
// directory: an os.Root confines what is below it, not its own path.
func (p *Project) openGenerated(create bool) (*os.Root, error) {
	dir := filepath.Join(p.Dir, GeneratedDir)
	info, err := os.Lstat(dir)
	if create && errors.Is(err, fs.ErrNotExist) {
		if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
		info, err = os.Lstat(dir)
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory: ctl reads and writes generated files only in a real directory", dir)
	}
	return os.OpenRoot(dir)
}

// generatedName returns path, slash-separated and relative to the project,
// as a name relative to generated/. ok is false for anything else.
func generatedName(p string) (name string, ok bool) {
	name, ok = strings.CutPrefix(p, GeneratedDir+"/")
	if !ok || !fs.ValidPath(name) || name == "." {
		return "", false
	}
	return name, true
}

// ReadGenerated reads name, relative to generated/. A missing file or a
// missing generated/ is an error matching fs.ErrNotExist.
func (p *Project) ReadGenerated(name string) ([]byte, error) {
	root, err := p.openGenerated(false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(name)
}

// statGenerated is os.Stat for name, relative to generated/.
func (p *Project) statGenerated(name string) (fs.FileInfo, error) {
	root, err := p.openGenerated(false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Stat(name)
}

// WriteGenerated writes name, relative to generated/, with mode, making its
// directories.
func (p *Project) WriteGenerated(name string, data []byte, mode fs.FileMode) error {
	root, err := p.openGenerated(true)
	if err != nil {
		return err
	}
	defer root.Close()
	return writeIn(root, name, data, mode)
}

// writeIn writes name inside root (the old generated/ tree, until CB7). Most
// files are written in place, as plan B's bind mounts needed. The directories caddy
// and stream watch (renamedDirs) are mounted whole, so a file there is
// written to a temporary file beside it and renamed over it: their reload
// loops never see a half-written config. A file private to its owner (a key
// file: state.json, the wg0.conf files) is always replaced by rename too: a
// crash or a full disk then leaves the old keys, and no wider-mode file ever
// holds a key.
func writeIn(root *os.Root, name string, data []byte, mode fs.FileMode) error {
	dir := path.Dir(name)
	if dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if slices.Contains(renamedDirs, dir) || keyFile(mode) {
		return replaceIn(root, name, data, mode)
	}
	if err := root.WriteFile(name, data, mode); err != nil {
		return err
	}
	return root.Chmod(name, mode)
}

// renamedDirs are the directories, relative to generated/, whose files
// writeIn replaces by rename.
var renamedDirs = []string{
	strings.TrimPrefix(render.HomeDir, GeneratedDir+"/") + "caddy",
	strings.TrimPrefix(render.HomeDir, GeneratedDir+"/") + "stream",
}

// replaceIn writes data as name inside root, atomically (WriteAtomic).
func replaceIn(root *os.Root, name string, data []byte, mode fs.FileMode) error {
	return WriteAtomic(root, name, data, mode)
}

// readProjectFile reads a rendered file by its path relative to the project,
// only under generated/. A nil root stands for a generated/ that doesn't
// exist yet.
func (p *Project) readProjectFile(root *os.Root, rel string) ([]byte, error) {
	name, ok := generatedName(rel)
	if !ok {
		return nil, errOutside(rel)
	}
	if root == nil {
		return nil, fs.ErrNotExist
	}
	return root.ReadFile(name)
}

func errOutside(rel string) error {
	return fmt.Errorf("refusing to write %s: ctl writes only files under %s/", rel, GeneratedDir)
}

// CheckKnownHosts refuses a generated/known_hosts that is not a regular file.
// ssh appends new host keys to it, and ctl runs ssh as root, so a link there
// would carry that write out of generated/. A missing file is fine: ssh
// creates it.
func (p *Project) CheckKnownHosts() error {
	root, err := p.openGenerated(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	info, err := root.Lstat(knownHostsName)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file: remove it and run ctl again", filepath.Join(p.Dir, GeneratedDir, knownHostsName))
	}
	return nil
}

const knownHostsName = "known_hosts"
