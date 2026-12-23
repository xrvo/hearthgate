package project

// The volume writer. Hearthgate writes only into its own volume (DataDir)
// and the two volumes home's stock containers mount read-only (OutDir's
// wireguard/ and caddy/). Every file goes to a temporary file in the same
// directory, gets its mode with fchmod (so the umask never decides it) and is
// renamed over the old one, so a reader such as Caddy's --watch never sees a
// half-written file. Each volume is opened as an os.Root, so no name or link
// leads a write out of it.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/xrvo/hearthgate/internal/render"
)

// OutDir holds the volumes home's consumers mount: OutWireGuardDir and
// OutCaddyDir. The image owns both 65532:0 0750; Hearthgate never makes them.
const OutDir = "/out"

// outVolumes are the directories under OutDir Hearthgate writes, by the
// first element of a home key minus render.HomePrefix.
var outVolumes = []string{
	strings.TrimPrefix(OutWireGuardDir, OutDir+"/"),
	strings.TrimPrefix(OutCaddyDir, OutDir+"/"),
}

// Volumes names the places Hearthgate writes. Tests point them at temporary
// directories; the container uses DefaultVolumes.
type Volumes struct {
	Data string // DataDir: Hearthgate's own files
	Out  string // OutDir: wireguard/ and caddy/ below it
}

// DefaultVolumes is where the volumes are in the hearthgate container.
var DefaultVolumes = Volumes{Data: DataDir, Out: OutDir}

// WriteAtomic writes data as name inside root at mode: to a new temporary
// file in name's directory, fchmod'ed to mode whatever the umask, synced,
// then renamed over name. A reader sees the old file or the new one, never
// part of one; a crash or a full disk leaves the old one. A link at name is
// replaced, not followed. name's directory must exist.
func WriteAtomic(root *os.Root, name string, data []byte, mode fs.FileMode) error {
	dir := path.Dir(name)
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := path.Join(dir, "."+path.Base(name)+".tmp-"+hex.EncodeToString(rnd[:]))
	// Created private: the mode below is set only once the content is whole.
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		root.Remove(tmp)
		return err
	}
	// Best effort: make the rename itself durable.
	if d, err := root.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// tempName matches the temporary files a write leaves when the process is
// killed before its rename: WriteAtomic's, and monitor.SaveSettings', whose
// name has no leading dot.
var tempName = regexp.MustCompile(`^(\..+|monitoring\.json)\.tmp-[0-9a-f]{16}$`)

// SweepTemp removes unfinished temporary files (tempName, regular files only)
// from the data volume, its subdirectories dataDirs and the home volumes, and
// reports how many. It holds the project lock, and fails without removing
// anything when it can't get it before ctx is done. Not every writer takes
// that lock, so call it only at start-up, before anything writes. A directory
// that is missing is skipped; one that fails doesn't stop the others.
func (v Volumes) SweepTemp(ctx context.Context, dataDirs ...string) (removed int, err error) {
	unlock, err := (&Project{Dir: v.Data}).Lock(ctx)
	if err != nil {
		return 0, err
	}
	defer unlock()
	dirs := []string{v.Data}
	for _, d := range dataDirs {
		dirs = append(dirs, filepath.Join(v.Data, d))
	}
	for _, d := range outVolumes {
		dirs = append(dirs, filepath.Join(v.Out, d))
	}
	var errs []error
	for _, dir := range dirs {
		n, err := sweepDir(dir)
		removed += n
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return removed, errors.Join(errs...)
}

// sweepDir is SweepTemp for the files directly in dir.
func sweepDir(dir string) (removed int, err error) {
	root, err := openDir(dir)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return 0, err
	}
	var errs []error
	for _, e := range entries {
		if !e.Type().IsRegular() || !tempName.MatchString(e.Name()) {
			continue
		}
		if err := root.Remove(e.Name()); err != nil {
			errs = append(errs, err)
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}

// OpenDir opens dir as an os.Root, refusing symlinks and non-directories.
func OpenDir(dir string) (*os.Root, error) { return openDir(dir) }

// openDir opens dir as an os.Root. It refuses a dir that is a link or not a
// directory: an os.Root confines what is below it, not its own path.
func openDir(dir string) (*os.Root, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory: Hearthgate writes only into a real directory", dir)
	}
	return os.OpenRoot(dir)
}

// homeTarget splits a home key ("home/caddy/caddy.json") into the volume
// directory and the file name in it. Only flat names in the two volumes are
// accepted.
func (v Volumes) homeTarget(key string) (dir, name string, err error) {
	rest, ok := strings.CutPrefix(key, render.HomePrefix)
	vol, name, flat := strings.Cut(rest, "/")
	if !ok || !flat || !slices.Contains(outVolumes, vol) || name == "" || strings.Contains(name, "/") ||
		strings.HasPrefix(name, ".") || !fs.ValidPath(rest) {
		return "", "", fmt.Errorf("refusing to write %q: Hearthgate writes home files only as %swireguard/<name> or %scaddy/<name>", key, render.HomePrefix, render.HomePrefix)
	}
	return filepath.Join(v.Out, vol), name, nil
}

// WriteHome writes a home file, by its render key (render.HomeCaddyJSON,
// render.HomeWireGuardConf, …), into its volume at render.HomeFileMode
// (0640), atomically. The volume directory must exist: the image owns it.
func (v Volumes) WriteHome(key string, data []byte) error {
	dir, name, err := v.homeTarget(key)
	if err != nil {
		return err
	}
	root, err := openDir(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return WriteAtomic(root, name, data, render.HomeFileMode)
}

// RemoveHome deletes a home file by its render key (for rolling back a file
// that did not exist before Apply). A missing file is not an error.
func (v Volumes) RemoveHome(key string) error {
	dir, name, err := v.homeTarget(key)
	if err != nil {
		return err
	}
	root, err := openDir(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// ReadHome reads a home file by its render key. A missing file is an error
// matching fs.ErrNotExist; anything but a regular file is refused.
func (v Volumes) ReadHome(key string) ([]byte, error) {
	dir, name, err := v.homeTarget(key)
	if err != nil {
		return nil, err
	}
	root, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return readRegular(root, name, filepath.Join(dir, name))
}

// readRegular reads name in root, which must be a regular file both by its
// name (Lstat) and once open (the same file), so a swap between the two is
// refused. shown names it in errors.
func readRegular(root *os.Root, name, shown string) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", shown)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	finfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !finfo.Mode().IsRegular() || !os.SameFile(info, finfo) {
		return nil, fmt.Errorf("%s is not a regular file", shown)
	}
	return io.ReadAll(f)
}

// WriteData writes name, a flat name in the data volume, at mode,
// atomically. Plan B's web data has its own writers on its os.Root; this is
// for the project's files (formats.md's /data table).
func (v Volumes) WriteData(name string, data []byte, mode fs.FileMode) error {
	if !fs.ValidPath(name) || name == "." || strings.Contains(name, "/") {
		return fmt.Errorf("refusing to write %q: not a file name in %s", name, v.Data)
	}
	root, err := openDir(v.Data)
	if err != nil {
		return err
	}
	defer root.Close()
	return WriteAtomic(root, name, data, mode)
}

// RemoveData deletes a flat file name in the data volume. A missing file is
// not an error.
func (v Volumes) RemoveData(name string) error {
	if !fs.ValidPath(name) || name == "." || strings.Contains(name, "/") {
		return fmt.Errorf("refusing to remove %q: not a file name in %s", name, v.Data)
	}
	root, err := openDir(v.Data)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// FirstStart writes render.CaddyFirstStart ("{}") as caddy.json when there
// is none, so Caddy, which waits on Hearthgate's health, can start. It
// never rewrites an existing file, whatever it holds: configs come
// only from saved settings, at Apply. It reports whether it wrote.
func (v Volumes) FirstStart() (wrote bool, err error) {
	info, err := v.statHome(render.HomeCaddyJSON)
	if err == nil {
		// Match CaddyReady by refusing a non-regular caddy.json (symlink/dir)
		// immediately instead of silently succeeding while health checks fail forever.
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("%s is not a regular file", filepath.Join(v.Out, strings.TrimPrefix(render.HomeCaddyJSON, render.HomePrefix)))
		}
		return false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	if err := v.WriteHome(render.HomeCaddyJSON, []byte(render.CaddyFirstStart)); err != nil {
		return false, err
	}
	return true, nil
}

// CaddyReady says whether caddy.json is there as a regular file: the half of
// `hearthgate health` that Caddy's start waits on.
func (v Volumes) CaddyReady() error {
	info, err := v.statHome(render.HomeCaddyJSON)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", filepath.Join(v.Out, strings.TrimPrefix(render.HomeCaddyJSON, render.HomePrefix)))
	}
	return nil
}

// statHome is Lstat for a home file by its render key.
func (v Volumes) statHome(key string) (fs.FileInfo, error) {
	dir, name, err := v.homeTarget(key)
	if err != nil {
		return nil, err
	}
	root, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Lstat(name)
}
