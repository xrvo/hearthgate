package project

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/diff"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

// The steps Init and Apply report, as Event.Step.
const (
	StepKeys   = "keys"   // generate new tunnel keys
	StepRender = "render" // render both stacks from hearthgate.yml
	StepSave   = "save"   // save the keys to generated/state.json
	StepWrite  = "write"  // write the generated files that changed
)

// Change is one generated file that differs from what is on disk.
type Change struct {
	// Path is the file's path in the project, with forward slashes, as
	// render.Files names it ("generated/edge/proxy/nginx.conf", ".env").
	Path string
	// Lines is a line diff from diff.Lines ("+ added", "- removed", "  same"),
	// made after diff.Redact, so it holds no keys and is safe to show.
	Lines []string
}

// Changes are the pending changes to a project's generated files, in path
// order.
type Changes []Change

// Touches reports whether any change is to a path that starts with prefix,
// such as render.EdgeDir.
func (cs Changes) Touches(prefix string) bool {
	for _, c := range cs {
		if strings.HasPrefix(c.Path, prefix) {
			return true
		}
	}
	return false
}

// Edge reports whether the edge bundle changed: the edge needs it pushed, or
// installed by hand.
func (cs Changes) Edge() bool { return cs.Touches(render.EdgeDir) }

// Home reports whether the home gateway's files or .env changed: it runs the
// new files after `docker compose up -d`.
func (cs Changes) Home() bool { return cs.Touches(render.HomeDir) || cs.Touches(render.EnvFile) }

// Render renders both stacks from cfg and the keys in st, for the edge images
// from EdgeImages and with the files owned as Write leaves them. It writes
// nothing.
func (p *Project) Render(cfg *config.Config, st *state.State) (render.Files, error) {
	images, err := EdgeImages()
	if err != nil {
		return nil, err
	}
	var owner *render.Owner
	if uid, gid, ok := FileOwner(p.Dir); ok {
		owner = &render.Owner{UID: uid, GID: gid}
	}
	return render.Render(cfg, st, images, owner)
}

// keyFile reports whether a rendered file is private to its owner (the
// tunnel's wg0.conf holds a private key): such a file is replaced by rename,
// never written in place, and Pending counts a wider mode on it as a change.
func keyFile(mode fs.FileMode) bool { return mode&0o077 == 0 }

// homeTunnelConf is written last of all: the running home gateway reads it,
// so the files around it are in place before it switches keys.
const homeTunnelConf = render.HomeDir + "tunnel/wg0.conf"

// differs reports whether the rendered file f is not what is on disk as path:
// missing, other content, or, for a key file, a mode other than the one
// rendered. old is what is there now.
func (p *Project) differs(root *os.Root, path string, f render.File) (old []byte, differs bool, err error) {
	if name, ok := generatedName(path); ok && root != nil {
		// A directory or device where a file goes is different, whatever it
		// holds; preflight refuses it before anything is written.
		if info, err := root.Lstat(name); err == nil && (info.IsDir() || (!info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0)) {
			return nil, true, nil
		}
	}
	old, err = p.readProjectFile(root, path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !bytes.Equal(old, f.Content) {
		return old, true, nil
	}
	if name, ok := generatedName(path); ok && keyFile(f.Mode) {
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != f.Mode {
			return old, true, nil
		}
	}
	return old, false, nil
}

// Pending compares rendered files with what is on disk. Secrets are redacted
// before comparing, so the result is safe to print. Nothing pending is an
// empty result, not an error. A key file with a wider mode than rendered is
// pending too, though its content matches.
func (p *Project) Pending(files render.Files) (Changes, error) {
	root, err := p.openGenerated(false)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if root != nil {
		defer root.Close()
	}
	var out Changes
	for _, path := range files.Paths() {
		old, differs, err := p.differs(root, path, files[path])
		if err != nil {
			return nil, err
		}
		if !differs {
			continue
		}
		var lines []string
		if bytes.Equal(old, files[path].Content) {
			lines = []string{fmt.Sprintf("- mode %04o", currentMode(root, path)), fmt.Sprintf("+ mode %04o", files[path].Mode)}
		} else {
			lines = diff.Lines(diff.Redact(string(old)), diff.Redact(string(files[path].Content)))
		}
		out = append(out, Change{Path: path, Lines: lines})
	}
	return out, nil
}

func currentMode(root *os.Root, path string) fs.FileMode {
	if name, ok := generatedName(path); ok && root != nil {
		if info, err := root.Lstat(name); err == nil {
			return info.Mode().Perm()
		}
	}
	return 0
}

// beforeWrite is a test hook: Write calls it with each path before writing
// it, and stops with its error.
var beforeWrite func(path string) error

// writeOrder is paths in the order Write stores them: as given (sorted),
// with the home gateway's wg0.conf last.
func writeOrder(paths []string) []string {
	out := make([]string, 0, len(paths))
	last := false
	for _, p := range paths {
		if p == homeTunnelConf {
			last = true
			continue
		}
		out = append(out, p)
	}
	if last {
		out = append(out, homeTunnelConf)
	}
	return out
}

// preflight checks, before anything is written, that every path can be: it is
// not a directory or a device, an existing file opens for writing, and the
// directory that will hold it takes a new file. It is what keeps a failure
// from leaving new keys beside half-old files.
func (p *Project) preflight(root *os.Root, paths []string) error {
	probed := map[string]bool{}
	for _, rel := range paths {
		if rel == render.EnvFile {
			if err := p.preflightEnv(); err != nil {
				return err
			}
			continue
		}
		name, ok := generatedName(rel)
		if !ok {
			return errOutside(rel)
		}
		info, err := root.Lstat(name)
		switch {
		case err == nil:
			if info.IsDir() || (!info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0) {
				return fmt.Errorf("%s is not a regular file: remove it and run ctl again", filepath.Join(p.Dir, filepath.FromSlash(rel)))
			}
			if info.Mode().IsRegular() {
				f, err := root.OpenFile(name, os.O_WRONLY, 0)
				if err != nil {
					return err
				}
				f.Close()
			}
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}
		dir := path.Dir(name)
		for dir != "." {
			info, err := root.Stat(dir)
			if err == nil {
				if !info.IsDir() {
					return fmt.Errorf("%s is not a directory: remove it and run ctl again", filepath.Join(p.Dir, GeneratedDir, filepath.FromSlash(dir)))
				}
				break
			}
			if !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			dir = path.Dir(dir)
		}
		if !probed[dir] {
			probed[dir] = true
			probe := path.Join(dir, ".probe-"+strconv.FormatUint(rand.Uint64(), 36))
			f, err := root.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			f.Close()
			root.Remove(probe)
		}
	}
	return nil
}

// preflightEnv is preflight for the top-level .env.
func (p *Project) preflightEnv() error {
	full := filepath.Join(p.Dir, render.EnvFile)
	info, err := os.Lstat(full)
	switch {
	case err == nil && !info.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file: remove it and run ctl again", full)
	case err == nil:
		f, err := os.OpenFile(full, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		return f.Close()
	case errors.Is(err, fs.ErrNotExist):
		f, err := os.CreateTemp(p.Dir, ".hearthgate-probe-*")
		if err != nil {
			return err
		}
		f.Close()
		return os.Remove(f.Name())
	}
	return err
}

// changedPaths lists the paths of files that differ from disk, in write
// order. A file that can't be read counts as different: writing it says why.
func (p *Project) changedPaths(root *os.Root, files render.Files) []string {
	var out []string
	for _, path := range files.Paths() {
		if _, d, err := p.differs(root, path, files[path]); d || err != nil {
			out = append(out, path)
		}
	}
	return writeOrder(out)
}

// check is the preflight for files, and with withState for state.json and
// its backup too.
func (p *Project) check(files render.Files, withState bool) error {
	root, err := p.openGenerated(true)
	if err != nil {
		return err
	}
	defer root.Close()
	paths := p.changedPaths(root, files)
	if withState {
		paths = append(paths, GeneratedDir+"/"+stateName, GeneratedDir+"/"+stateName+".bak")
	}
	return p.preflight(root, paths)
}

// Write stores changed files only: by rename for key files and where caddy
// and stream watch their directories, in place for the rest (writeIn). Every
// file goes under generated/, through an os.Root, except .env at the top
// level (confine.go). Before it writes anything it checks that every target
// can be written (preflight), and it writes the home gateway's wg0.conf last.
// Run as root, it hands them to the owner of the project directory.
func (p *Project) Write(files render.Files) error {
	root, err := p.openGenerated(true)
	if err != nil {
		return err
	}
	defer root.Close()
	paths := p.changedPaths(root, files)
	if err := p.preflight(root, paths); err != nil {
		return err
	}
	for _, path := range paths {
		f := files[path]
		if beforeWrite != nil {
			if err := beforeWrite(path); err != nil {
				return err
			}
		}
		if path == render.EnvFile {
			if err := p.writeEnv(f.Content, f.Mode); err != nil {
				return err
			}
			continue
		}
		name, ok := generatedName(path)
		if !ok {
			return errOutside(path)
		}
		if err := writeIn(root, name, f.Content, f.Mode); err != nil {
			return err
		}
	}
	if uid, gid, owned := DirOwner(p.Dir); owned && uid != 0 && os.Geteuid() == 0 {
		ChownTree(filepath.Join(p.Dir, GeneratedDir), uid, gid)
		os.Lchown(filepath.Join(p.Dir, render.EnvFile), uid, gid)
	}
	return nil
}

// Apply writes the files that differ from what is on disk, and returns what
// it changed: nothing pending is an empty result, not an error. With
// saveKeys, it first saves st, the new keys the files were rendered with (a
// rotation); otherwise st is not written, and Apply refuses with
// ErrKeysChanged when the saved keys are no longer st. It does not touch the
// edge.
//
// Apply holds the project lock (Lock) while it works, and checks that every
// file can be written before it writes any, so a failure does not leave new
// keys beside half-old files. If a write fails anyway, the files not written
// are still pending: apply again. Whether to push the edge is not Changes'
// to say after such a failure: callers compare the edge files on disk with
// what the edge has (edge.pushed).
//
// files is what Render returned for st. Callers that show the changes for
// confirmation first (ctl's diff, the web UI's Review) get them from Pending.
//
// Apply reports StepSave (with saveKeys) and StepWrite, then a log line
// "Wrote N files under generated/." that ctl prints (.env is counted apart).
func (p *Project) Apply(st *state.State, files render.Files, saveKeys bool, progress Progress) (Changes, error) {
	unlock, err := p.Lock(context.Background())
	if err != nil {
		return nil, err
	}
	defer unlock()
	if !saveKeys && p.HasState() {
		if cur, err := p.LoadState(); err != nil {
			return nil, err
		} else if *cur != *st {
			return nil, ErrKeysChanged
		}
	}
	changes, err := p.Pending(files)
	if err != nil || len(changes) == 0 {
		return nil, err
	}
	if err := p.check(files, saveKeys); err != nil {
		return nil, err
	}
	if saveKeys {
		progress.Emit(Event{Kind: EventStep, Step: StepSave, Title: "Save the new keys"})
		if err := p.SaveState(st); err != nil {
			return nil, err
		}
	}
	progress.Emit(Event{Kind: EventStep, Step: StepWrite, Title: "Write the generated files"})
	if err := p.Write(files); err != nil {
		return nil, err
	}
	progress.Emit(Event{Kind: EventLog, Step: StepWrite, Text: wroteLine(changes)})
	return changes, nil
}

// wroteLine counts the files under generated/ and mentions .env, which lives
// at the project root, separately.
func wroteLine(changes Changes) string {
	gen, env := 0, false
	for _, c := range changes {
		if c.Path == render.EnvFile {
			env = true
		} else {
			gen++
		}
	}
	switch {
	case gen == 0:
		return "Wrote .env."
	case env:
		return fmt.Sprintf("Wrote %s under generated/ and .env.", plural(gen, "file"))
	}
	return fmt.Sprintf("Wrote %s under generated/.", plural(gen, "file"))
}

// ErrKeysChanged means the saved keys are not the ones a set of files was
// rendered with: another command replaced them in between.
var ErrKeysChanged = errors.New("the tunnel keys changed while this was being prepared: run it again")

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}
