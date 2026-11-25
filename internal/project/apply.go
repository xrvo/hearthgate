package project

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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

// Pending compares rendered files with what is on disk. Secrets are redacted
// before comparing, so the result is safe to print. Nothing pending is an
// empty result, not an error.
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
		old, err := p.readProjectFile(root, path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		if bytes.Equal(old, files[path].Content) {
			continue
		}
		lines := diff.Lines(diff.Redact(string(old)), diff.Redact(string(files[path].Content)))
		out = append(out, Change{Path: path, Lines: lines})
	}
	return out, nil
}

// Write stores changed files only, in place, so the bind mounts of running
// containers keep pointing at the same files. Every file goes under
// generated/, through an os.Root, except .env at the top level (confine.go).
// Run as root, it hands them to the owner of the project directory.
func (p *Project) Write(files render.Files) error {
	root, err := p.openGenerated(true)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, path := range files.Paths() {
		f := files[path]
		if old, err := p.readProjectFile(root, path); err == nil && bytes.Equal(old, f.Content) {
			continue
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
// rotation); otherwise st is not written. It does not touch the edge.
//
// files is what Render returned for st. Callers that show the changes for
// confirmation first (ctl's diff, the web UI's Review) get them from Pending.
//
// Apply reports StepSave (with saveKeys) and StepWrite, then a log line
// "Wrote N files under generated/." that ctl prints.
func (p *Project) Apply(st *state.State, files render.Files, saveKeys bool, progress Progress) (Changes, error) {
	changes, err := p.Pending(files)
	if err != nil || len(changes) == 0 {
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
	progress.Emit(Event{Kind: EventLog, Step: StepWrite, Text: fmt.Sprintf("Wrote %s under generated/.", plural(len(changes), "file"))})
	return changes, nil
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}
