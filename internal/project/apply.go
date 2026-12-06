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
	// render.Files names it ("generated/edge/proxy/nginx.conf").
	Path string
	// Action is what the change needs before it takes effect (CC1's table).
	// Set by Compare only (CB7); the generated/ pipeline leaves it zero.
	Action render.Action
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

// Edge and Home are for the generated/ pipeline's paths; for Compare's
// changes use Touches(render.EdgePrefix) and Touches(render.HomePrefix).

// Edge reports whether the edge bundle changed: the edge needs it pushed, or
// installed by hand.
func (cs Changes) Edge() bool { return cs.Touches(render.EdgeDir) }

// Home reports whether the home gateway's files changed.
func (cs Changes) Home() bool { return cs.Touches(render.HomeDir) }

// Render renders both stacks from cfg and the keys in st, for the edge images
// from EdgeImages. It writes nothing.
func (p *Project) Render(cfg *config.Config, st *state.State) (render.Files, error) {
	images, err := EdgeImages()
	if err != nil {
		return nil, err
	}
	return render.Render(cfg, st, images)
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
		// CB6: the keys are in Dir now, not under generated/.
		if err := p.preflightState(); err != nil {
			return err
		}
	}
	return p.preflight(root, paths)
}

// Write stores changed files only: by rename for key files and where caddy
// and stream watch their directories, in place for the rest (writeIn). Every
// file goes under generated/, through an os.Root (confine.go). Before it
// writes anything it checks that every target can be written (preflight), and
// it writes the home gateway's wg0.conf last.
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
		name, ok := generatedName(path)
		if !ok {
			return errOutside(path)
		}
		if err := writeIn(root, name, f.Content, f.Mode); err != nil {
			return err
		}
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
// "Wrote N files under generated/." that ctl prints.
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

// wroteLine counts the files written under generated/.
func wroteLine(changes Changes) string {
	return fmt.Sprintf("Wrote %s under generated/.", plural(len(changes), "file"))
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

// CB7: the S3 pipeline. Prepare resolves the VPS address and renders the
// seven files; Compare and ApplyPlan write the home ones into the volumes
// through Volumes.WriteHome. The edge files are never written at home: they
// go over SSH or in BundleEdge. The generated/ pipeline above stays until
// CB8 moves the web UI here.

// Commands are the commands the change needs, as render.Action gives them.
func (c Change) Commands() []string { return c.Action.Commands() }

// Actions are the distinct actions the changes need, in render.Action order:
// home's WireGuard restart, then the edge's (up, restart wireguard, nginx
// test and reload). On the edge, ActionEdgeUp covers the other edge actions
// (as on a first install), so they are left out beside it.
func (cs Changes) Actions() []render.Action {
	seen := map[render.Action]bool{}
	for _, c := range cs {
		seen[c.Action] = true
	}
	var out []render.Action
	for a := render.ActionHomeRestartWireGuard; a <= render.ActionEdgeNginxReload; a++ {
		if !seen[a] || (a > render.ActionEdgeUp && seen[render.ActionEdgeUp]) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// Plan is one render: the settings and keys it came from, the VPS address
// resolved for home's Endpoint, and the seven files.
type Plan struct {
	Settings *config.Settings
	State    *state.State
	Edge     config.ResolvedEdge
	Files    render.Files
}

// volumes are where ApplyPlan writes: the data directory is Dir, the home
// volumes are under Out (OutDir when empty).
func (p *Project) volumes() Volumes {
	out := p.Out
	if out == "" {
		out = OutDir
	}
	return Volumes{Data: p.Dir, Out: out}
}

// Prepare resolves the VPS address (ResolveEndpoint with p.Resolve) and
// renders the seven files from s and st, with the edge images from
// EdgeImages. It writes nothing. A name that doesn't resolve stops it with a
// message that says so; s keeps the name.
func (p *Project) Prepare(ctx context.Context, s *config.Settings, st *state.State) (*Plan, error) {
	if s == nil || st == nil {
		return nil, errors.New("nothing to render: the settings or the keys are missing")
	}
	edge, err := ResolveEndpoint(ctx, p.Resolve, s.Edge.Address)
	if err != nil {
		return nil, err
	}
	images, err := EdgeImages()
	if err != nil {
		return nil, err
	}
	files, err := render.RenderAll(render.Input{Settings: s, State: st, EdgeIP: edge.IP, Images: images})
	if err != nil {
		return nil, err
	}
	return &Plan{Settings: s, State: st, Edge: *edge, Files: files}, nil
}

// homeLast is written last of all: a WireGuard restart between two writes
// then finds its rules already in place.
const homeLast = render.HomeWireGuardConf

// homeDiffers reports whether the home file key is not f in its volume:
// missing, not a regular file, other content or another mode. old is what
// is there now.
func (v Volumes) homeDiffers(key string, f render.File) (old []byte, mode fs.FileMode, differs bool, err error) {
	info, err := v.statHome(key)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, true, nil
	}
	if err != nil {
		return nil, 0, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, info.Mode(), true, nil
	}
	if old, err = v.ReadHome(key); err != nil {
		return nil, 0, false, err
	}
	return old, info.Mode().Perm(), !bytes.Equal(old, f.Content) || info.Mode().Perm() != f.Mode, nil
}

// Compare lists the S3 files that differ from what is in place, each with
// its action: home files against the volumes under Out, and, when edgeHas
// isn't nil, edge files against edgeHas (the edge's files by key, as last
// sent or marked; a key missing from it is pending, so an empty map makes
// every edge file pending). With edgeHas nil the edge isn't compared. Secrets
// are redacted before diffing, so the result is safe to show. Nothing
// pending is an empty result.
func (p *Project) Compare(files render.Files, edgeHas map[string][]byte) (Changes, error) {
	v := p.volumes()
	var out Changes
	for _, key := range files.Paths() {
		f := files[key]
		action, ok := render.FileAction[key]
		if !ok {
			return nil, fmt.Errorf("%s is not an S3 file", key)
		}
		var (
			old     []byte
			mode    fs.FileMode
			differs bool
		)
		if strings.HasPrefix(key, render.HomePrefix) {
			var err error
			if old, mode, differs, err = v.homeDiffers(key, f); err != nil {
				return nil, err
			}
		} else {
			if edgeHas == nil {
				continue
			}
			had, ok := edgeHas[key]
			old, mode, differs = had, f.Mode, !ok || !bytes.Equal(had, f.Content)
		}
		if !differs {
			continue
		}
		var lines []string
		if old != nil && bytes.Equal(old, f.Content) {
			lines = []string{fmt.Sprintf("- mode %04o", mode), fmt.Sprintf("+ mode %04o", f.Mode)}
		} else {
			lines = diff.Lines(diff.Redact(string(old)), diff.Redact(string(f.Content)))
		}
		out = append(out, Change{Path: key, Action: action, Lines: lines})
	}
	return out, nil
}

// homeOrder is the changed home keys in the order they are written: sorted,
// with home's wg0.conf last.
func homeOrder(cs Changes) []string {
	var out []string
	last := false
	for _, c := range cs {
		switch {
		case c.Path == homeLast:
			last = true
		case strings.HasPrefix(c.Path, render.HomePrefix):
			out = append(out, c.Path)
		}
	}
	if last {
		out = append(out, homeLast)
	}
	return out
}

// preflightHome checks, before anything is written, that every home key can
// be: it names a file in a home volume, the volume is a directory that takes
// a new file, and no directory or device is in the way (a link is replaced
// by the rename, never followed). It keeps a failure from leaving new keys
// beside half-old files.
func (v Volumes) preflightHome(keys []string) error {
	probed := map[string]bool{}
	for _, key := range keys {
		dir, name, err := v.homeTarget(key)
		if err != nil {
			return err
		}
		root, err := openDir(dir)
		if err != nil {
			return fmt.Errorf("the volume for %s: %w", strings.TrimPrefix(key, render.HomePrefix), err)
		}
		if info, err := root.Lstat(name); err == nil && !info.Mode().IsRegular() && info.Mode()&fs.ModeSymlink == 0 {
			root.Close()
			return fmt.Errorf("%s is not a regular file: remove it and apply again", filepath.Join(dir, name))
		}
		if !probed[dir] {
			probed[dir] = true
			probe := ".probe-" + strconv.FormatUint(rand.Uint64(), 36)
			f, err := root.OpenFile(probe, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				root.Close()
				return fmt.Errorf("can't write into %s: %w", dir, err)
			}
			f.Close()
			root.Remove(probe)
		}
		root.Close()
	}
	return nil
}

// writeHome writes the changed home files through Volumes.WriteHome (atomic,
// HomeFileMode), home's wg0.conf last, after preflightHome.
func (p *Project) writeHome(files render.Files, changes Changes) error {
	v := p.volumes()
	keys := homeOrder(changes)
	if err := v.preflightHome(keys); err != nil {
		return err
	}
	for _, key := range keys {
		if beforeWrite != nil {
			if err := beforeWrite(key); err != nil {
				return err
			}
		}
		if err := v.WriteHome(key, files[key].Content); err != nil {
			return err
		}
	}
	return nil
}

// ApplyPlan writes plan's home files that differ from the volumes, records
// the resolved VPS address in vps-ip.json, and returns every pending change
// with its action (edge ones against edgeHas, as Compare): nothing pending is
// an empty result, not an error. With saveKeys it first saves plan.State, the
// new keys the files were rendered with; otherwise it refuses with
// ErrKeysChanged when the saved keys are no longer plan.State. It doesn't
// touch the edge.
//
// ApplyPlan holds the project lock and checks that every home file can be
// written before it writes any. If a write fails anyway, the files not
// written are still pending: apply again. It reports StepSave (with
// saveKeys), StepWrite, then one log line per changed file saying what it
// needs (render.FileAction).
func (p *Project) ApplyPlan(plan *Plan, edgeHas map[string][]byte, saveKeys bool, progress Progress) (Changes, error) {
	unlock, err := p.Lock(context.Background())
	if err != nil {
		return nil, err
	}
	defer unlock()
	return p.applyPlanLocked(plan, edgeHas, saveKeys, progress)
}

func (p *Project) applyPlanLocked(plan *Plan, edgeHas map[string][]byte, saveKeys bool, progress Progress) (Changes, error) {
	if !saveKeys && p.HasState() {
		if cur, err := p.LoadState(); err != nil {
			return nil, err
		} else if *cur != *plan.State {
			return nil, ErrKeysChanged
		}
	}
	changes, err := p.Compare(plan.Files, edgeHas)
	if err != nil {
		return nil, err
	}
	if err := p.volumes().preflightHome(homeOrder(changes)); err != nil {
		return nil, err
	}
	if saveKeys {
		if err := p.preflightState(); err != nil {
			return nil, err
		}
		progress.Emit(Event{Kind: EventStep, Step: StepSave, Title: "Save the new keys"})
		if err := p.SaveState(plan.State); err != nil {
			return nil, err
		}
	}
	data, err := plan.Edge.Encode()
	if err != nil {
		return nil, err
	}
	if err := p.volumes().WriteData(ResolvedEdgeFile, data, DataFileMode); err != nil {
		return nil, err
	}
	if len(changes) == 0 {
		return nil, nil
	}
	progress.Emit(Event{Kind: EventStep, Step: StepWrite, Title: "Write the home files"})
	if err := p.writeHome(plan.Files, changes); err != nil {
		return nil, err
	}
	for _, c := range changes {
		progress.Emit(Event{Kind: EventLog, Step: StepWrite, Text: changeLine(c)})
	}
	return changes, nil
}

// changeLine says what one changed file needs.
func changeLine(c Change) string {
	where := "Wrote " + strings.TrimPrefix(c.Path, render.HomePrefix)
	if rest, ok := strings.CutPrefix(c.Path, render.EdgePrefix); ok {
		where = "The edge's " + rest + " changed"
	}
	cmds := c.Commands()
	if len(cmds) == 0 {
		return where + ": nothing to run (Caddy loads it)."
	}
	return where + ": needs " + strings.Join(cmds, ", then ") + "."
}
