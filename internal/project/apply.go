package project

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/diff"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

// The steps Setup and ApplyPlan report, as Event.Step.
const (
	StepKeys   = "keys"   // generate new tunnel keys
	StepRender = "render" // render both stacks from hearthgate.yml
	StepSave   = "save"   // save the keys to state.json
	StepWrite  = "write"  // write the rendered home files that changed
)

// Change is one rendered file that differs from what is in place.
type Change struct {
	// Path is the file's path in the project, with forward slashes, as
	// render.Files names it ("edge/nginx/nginx.conf").
	Path string
	// Action is what the change needs before it takes effect.
	Action render.Action
	// Lines is a line diff from diff.Lines ("+ added", "- removed", "  same"),
	// made after diff.Redact, so it holds no keys and is safe to show.
	Lines []string
}

// Changes are the pending changes to a project's generated files, in path
// order.
type Changes []Change

// beforeWrite is a test hook: writeHome calls it with each key before
// writing it, and stops with its error.
var beforeWrite func(path string) error

// ErrKeysChanged means the saved keys are not the ones a set of files was
// rendered with: another command replaced them in between.
var ErrKeysChanged = errors.New("the tunnel keys changed while this was being prepared: run it again")

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

// Prepare resolves the VPS address and renders the seven files; Compare and
// ApplyPlan write the home ones into the volumes through Volumes.WriteHome.
// The edge files are never written at home: they go over SSH or in BundleEdge.

// Commands are the commands the change needs, as render.Action gives them.
func (c Change) Commands() []string { return c.Action.Commands() }

// Actions are the distinct actions the changes need, in render.Action order:
// home's WireGuard (which applies its files by itself), then the edge's (up,
// restart wireguard, nginx test and reload). On the edge, ActionEdgeUp
// covers the other edge actions (as on a first install), so they are left
// out beside it.
func (cs Changes) Actions() []render.Action {
	seen := map[render.Action]bool{}
	for _, c := range cs {
		seen[c.Action] = true
	}
	var out []render.Action
	for a := render.ActionHomeWireGuard; a <= render.ActionEdgeNginxReload; a++ {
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
	// caddy.json with the hold and the kick in place (caddyhold.go).
	files, err := render.RenderAll(p.caddyMarks().input(render.Input{Settings: s, State: st, EdgeIP: edge.IP, Images: images}))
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

// Compare lists the rendered files that differ from what is in place, each with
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
			return nil, fmt.Errorf("%s is not a file Hearthgate renders", key)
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
	keys := homeOrder(changes)
	if err := p.volumes().preflightHome(keys); err != nil {
		return err
	}
	return p.writeHomeKeys(files, keys)
}

// writeHomeKeys is writeHome for keys in homeOrder that preflightHome has
// passed.
func (p *Project) writeHomeKeys(files render.Files, keys []string) error {
	v := p.volumes()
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
	if !saveKeys {
		// Check state.json directly so permission/I/O errors or
		// non-regular entries are propagated instead of skipping ErrKeysChanged.
		if data, err := p.readData(stateName); err == nil {
			cur, err := state.Parse(data, p.StatePath())
			if err != nil {
				return nil, err
			}
			if *cur != *plan.State {
				return nil, ErrKeysChanged
			}
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	changes, err := p.Compare(plan.Files, edgeHas)
	if err != nil {
		return nil, err
	}
	homeKeys := homeOrder(changes)
	if err := p.volumes().preflightHome(homeKeys); err != nil {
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
	if err := p.writeHomeKeys(plan.Files, homeKeys); err != nil { // preflighted above, before the keys were saved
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
	if c.Action == render.ActionHomeWireGuard {
		return where + ": nothing to run (home WireGuard picks it up)."
	}
	if len(cmds) == 0 {
		return where + ": nothing to run (Caddy loads it)."
	}
	return where + ": needs " + strings.Join(cmds, ", then ") + "."
}
