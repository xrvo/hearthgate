package project

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

func TestApplyWritesPendingChanges(t *testing.T) {
	p, cfg := applyTestProject(t)
	if _, err := p.Init(cfg, nil); err != nil {
		t.Fatal(err)
	}
	st, err := state.Load(p.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	// A new agent changes the edge bundle and the home gateway.
	edited, err := config.Parse([]byte(applyTestConfig + "  exporter: node-exporter:9100\n"))
	if err != nil {
		t.Fatal(err)
	}
	files, err := p.Render(edited, st)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := p.Pending(files)
	if err != nil || len(pending) == 0 {
		t.Fatalf("Pending = %v, %v", pending, err)
	}
	if !pending.Touches(render.EdgeDir) || !pending.Touches(render.HomeDir) {
		t.Errorf("an added agent: Edge() = %v, Home() = %v", pending.Touches(render.EdgeDir), pending.Touches(render.HomeDir))
	}

	progress, events := recordProgress()
	changes, err := p.Apply(st, files, false, progress)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != len(pending) {
		t.Errorf("Apply changed %d files, Pending said %d", len(changes), len(pending))
	}
	if got := stepsOf(*events); !slices.Equal(got, []string{StepWrite}) {
		t.Errorf("steps = %v, want [write]", got)
	}
	last := (*events)[len(*events)-1]
	if want := wroteLine(changes); last.Kind != EventLog || last.Text != want || last.Step != StepWrite || last.Edge {
		t.Errorf("last event = %+v, want the log line %q", last, want)
	}
	for _, c := range changes {
		data, err := os.ReadFile(filepath.Join(p.Dir, filepath.FromSlash(c.Path)))
		if err != nil || string(data) != string(files[c.Path].Content) {
			t.Errorf("%s was not written (%v)", c.Path, err)
		}
	}

	// Applied twice, there is nothing left to do, and nothing to report.
	progress, events = recordProgress()
	if changes, err := p.Apply(st, files, false, progress); err != nil || len(changes) != 0 || len(*events) != 0 {
		t.Errorf("second Apply = %v, %v, events %+v", changes, err, *events)
	}
}

func TestApplySavesNewKeysOnlyWhenAsked(t *testing.T) {
	p, cfg := applyTestProject(t)
	if _, err := p.Init(cfg, nil); err != nil {
		t.Fatal(err)
	}
	old, _ := os.ReadFile(p.StatePath())
	fresh, err := state.New()
	if err != nil {
		t.Fatal(err)
	}
	files, err := p.Render(cfg, fresh)
	if err != nil {
		t.Fatal(err)
	}

	// Without saveKeys, Apply writes the files and leaves state.json alone.
	scratch := &Project{Dir: t.TempDir()}
	if _, err := scratch.Apply(fresh, files, false, nil); err != nil {
		t.Fatal(err)
	}
	if state.Exists(scratch.StatePath()) {
		t.Error("Apply without saveKeys saved the keys")
	}

	progress, events := recordProgress()
	changes, err := p.Apply(fresh, files, true, progress)
	if err != nil || len(changes) == 0 {
		t.Fatalf("rotation: %v, %v", changes, err)
	}
	if got := stepsOf(*events); !slices.Equal(got, []string{StepSave, StepWrite}) {
		t.Errorf("steps = %v, want [save write]", got)
	}
	saved, err := state.Load(p.StatePath())
	if err != nil || saved.HomePrivate != fresh.HomePrivate {
		t.Errorf("the new keys were not saved: %v", err)
	}
	if now, _ := os.ReadFile(p.StatePath()); string(now) == string(old) {
		t.Error("state.json is unchanged")
	}
}

func TestPendingRedactsKeys(t *testing.T) {
	p, cfg := applyTestProject(t)
	st, err := state.New()
	if err != nil {
		t.Fatal(err)
	}
	files, err := p.Render(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := p.Pending(files)
	if err != nil || len(changes) != len(files) {
		t.Fatalf("on an empty project, Pending = %d changes for %d files, %v", len(changes), len(files), err)
	}
	for _, c := range changes {
		for _, l := range c.Lines {
			for _, k := range []string{st.HomePrivate, st.EdgePrivate, st.Preshared} {
				if strings.Contains(l, k) {
					t.Errorf("%s: a key reaches the diff: %s", c.Path, l)
				}
			}
		}
	}
}

func TestChangesTouches(t *testing.T) {
	cs := Changes{{Path: render.HomeDir + "caddy/Caddyfile"}}
	if cs.Touches(render.EdgeDir) || !cs.Touches(render.HomeDir) {
		t.Errorf("only home: Edge %v, Home %v", cs.Touches(render.EdgeDir), cs.Touches(render.HomeDir))
	}
	cs = Changes{{Path: render.EdgeDir + "proxy/nginx.conf"}}
	if !cs.Touches(render.EdgeDir) || cs.Touches(render.HomeDir) {
		t.Errorf("only the edge: Edge %v, Home %v", cs.Touches(render.EdgeDir), cs.Touches(render.HomeDir))
	}
	if (Changes{}).Touches(render.EdgeDir) || Changes(nil).Touches(render.HomeDir) {
		t.Error("no changes touch something")
	}
}

func TestWroteLine(t *testing.T) {
	g := Change{Path: "generated/home/caddy/Caddyfile"}
	for _, c := range []struct {
		in   Changes
		want string
	}{
		{Changes{g}, "Wrote 1 file under generated/."},
		{Changes{g, g}, "Wrote 2 files under generated/."},
	} {
		if got := wroteLine(c.in); got != c.want {
			t.Errorf("wroteLine(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}
