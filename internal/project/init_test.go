package project

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

// recordProgress returns a Progress that keeps every event, and the events so far.
func recordProgress() (Progress, *[]Event) {
	var events []Event
	return func(e Event) { events = append(events, e) }, &events
}

// stepsOf returns the Step of each EventStep, in order.
func stepsOf(events []Event) []string {
	var out []string
	for _, e := range events {
		if e.Kind == EventStep {
			out = append(out, e.Step)
		}
	}
	return out
}

func TestInitWritesKeysAndFiles(t *testing.T) {
	p, cfg := applyTestProject(t)
	progress, events := recordProgress()
	files, err := p.Init(cfg, progress)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := stepsOf(*events), []string{StepKeys, StepRender, StepSave, StepWrite}; !slices.Equal(got, want) {
		t.Errorf("steps = %v, want %v", got, want)
	}
	for _, e := range *events {
		if e.Kind == EventStep && e.Title == "" {
			t.Errorf("step %q has no title", e.Step)
		}
	}
	st, err := state.Load(p.StatePath())
	if err != nil {
		t.Fatal(err)
	}
	if len(files.WithPrefix(render.HomeDir)) == 0 || len(files.WithPrefix(render.EdgeDir)) == 0 || files[render.EnvFile].Content == nil {
		t.Errorf("Init returned %v", files.Paths())
	}
	for _, path := range files.Paths() {
		data, err := os.ReadFile(filepath.Join(p.Dir, filepath.FromSlash(path)))
		if err != nil || string(data) != string(files[path].Content) {
			t.Errorf("%s on disk differs from what Init returned (%v)", path, err)
		}
	}
	// The files on disk are the ones the saved keys render.
	again, err := p.Render(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	if changes, err := p.Pending(again); err != nil || len(changes) != 0 {
		t.Errorf("after Init, Pending = %v, %v", changes, err)
	}
}

func TestInitRefusesToReplaceKeys(t *testing.T) {
	p, cfg := applyTestProject(t)
	if _, err := p.Init(cfg, nil); err != nil { // a nil Progress is allowed
		t.Fatal(err)
	}
	before, _ := os.ReadFile(p.StatePath())
	progress, events := recordProgress()
	if _, err := p.Init(cfg, progress); !errors.Is(err, ErrInitialized) {
		t.Fatalf("second Init: %v", err)
	}
	if after, _ := os.ReadFile(p.StatePath()); string(after) != string(before) {
		t.Error("second Init replaced the keys")
	}
	if len(*events) != 0 {
		t.Errorf("second Init reported %+v", *events)
	}
}

func TestInitWritesNothingWhenRenderFails(t *testing.T) {
	p, cfg := applyTestProject(t)
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "")
	progress, events := recordProgress()
	if _, err := p.Init(cfg, progress); err == nil {
		t.Fatal("Init without edge images succeeded")
	}
	if state.Exists(p.StatePath()) {
		t.Error("keys were saved although rendering failed")
	}
	// generated/ holds only the config applyTestProject wrote, and the lock file.
	if entries, _ := os.ReadDir(filepath.Join(p.Dir, "generated")); len(entries) != 2 || entries[0].Name() != lockName || entries[1].Name() != ConfigName {
		t.Errorf("generated/ holds %v although rendering failed", entries)
	}
	if got := stepsOf(*events); !slices.Equal(got, []string{StepKeys, StepRender}) {
		t.Errorf("steps = %v", got)
	}
}
