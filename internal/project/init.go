package project

import (
	"context"
	"errors"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

// ErrInitialized means the project already has its keys, so Init would
// replace them. Changing the configuration is Apply's job, and replacing the
// keys is a rotation.
var ErrInitialized = errors.New("the project is already set up: generated/state.json exists")

// Init sets up a project whose hearthgate.yml is cfg: it generates the tunnel
// keys, renders both stacks, saves the keys and writes the files. It returns
// the files it wrote. It refuses with ErrInitialized when the keys already
// exist, and writes nothing if generating or rendering fails.
//
// Init holds the project lock (Lock), so two commands cannot both find no keys
// and save different ones, and checks that every file can be written before
// it saves the keys.
//
// Init reports StepKeys, StepRender, StepSave and StepWrite.
func (p *Project) Init(cfg *config.Config, progress Progress) (render.Files, error) {
	unlock, err := p.Lock(context.Background())
	if err != nil {
		return nil, err
	}
	defer unlock()
	if p.HasState() {
		return nil, ErrInitialized
	}
	progress.Emit(Event{Kind: EventStep, Step: StepKeys, Title: "Generate the tunnel keys"})
	st, err := state.New()
	if err != nil {
		return nil, err
	}
	progress.Emit(Event{Kind: EventStep, Step: StepRender, Title: "Render both stacks"})
	files, err := p.Render(cfg, st)
	if err != nil {
		return nil, err
	}
	if err := p.check(files, true); err != nil {
		return nil, err
	}
	progress.Emit(Event{Kind: EventStep, Step: StepSave, Title: "Save the keys"})
	if err := p.SaveState(st); err != nil {
		return nil, err
	}
	progress.Emit(Event{Kind: EventStep, Step: StepWrite, Title: "Write the generated files"})
	if err := p.Write(files); err != nil {
		return nil, err
	}
	return files, nil
}

// Setup is Init for the S3 pipeline (CB7): with the project lock held, it
// generates the tunnel keys, resolves the VPS address and renders the seven
// files (Prepare), then saves the keys, vps-ip.json and the home files
// (ApplyPlan). It returns the plan; its edge files are for SSH or
// BundleEdge. It refuses with ErrInitialized when the keys already exist, and
// saves nothing if generating, resolving or rendering fails, or if a home
// file can't be written.
//
// Setup reports StepKeys, StepRender, StepSave and StepWrite.
func (p *Project) Setup(ctx context.Context, s *config.Settings, progress Progress) (*Plan, error) {
	unlock, err := p.Lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if p.HasState() {
		return nil, ErrInitialized
	}
	progress.Emit(Event{Kind: EventStep, Step: StepKeys, Title: "Generate the tunnel keys"})
	st, err := state.New()
	if err != nil {
		return nil, err
	}
	progress.Emit(Event{Kind: EventStep, Step: StepRender, Title: "Resolve the VPS address and render both stacks"})
	plan, err := p.Prepare(ctx, s, st)
	if err != nil {
		return nil, err
	}
	if _, err := p.applyPlanLocked(plan, nil, true, progress); err != nil {
		return nil, err
	}
	return plan, nil
}
