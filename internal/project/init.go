package project

import (
	"context"
	"errors"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/state"
)

// ErrInitialized means the project already has its keys, so Setup would
// replace them. Changing the configuration is Apply's job, and replacing the
// keys is a rotation.
var ErrInitialized = errors.New("the project is already set up: generated/state.json exists")

// Setup sets up the project (CB7): with the project lock held, it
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
