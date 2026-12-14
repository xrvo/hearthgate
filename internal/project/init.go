package project

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/state"
)

// ErrInitialized means the project already has its keys, so Setup would
// replace them.
var ErrInitialized = errors.New("the project is already set up: state.json exists")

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
	// SC1: Lstat state.json and only generate new keys when it truly does not
	// exist; permission/I/O errors or non-regular entries must not be treated
	// as a missing file.
	if info, err := p.statData(stateName); err == nil {
		if info.Mode().IsRegular() {
			return nil, ErrInitialized
		}
		return nil, fmt.Errorf("%s is not a regular file", p.StatePath())
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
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
