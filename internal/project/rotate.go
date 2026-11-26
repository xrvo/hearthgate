package project

import (
	"context"

	"github.com/xrvo/hearthgate/internal/state"
)

// Rotate replaces the WireGuard keys on both sides (ctl rotate, and P4's
// "Rotate keys"). It makes new keys for the project whose keys are saved at
// statePath and hands them to apply, which renders with them, saves them,
// writes the files and, with SSH, pushes the edge over its remote.Client:
// the apply core with the keys saved (R1). It changes nothing when there are
// no keys to replace yet. It takes no lock itself: the apply it calls does
// (Apply), around saving the new keys and writing the files together, and the
// edge push that follows is not part of it. Callers ask for confirmation first: the tunnel is
// down until both sides have the new keys.
func Rotate(ctx context.Context, statePath string, apply func(context.Context, *state.State) error, p Progress) error {
	if _, err := loadStateAt(statePath); err != nil {
		return err
	}
	p.Emit(Event{Kind: EventStep, Step: "rotate", Title: "Make new keys"})
	st, err := state.New()
	if err != nil {
		return err
	}
	return apply(ctx, st)
}
