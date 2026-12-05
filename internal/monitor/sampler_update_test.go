package monitor_test

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// Overlapping Updates each keep their own change; a Settings then
// SetSettings pair would let one revert the other.
func TestSamplerUpdateDoesNotLoseOverlappingChanges(t *testing.T) {
	r := newRig(t, true)
	var wg sync.WaitGroup
	const n = 20
	for i := range n {
		wg.Go(func() {
			err := r.smp.Update(func(s *monitor.Settings) error {
				s.HandshakeOnly = append(s.HandshakeOnly, fmt.Sprintf("h%d.example.com", i))
				return nil
			})
			if err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := r.smp.Settings().HandshakeOnly; len(got) != n {
		t.Fatalf("%d of %d updates survived: %v", len(got), n, got)
	}
	before := r.smp.Settings()
	if err := r.smp.Update(func(s *monitor.Settings) error { s.HistoryDays = 7; return nil }); err == nil {
		t.Error("an invalid update was accepted")
	}
	if r.smp.Settings().HistoryDays != before.HistoryDays {
		t.Error("a refused update changed the settings")
	}
}

// A HandshakeOnly entry for a hostname that is no longer published is
// dropped when the sampler reads the config, so adding it again probes it in
// full.
func TestSamplerPrunesHandshakeOnlyForUnpublishedHostnames(t *testing.T) {
	r := newRig(t, true)
	s := r.smp.Settings()
	s.HandshakeOnly = []string{"a.example.com", "gone.example.com"}
	if err := r.smp.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	r.start(3)
	defer r.finish()
	deadline := time.Now().Add(10 * time.Second)
	for !slices.Equal(r.smp.Settings().HandshakeOnly, []string{"a.example.com"}) {
		if time.Now().After(deadline) {
			t.Fatalf("HandshakeOnly = %v", r.smp.Settings().HandshakeOnly)
		}
		time.Sleep(time.Millisecond)
	}
}
