//go:build !e2e

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// The web UI's own waits keep their production values without the e2e tag,
// and nothing says "test timing" anywhere a user would see it.
func TestProductionWaits(t *testing.T) {
	for _, c := range []struct {
		name      string
		got, want time.Duration
	}{
		{"tunnelWait", tunnelWait, 3 * time.Minute},
		{"followEvery", followEvery, 5 * time.Second},
		{"wizKickEvery", wizKickEvery, 5 * time.Second},
		{"wizWatchWindow", wizWatchWindow, 15 * time.Minute},
		{"wizTunnelGrace", wizTunnelGrace, 2 * time.Minute},
		{"wizCertGrace", wizCertGrace, 3 * time.Minute},
		{"edgePollCadence, asked only", edgePollCadence(monitor.Settings{}), monitor.EdgeAskedCadence},
		{"edgePollCadence, 5m", edgePollCadence(monitor.Settings{EdgePollInterval: 5 * time.Minute}), 5 * time.Minute},
	} {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
	if testTimingFunc := templateFuncs["testTiming"].(func() bool); testTimingFunc() {
		t.Error("the layout would show the test-timing note in a production build")
	}
	if strings.Contains(monitor.TimingNote(), "test") {
		t.Error("the start-up line would say test timing")
	}
}
