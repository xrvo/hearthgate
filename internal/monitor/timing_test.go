//go:build !e2e

package monitor_test

import (
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// A build without the e2e tag must keep every production timing: Scale is 1,
// the build says it is not a test-timing build, and each value the UI scales
// is unchanged.
func TestProductionTimings(t *testing.T) {
	if monitor.Scale != 1 || monitor.TestTiming || monitor.TimingNote() != "" {
		t.Fatalf("Scale=%v TestTiming=%v: a production build must not use test timing", monitor.Scale, monitor.TestTiming)
	}
	for _, c := range []struct {
		name      string
		got, want time.Duration
	}{
		{"DefaultProbeInterval", monitor.DefaultProbeInterval, time.Minute},
		{"DefaultEdgePollInterval", monitor.DefaultEdgePollInterval, 5 * time.Minute},
		{"EdgeAskedCadence", monitor.EdgeAskedCadence, 15 * time.Minute},
		{"KickMinGap", monitor.KickMinGap, 5 * time.Second},
		{"DefaultProbeJitter", monitor.DefaultProbeJitter, 10 * time.Second},
		{"Scaled(1m)", monitor.Scaled(time.Minute), time.Minute},
		{"Scaled(3m)", monitor.Scaled(3 * time.Minute), 3 * time.Minute},
		{"probe cadence, stored 30s", monitor.Settings{ProbeInterval: 30 * time.Second}.Cadence(monitor.SourceProbe), 30 * time.Second},
		{"probe cadence, unset", monitor.Settings{}.Cadence(monitor.SourceProbe), time.Minute},
		{"edge cadence, stored 15m", monitor.Settings{EdgePollInterval: 15 * time.Minute}.Cadence(monitor.SourceEdge), 15 * time.Minute},
		{"edge cadence, asked only", monitor.Settings{}.Cadence(monitor.SourceEdge), 15 * time.Minute},
		{"staleness, 1m probe", monitor.Settings{ProbeInterval: time.Minute}.StaleAfter(monitor.SourceProbe), 3 * time.Minute},
		{"gateway cadence", monitor.Settings{}.Cadence(monitor.SourceGateway), monitor.GatewayStatusInterval},
		{"access log cadence", monitor.Settings{}.Cadence(monitor.SourceAccessLog), monitor.AccessLogInterval},
		{"GatewayStatusInterval", monitor.GatewayStatusInterval, 10 * time.Second},
		{"AccessLogInterval", monitor.AccessLogInterval, 10 * time.Second},
	} {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}
}
