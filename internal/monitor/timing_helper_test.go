package monitor_test

import (
	"testing"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// skipTestTiming skips a test written against the production cadences: a
// build with the e2e tag runs them ten times faster (timing_test.go checks the
// production values, in a build without the tag).
func skipTestTiming(t *testing.T) {
	t.Helper()
	if monitor.TestTiming {
		t.Skip("assumes the production cadences; this build has test timing")
	}
}
