package main

import "github.com/xrvo/hearthgate/internal/monitor"

// The layout footer shows "Test timing" in a build with the e2e tag (see
// monitor.Scaled); a production build never does.
func init() {
	addTemplateFunc("testTiming", func() bool { return monitor.TestTiming })
}
