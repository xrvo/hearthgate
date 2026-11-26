//go:build e2e

package monitor

// Scale is the factor applied to the waits and cadences the web UI itself
// controls (see Scaled): the end-to-end image runs them ten times faster.
const Scale = 0.1

// TestTiming reports whether this binary was built with the e2e tag. Only
// tests/e2e/run.sh builds it (docker build --build-arg GO_TAGS=e2e).
const TestTiming = true
