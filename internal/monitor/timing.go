//go:build !e2e

package monitor

// Scale is the factor applied to the waits and cadences the web UI itself
// controls (see Scaled). It is 1 in every build without the e2e tag, and the
// release and compose builds never set the tag.
const Scale = 1.0

// TestTiming reports whether this binary was built with the e2e tag and so
// runs its own waits faster. It is false in production builds.
const TestTiming = false
