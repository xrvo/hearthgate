package monitor

import "time"

// Scaled returns d shortened by Scale: d itself in a production build. It is
// applied only to waits and cadences the UI controls and the end-to-end suite
// waits on (probe and edge-poll cadence, kick gaps, the tunnel wait, the
// wizard's watch); never to what an outside writer or a network decides.
func Scaled(d time.Duration) time.Duration {
	if Scale == 1 {
		return d
	}
	return time.Duration(float64(d) * Scale)
}

// TimingNote is " (test timing)" in a test-timing build and "" otherwise.
func TimingNote() string {
	if TestTiming {
		return " (test timing)"
	}
	return ""
}
