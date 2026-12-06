package monitor

import "time"

// SetTimings shortens p's connect timeout and wait, before its first probe.
func (p *PathProber) SetTimings(connect, wait time.Duration) {
	p.connect, p.wait = connect, wait
}
