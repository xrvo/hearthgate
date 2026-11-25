package monitor

import "time"

// SetEdgePollTimeout shortens p's deadline, so a test of it does not take
// 40 s.
func SetEdgePollTimeout(p *EdgePoller, d time.Duration) { p.timeout = d }

// EdgePollTimeoutOf is p's deadline.
func EdgePollTimeoutOf(p *EdgePoller) time.Duration { return p.timeout }
