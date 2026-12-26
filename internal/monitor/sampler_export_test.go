package monitor

import "context"

// SamplerSettled reports whether loops of s's loops are running and each has
// armed its timer under the current settings, so a test may advance a fake
// clock without racing a re-arm.
func SamplerSettled(s *Sampler, loops int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.armed) != loops {
		return false
	}
	for _, g := range s.armed {
		if g != s.gen {
			return false
		}
	}
	return true
}

// SamplerReadRequests runs one round of the request log's source.
func SamplerReadRequests(ctx context.Context, s *Sampler) { s.runRequests(ctx) }
