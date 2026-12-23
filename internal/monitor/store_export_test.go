package monitor

// LoadError is why the snapshot was discarded at start, or nil.
func (s *HistoryStore) LoadError() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadErr
}

// SetSaveLimits replaces the snapshot sizes Save stays within.
func (s *HistoryStore) SetSaveLimits(json, file int) { s.maxJSON, s.maxFile = json, file }

// MaxStoreHostnames is maxStoreHostnames.
const MaxStoreHostnames = maxStoreHostnames
