package monitor

// LoadError is why the snapshot was discarded at start, or nil.
func (s *HistoryStore) LoadError() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadErr
}
