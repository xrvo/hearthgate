package remote

import "testing"

// TestPoolPrunesEmptyEntries: an entry with no connection goes once another
// key is looked up, but not while it is locked; lock never returns a pruned
// entry.
func TestPoolPrunesEmptyEntries(t *testing.T) {
	p := &pool{conns: map[string]*shared{}}
	a := p.entry("a|22")
	held := p.entry("held|22")
	held.mu.Lock()
	p.entry("b|22")
	if _, ok := p.conns["a|22"]; ok || !a.gone {
		t.Error("an empty entry survived another lookup")
	}
	if _, ok := p.conns["held|22"]; !ok {
		t.Error("a locked entry was pruned")
	}
	held.mu.Unlock()
	if len(p.conns) != 2 {
		t.Errorf("entries = %d, want 2", len(p.conns))
	}
	s := p.lock("a|22")
	defer s.mu.Unlock()
	if s == a || s.gone || p.conns["a|22"] != s {
		t.Error("lock returned a pruned entry")
	}
}
