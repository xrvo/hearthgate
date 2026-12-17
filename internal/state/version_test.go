package state

import (
	"strings"
	"testing"
)

func TestParseChecksVersion(t *testing.T) {
	st, err := New()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []int{0, 2, -1} {
		s := *st
		s.Version = v
		enc, err := s.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(enc, "state.json"); err == nil || !strings.Contains(err.Error(), "version") {
			t.Errorf("version %d: err = %v, want a version error", v, err)
		}
	}
}
