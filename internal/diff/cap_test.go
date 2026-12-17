package diff

import (
	"fmt"
	"strings"
	"testing"
)

func numbered(prefix string, n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "%s%d\n", prefix, i)
	}
	return b.String()
}

// TestLinesBounded: inputs whose LCS table would pass maxCells come back as
// all removed then all added, and the output stops at MaxLines plus one
// line saying how many more there were.
func TestLinesBounded(t *testing.T) {
	a, b := numbered("old ", 3000), numbered("new ", 3000) // 9M cells
	got := Lines(a, b)
	if len(got) != MaxLines+1 {
		t.Fatalf("lines = %d, want %d", len(got), MaxLines+1)
	}
	if got[0] != "- old 0" || got[MaxLines-1] != fmt.Sprintf("- old %d", MaxLines-1) {
		t.Errorf("first lines = %q … %q", got[0], got[MaxLines-1])
	}
	if want := fmt.Sprintf("  … %d more changed lines not shown", 6000-MaxLines); got[MaxLines] != want {
		t.Errorf("last line = %q, want %q", got[MaxLines], want)
	}

	// Common ends are trimmed before the table: one changed line in a large
	// file still gives a minimal diff.
	big := numbered("same ", 5000)
	got = Lines(big+"x\n"+big, big+"y\n"+big)
	if strings.Join(got, "|") != "- x|+ y" {
		t.Errorf("one change in a big file = %q", got)
	}
}
