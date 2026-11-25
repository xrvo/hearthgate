package chart

import (
	"math"
	"strings"
	"testing"
)

// Until V1 fills them in, every chart returns markup that keeps the rules in
// the package comment: no style attribute, no script, no NaN.
func TestPlaceholdersKeepTheRules(t *testing.T) {
	s := Series{Label: "requests", Points: []Point{{V: math.NaN()}}}
	for _, out := range []string{
		string(Sparkline(s, Size{100, 20})),
		string(Line(s, LineOptions{Size: Size{600, 200}})),
		string(UptimeStrip("availability", nil, Size{600, 20})),
		string(Meter("disk", 1, 2, UnitBytes, StatusGood, Size{200, 12})),
		string(ErrorBars(s, "errors", Size{600, 100})),
		Format(math.NaN(), UnitSeconds),
		Format(math.Inf(1), UnitCount),
	} {
		for _, bad := range []string{"style=", "<script", "NaN", "Inf"} {
			if strings.Contains(out, bad) {
				t.Errorf("%q contains %q", out, bad)
			}
		}
	}
}

func TestStatusClassesAndWords(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range []Status{StatusNone, StatusGood, StatusWarning, StatusCritical} {
		if s.Word() == "" || seen[s.Class()] {
			t.Errorf("status %d: class %q, word %q", s, s.Class(), s.Word())
		}
		seen[s.Class()] = true
	}
}
