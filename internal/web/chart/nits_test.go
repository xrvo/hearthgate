package chart

import (
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestFormatSecondsUnitEdges: a value that would round up to the next
// unit's first value is written in that unit.
func TestFormatSecondsUnitEdges(t *testing.T) {
	for v, want := range map[float64]string{
		0.9994: "999 ms", 0.9996: "1 s",
		59.4: "59 s", 59.7: "1 min",
		3569: "59 min", 3590: "1 h",
	} {
		if got := Format(v, UnitSeconds); got != want {
			t.Errorf("Format(%v) = %q, want %q", v, got, want)
		}
	}
}

// TestLineTinySizeHasNoNegativeExtent: a Size smaller than the axes'
// padding still draws a plot with room in it.
func TestLineTinySizeHasNoNegativeExtent(t *testing.T) {
	s := series("Round trip", UnitSeconds, time.Minute, 0.04, 0.05, 0.06)
	got := string(Line(s, LineOptions{Size: Size{Width: 5, Height: 5}}))
	if m := regexp.MustCompile(`(?:width|height)="-`).FindString(got); m != "" {
		t.Errorf("negative extent %q in %s", m, got)
	}
	if !strings.Contains(got, `viewBox="0 0 70 40"`) {
		t.Errorf("tiny size not clamped up: %s", got)
	}
}

// TestChartTimesAreUTC: the same instants in another zone draw the same.
func TestChartTimesAreUTC(t *testing.T) {
	s := series("Round trip", UnitSeconds, time.Hour, 0.04, 0.05, 0.06)
	z := s
	z.Points = append([]Point(nil), s.Points...)
	zone := time.FixedZone("X", 5*3600+1800)
	for i := range z.Points {
		z.Points[i].T = z.Points[i].T.In(zone)
	}
	if a, b := Line(s, LineOptions{}), Line(z, LineOptions{}); a != b {
		t.Error("Line depends on the points' zone")
	}
	slots := []Slot{{From: t0.In(zone), Status: StatusGood, Label: "x"}}
	if a, b := UptimeStrip("u", slots, Size{}), UptimeStrip("u", []Slot{{From: t0, Status: StatusGood, Label: "x"}}, Size{}); a != b {
		t.Error("UptimeStrip depends on the slots' zone")
	}
}
