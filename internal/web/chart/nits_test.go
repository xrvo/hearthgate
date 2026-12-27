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

// TestChartTimesFollowTheirZone: times are written in the zone they come in,
// the browser's (cmd/web/zone.go); the drawing is the same.
func TestChartTimesFollowTheirZone(t *testing.T) {
	s := series("Round trip", UnitSeconds, time.Hour, 0.04, 0.05, 0.06)
	zone := time.FixedZone("X", 5*3600+1800)
	utc, there := t0.UTC().Format("15:04"), t0.In(zone).Format("15:04")
	a := string(Line(s, LineOptions{}))
	for i := range s.Points {
		s.Points[i].T = s.Points[i].T.In(zone)
	}
	b := string(Line(s, LineOptions{}))
	if !strings.Contains(a, utc) || strings.Contains(a, there) || !strings.Contains(b, there) || strings.Contains(b, utc) {
		t.Errorf("Line's times: UTC %s, zone %s\n%s\n%s", utc, there, a, b)
	}
	if strings.Count(a, "<path") != strings.Count(b, "<path") {
		t.Error("the line depends on the zone")
	}
	strip := string(UptimeStrip("u", []Slot{{From: t0.In(zone), Status: StatusGood, Label: "x"}}, Size{}))
	if !strings.Contains(strip, t0.In(zone).Format("2 Jan 2006 15:04")) {
		t.Errorf("UptimeStrip's time: %s", strip)
	}
}
