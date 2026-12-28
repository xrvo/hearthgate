package chart

import (
	"encoding/xml"
	"flag"
	"html/template"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

var t0 = time.Date(2026, 11, 12, 14, 0, 0, 0, time.UTC)

func series(label string, u Unit, step time.Duration, vals ...float64) Series {
	s := Series{Label: label, Unit: u, Step: step}
	for i, v := range vals {
		s.Points = append(s.Points, Point{T: t0.Add(time.Duration(i) * step), V: v, Valid: !math.IsNaN(v)})
	}
	return s
}

var (
	nan     = math.NaN()
	hostile = `<script>alert("x")</script> & 'q'`
)

// cases are the golden files: every chart type, with empty, single-point,
// all-missing, all-zero and extreme series.
func cases() map[string]template.HTML {
	minute, hour := time.Minute, time.Hour
	rtt := series("Round trip", UnitSeconds, minute, 0.042, 0.045, nan, 0.051, 0.12, 0.048, 0.044, nan, nan, 0.043)
	extreme := series("Huge", UnitBytes, minute, math.MaxFloat64, -math.MaxFloat64, 1e300, math.Inf(1), 0, 5e14)
	extreme.Points[3].Valid = true // a valid Inf must still never reach the markup
	allMissing := series("Missing", UnitSeconds, minute, nan, nan, nan)
	allZero := series("Zero", UnitSeconds, minute, 0, 0, 0, 0)
	single := series("One", UnitSeconds, minute, 0.25)
	empty := Series{Label: "Nothing", Unit: UnitSeconds, Step: minute}
	slotsDay := make([]Slot, 30)
	for i := range slotsDay {
		st := StatusGood
		switch i % 11 {
		case 3:
			st = StatusWarning
		case 7:
			st = StatusCritical
		case 9:
			st = StatusNone
		}
		d := time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC).AddDate(0, 0, i)
		slotsDay[i] = Slot{From: d, Status: st, Label: d.Format("2 Jan") + ": up"}
	}
	slotsHour := []Slot{
		{From: t0, Status: StatusGood, Label: "14:00: 100% up"},
		{From: t0.Add(hour), Status: StatusCritical, Label: hostile},
		{From: t0.Add(2 * hour), Status: StatusNone},
	}
	wide := Size{600, 200}
	return map[string]template.HTML{
		"spark_empty":   Sparkline(empty, Size{100, 30}),
		"spark_single":  Sparkline(single, Size{100, 30}),
		"spark_missing": Sparkline(allMissing, Size{100, 30}),
		"spark_zero":    Sparkline(allZero, Size{100, 30}),
		"spark_gaps":    Sparkline(rtt, Size{100, 24}),
		"spark_extreme": Sparkline(extreme, Size{}),
		"line_empty":    Line(empty, LineOptions{Size: wide, Title: "Nothing yet"}),
		"line_single":   Line(single, LineOptions{Size: wide}),
		"line_missing":  Line(allMissing, LineOptions{Size: wide}),
		"line_zero":     Line(allZero, LineOptions{Size: wide}),
		"line_extreme":  Line(extreme, LineOptions{Size: wide}),
		"line_hostile":  Line(Series{Label: hostile, Points: rtt.Points}, LineOptions{Title: hostile}),
		"strip_empty":   UptimeStrip("Availability", nil, Size{600, 20}),
		"strip_days":    UptimeStrip("Last 30 days", slotsDay, Size{600, 20}),
		"strip_hours":   UptimeStrip(hostile, slotsHour, Size{}),
		"pair": UptimePair(Pair{Title: "Both", Name: "Sites", Second: hostile, Value: "50%", Alert: hostile, Note: ", so " + hostile,
			Top: slotsHour, Bottom: slotsHour[:1]}),
		"pair_empty":     UptimePair(Pair{Title: "Both", Name: "Sites", Second: "Link", Value: "–"}),
		"meter_good":     Meter("Disk", 3.4e9, 10e9, UnitBytes, StatusGood, Size{240, 32}),
		"meter_over":     Meter("Load", 5.5, 2, UnitLoad, StatusCritical, Size{240, 32}),
		"meter_zero_max": Meter("Memory", 1, 0, UnitBytes, StatusNone, Size{240, 32}),
		"meter_nan":      Meter(hostile, nan, math.Inf(1), UnitSeconds, StatusWarning, Size{}),
		"meter_small":    Meter("Ratio", 0.42, 1, UnitRatio, StatusGood, Size{200, 12}),
	}
}

func TestGolden(t *testing.T) {
	for name, out := range cases() {
		path := filepath.Join("testdata", name+".html")
		got := string(out) + "\n"
		if *update {
			if err := os.MkdirAll("testdata", 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run with -update)", name, err)
		}
		if got != strings.ReplaceAll(string(want), "\r\n", "\n") {
			t.Errorf("%s differs from %s (run with -update and review the diff)", name, path)
		}
	}
}

// TestGoldenRules checks every golden file: no NaN or Inf, no style
// attribute or script, well-formed markup, and the parts each chart kind
// promises (title, data-chart, table twin, crosshair, readout target).
func TestGoldenRules(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "*.html"))
	if err != nil || len(files) != len(cases()) {
		t.Fatalf("golden files: %d, want %d, %v (run with -update)", len(files), len(cases()), err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out := string(b)
		for _, bad := range []string{"NaN", "Inf", "style=", "<script", "e+", "e-0"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s contains %q", f, bad)
			}
		}
		d := xml.NewDecoder(strings.NewReader(out))
		for {
			if _, err := d.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Errorf("%s: not well-formed: %v", f, err)
				break
			}
		}
		must := []string{`<svg class="chart" data-chart="`, `role="img"><title>`}
		if strings.HasPrefix(out, "<figure") && !strings.Contains(out, classEmpty) {
			must = append(must, `data-x="`, `data-readout="`)
		}
		if strings.HasPrefix(out, "<figure") {
			must = append(must, `<details class="chart-table"><summary>`, `<line class="chart-crosshair"`,
				`data-readout-target=""`)
		}
		for _, m := range must {
			if !strings.Contains(out, m) {
				t.Errorf("%s lacks %q", f, m)
			}
		}
	}
}

func TestEveryStepIsAHoverTarget(t *testing.T) {
	rtt := series("Round trip", UnitSeconds, time.Hour, 0.04, 0.05, nan, 0.08)
	if got := strings.Count(string(Line(rtt, LineOptions{})), `data-x="`); got != 4 {
		t.Errorf("line: %d hover targets, want 4", got)
	}
	strip := UptimeStrip("s", []Slot{{From: t0}, {From: t0.Add(time.Hour)}}, Size{})
	if got := strings.Count(string(strip), `data-x="`); got != 2 {
		t.Errorf("strip: %d hover targets, want 2", got)
	}
}

func TestMissingIsAGapNotZero(t *testing.T) {
	out := string(Line(series("r", UnitSeconds, time.Minute, 1, nan, 1), LineOptions{}))
	if strings.Count(out, "h0") != 2 {
		t.Errorf("a gap between two points should give two dots:\n%s", out)
	}
	if !strings.Contains(out, "<td>No data</td>") {
		t.Error("the table twin should say No data for a gap")
	}
}

func TestFormat(t *testing.T) {
	for _, c := range []struct {
		v    float64
		u    Unit
		want string
	}{
		{0.042, UnitSeconds, "42 ms"},
		{0.0042, UnitSeconds, "4.2 ms"},
		{1.2, UnitSeconds, "1.2 s"},
		{-1.2, UnitSeconds, "-1.2 s"},
		{42, UnitSeconds, "42 s"},
		{90, UnitSeconds, "1.5 min"},
		{7200, UnitSeconds, "2 h"},
		{0, UnitSeconds, "0 ms"},
		{512, UnitBytes, "512 B"},
		{3.4e6, UnitBytes, "3.4 MB"},
		{999.9e3, UnitBytes, "1 MB"},
		{34e9, UnitBytes, "34 GB"},
		{0.9995, UnitRatio, "99.95%"},
		{1, UnitRatio, "100%"},
		{0.42, UnitLoad, "0.42"},
		{0, UnitCount, "0"},
		{12345, UnitCount, "12,345"},
		{-0.0001, UnitLoad, "0.00"},
		{math.NaN(), UnitSeconds, "–"},
		{math.Inf(-1), UnitBytes, "–"},
	} {
		if got := Format(c.v, c.u); got != c.want {
			t.Errorf("Format(%v, %d) = %q, want %q", c.v, c.u, got, c.want)
		}
	}
	for _, v := range []float64{math.MaxFloat64, -math.MaxFloat64, math.SmallestNonzeroFloat64} {
		for u := UnitSeconds; u <= UnitCount; u++ {
			if s := Format(v, u); strings.Contains(s, "NaN") || strings.Contains(s, "Inf") || strings.Contains(s, "e+") {
				t.Errorf("Format(%v, %d) = %q", v, u, s)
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
