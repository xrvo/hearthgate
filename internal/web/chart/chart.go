// Package chart draws the UI's charts as SVG on the server: pure functions
// from numbers to markup, no state, no JavaScript needed to read them.
// Golden-file tests live in testdata/ (go test -update rewrites them).
//
// Rules every function keeps:
//   - The output is safe to put in an html/template page as is: every text
//     it holds (labels, titles, table cells) is escaped by the function.
//   - No style attributes and no inline script (the CSP forbids them):
//     appearance comes from the CSS classes styled in app.css for both themes.
//   - No NaN or Inf ever reaches the markup. Missing data (Point.Valid false)
//     is a gap in a line, never a zero.
//   - The same input gives byte-identical output.
//   - Each data mark carries a <title> for a native tooltip.
package chart

import (
	"html/template"
	"math"
	"time"
)

// Unit says how to format a series' values.
type Unit int

const (
	UnitSeconds Unit = iota // seconds, shown as "42 ms" or "1.2 s"
	UnitBytes               // bytes, shown as "3.4 MB" (powers of 1000)
	UnitRatio               // 0–1, shown as a percentage: "99.95%"
	UnitLoad                // a load average: "0.42"
	UnitCount               // how many: "1,234"
)

// Point is one value of a Series. Its time is written in T's own zone.
type Point struct {
	T     time.Time // the start of the step it stands for
	V     float64   // ignored when Valid is false
	Valid bool      // false: no data for this step, drawn as a gap
}

// Series is one line of numbers at a fixed step. Pages build it from
// monitor.Reader.Range: Valid is N > 0, and V is the Point's V as is (units
// match: monitor's seconds, bytes and ratios are these Units).
type Series struct {
	Label  string        // what it measures, for <title>, the legend and the table twin's header
	Unit   Unit          //
	Step   time.Duration // the spacing of Points, used for the table twin's time column
	Points []Point       // ascending T, evenly spaced by Step; may be empty
}

// Status is the fixed status set, always shown with an icon and a word,
// never by colour alone.
type Status int

const (
	StatusNone     Status = iota // no data: grey
	StatusGood                   // working
	StatusWarning                // will cause trouble
	StatusCritical               // broken
)

// Class returns the CSS class for s: "status-none", "status-good",
// "status-warning" or "status-critical". The map partial uses the same classes.
func (s Status) Class() string {
	switch s {
	case StatusGood:
		return classGood
	case StatusWarning:
		return classWarning
	case StatusCritical:
		return classCritical
	}
	return classNone
}

// Word returns the word shown beside s's icon.
func (s Status) Word() string {
	switch s {
	case StatusGood:
		return "Working"
	case StatusWarning:
		return "Warning"
	case StatusCritical:
		return "Broken"
	}
	return "No data"
}

// The CSS classes the charts emit, styled by app.css. The status classes are
// shared with the map partial.
const (
	classChart     = "chart"      // the root <svg> (and <figure>, when there is one)
	classLine      = "chart-line" // a series' line: 2 px, vector-effect: non-scaling-stroke
	classGrid      = "chart-grid" // hairline solid grid lines
	classAxis      = "chart-axis" // tick labels
	classCrosshair = "chart-crosshair"
	classTable     = "chart-table" // the table twin inside <details>
	classGood      = "status-good"
	classWarning   = "status-warning"
	classCritical  = "status-critical"
	classNone      = "status-none"
	classBase      = "chart-base"     // with classGrid: the zero (or bottom) line, in the axis colour
	classHit       = "chart-hit"      // a transparent hover target, one per step
	classReadout   = "chart-readout"  // the <p> app.js writes the hovered readout into
	classEmpty     = "chart-empty"    // with classAxis: the "No data" text of an empty chart
	classLegend    = "chart-legend"   // the <p> legend under a line chart
	classKey       = "chart-key"      // a legend swatch <span>
	classKeyLine   = "chart-key-line" // with classKey: the series swatch (2 px line)
	classCell      = "chart-cell"     // an uptime strip cell; combined with a status class
	classTrack     = "chart-track"    // a meter's background track
	classFill      = "chart-fill"     // a meter's filled part; combined with a status class
	classLabel     = "chart-label"    // a meter's label and value text
	classPairName  = "chart-pair"     // an UptimePair's <p> between the strips: the second's name and figure
	classPairNote  = "chart-note"     // an UptimePair's <p> under them
)

// The data attributes app.js reads for the crosshair. Every chart's root <svg>
// has data-chart="sparkline", "line", "strip" or "meter". In the <figure>
// charts (line, strip) each step is one element with data-x="<x centre>" and
// data-readout="<text>" (a transparent <rect class="chart-hit"> for line, the
// coloured <rect class="chart-cell"> itself for the strip), and the <figure>
// holds <line class="chart-crosshair" x1="-1" x2="-1"> inside the <svg> and
// <p class="chart-readout" data-readout-target="">. app.js sets the line's x1
// and x2 to the hovered data-x (viewBox units, so no conversion) and the
// readout's textContent to its data-readout (it builds no markup). The
// crosshair starts outside the viewBox; app.css hides it until hover.
const (
	attrChart         = "data-chart"
	attrX             = "data-x"
	attrReadout       = "data-readout"
	attrReadoutTarget = "data-readout-target"
)

// Size is a chart's viewBox in user units. The SVG scales to its container;
// the size sets the aspect ratio and the stroke and text proportions.
type Size struct {
	Width, Height int
}

// LineOptions shape a Line chart.
type LineOptions struct {
	Size  Size
	Title string // the figure's caption, and what the table twin's summary names
}

// Slot is one cell of an UptimeStrip. Its time is written in From's own zone.
type Slot struct {
	From   time.Time
	Status Status
	Label  string // its <title>, e.g. "12 Nov: 99.2% up"
}

// Sparkline draws s as a small line with no axes, for tiles and table
// cells. It returns an <svg> with a <title> naming the series and its last
// value; no table twin (the number beside it is the text alternative).
func Sparkline(s Series, size Size) template.HTML {
	return sparkline(s, size)
}

// Line draws s as a line chart with time and value axis ticks. It returns a
// <figure> holding the <svg>, the crosshair elements, and the table twin in
// <details>.
func Line(s Series, opt LineOptions) template.HTML {
	return lineChart(s, opt)
}

// UptimeStrip draws one cell per slot, coloured by status, left to right:
// availability over the range, or Activity's 30-day strip. It returns a
// <figure> with the strip and its table twin in <details>.
func UptimeStrip(title string, slots []Slot, size Size) template.HTML {
	return uptimeStrip(title, slots, size)
}

// Pair is two strips over the same slots, the second to explain the first:
// your sites, and the link they go through.
type Pair struct {
	Title         string // the figure's
	Top, Bottom   []Slot
	Name, Second  string // what each is of
	Value         string // the second's figure, beside its name between the strips
	Alert, Note   string // under the strips: what is wrong now, then the rest of the sentence
	Width         int
	TopH, BottomH int
}

// UptimePair draws them in one <figure>, so the crosshair marks the same time
// on both, with one table twin.
func UptimePair(p Pair) template.HTML {
	return uptimePair(p)
}

// Meter draws a horizontal gauge of value out of max (VPS memory and disk on
// the Edge page), coloured by status, with the label and the formatted value
// as text. It returns an <svg> with a <title>; no twin.
func Meter(label string, value, max float64, unit Unit, status Status, size Size) template.HTML {
	return meter(label, value, max, unit, status, size)
}

// Format returns v as the UI writes numbers of unit u, so tiles and charts
// agree: "42 ms", "1.2 s", "3.4 MB", "99.95%", "0.42". It never returns
// "NaN"; a non-finite v gives "–".
func Format(v float64, u Unit) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "–"
	}
	return format(v, u)
}
