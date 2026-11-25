// Package chart draws the UI's charts as SVG on the server (B10): pure
// functions from numbers to markup, no state, no JavaScript needed to read
// them.
//
// Ticket C0 fixed the types and signatures below; V1 implemented them
// (draw.go, format.go) with golden-file tests in testdata/ (go test
// -update rewrites them).
// Consumers: P5 (Dashboard, hostname page), P6 (Activity), P7 (Edge
// meters), and L2's app.js, which reads the Attr* data attributes for the
// crosshair readout.
//
// Rules every function keeps:
//   - The output is safe to put in an html/template page as is: every text
//     it holds (labels, titles, table cells) is escaped by the function.
//   - No style attributes and no inline script (the CSP forbids them):
//     appearance comes from the Class* names, which V2's app.css styles for
//     both themes.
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
	UnitCount   Unit = iota // a count: "1,234"
	UnitSeconds             // seconds, shown as "42 ms" or "1.2 s"
	UnitBytes               // bytes, shown as "3.4 MB" (powers of 1000)
	UnitRatio               // 0–1, shown as a percentage: "99.95%"
	UnitLoad                // a load average: "0.42"
)

// Point is one value of a Series.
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
	Step   time.Duration // the spacing of Points, used for the table twin's time column and bar widths
	Points []Point       // ascending T, evenly spaced by Step; may be empty
}

// Status is the fixed status set, always shown with an icon and a word,
// never by colour alone (B10).
type Status int

const (
	StatusNone     Status = iota // no data: grey
	StatusGood                   // working
	StatusWarning                // will cause trouble
	StatusCritical               // broken
)

// Class returns the CSS class for s: ClassNone, ClassGood, ClassWarning or
// ClassCritical. V2's map partial uses the same classes.
func (s Status) Class() string {
	switch s {
	case StatusGood:
		return ClassGood
	case StatusWarning:
		return ClassWarning
	case StatusCritical:
		return ClassCritical
	}
	return ClassNone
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

// The CSS classes the charts emit, styled by app.css (V2). The status
// classes are shared with the map partial.
const (
	ClassChart     = "chart"      // the root <svg> (and <figure>, when there is one)
	ClassLine      = "chart-line" // a series' line: 2 px, vector-effect: non-scaling-stroke
	ClassArea      = "chart-area" // the fill under a line, about 10% opacity
	ClassGrid      = "chart-grid" // hairline solid grid lines
	ClassAxis      = "chart-axis" // tick labels
	ClassBand      = "chart-band" // an outage band behind a line; combined with a status class
	ClassBar       = "chart-bar"  // a bar; combined with a status class for errors
	ClassCrosshair = "chart-crosshair"
	ClassTable     = "chart-table" // the table twin inside <details>
	ClassGood      = "status-good"
	ClassWarning   = "status-warning"
	ClassCritical  = "status-critical"
	ClassNone      = "status-none"

	// Added by V1 beyond C0's list.
	ClassBase    = "chart-base"     // with ClassGrid: the zero (or bottom) line, in the axis colour
	ClassHit     = "chart-hit"      // a transparent hover target, one per step
	ClassReadout = "chart-readout"  // the <p> app.js writes the hovered readout into
	ClassEmpty   = "chart-empty"    // with ClassAxis: the "No data" text of an empty chart
	ClassLegend  = "chart-legend"   // the <p> legend under a line chart
	ClassKey     = "chart-key"      // a legend swatch <span>
	ClassKeyLine = "chart-key-line" // with ClassKey: the series swatch (2 px line)
	ClassKeyBar  = "chart-key-bar"  // with ClassKey and ClassCritical: the error bar swatch
	ClassCell    = "chart-cell"     // an uptime strip cell; combined with a status class
	ClassTrack   = "chart-track"    // a meter's background track
	ClassFill    = "chart-fill"     // a meter's filled part; combined with a status class
	ClassLabel   = "chart-label"    // a meter's label and value text
)

// The data attributes app.js (L2) reads for the crosshair. A chart's root
// <svg> carries AttrChart. Each step's hover target inside it carries AttrX
// (its x centre, in viewBox units) and AttrReadout (the finished text, e.g.
// "14:05 · 42 ms"). The <figure> holds one element with AttrReadoutTarget,
// whose textContent app.js sets, and one <line class="chart-crosshair">,
// which it moves to AttrX. app.js only ever sets textContent and the line's
// x1/x2: it builds no markup.
//
// In full: every chart's root <svg> has data-chart="sparkline", "line",
// "bars", "strip" or "meter". In the <figure> charts (line, bars, strip)
// each step is one element with data-x="<x centre>" and
// data-readout="<text>" (a transparent <rect class="chart-hit"> for line and
// bars, the coloured <rect class="chart-cell"> itself for the strip), and
// the <figure> holds <line class="chart-crosshair" x1="-1" x2="-1"> inside
// the <svg> and <p class="chart-readout" data-readout-target="">. app.js
// sets the line's x1 and x2 to the hovered data-x (viewBox units, so no
// conversion) and the readout's textContent to its data-readout. The
// crosshair starts outside the viewBox; app.css hides it until hover.
const (
	AttrChart         = "data-chart"
	AttrX             = "data-x"
	AttrReadout       = "data-readout"
	AttrReadoutTarget = "data-readout-target"
)

// Size is a chart's viewBox in user units. The SVG scales to its container;
// the size sets the aspect ratio and the stroke and text proportions.
type Size struct {
	Width, Height int
}

// Band is a span drawn behind a line, such as an outage.
type Band struct {
	From, To time.Time
	Status   Status
	Label    string // its <title>, e.g. "Tunnel down for 12 minutes"
}

// LineOptions shape a Line chart.
type LineOptions struct {
	Size  Size
	Title string // the figure's caption, and the table twin's summary
	Area  bool   // fill under the line
	// Errors, when set, is drawn as critical bars under the line on the
	// same time axis (requests through the edge, with their errors). Its
	// Points must line up with the main series'.
	Errors *Series
	Bands  []Band
	// YMin and YMax fix the value axis; when both are zero it fits the data,
	// starting from zero.
	YMin, YMax float64
}

// Slot is one cell of an UptimeStrip.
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

// Line draws s as a line (or area) chart with time and value axis ticks,
// optional error bars and bands. It returns a <figure> holding the <svg>,
// the crosshair elements, and the table twin in <details>.
func Line(s Series, opt LineOptions) template.HTML {
	return lineChart(s, opt)
}

// UptimeStrip draws one cell per slot, coloured by status, left to right:
// availability over the range (P5), or Activity's 30-day strip (P6). It
// returns a <figure> with the strip and its table twin in <details>.
func UptimeStrip(title string, slots []Slot, size Size) template.HTML {
	return uptimeStrip(title, slots, size)
}

// Meter draws a horizontal gauge of value out of max (VPS load, memory,
// disk on the Edge page), coloured by status, with the label and the
// formatted value as text. It returns an <svg> with a <title>; no twin.
func Meter(label string, value, max float64, unit Unit, status Status, size Size) template.HTML {
	return meter(label, value, max, unit, status, size)
}

// ErrorBars draws s as bars, one per step, in the critical colour where a
// value is above zero (server errors over the range). It returns a <figure>
// with the <svg>, the crosshair elements and the table twin in <details>.
func ErrorBars(s Series, title string, size Size) template.HTML {
	return errorBars(s, title, size)
}

// Format returns v as the UI writes numbers of unit u, so tiles and charts
// agree: "42 ms", "1.2 s", "3.4 MB", "99.95%", "1,234". It never returns
// "NaN"; a non-finite v gives "–".
func Format(v float64, u Unit) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "–"
	}
	return format(v, u)
}
