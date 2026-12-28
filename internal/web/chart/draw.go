package chart

import (
	"html/template"
	"math"
	"strconv"
	"strings"
	"time"
)

// Layout, in viewBox units.
const (
	padLeft  = 46 // room for the value tick labels
	padRight = 14
	padTop   = 8
	padAxis  = 22 // room for the time tick labels under the plot
	maxAbs   = 1e15
	maxSide  = 10000 // a larger Size is clamped to this
	maxTicks = 12
	xTicks   = 5
	day      = 24 * time.Hour
)

const noData = "No data"

// buf collects markup.
type buf struct{ strings.Builder }

func (b *buf) w(parts ...string) {
	for _, s := range parts {
		b.WriteString(s)
	}
}

func (b *buf) html() template.HTML { return template.HTML(b.String()) }

// num writes a coordinate: two decimals at most, never NaN, Inf or -0.
func num(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return "0"
	}
	v = math.Round(v*100) / 100
	if v == 0 {
		return "0"
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

func esc(s string) string { return template.HTMLEscapeString(s) }

// attr writes ` name="value"` with value escaped.
func attr(name, value string) string { return " " + name + `="` + esc(value) + `"` }

// dims is s clamped to maxSide, or def when s is unset.
func dims(s, def Size) (w, h float64) {
	if s.Width <= 0 || s.Height <= 0 {
		s = def
	}
	return float64(min(s.Width, maxSide)), float64(min(s.Height, maxSide))
}

// Line's smallest size: room for the axes' padding and a plot of minPlot.
const minPlot = 10

func lineDims(s Size) (w, h float64) {
	w, h = dims(s, Size{600, 200})
	return max(w, padLeft+padRight+minPlot), max(h, padTop+padAxis+minPlot)
}

// value returns p's value clamped to ±maxAbs, and false for a gap.
func value(p Point) (float64, bool) {
	if !p.Valid || math.IsNaN(p.V) || math.IsInf(p.V, 0) {
		return 0, false
	}
	return math.Max(-maxAbs, math.Min(maxAbs, p.V)), true
}

func finite(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Max(-maxAbs, math.Min(maxAbs, v))
}

func stepOf(s Series) time.Duration {
	if s.Step > 0 {
		return s.Step
	}
	if len(s.Points) > 1 {
		if d := s.Points[1].T.Sub(s.Points[0].T); d > 0 {
			return d
		}
	}
	return time.Minute
}

// --- value scale ---

type scale struct {
	lo, hi   float64
	top, bot float64
	ticks    []float64
}

func (s scale) y(v float64) float64 {
	v = math.Max(s.lo, math.Min(s.hi, v))
	return s.bot - (v-s.lo)/(s.hi-s.lo)*(s.bot-s.top)
}

func niceStep(raw float64) float64 {
	if !(raw > 0) || math.IsInf(raw, 0) {
		return 1
	}
	p := math.Pow(10, math.Floor(math.Log10(raw)))
	switch f := raw / p; {
	case f <= 1:
		return p
	case f <= 2:
		return 2 * p
	case f <= 5:
		return 5 * p
	}
	return 10 * p
}

// fitScale fits the value axis to series values: from zero (or the most
// negative value) to a round number above the largest.
func fitScale(s Series, top, bot float64) scale {
	sc := scale{top: top, bot: bot}
	lo, hi := 0.0, 0.0
	for _, p := range s.Points {
		if v, ok := value(p); ok {
			lo, hi = math.Min(lo, v), math.Max(hi, v)
		}
	}
	if hi == lo {
		hi = lo + 1
	}
	st := niceStep((hi - lo) / 4)
	if s.Unit == UnitCount {
		st = math.Max(st, 1)
	}
	sc.lo, sc.hi = math.Floor(lo/st)*st, math.Ceil(hi/st)*st
	if sc.hi <= sc.lo {
		sc.hi = sc.lo + st
	}
	for i := 0; i < maxTicks; i++ {
		v := sc.lo + float64(i)*st
		if v > sc.hi+st*1e-9 {
			break
		}
		sc.ticks = append(sc.ticks, snap(v, st))
	}
	return sc
}

func snap(v, st float64) float64 {
	if math.Abs(v) < st*1e-9 {
		return 0
	}
	return v
}

// --- time axis: one slot per step, marks at slot centres ---

type taxis struct {
	left, width float64
	n           int
	step        time.Duration
}

func (a taxis) slot() float64 { return a.width / float64(a.n) }

func (a taxis) x(i int) float64 { return a.left + (float64(i)+0.5)*a.slot() }

func (a taxis) span() float64 { return float64(a.step) * float64(a.n) }

func (a taxis) axisLayout() string {
	if a.step >= day || a.span() > float64(2*day) {
		return "2 Jan"
	}
	return "15:04"
}

func (a taxis) readoutLayout() string {
	switch {
	case a.step >= day:
		return "2 Jan"
	case a.span() > float64(day):
		return "2 Jan 15:04"
	}
	return "15:04"
}

func tableLayout(step time.Duration) string {
	if step >= day {
		return "2 Jan 2006"
	}
	return "2 Jan 2006 15:04"
}

// tickIndexes spreads up to xTicks labels over n slots, first and last included.
func tickIndexes(n int) []int {
	k := min(n, xTicks)
	if k <= 1 {
		return []int{0}
	}
	out := make([]int, 0, k)
	for j := range k {
		i := int(math.Round(float64(j) * float64(n-1) / float64(k-1)))
		if len(out) == 0 || out[len(out)-1] != i {
			out = append(out, i)
		}
	}
	return out
}

// --- shared pieces ---

func svgOpen(b *buf, kind string, w, h float64, stretch bool, title string) {
	b.w(`<svg class="`, classChart, `" `, attrChart, `="`, kind, `" viewBox="0 0 `, num(w), " ", num(h), `"`)
	if stretch {
		b.w(` preserveAspectRatio="none"`)
	}
	b.w(` role="img"><title>`, esc(title), `</title>`)
}

func figureOpen(b *buf, title string) {
	b.w(`<figure class="`, classChart, `">`)
	if title != "" {
		b.w(`<figcaption>`, esc(title), `</figcaption>`)
	}
}

func hline(b *buf, class string, x1, x2, y float64) {
	b.w(`<line class="`, class, `" x1="`, num(x1), `" y1="`, num(y), `" x2="`, num(x2), `" y2="`, num(y), `" vector-effect="non-scaling-stroke"/>`)
}

func crosshair(b *buf, top, bot float64) {
	b.w(`<line class="`, classCrosshair, `" x1="-1" y1="`, num(top), `" x2="-1" y2="`, num(bot), `" vector-effect="non-scaling-stroke"/>`)
}

// hoverAttrs are a hover target's data attributes.
func hoverAttrs(cx float64, readout string) string {
	return " " + attrX + `="` + num(cx) + `"` + attr(attrReadout, readout)
}

func hit(b *buf, x, y, w, h, cx float64, readout string) {
	b.w(`<rect class="`, classHit, `" x="`, num(x), `" y="`, num(y), `" width="`, num(w), `" height="`, num(h),
		`" fill-opacity="0"`, hoverAttrs(cx, readout), `><title>`, esc(readout), `</title></rect>`)
}

func readoutTarget(b *buf) {
	b.w(`<p class="`, classReadout, `" `, attrReadoutTarget, `="" aria-hidden="true"></p>`)
}

func text(b *buf, class string, x, y float64, anchor, s string) {
	b.w(`<text class="`, class, `" x="`, num(x), `" y="`, num(y), `"`)
	if anchor != "" {
		b.w(` text-anchor="`, anchor, `"`)
	}
	b.w(`>`, esc(s), `</text>`)
}

// table writes the table twin; each row's first cell is its header.
func table(b *buf, summary string, head []string, rows [][]string) {
	b.w(`<details class="`, classTable, `"><summary>As a table<span class="sr">: `, esc(summary), `</span></summary><table><thead><tr>`)
	for _, h := range head {
		b.w(`<th scope="col">`, esc(h), `</th>`)
	}
	b.w(`</tr></thead><tbody>`)
	if len(rows) == 0 {
		b.w(`<tr><td colspan="`, strconv.Itoa(len(head)), `">`, noData, `</td></tr>`)
	}
	for _, r := range rows {
		b.w(`<tr>`)
		for i, c := range r {
			if i == 0 {
				b.w(`<th scope="row">`, esc(c), `</th>`)
			} else {
				b.w(`<td>`, esc(c), `</td>`)
			}
		}
		b.w(`</tr>`)
	}
	b.w(`</tbody></table></details>`)
}

func formatPoint(p Point, u Unit) string {
	if v, ok := value(p); ok {
		return Format(v, u)
	}
	return noData
}

// yTicks writes the value axis: grid lines and their labels.
func yTicks(b *buf, sc scale, unit Unit, left, right float64) {
	for _, t := range sc.ticks {
		cls := classGrid
		if t == 0 || t == sc.lo {
			cls += " " + classBase
		}
		y := sc.y(t)
		hline(b, cls, left, right, y)
		text(b, classAxis, left-6, y+4, "end", Format(t, unit))
	}
}

func xLabels(b *buf, ax taxis, points []Point, y float64) {
	layout := ax.axisLayout()
	for _, i := range tickIndexes(ax.n) {
		text(b, classAxis, ax.x(i), y, "middle", points[i].T.Format(layout))
	}
}

// path returns the line through s's valid points, broken at gaps. A lone
// point is a zero-length segment, which the round line cap draws as a dot.
func path(s Series, x func(int) float64, y func(float64) float64) string {
	var d strings.Builder
	var seg [][2]float64
	flush := func() {
		switch len(seg) {
		case 0:
		case 1:
			d.WriteString("M" + num(seg[0][0]) + " " + num(seg[0][1]) + "h0")
		default:
			for i, p := range seg {
				if i == 0 {
					d.WriteString("M")
				} else {
					d.WriteString("L")
				}
				d.WriteString(num(p[0]) + " " + num(p[1]))
			}
		}
		seg = seg[:0]
	}
	for i, p := range s.Points {
		if v, ok := value(p); ok {
			seg = append(seg, [2]float64{x(i), y(v)})
		} else {
			flush()
		}
	}
	flush()
	return d.String()
}

func linePath(b *buf, d string) {
	if d != "" {
		b.w(`<path class="`, classLine, `" d="`, d, `" fill="none" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>`)
	}
}

func labelled(label, v string) string {
	if label == "" {
		return v
	}
	return label + ": " + v
}

// --- the charts ---

func sparkline(s Series, size Size) template.HTML {
	w, h := dims(size, Size{100, 30})
	last := noData
	lo, hi, seen := math.Inf(1), math.Inf(-1), false
	for _, p := range s.Points {
		if v, ok := value(p); ok {
			lo, hi, seen = math.Min(lo, v), math.Max(hi, v), true
			last = Format(v, s.Unit)
		}
	}
	var b buf
	svgOpen(&b, "sparkline", w, h, true, labelled(s.Label, last))
	if seen {
		const pad = 2
		n := len(s.Points)
		x := func(i int) float64 {
			if n == 1 {
				return w / 2
			}
			return float64(i) * w / float64(n-1)
		}
		y := func(v float64) float64 {
			if hi == lo {
				return h / 2
			}
			return h - pad - (v-lo)/(hi-lo)*(h-2*pad)
		}
		linePath(&b, path(s, x, y))
	}
	b.w(`</svg>`)
	return b.html()
}

func lineChart(s Series, opt LineOptions) template.HTML {
	w, h := lineDims(opt.Size)
	title := opt.Title
	if title == "" {
		title = s.Label
	}
	n := len(s.Points)
	axisBot := h - padAxis
	right := w - padRight
	sc := fitScale(s, padTop, axisBot)
	ax := taxis{left: padLeft, width: right - padLeft, n: n, step: stepOf(s)}

	var b buf
	figureOpen(&b, opt.Title)
	svgOpen(&b, "line", w, h, false, title)
	yTicks(&b, sc, s.Unit, padLeft, right)
	if n == 0 {
		text(&b, classAxis+" "+classEmpty, padLeft+ax.width/2, (padTop+axisBot)/2+4, "middle", noData)
	} else {
		linePath(&b, path(s, ax.x, sc.y))
		xLabels(&b, ax, s.Points, h-6)
	}
	crosshair(&b, padTop, axisBot)
	if n > 0 {
		layout := ax.readoutLayout()
		for i, p := range s.Points {
			r := p.T.Format(layout) + " · " + formatPoint(p, s.Unit)
			hit(&b, padLeft+float64(i)*ax.slot(), padTop, ax.slot(), axisBot-padTop, ax.x(i), r)
		}
	}
	b.w(`</svg>`)

	b.w(`<p class="`, classLegend, `"><span class="`, classKey, " ", classKeyLine, `"></span>`, esc(s.Label), `</p>`)
	readoutTarget(&b)

	tl := tableLayout(ax.step)
	rows := make([][]string, 0, n)
	for _, p := range s.Points {
		rows = append(rows, []string{p.T.Format(tl), formatPoint(p, s.Unit)})
	}
	table(&b, title, []string{"Time", s.Label}, rows)
	b.w(`</figure>`)
	return b.html()
}

func slotText(s Slot) string {
	if s.Label == "" {
		return s.Status.Word()
	}
	return s.Label + " · " + s.Status.Word()
}

func uptimeStrip(title string, slots []Slot, size Size) template.HTML {
	w, h := dims(size, Size{600, 20})
	var b buf
	figureOpen(&b, title)
	stripSVG(&b, title, slots, w, h)
	readoutTarget(&b)
	layout := slotLayout(slots)
	rows := make([][]string, 0, len(slots))
	for _, s := range slots {
		rows = append(rows, []string{s.From.Format(layout), s.Status.Word(), s.Label})
	}
	table(&b, title, []string{"From", "Status", "Detail"}, rows)
	b.w(`</figure>`)
	return b.html()
}

// stripSVG is a strip's <svg>: a cell per slot.
func stripSVG(b *buf, title string, slots []Slot, w, h float64) {
	svgOpen(b, "strip", w, h, true, title)
	n := len(slots)
	if n == 0 {
		b.w(`<rect class="`, classCell, " ", classNone, `" x="0" y="0" width="`, num(w), `" height="`, num(h),
			`"`, hoverAttrs(w/2, noData), `><title>`, noData, `</title></rect>`)
	}
	cw := w / float64(max(n, 1))
	gap := 0.0
	if cw >= 4 {
		gap = 1
	}
	for i, s := range slots {
		t := slotText(s)
		b.w(`<rect class="`, classCell, " ", s.Status.Class(), `" x="`, num(float64(i)*cw+gap/2), `" y="0" width="`,
			num(cw-gap), `" height="`, num(h), `"`, hoverAttrs((float64(i)+0.5)*cw, t), `><title>`, esc(t), `</title></rect>`)
	}
	crosshair(b, 0, h)
	b.w(`</svg>`)
}

// slotLayout is how the table writes the slots' times: days, or with the time
// when any isn't at midnight.
func slotLayout(slots []Slot) string {
	for _, s := range slots {
		if h, m, _ := s.From.Clock(); h != 0 || m != 0 {
			return "2 Jan 2006 15:04"
		}
	}
	return "2 Jan 2006"
}

func uptimePair(p Pair) template.HTML {
	w, top := dims(Size{p.Width, p.TopH}, Size{360, 36})
	_, bottom := dims(Size{p.Width, p.BottomH}, Size{360, 14})
	var b buf
	figureOpen(&b, p.Title)
	stripSVG(&b, p.Name, p.Top, w, top)
	b.w(`<p class="`, classPairName, `"><span>`, esc(p.Second), `</span> <strong>`, esc(p.Value), `</strong></p>`)
	stripSVG(&b, p.Second, p.Bottom, w, bottom)
	if p.Alert != "" || p.Note != "" {
		b.w(`<p class="`, classPairNote, `">`)
		if p.Alert != "" {
			b.w(`<strong>`, esc(p.Alert), `</strong>`)
		}
		b.w(esc(p.Note), `</p>`)
	}
	readoutTarget(&b)
	layout := slotLayout(p.Top)
	rows := make([][]string, 0, len(p.Top))
	for i, s := range p.Top {
		second := noData
		if i < len(p.Bottom) {
			second = slotText(p.Bottom[i])
		}
		rows = append(rows, []string{s.From.Format(layout), slotText(s), second})
	}
	table(&b, p.Title, []string{"From", p.Name, p.Second}, rows)
	b.w(`</figure>`)
	return b.html()
}

func meter(label string, value, maxV float64, unit Unit, status Status, size Size) template.HTML {
	w, h := dims(size, Size{240, 32})
	value, maxV = finite(value), finite(maxV)
	ratio := 0.0
	if maxV > 0 {
		ratio = math.Max(0, math.Min(1, value/maxV))
	}
	shown := Format(value, unit)
	if unit != UnitRatio {
		shown += " of " + Format(maxV, unit)
	}
	var b buf
	svgOpen(&b, "meter", w, h, false, labelled(label, shown)+" · "+status.Word())
	bh := math.Min(8, h)
	by := h - bh
	if h >= 24 {
		ty := by - 6
		text(&b, classLabel, 0, ty, "", label)
		text(&b, classLabel, w, ty, "end", shown)
	}
	r := num(bh / 2)
	b.w(`<rect class="`, classTrack, `" x="0" y="`, num(by), `" width="`, num(w), `" height="`, num(bh), `" rx="`, r, `"/>`)
	b.w(`<rect class="`, classFill, " ", status.Class(), `" x="0" y="`, num(by), `" width="`, num(w*ratio), `" height="`, num(bh), `" rx="`, r, `"/>`)
	b.w(`</svg>`)
	return b.html()
}
