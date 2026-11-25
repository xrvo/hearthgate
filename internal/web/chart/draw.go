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
	errGap   = 6  // between the line plot and its error bars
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

func dims(s, def Size) (w, h float64) {
	if s.Width <= 0 || s.Height <= 0 {
		s = def
	}
	return float64(min(s.Width, maxSide)), float64(min(s.Height, maxSide))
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
// negative value) to a round number above the largest, or the fixed range
// lo..hi when that is a usable one.
func fitScale(s Series, unit Unit, fixLo, fixHi, top, bot float64) scale {
	sc := scale{top: top, bot: bot}
	fixLo, fixHi = finite(fixLo), finite(fixHi)
	if fixHi > fixLo {
		sc.lo, sc.hi = fixLo, fixHi
		st := niceStep((fixHi - fixLo) / 4)
		start := math.Ceil(fixLo/st) * st
		for i := 0; i < maxTicks; i++ {
			v := start + float64(i)*st
			if v > fixHi+st*1e-9 {
				break
			}
			sc.ticks = append(sc.ticks, snap(v, st))
		}
		return sc
	}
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
	if unit == UnitCount && st < 1 {
		st = 1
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
	t0          time.Time
	step        time.Duration
}

func (a taxis) slot() float64 { return a.width / float64(a.n) }

func (a taxis) x(i int) float64 { return a.left + (float64(i)+0.5)*a.slot() }

// xt maps a time to x, clamped to the axis; the zero time is its end.
func (a taxis) xt(t time.Time) float64 {
	if t.IsZero() {
		return a.left + a.width
	}
	f := float64(t.Sub(a.t0)) / (float64(a.step) * float64(a.n))
	return a.left + math.Max(0, math.Min(1, f))*a.width
}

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
	b.w(`<svg class="`, ClassChart, `" `, AttrChart, `="`, kind, `" viewBox="0 0 `, num(w), " ", num(h), `"`)
	if stretch {
		b.w(` preserveAspectRatio="none"`)
	}
	b.w(` role="img"><title>`, esc(title), `</title>`)
}

func figureOpen(b *buf, title string) {
	b.w(`<figure class="`, ClassChart, `">`)
	if title != "" {
		b.w(`<figcaption>`, esc(title), `</figcaption>`)
	}
}

func hline(b *buf, class string, x1, x2, y float64) {
	b.w(`<line class="`, class, `" x1="`, num(x1), `" y1="`, num(y), `" x2="`, num(x2), `" y2="`, num(y), `" vector-effect="non-scaling-stroke"/>`)
}

func crosshair(b *buf, top, bot float64) {
	b.w(`<line class="`, ClassCrosshair, `" x1="-1" y1="`, num(top), `" x2="-1" y2="`, num(bot), `" vector-effect="non-scaling-stroke"/>`)
}

// hoverAttrs are a hover target's data attributes.
func hoverAttrs(cx float64, readout string) string {
	return " " + AttrX + `="` + num(cx) + `"` + attr(AttrReadout, readout)
}

func hit(b *buf, x, y, w, h, cx float64, readout string) {
	b.w(`<rect class="`, ClassHit, `" x="`, num(x), `" y="`, num(y), `" width="`, num(w), `" height="`, num(h),
		`" fill-opacity="0"`, hoverAttrs(cx, readout), `><title>`, esc(readout), `</title></rect>`)
}

func readoutTarget(b *buf) {
	b.w(`<p class="`, ClassReadout, `" `, AttrReadoutTarget, `="" aria-hidden="true"></p>`)
}

func text(b *buf, class string, x, y float64, anchor, s string) {
	b.w(`<text class="`, class, `" x="`, num(x), `" y="`, num(y), `"`)
	if anchor != "" {
		b.w(` text-anchor="`, anchor, `"`)
	}
	b.w(`>`, esc(s), `</text>`)
}

// table writes the table twin; each row's first cell is its header.
func table(b *buf, summary string, head []string, rows [][]string, extra func()) {
	b.w(`<details class="`, ClassTable, `"><summary>`, esc(summary), `</summary><table><thead><tr>`)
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
	b.w(`</tbody></table>`)
	if extra != nil {
		extra()
	}
	b.w(`</details>`)
}

func formatPoint(p Point, u Unit) string {
	if v, ok := value(p); ok {
		return Format(v, u)
	}
	return noData
}

// yTicks writes the value axis: grid lines and their labels.
func yTicks(b *buf, sc scale, unit Unit, left, right float64, labels bool) {
	for _, t := range sc.ticks {
		cls := ClassGrid
		if t == 0 || t == sc.lo {
			cls += " " + ClassBase
		}
		y := sc.y(t)
		hline(b, cls, left, right, y)
		if labels {
			text(b, ClassAxis, left-6, y+4, "end", Format(t, unit))
		}
	}
}

func xLabels(b *buf, ax taxis, points []Point, y float64) {
	layout := ax.axisLayout()
	for _, i := range tickIndexes(ax.n) {
		text(b, ClassAxis, ax.x(i), y, "middle", points[i].T.Format(layout))
	}
}

// path returns the line through s's valid points, broken at gaps. A lone
// point is a zero-length segment, which the round line cap draws as a dot.
// With area, it returns instead the closed fill down to base.
func path(s Series, x func(int) float64, y func(float64) float64, area bool, base float64) string {
	var d strings.Builder
	var seg [][2]float64
	flush := func() {
		switch {
		case len(seg) == 0:
		case area && len(seg) > 1:
			d.WriteString("M" + num(seg[0][0]) + " " + num(base))
			for _, p := range seg {
				d.WriteString("L" + num(p[0]) + " " + num(p[1]))
			}
			d.WriteString("L" + num(seg[len(seg)-1][0]) + " " + num(base) + "Z")
		case area:
		case len(seg) == 1:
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
		b.w(`<path class="`, ClassLine, `" d="`, d, `" fill="none" stroke-linecap="round" stroke-linejoin="round" vector-effect="non-scaling-stroke"/>`)
	}
}

func areaPath(b *buf, d string) {
	if d != "" {
		b.w(`<path class="`, ClassArea, `" d="`, d, `"/>`)
	}
}

// bars writes one bar per step above zero, in the critical colour.
func bars(b *buf, s Series, ax taxis, sc scale, n int) {
	bw := math.Max(ax.slot()*0.7, 0.5)
	base := sc.y(math.Max(sc.lo, 0))
	layout := ax.readoutLayout()
	for i, p := range s.Points[:min(n, len(s.Points))] {
		v, ok := value(p)
		if !ok || v <= 0 {
			continue
		}
		y := sc.y(v)
		b.w(`<rect class="`, ClassBar, " ", ClassCritical, `" x="`, num(ax.x(i)-bw/2), `" y="`, num(y),
			`" width="`, num(bw), `" height="`, num(base-y), `"><title>`,
			esc(p.T.Format(layout)+" · "+labelled(s.Label, Format(v, s.Unit))), `</title></rect>`)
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
		linePath(&b, path(s, x, y, false, 0))
	}
	b.w(`</svg>`)
	return b.html()
}

func lineChart(s Series, opt LineOptions) template.HTML {
	w, h := dims(opt.Size, Size{600, 200})
	title := opt.Title
	if title == "" {
		title = s.Label
	}
	n := len(s.Points)
	errs := opt.Errors
	if errs != nil && len(errs.Points) == 0 {
		errs = nil
	}
	axisBot := h - padAxis
	plotBot, errTop := axisBot, axisBot
	if errs != nil {
		errTop = axisBot - math.Max(16, math.Round(h*0.16))
		plotBot = errTop - errGap
	}
	right := w - padRight
	sc := fitScale(s, s.Unit, opt.YMin, opt.YMax, padTop, plotBot)
	ax := taxis{left: padLeft, width: right - padLeft, n: n, step: stepOf(s)}
	if n > 0 {
		ax.t0 = s.Points[0].T
	}

	var b buf
	figureOpen(&b, opt.Title)
	svgOpen(&b, "line", w, h, false, title)
	yTicks(&b, sc, s.Unit, padLeft, right, true)
	if n == 0 {
		text(&b, ClassAxis+" "+ClassEmpty, padLeft+ax.width/2, (padTop+plotBot)/2+4, "middle", noData)
	} else {
		for _, band := range opt.Bands {
			x0, x1 := ax.xt(band.From), ax.xt(band.To)
			if x1 <= x0 {
				continue
			}
			label := band.Label
			if label == "" {
				label = band.Status.Word()
			}
			b.w(`<rect class="`, ClassBand, " ", band.Status.Class(), `" x="`, num(x0), `" y="`, num(padTop),
				`" width="`, num(x1-x0), `" height="`, num(plotBot-padTop), `"><title>`, esc(label), `</title></rect>`)
		}
		if opt.Area {
			areaPath(&b, path(s, ax.x, sc.y, true, sc.y(math.Max(sc.lo, math.Min(sc.hi, 0)))))
		}
		linePath(&b, path(s, ax.x, sc.y, false, 0))
		if errs != nil {
			es := fitScale(*errs, errs.Unit, 0, 0, errTop, axisBot)
			hline(&b, ClassGrid+" "+ClassBase, padLeft, right, axisBot)
			bars(&b, *errs, ax, es, n)
		}
		xLabels(&b, ax, s.Points, h-6)
	}
	crosshair(&b, padTop, axisBot)
	if n > 0 {
		layout := ax.readoutLayout()
		for i, p := range s.Points {
			r := p.T.Format(layout) + " · "
			if errs != nil {
				r += labelled(s.Label, formatPoint(p, s.Unit))
				if i < len(errs.Points) {
					r += " · " + labelled(errs.Label, formatPoint(errs.Points[i], errs.Unit))
				}
			} else {
				r += formatPoint(p, s.Unit)
			}
			hit(&b, padLeft+float64(i)*ax.slot(), padTop, ax.slot(), axisBot-padTop, ax.x(i), r)
		}
	}
	b.w(`</svg>`)

	b.w(`<p class="`, ClassLegend, `"><span class="`, ClassKey, " ", ClassKeyLine, `"></span>`, esc(s.Label))
	if errs != nil {
		b.w(`<span class="`, ClassKey, " ", ClassKeyBar, " ", ClassCritical, `"></span>`, esc(errs.Label))
	}
	b.w(`</p>`)
	readoutTarget(&b)

	head := []string{"Time", s.Label}
	if errs != nil {
		head = append(head, errs.Label)
	}
	tl := tableLayout(ax.step)
	var rows [][]string
	for i, p := range s.Points {
		r := []string{p.T.Format(tl), formatPoint(p, s.Unit)}
		if errs != nil {
			e := noData
			if i < len(errs.Points) {
				e = formatPoint(errs.Points[i], errs.Unit)
			}
			r = append(r, e)
		}
		rows = append(rows, r)
	}
	var shown []Band
	for _, band := range opt.Bands {
		if n > 0 && ax.xt(band.To) > ax.xt(band.From) {
			shown = append(shown, band)
		}
	}
	var bands func()
	if len(shown) > 0 {
		bands = func() {
			b.w(`<ul>`)
			for _, band := range shown {
				line := band.Status.Word() + ": " + band.From.Format(tl) + " – "
				if band.To.IsZero() {
					line += "now"
				} else {
					line += band.To.Format(tl)
				}
				if band.Label != "" {
					line += " (" + band.Label + ")"
				}
				b.w(`<li>`, esc(line), `</li>`)
			}
			b.w(`</ul>`)
		}
	}
	table(&b, title, head, rows, bands)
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
	svgOpen(&b, "strip", w, h, true, title)
	n := len(slots)
	if n == 0 {
		b.w(`<rect class="`, ClassCell, " ", ClassNone, `" x="0" y="0" width="`, num(w), `" height="`, num(h),
			`"`, hoverAttrs(w/2, noData), `><title>`, noData, `</title></rect>`)
	}
	cw := w / float64(max(n, 1))
	gap := 0.0
	if cw >= 4 {
		gap = 1
	}
	for i, s := range slots {
		t := slotText(s)
		b.w(`<rect class="`, ClassCell, " ", s.Status.Class(), `" x="`, num(float64(i)*cw+gap/2), `" y="0" width="`,
			num(cw-gap), `" height="`, num(h), `"`, hoverAttrs((float64(i)+0.5)*cw, t), `><title>`, esc(t), `</title></rect>`)
	}
	crosshair(&b, 0, h)
	b.w(`</svg>`)
	readoutTarget(&b)

	layout := "2 Jan 2006"
	for _, s := range slots {
		if !s.From.IsZero() && s.From != s.From.Truncate(day) {
			layout = "2 Jan 2006 15:04"
		}
	}
	rows := make([][]string, 0, n)
	for _, s := range slots {
		rows = append(rows, []string{s.From.Format(layout), s.Status.Word(), s.Label})
	}
	table(&b, title, []string{"From", "Status", "Detail"}, rows, nil)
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
		text(&b, ClassLabel, 0, ty, "", label)
		text(&b, ClassLabel, w, ty, "end", shown)
	}
	r := num(bh / 2)
	b.w(`<rect class="`, ClassTrack, `" x="0" y="`, num(by), `" width="`, num(w), `" height="`, num(bh), `" rx="`, r, `"/>`)
	b.w(`<rect class="`, ClassFill, " ", status.Class(), `" x="0" y="`, num(by), `" width="`, num(w*ratio), `" height="`, num(bh), `" rx="`, r, `"/>`)
	b.w(`</svg>`)
	return b.html()
}

func errorBars(s Series, title string, size Size) template.HTML {
	w, h := dims(size, Size{600, 80})
	if title == "" {
		title = s.Label
	}
	n := len(s.Points)
	labels := h >= 48
	axisBot := h - 1
	if labels {
		axisBot = h - padAxis
	}
	right := w - padRight
	sc := fitScale(s, s.Unit, 0, 0, padTop, axisBot)
	ax := taxis{left: padLeft, width: right - padLeft, n: n, step: stepOf(s)}

	var b buf
	figureOpen(&b, title)
	svgOpen(&b, "bars", w, h, false, title)
	hline(&b, ClassGrid+" "+ClassBase, padLeft, right, axisBot)
	if labels {
		text(&b, ClassAxis, padLeft-6, padTop+4, "end", Format(sc.hi, s.Unit))
		text(&b, ClassAxis, padLeft-6, axisBot+4, "end", Format(sc.lo, s.Unit))
	}
	if n == 0 {
		text(&b, ClassAxis+" "+ClassEmpty, padLeft+ax.width/2, (padTop+axisBot)/2+4, "middle", noData)
	} else {
		ax.t0 = s.Points[0].T
		bars(&b, s, ax, sc, n)
		if labels {
			xLabels(&b, ax, s.Points, h-6)
		}
	}
	crosshair(&b, padTop, axisBot)
	layout := ax.readoutLayout()
	for i, p := range s.Points {
		hit(&b, padLeft+float64(i)*ax.slot(), padTop, ax.slot(), axisBot-padTop, ax.x(i), p.T.Format(layout)+" · "+formatPoint(p, s.Unit))
	}
	b.w(`</svg>`)
	readoutTarget(&b)
	rows := make([][]string, 0, n)
	tl := tableLayout(ax.step)
	for _, p := range s.Points {
		rows = append(rows, []string{p.T.Format(tl), formatPoint(p, s.Unit)})
	}
	table(&b, title, []string{"Time", s.Label}, rows, nil)
	b.w(`</figure>`)
	return b.html()
}
