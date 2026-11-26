package main

// Ticket P5: what the dashboard and the hostname page read from the store
// for one range (24 h / 7 d / 30 d): series on a fixed grid, combined across
// hostnames, and the numbers and charts made from them. Nothing here writes.

import (
	"context"
	"fmt"
	"html/template"
	"math"
	"sort"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/web/chart"
)

// rangeSpec is one choice of the range control.
type rangeSpec struct {
	Key   string // the ?range= value
	Short string // the button
	Label string // in sentences: "24 hours"
	Prev  string // "previous 24 hours"
	Cell  string // what one strip cell covers
	N     int    // points per series
	Step  time.Duration
	K     int // points per strip cell
}

var rangeSpecs = []rangeSpec{
	{"24h", "24 h", "24 hours", "previous 24 hours", "30 minutes", 96, 15 * time.Minute, 2},
	{"7d", "7 d", "7 days", "previous 7 days", "3 hours", 168, time.Hour, 3},
	{"30d", "30 d", "30 days", "previous 30 days", "12 hours", 120, 6 * time.Hour, 2},
}

// parseRange returns the range named v; anything else is 24 hours, so a bad
// ?range= (or live parameter) shows the default, never an error.
func parseRange(v string) rangeSpec {
	for _, r := range rangeSpecs {
		if r.Key == v {
			return r
		}
	}
	return rangeSpecs[0]
}

// rangeLink is one button of the range control.
type rangeLink struct {
	Key, Short string
	On         bool
}

func rangeLinks(cur rangeSpec) []rangeLink {
	var out []rangeLink
	for _, r := range rangeSpecs {
		out = append(out, rangeLink{r.Key, r.Short, r.Key == cur.Key})
	}
	return out
}

// noStore stands in for the store until monitoring is wired (tests that
// build a server with newServer): it knows nothing.
type noStore struct{}

func (noStore) LatestProbe(string) (monitor.ProbeSample, bool) { return monitor.ProbeSample{}, false }
func (noStore) LatestGateway() (monitor.GatewaySample, bool)   { return monitor.GatewaySample{}, false }
func (noStore) LatestEdge() (monitor.EdgeSample, bool)         { return monitor.EdgeSample{}, false }
func (noStore) Range(monitor.Series, time.Time, time.Time, time.Duration) []monitor.Point {
	return nil
}
func (noStore) Events(time.Time, time.Time) []monitor.Event { return nil }
func (noStore) Watch(ctx context.Context) <-chan monitor.Change {
	c := make(chan monitor.Change)
	close(c)
	return c
}

// reader is the store the pages read.
func (s *server) reader() monitor.Reader {
	if s.store == nil {
		return noStore{}
	}
	return s.store
}

// monitorSettings are the sampler's settings, or the defaults without one.
func (s *server) monitorSettings() monitor.Settings {
	if s.control == nil {
		return monitor.DefaultSettings()
	}
	return s.control.Settings()
}

// monitoringTraffic reports whether Caddy's access log is on
// (monitoring.traffic): without it the request numbers are not zero, they
// are unknown, and the pages say so.
var monitoringTraffic = func(c *config.Config) bool { return c != nil && c.Traffic }

// window is a range laid out on the store's grid, ending with the step that
// holds now.
type window struct {
	rg       rangeSpec
	from, to time.Time
	now      time.Time
	r        monitor.Reader
}

func newWindow(r monitor.Reader, rg rangeSpec, now time.Time) window {
	to := now.UTC().Truncate(rg.Step).Add(rg.Step)
	return window{rg: rg, from: to.Add(-time.Duration(rg.N) * rg.Step), to: to, now: now, r: r}
}

// pts returns the metric on the window's grid: always rg.N points, steps with
// no data have N 0.
func (w window) pts(m monitor.Metric, host string) []monitor.Point {
	return w.grid(w.from, m, host)
}

// before is pts for the window of the same length just before this one.
func (w window) before(m monitor.Metric, host string) []monitor.Point {
	return w.grid(w.from.Add(-time.Duration(w.rg.N)*w.rg.Step), m, host)
}

func (w window) grid(from time.Time, m monitor.Metric, host string) []monitor.Point {
	to := from.Add(time.Duration(w.rg.N) * w.rg.Step)
	got := w.r.Range(monitor.Series{Metric: m, Hostname: host}, from, to, w.rg.Step)
	out := make([]monitor.Point, w.rg.N)
	for i := range out {
		out[i].T = from.Add(time.Duration(i) * w.rg.Step)
		if i < len(got) && got[i].N > 0 && !math.IsNaN(got[i].V) && !math.IsInf(got[i].V, 0) {
			out[i] = got[i]
			out[i].T = from.Add(time.Duration(i) * w.rg.Step)
		}
	}
	return out
}

// mean combines several hostnames' series step by step: the mean of those
// with data; no data when none has any.
func mean(per [][]monitor.Point) []monitor.Point {
	return combine(per, func(vs []float64) float64 {
		var sum float64
		for _, v := range vs {
			sum += v
		}
		return sum / float64(len(vs))
	})
}

// medianOf combines like mean, with the median.
func medianOf(per [][]monitor.Point) []monitor.Point {
	return combine(per, func(vs []float64) float64 { return quantile(vs, 0.5) })
}

func combine(per [][]monitor.Point, f func([]float64) float64) []monitor.Point {
	if len(per) == 0 {
		return nil
	}
	out := make([]monitor.Point, len(per[0]))
	for i := range out {
		out[i].T = per[0][i].T
		var vs []float64
		for _, p := range per {
			if i < len(p) && p[i].N > 0 {
				vs = append(vs, p[i].V)
			}
		}
		if len(vs) > 0 {
			out[i].V, out[i].N = f(vs), len(vs)
		}
	}
	return out
}

// quantile is the q-quantile of vs (nearest rank); 0 for none.
func quantile(vs []float64, q float64) float64 {
	if len(vs) == 0 {
		return 0
	}
	s := append([]float64(nil), vs...)
	sort.Float64s(s)
	i := int(math.Ceil(q*float64(len(s)))) - 1
	return s[max(0, min(i, len(s)-1))]
}

// values returns the V of the points that have data.
func values(p []monitor.Point) []float64 {
	var out []float64
	for _, x := range p {
		if x.N > 0 {
			out = append(out, x.V)
		}
	}
	return out
}

// total is the sum of the points that have data; ok is false when none has.
func total(p []monitor.Point) (sum float64, ok bool) {
	for _, x := range p {
		if x.N > 0 {
			sum += x.V
			ok = true
		}
	}
	return sum, ok
}

// average is the mean of the points that have data.
func average(p []monitor.Point) (float64, bool) {
	vs := values(p)
	if len(vs) == 0 {
		return 0, false
	}
	var sum float64
	for _, v := range vs {
		sum += v
	}
	return sum / float64(len(vs)), true
}

// chartSeries turns store points into a chart series; a step with no data is
// a gap.
func chartSeries(label string, u chart.Unit, step time.Duration, p []monitor.Point) chart.Series {
	s := chart.Series{Label: label, Unit: u, Step: step, Points: make([]chart.Point, len(p))}
	for i, x := range p {
		s.Points[i] = chart.Point{T: x.T, V: x.V, Valid: x.N > 0}
	}
	return s
}

// spark is a sparkline of p, drawn from zero for counts.
func spark(label string, u chart.Unit, step time.Duration, p []monitor.Point) template.HTML {
	return chart.Sparkline(chartSeries(label, u, step, p), chart.Size{Width: 100, Height: 30})
}

// availStatus is the strip cell colour for a share of probes that were up.
func availStatus(v float64) chart.Status {
	switch {
	case v >= 0.99:
		return chart.StatusGood
	case v >= 0.9:
		return chart.StatusWarning
	}
	return chart.StatusCritical
}

// strip is the uptime strip of availability points, rg.K points a cell.
func strip(title string, rg rangeSpec, avail []monitor.Point, size chart.Size) template.HTML {
	var slots []chart.Slot
	for i := 0; i < len(avail); i += rg.K {
		end := min(i+rg.K, len(avail))
		var sum float64
		var n int
		for _, p := range avail[i:end] {
			if p.N > 0 {
				sum += p.V
				n++
			}
		}
		at := avail[i].T
		when := at.Format("2 Jan 15:04")
		if n == 0 {
			slots = append(slots, chart.Slot{From: at, Status: chart.StatusNone, Label: when + ": no data"})
			continue
		}
		v := sum / float64(n)
		slots = append(slots, chart.Slot{From: at, Status: availStatus(v), Label: when + ": " + chart.Format(v, chart.UnitRatio) + " reachable"})
	}
	return chart.UptimeStrip(title, slots, size)
}

// outages are the bands for the stretches where availability was under half.
func outages(avail []monitor.Point, step time.Duration, what string) []chart.Band {
	var bands []chart.Band
	for i := 0; i < len(avail); {
		if avail[i].N == 0 || avail[i].V >= 0.5 {
			i++
			continue
		}
		j := i
		for j < len(avail) && avail[j].N > 0 && avail[j].V < 0.5 {
			j++
		}
		bands = append(bands, chart.Band{
			From: avail[i].T, To: avail[j-1].T.Add(step), Status: chart.StatusCritical,
			Label: what + " for " + spanWords(time.Duration(j-i)*step),
		})
		i = j
	}
	return bands
}

func spanWords(d time.Duration) string {
	switch {
	case d < time.Hour:
		return plural(int(d/time.Minute), "minute")
	case d < 48*time.Hour:
		return plural(int(d/time.Hour), "hour")
	}
	return plural(int(d/(24*time.Hour)), "day")
}

// count writes a whole number with thousands separators.
func count(v float64) string { return chart.Format(math.Round(v), chart.UnitCount) }

// compact writes a count short: 12.3k, 4.5M.
func compact(v float64) string {
	switch {
	case v >= 1e6:
		return fmt.Sprintf("%.1fM", v/1e6)
	case v >= 1e4:
		return fmt.Sprintf("%.0fk", v/1e3)
	case v >= 1e3:
		return fmt.Sprintf("%.1fk", v/1e3)
	}
	return count(v)
}

// percent writes a 0–1 ratio as a percentage, never rounding up to 100.
func percent(v float64) string {
	p := v * 100
	if p > 99.9 && p < 100 {
		return "99.9%"
	}
	if p == 100 || p < 0.05 {
		return fmt.Sprintf("%.0f%%", p)
	}
	return fmt.Sprintf("%.1f%%", p)
}

// ms writes seconds as milliseconds.
func ms(sec float64) string { return chart.Format(sec, chart.UnitSeconds) }

// agoSince writes how long before now at was, shortly.
func agoSince(now, at time.Time) string {
	d := now.Sub(at)
	switch {
	case d < 0, d < 5*time.Second:
		return "just now"
	case d < time.Minute:
		return fmt.Sprintf("%d s ago", int(d/time.Second))
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d/time.Minute))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d/time.Hour))
	}
	return fmt.Sprintf("%d d ago", int(d/(24*time.Hour)))
}
