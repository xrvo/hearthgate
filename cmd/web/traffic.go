// What went through the VPS: the data through the tunnel and the VPS's own
// totals, from the counters the edge poll reads (monitor/traffic.go). The
// Dashboard has a tile for each while SSH access is on, and the Edge page's
// History section draws them, with the tunnel's uptime and the VPS's memory
// and disk, as the Dashboard's graphs do (dashgraphs.go).
package main

import (
	"fmt"
	"html/template"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/web/chart"
)

// bytesOf writes a number of bytes.
func bytesOf(v float64) string { return chart.Format(v, chart.UnitBytes) }

// wholePercent writes a share in whole percent, rounded down, so it says 100%
// only when all of it is used.
func wholePercent(v float64) string {
	p := math.Floor(v*100 + 1e-6)
	if p < 1 && v > 0 {
		return "under 1%"
	}
	return fmt.Sprintf("%.0f%%", p)
}

// total adds up the points that have data and says when the first one is;
// ok is false when none has any.
func total(p []monitor.Point) (sum float64, first time.Time, ok bool) {
	for _, x := range p {
		if x.N > 0 {
			if !ok {
				first, ok = x.T, true
			}
			sum += x.V
		}
	}
	return sum, first, ok
}

// countedSince is " · counted since 26 Dec" when the data starts later than
// the range does, else "".
func countedSince(from, first time.Time, step time.Duration) string {
	if !first.After(from.Add(step)) {
		return ""
	}
	return " · counted since " + first.In(from.Location()).Format("2 Jan")
}

// noTraffic is what stands for a number before two polls have been compared.
const noTraffic = "Counting starts with the next two checks of the VPS."

// trafficTiles are the Dashboard's: none without SSH.
func (s *server) trafficTiles(w window, cfg *config.Settings, now time.Time) []dashTile {
	if cfg == nil || cfg.Edge.SSH == nil {
		return nil
	}
	out, in := w.pts(monitor.MetricDataOut, ""), w.pts(monitor.MetricDataIn, "")
	both := combine([][]monitor.Point{out, in}, sumOf)
	t := dashTile{Label: "Data through the tunnel", Value: "–", Sub: noTraffic,
		Spark: spark("Data through the tunnel", chart.UnitBytes, w.rg.Step, both)}
	if sum, first, ok := total(both); ok {
		sent, _, _ := total(out)
		got, _, _ := total(in)
		t.Value = bytesOf(sum)
		t.Sub = bytesOf(sent) + " to visitors · " + bytesOf(got) + " from them" + countedSince(w.from, first, w.rg.Step)
	}
	tiles := []dashTile{t}
	if a := s.allowance(now); a != nil {
		tiles = append(tiles, *a)
	}
	return tiles
}

// allowanceSince is the start of the month's count that holds now: day (1 to
// 28) of this month or the last, at midnight UTC.
func allowanceSince(now time.Time, day int) time.Time {
	now = now.UTC()
	start := time.Date(now.Year(), now.Month(), max(day, 1), 0, 0, 0, 0, time.UTC)
	if start.After(now) {
		start = start.AddDate(0, -1, 0)
	}
	return start
}

// allowance is the tile of the VPS's monthly allowance; nil when the user
// hasn't set one.
func (s *server) allowance(now time.Time) *dashTile {
	set := s.monitorSettings()
	if set.TrafficAllowance == 0 {
		return nil
	}
	from := allowanceSince(now, set.TrafficDay)
	to := now.UTC().Truncate(time.Hour).Add(time.Hour)
	read := func(m monitor.Metric) (float64, time.Time, bool) {
		return total(s.reader().Range(monitor.Series{Metric: m}, from, to, time.Hour))
	}
	used, first, ok := read(monitor.MetricVPSSent)
	how := "sent"
	if set.TrafficBoth {
		got, _, _ := read(monitor.MetricVPSReceived)
		used, how = used+got, "sent and received"
	}
	t := &dashTile{Label: "The VPS’s monthly allowance", Value: "–", Sub: noTraffic}
	limit := float64(set.TrafficAllowance)
	share := used / limit
	status := chart.StatusGood
	switch {
	case !ok:
		status = chart.StatusNone
	case share >= 1:
		status = chart.StatusCritical
	case share >= 0.8:
		status = chart.StatusWarning
	}
	if ok {
		t.Value = wholePercent(share)
		if share >= 1 {
			t.Sub = "Used up: "
		} else {
			t.Sub = ""
		}
		t.Sub += bytesOf(used) + " of " + bytesOf(limit) + " " + how + " since " + from.Format("2 Jan")
		t.Sub += countedSince(from, first, time.Hour)
	}
	t.Spark = chart.Meter("Monthly allowance used", math.Min(used, limit), limit, chart.UnitBytes, status, chart.Size{Width: 360, Height: 8})
	return t
}

// The allowance as the settings page's form has it: a number and a unit, in
// powers of 1000 as providers count.
var trafficUnits = []struct {
	Name  string
	Bytes uint64
}{{"GB", 1e9}, {"TB", 1e12}}

var reAllowance = regexp.MustCompile(`^([0-9]{1,6})(?:[.,]([0-9]{1,3}))?$`)

// parseAllowance reads the form's number and unit; an empty number is no
// allowance.
func parseAllowance(num, unit string) (uint64, bool) {
	num = strings.TrimSpace(num)
	if num == "" {
		return 0, true
	}
	m := reAllowance.FindStringSubmatch(num)
	if m == nil {
		return 0, false
	}
	thousandths, err := strconv.ParseUint(m[1]+(m[2] + "000")[:3], 10, 64)
	if err != nil {
		return 0, false
	}
	for _, u := range trafficUnits {
		if u.Name == unit {
			v := thousandths * (u.Bytes / 1000)
			return v, v > 0 && v <= monitor.MaxTrafficAllowance
		}
	}
	return 0, false
}

// formatAllowance is parseAllowance's inverse.
func formatAllowance(v uint64) (num, unit string) {
	if v == 0 {
		return "", "TB"
	}
	u := trafficUnits[0]
	if v >= trafficUnits[1].Bytes && v%(trafficUnits[1].Bytes/1000) == 0 {
		u = trafficUnits[1]
	}
	return strconv.FormatFloat(float64(v)/float64(u.Bytes), 'f', -1, 64), u.Name
}

// ---------------------------------------------------------------------------
// The Edge page's History section

type edgeHistory struct {
	Ranges []rangeLink
	Body   edgeHistoryBody
}

type edgeHistoryBody struct {
	Range  rangeSpec
	Up     string // the tunnel's uptime
	UpSub  string
	Strip  template.HTML
	SSH    bool
	Charts []histChart
	VPS    string // the VPS's own totals, or ""
}

type histChart struct {
	Label, Value, Sub string
	Chart             template.HTML
}

func (s *server) edgeHistoryBody(cfg *config.Settings, rg rangeSpec, now time.Time) edgeHistoryBody {
	w := newWindow(s.reader(), rg, now)
	b := edgeHistoryBody{Range: rg, Up: "–", UpSub: "no checks in this range yet", SSH: cfg.Edge.SSH != nil}

	up := w.pts(monitor.MetricTunnelUp, "")
	if v, ok := average(up); ok {
		b.Up, b.UpSub = percent(v), outageText(clip(tunnelOutages(s.reader(), now), w.from, now))
	}
	b.Strip = stripOf("The tunnel, last "+rg.Label, rg, up, chart.Size{Width: 1000, Height: 28}, "connected")
	if !b.SSH {
		return b
	}

	size := chart.Size{Width: 480, Height: 170}
	b.Charts = []histChart{
		w.dataChart("Data to visitors", monitor.MetricDataOut, size),
		w.dataChart("Data from visitors", monitor.MetricDataIn, size),
		w.shareChart("Memory", monitor.MetricEdgeMemUsed, size),
		w.shareChart("Disk", monitor.MetricEdgeDiskUsed, size),
	}
	if sent, _, ok := total(w.pts(monitor.MetricVPSSent, "")); ok {
		got, _, _ := total(w.pts(monitor.MetricVPSReceived, ""))
		b.VPS = "The VPS as a whole sent " + bytesOf(sent) + " and received " + bytesOf(got) + "."
	}
	return b
}

// line draws p over the window.
func (w window) line(label string, u chart.Unit, p []monitor.Point, size chart.Size) template.HTML {
	return chart.Line(chartSeries(label, u, w.rg.Step, p), chart.LineOptions{Size: size, Title: label + ", last " + w.rg.Label})
}

// dataChart draws a count of bytes.
func (w window) dataChart(label string, m monitor.Metric, size chart.Size) histChart {
	p := w.pts(m, "")
	c := histChart{Label: label, Value: "–", Sub: noTraffic, Chart: w.line(label, chart.UnitBytes, p, size)}
	if sum, first, ok := total(p); ok {
		c.Value, c.Sub = bytesOf(sum), "in "+w.rg.Label+", drawn per "+perStep(w.rg.Step)+countedSince(w.from, first, w.rg.Step)
	}
	return c
}

// shareChart draws how full something of the VPS's is.
func (w window) shareChart(label string, m monitor.Metric, size chart.Size) histChart {
	return w.levelChart(label, m, chart.UnitRatio, size, "in use at the last reading", wholePercent)
}

// levelChart draws a reading: the last one, what it is, and the highest.
func (w window) levelChart(label string, m monitor.Metric, u chart.Unit, size chart.Size, what string, write func(float64) string) histChart {
	p := w.pts(m, "")
	c := histChart{Label: label, Value: "–", Sub: "no reading in this range yet", Chart: w.line(label, u, p, size)}
	if vs := values(p); len(vs) > 0 {
		c.Value, c.Sub = write(vs[len(vs)-1]), what+" · "+write(maxOf(vs))+" at most"
	}
	return c
}

// perStep writes a chart's step: "15 minutes", "hour", "6 hours".
func perStep(d time.Duration) string {
	if d == time.Hour {
		return "hour"
	}
	return spanWords(d)
}
