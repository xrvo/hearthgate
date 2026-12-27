// The Dashboard's graphs, under its tiles: what the hostname pages and the
// Edge page draw, for all hostnames together. Requests, errors and answer
// times once requests are counted; with SSH, the data that went through the
// tunnel and the VPS's memory, disk and load; and the round trip beside either.
// On a phone they are one row that scrolls sideways.
package main

import (
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/web/chart"
)

// graphSize is about a third of the page wide.
var graphSize = chart.Size{Width: 360, Height: 150}

// linkLabel names the tunnel's uptime, here and on the Edge page.
const linkLabel = "Link between home and the VPS"

// tunnelTile is the tunnel's uptime and outages over the range.
func tunnelTile(w window, r monitor.Reader, now time.Time) dashTile {
	up := w.pts(monitor.MetricTunnelUp, "")
	t := dashTile{Label: linkLabel, Value: "–", Sub: "no checks in this range yet",
		Spark: stripOf(linkLabel+", last "+w.rg.Label, w.rg, up, chart.Size{Width: 360, Height: 30}, "connected")}
	if v, ok := average(up); ok {
		t.Value, t.Sub = percent(v), outageText(clip(tunnelOutages(r, now), w.from, now))+" · if the tunnel drops, every site does"
	}
	return t
}

// requestGraphs are all hostnames' requests, none before the first is counted;
// nums is one per host.
func requestGraphs(w window, hosts []string, nums []requestNumbers) []histChart {
	var all, bad, p50, p95 [][]monitor.Point
	var sum, bad4, bad5 float64
	for i, n := range nums {
		if !n.Any {
			continue
		}
		all, bad = append(all, n.all), append(bad, n.bad4, n.bad5)
		p50 = append(p50, w.pts(monitor.MetricAnswerP50, hosts[i]))
		p95 = append(p95, w.pts(monitor.MetricAnswerP95, hosts[i]))
		sum, bad4, bad5 = sum+n.All, bad4+n.Bad4, bad5+n.Bad5
	}
	if len(all) == 0 {
		return nil
	}
	reqs, answers := combine(all, sumOf), medianOf(p50)
	since := ""
	if _, first, ok := total(reqs); ok {
		since = countedSince(w.from, first, w.rg.Step)
	}
	ans := histChart{Label: "Time to answer", Value: "–", Sub: "no requests in this range",
		Chart: w.line("Median time to answer", chart.UnitSeconds, answers, graphSize)}
	if vs := values(answers); len(vs) > 0 {
		ans.Value, ans.Sub = ms(quantile(vs, 0.5)), "median · 95% under "+ms(maxOf(values(maxCombine(p95))))
	}
	return []histChart{
		{Label: "Requests", Value: count(sum), Sub: "to all hostnames, drawn per " + perStep(w.rg.Step) + since,
			Chart: w.line("Requests", chart.UnitCount, reqs, graphSize)},
		{Label: "Errors", Value: count(bad4 + bad5), Sub: count(bad5) + " failed (5xx) · " + count(bad4) + " refused or not found (4xx)",
			Chart: w.line("Errors", chart.UnitCount, combine(bad, sumOf), graphSize)},
		ans,
	}
}

// edgeGraphs are the ones that need SSH, as on the Edge page.
func edgeGraphs(w window) []histChart {
	return []histChart{
		w.dataChart("Data to visitors", monitor.MetricDataOut, graphSize),
		w.dataChart("Data from visitors", monitor.MetricDataIn, graphSize),
		w.shareChart("The VPS’s memory", monitor.MetricEdgeMemUsed, graphSize),
		w.shareChart("The VPS’s disk", monitor.MetricEdgeDiskUsed, graphSize),
		w.levelChart("The VPS’s load", monitor.MetricEdgeLoad, chart.UnitLoad, graphSize, "at the last reading",
			func(v float64) string { return chart.Format(v, chart.UnitLoad) }),
	}
}
