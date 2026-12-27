// Requests per hostname: the switch in Settings → Monitoring, the hostname
// page's Requests section and the Dashboard's column.
//
//	POST /settings/monitoring/requests on=yes|no
//
// The switch is a mark in the data volume (project.CaddyRequestsFile). It has
// caddy.json log each request without who asked or for what (render's
// logRequests), and the sampler counts the lines (monitor/requestlog.go).
// While it is off and nothing was counted in the range, no page mentions
// requests.
package main

import (
	"cmp"
	"context"
	"html/template"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/web/chart"
)

func init() {
	addRoute("POST", "/settings/monitoring/requests", (*server).monitoringRequests)
}

// monitoringCount is the switch's part of the page.
type monitoringCount struct {
	Can     bool // Caddy has the caddy-logs volume
	On      bool
	Waiting bool // the caddy.json in place still has it the other way: Apply writes it
	Nothing bool // no hostname is published, so there is nothing to count
}

func (s *server) requestSwitch(cfg *config.Settings) monitoringCount {
	p := s.ops.project()
	c := monitoringCount{Can: p.CanCountRequests(), On: p.CountRequests(), Nothing: cfg == nil || len(cfg.Publish) == 0}
	logged := len(p.LoggedHosts()) > 0
	c.Waiting = logged && !c.On || c.On && !logged && !c.Nothing
	return c
}

func (s *server) monitoringRequests(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, why string) {
		s.renderMonitoring(w, r, status, &monitoringData{Refusal: why + " Nothing was changed."})
	}
	on := r.PostFormValue("on") == "yes"
	if !on && r.PostFormValue("on") != "no" {
		refuse(http.StatusUnprocessableEntity, "One of those choices isn’t available.")
		return
	}
	cfg, err := readConfig(s.dir)
	if err != nil {
		refuse(http.StatusConflict, "hearthgate.yml can’t be read, so caddy.json can’t be written.")
		return
	}
	if on && !s.ops.project().CanCountRequests() {
		refuse(http.StatusConflict, "Caddy has no place to write its log.")
		return
	}
	if !s.opLock.TryLock() {
		refuse(http.StatusConflict, "Another operation is running. Try again once it has finished.")
		return
	}
	_, err = s.ops.project().SetCountRequests(context.WithoutCancel(r.Context()), cfg, on)
	s.opLock.Unlock()
	if err != nil {
		s.log.Printf("counting requests: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The setting wasn’t saved", "Hearthgate couldn’t write caddy.json or its data folder.")
		return
	}
	if s.control != nil {
		s.control.Kick(monitor.SourceRequests)
	}
	msg := "count-off"
	if on {
		msg = "count-on"
	}
	if s.requestSwitch(cfg).Waiting {
		msg += "-later"
	}
	http.Redirect(w, r, "/settings/monitoring?msg="+msg, http.StatusSeeOther)
}

// count writes a number of requests.
func count(v float64) string { return chart.Format(v, chart.UnitCount) }

// requestNumbers are one hostname's over a window.
type requestNumbers struct {
	all, bad4, bad5, bytes []monitor.Point
	Any                    bool // something was counted in the window
	All, Bad4, Bad5, Bytes float64
	Since                  string // countedSince
}

func (w window) requests(host string) requestNumbers {
	n := requestNumbers{
		all: w.pts(monitor.MetricRequests, host), bad4: w.pts(monitor.MetricRequests4xx, host),
		bad5: w.pts(monitor.MetricRequests5xx, host), bytes: w.pts(monitor.MetricBytesSent, host),
	}
	sum, first, ok := total(n.all)
	if !ok {
		return n
	}
	n.Any, n.All, n.Since = true, sum, countedSince(w.from, first, w.rg.Step)
	n.Bad4, _, _ = total(n.bad4)
	n.Bad5, _, _ = total(n.bad5)
	n.Bytes, _, _ = total(n.bytes)
	return n
}

// hostRequests is the hostname page's section; nil hides it.
type hostRequests struct {
	Note   string // instead of the charts
	Charts []histChart
	Errors []statusRow // by status, the most first
	Scans  string      // how many asked for scanners' pages, "" for none
	Surges []surgeView // surge.go
}

type statusRow struct{ Status, Means, Count string }

// statusMeans is what each of monitor.StatusCodes usually says about the
// request; an app may use them its own way.
var statusMeans = map[int]string{
	400: "The app couldn’t read the request.",
	401: "Not signed in, or a wrong password.",
	403: "Not allowed.",
	404: "No such page.",
	405: "The page doesn’t take this kind of request.",
	413: "The upload is over the app’s limit.",
	429: "Too many requests from one visitor.",
	499: "The visitor left before the answer.",
	500: "The app failed.",
	502: "Caddy couldn’t reach the app.",
	503: "The app isn’t available for now.",
	504: "The app took too long to answer.",
}

// statusRows splits the errors by status; what was counted before the
// history kept them apart, or has a rarer status, is one line.
func (w window) statusRows(host string, errors float64) []statusRow {
	type tally struct {
		code int
		n    float64
	}
	var ts []tally
	for _, code := range monitor.StatusCodes {
		if n, _, _ := total(w.pts(monitor.MetricStatus(code), host)); n > 0 {
			ts = append(ts, tally{code, n})
			errors -= n
		}
	}
	slices.SortStableFunc(ts, func(a, b tally) int { return cmp.Compare(b.n, a.n) })
	var out []statusRow
	for _, t := range ts {
		out = append(out, statusRow{strconv.Itoa(t.code), statusMeans[t.code], count(t.n)})
	}
	if errors > 0 {
		out = append(out, statusRow{"Other", "Rarer ones, and those from before Hearthgate told them apart.", count(errors)})
	}
	return out
}

const countingStarts = "Counting has started. The first numbers show within a minute."

func (s *server) hostRequests(w window, cfg *config.Settings, host string) *hostRequests {
	n := w.requests(host)
	if !n.Any {
		switch c := s.requestSwitch(cfg); {
		case c.On && c.Waiting:
			return &hostRequests{Note: "Counting starts with the next Apply."}
		case c.On:
			return &hostRequests{Note: countingStarts}
		}
		return nil
	}
	step := w.rg.Step
	line := func(label string, u chart.Unit, p []monitor.Point) template.HTML {
		return chart.Line(chartSeries(label, u, step, p), chart.LineOptions{
			Size: chart.Size{Width: 480, Height: 170}, Title: label + " of " + host + ", last " + w.rg.Label})
	}
	bad := combine([][]monitor.Point{n.bad4, n.bad5}, sumOf)
	d := &hostRequests{Charts: []histChart{
		{Label: "Requests", Value: count(n.All), Sub: "in " + w.rg.Label + ", drawn per " + perStep(step) + n.Since,
			Chart: line("Requests", chart.UnitCount, n.all)},
		{Label: "Errors", Value: count(n.Bad4 + n.Bad5), Sub: count(n.Bad5) + " failed (5xx) · " + count(n.Bad4) + " refused or not found (4xx)",
			Chart: line("Errors", chart.UnitCount, bad)},
	}}
	p50, p95 := w.pts(monitor.MetricAnswerP50, host), w.pts(monitor.MetricAnswerP95, host)
	ans := histChart{Label: "Time to answer", Value: "–", Sub: "no requests in this range", Chart: line("Median time to answer", chart.UnitSeconds, p50)}
	if vs := values(p50); len(vs) > 0 {
		ans.Value, ans.Sub = ms(quantile(vs, 0.5)), "median, from Caddy at home · 95% under "+ms(maxOf(values(p95)))
	}
	slow, recv := w.pts(monitor.MetricRequestsSlow, host), w.pts(monitor.MetricBytesReceived, host)
	slowN, _, _ := total(slow)
	recvN, _, _ := total(recv)
	slowSub := "took over a second"
	if slowN > 0 {
		slowSub += " · " + wholePercent(slowN/n.All) + " of all"
	}
	d.Charts = append(d.Charts, ans,
		histChart{Label: "Slow requests", Value: count(slowN), Sub: slowSub, Chart: line("Slow requests", chart.UnitCount, slow)},
		histChart{Label: "Sent", Value: bytesOf(n.Bytes), Sub: "in answers, before what TLS and the tunnel add", Chart: line("Sent", chart.UnitBytes, n.bytes)},
		histChart{Label: "Received", Value: bytesOf(recvN), Sub: "in uploads and forms", Chart: line("Received", chart.UnitBytes, recv)})
	d.Errors = w.statusRows(host, n.Bad4+n.Bad5)
	if scans, _, _ := total(w.pts(monitor.MetricRequestsScan, host)); scans > 0 {
		d.Scans = count(scans)
	}
	d.Surges = s.surges([]string{host}, time.Time{})
	return d
}

// requestCell is a hostname's cell in the Dashboard's table.
type requestCell struct {
	Text, Bad string
	Spark     template.HTML
}

// requestCells are the Dashboard's, one per hostname of cfg; nil without the
// column.
func (s *server) requestCells(w window, cfg *config.Settings, nums []requestNumbers) []requestCell {
	if cfg == nil {
		return nil
	}
	cells := make([]requestCell, len(cfg.Publish))
	any := false
	for i, p := range cfg.Publish {
		n := nums[i]
		if !n.Any {
			cells[i].Text = "–"
			continue
		}
		any = true
		cells[i].Text = count(n.All)
		if n.Bad5 > 0 {
			cells[i].Bad = count(n.Bad5) + " failed"
		}
		cells[i].Spark = spark("Requests to "+p.Hostname, chart.UnitCount, w.rg.Step, n.all)
	}
	if !any && !s.requestSwitch(cfg).On {
		return nil
	}
	return cells
}

func sumOf(vs []float64) (sum float64) {
	for _, v := range vs {
		sum += v
	}
	return sum
}
