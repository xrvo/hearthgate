// Activity: the events the store kept, by day, newest first, with the four
// filters of monitor.Category and a 30-day strip.
//
//	GET /activity            ?filter=problems|changes|operations|certificates  ?day=2006-01-02
//
// Days are days in the browser's time zone, like every time in the UI (zone.go). The strip always covers the
// last 30 days and ignores the filter: a day is broken when a hostname or the
// tunnel went down in it, a warning when a certificate wasn't renewing, and
// good otherwise. The list is a live region: new events appear as they
// happen. Everything printed is escaped by the template; the
// sentences are built here from the event's fields.
package main

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/web/chart"
)

const activityLiveName = "activity"

func init() {
	views.Register(activityLiveView())
	addRoute("GET", "/activity", (*server).activityPage)
}

func activityLiveView() view.View[*server] {
	return view.View[*server]{Name: activityLiveName, Params: []string{"filter", "day"}, Regions: []view.Region[*server]{
		{ID: "activity-body", On: monitor.ChangeEvents,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				return s.fragment("activity/index", "activity-body", s.activityData(in.Params["filter"], in.Params["day"], s.nowIn(in.Zone)))
			}},
	}}
}

// activityDays is how many days Activity looks back, strip included.
const activityDays = 30

const activityDayLayout = "2006-01-02"

// activityFilter is one of the filter links.
type activityFilter struct {
	Key, Label string
	Cat        monitor.Category
	Current    bool
}

var activityFilters = []activityFilter{
	{Key: "", Label: "Everything"},
	{Key: "problems", Label: "Problems", Cat: monitor.CategoryProblems},
	{Key: "changes", Label: "Changes", Cat: monitor.CategoryChanges},
	{Key: "operations", Label: "Operations", Cat: monitor.CategoryOperations},
	{Key: "certificates", Label: "Certificates", Cat: monitor.CategoryCertificates},
}

// activityEvent is one line of the list.
type activityEvent struct {
	Time          string // "14:05"
	Title, Detail string
	Class, Word   string // the status's CSS class and word
}

type activityDay struct {
	Date   string // 2006-01-02
	Label  string // "Tuesday 3 March"
	Events []activityEvent
}

type activityData struct {
	Filters []activityFilter
	Filter  string
	Day     string // the one day shown, or ""
	DayText string
	Days    []activityDay
	Strip   template.HTML
	Stored  bool   // the store is wired
	Zone    string // which zone the times are in
	Total   int    // events in the 30 days, before the filter
}

func (s *server) activityPage(w http.ResponseWriter, r *http.Request) {
	d := s.activityData(r.URL.Query().Get("filter"), r.URL.Query().Get("day"), s.nowFor(r))
	s.render(w, r, http.StatusOK, "activity/index", page{Title: "Activity", Nav: "activity", Data: d,
		Live: s.liveOn(activityLiveName, map[string]string{"filter": d.Filter, "day": d.Day})})
}

func (s *server) activityData(filter, only string, now time.Time) *activityData {
	d := &activityData{Filters: make([]activityFilter, len(activityFilters)), Stored: s.store != nil}
	copy(d.Filters, activityFilters)
	cur := 0
	for i, f := range d.Filters {
		if f.Key != "" && f.Key == filter {
			cur = i
		}
	}
	d.Filters[cur].Current = true
	d.Filter = d.Filters[cur].Key

	d.Zone = zoneNote(now.Location())
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	first := today.AddDate(0, 0, -(activityDays - 1))
	var events []monitor.Event
	if s.store != nil {
		events = s.store.Events(first, today.AddDate(0, 0, 1))
	}
	d.Total = len(events)

	if day, err := time.ParseInLocation(activityDayLayout, only, now.Location()); err == nil && !day.Before(first) && !day.After(today) {
		d.Day, d.DayText = day.Format(activityDayLayout), day.Format("Monday 2 January")
	}

	d.Strip = activityStrip(events, first)
	d.Days = groupEvents(events, d.Filters[cur].Cat, d.Day, now.Location())
	return d
}

// groupEvents puts the events that pass the filter into days, newest first,
// keeping only day when it is set.
func groupEvents(events []monitor.Event, cat monitor.Category, only string, loc *time.Location) []activityDay {
	var out []activityDay
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if cat != "" && e.Kind.Category() != cat {
			continue
		}
		at := e.At.In(loc)
		date := at.Format(activityDayLayout)
		if only != "" && date != only {
			continue
		}
		if len(out) == 0 || out[len(out)-1].Date != date {
			out = append(out, activityDay{Date: date, Label: at.Format("Monday 2 January")})
		}
		title, detail, st := describeEvent(e, loc)
		last := &out[len(out)-1]
		last.Events = append(last.Events, activityEvent{Time: at.Format("15:04"), Title: title, Detail: detail, Class: st.Class(), Word: eventWord(st)})
	}
	return out
}

// dayNumber counts the days in t's own zone, where one may have 23 or 25 hours.
func dayNumber(t time.Time) int {
	y, m, d := t.Date()
	return int(time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Unix() / 86400)
}

// activityStrip is the 30-day strip, one slot per day from first.
func activityStrip(events []monitor.Event, first time.Time) template.HTML {
	type tally struct{ n, down, warn, surge int }
	days := make([]tally, activityDays)
	for _, e := range events {
		i := dayNumber(e.At.In(first.Location())) - dayNumber(first)
		if i < 0 || i >= activityDays {
			continue
		}
		days[i].n++
		switch e.Kind {
		case monitor.EventHostnameDown, monitor.EventTunnelDown:
			days[i].down++
		case monitor.EventCertNotRenewing:
			days[i].warn++
		case monitor.EventManyRefused, monitor.EventManyMissing:
			days[i].surge++
		}
	}
	slots := make([]chart.Slot, activityDays)
	for i, t := range days {
		from := first.AddDate(0, 0, i)
		st, what := chart.StatusGood, "no problems"
		switch {
		case t.down > 0:
			st, what = chart.StatusCritical, plural(t.down, "outage")
		case t.warn > 0:
			st, what = chart.StatusWarning, "a certificate wasn't renewing"
		case t.surge > 0:
			st, what = chart.StatusWarning, "far more failed requests than usual"
		}
		slots[i] = chart.Slot{From: from, Status: st, Label: fmt.Sprintf("%s: %s (%s)", from.Format("2 Jan"), what, plural(t.n, "event"))}
	}
	return chart.UptimeStrip("Problems in the last 30 days", slots, chart.Size{Width: 600, Height: 56})
}

func eventWord(st chart.Status) string {
	switch st {
	case chart.StatusGood:
		return "OK"
	case chart.StatusWarning:
		return "Warning"
	case chart.StatusCritical:
		return "Problem"
	}
	return "Info"
}

var hopWords = map[project.Hop]string{
	project.HopDNS:         "DNS",
	project.HopEdge:        "the edge's port",
	project.HopTunnel:      "the tunnel",
	project.HopGateway:     "the home gateway",
	project.HopCertificate: "the certificate",
	project.HopApp:         "the app",
}

// describeEvent is an event as a title, a detail line and a status. The
// Message of an event is trusted wording from its producer; the template
// escapes it anyway.
func describeEvent(e monitor.Event, loc *time.Location) (title, detail string, st chart.Status) {
	files := func() string {
		switch n := len(e.Files); {
		case n == 1:
			return e.Files[0]
		case n > 1:
			return plural(n, "file") + ": " + strings.Join(e.Files, ", ")
		}
		return ""
	}
	switch e.Kind {
	case monitor.EventHostnameDown:
		d := e.Message
		if h := hopWords[e.Hop]; h != "" {
			d = strings.TrimSpace("Failed at " + h + ". " + d)
		}
		return e.Hostname + " is unreachable", d, chart.StatusCritical
	case monitor.EventHostnameUp:
		return e.Hostname + " is reachable again", "", chart.StatusGood
	case monitor.EventTunnelDown:
		return "The tunnel is down", "", chart.StatusCritical
	case monitor.EventTunnelUp:
		return "The tunnel is up again", "", chart.StatusGood
	case monitor.EventCertRenewed:
		return "Certificate renewed for " + e.Hostname, "Now valid until " + e.Expiry.In(loc).Format("2 Jan 2006"), chart.StatusGood
	case monitor.EventCertNotRenewing:
		return "Certificate for " + e.Hostname + " isn't renewing", "It expires " + e.Expiry.In(loc).Format("2 Jan 2006"), chart.StatusWarning
	case monitor.EventDNSChanged:
		if len(e.Addrs) == 0 {
			return e.Hostname + " no longer resolves", "", chart.StatusWarning
		}
		return "DNS answer for " + e.Hostname + " changed", "Now " + strings.Join(e.Addrs, ", "), chart.StatusNone
	case monitor.EventManyRefused:
		return e.Hostname + " refused far more requests than usual", surgeCounts(e.Count, e.Usual) + " Somebody may be guessing passwords.", chart.StatusWarning
	case monitor.EventManyMissing:
		return e.Hostname + " was asked for far more missing pages than usual", surgeCounts(e.Count, e.Usual) + " Probably a scanner.", chart.StatusWarning
	case monitor.EventEdgeFilesChanged:
		return "Edge files changed at home", files() + " waiting to be copied to the VPS", chart.StatusNone
	case monitor.EventEdgeFilesCopied:
		return "Edge files marked as copied", files() + byWhom(e.By), chart.StatusNone
	case monitor.EventEdgeFilesSeen:
		return "Edge files seen in effect", files() + byWhom(e.By), chart.StatusNone
	case monitor.EventOperation:
		name := e.Operation
		if name == "" {
			name = "An operation"
		}
		if e.OK {
			return name + " finished", e.Message, chart.StatusGood
		}
		return name + " failed", e.Message, chart.StatusCritical
	case monitor.EventApplied:
		return "A change to hearthgate.yml was applied", e.Message, chart.StatusNone
	}
	return string(e.Kind), e.Message, chart.StatusNone
}

func byWhom(by string) string {
	if by == "" {
		return ""
	}
	return " (by " + by + ")"
}
