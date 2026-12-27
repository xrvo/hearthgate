// The time zone pages are written in: the browser's own. app.js names it in a
// cookie, which every page and live stream sends back. Without one (no
// script, or a zone Go doesn't know) times are UTC. Stored times stay UTC, and
// so does the day the monthly allowance starts over.
package main

import (
	"net/http"
	"regexp"
	"time"
)

const zoneCookie = "hg-tz"

func init() { addTemplateFunc("stamp", stamp) }

var reZone = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]{0,31}(/[A-Za-z0-9_+-]{1,32}){0,2}$`)

// zoneOf is the zone r's browser is in, or UTC.
func zoneOf(r *http.Request) *time.Location {
	c, err := r.Cookie(zoneCookie)
	if err != nil || c.Value == "Local" || !reZone.MatchString(c.Value) {
		return time.UTC
	}
	loc, err := time.LoadLocation(c.Value)
	if err != nil {
		return time.UTC
	}
	return loc
}

// nowIn is the time now, to be shown in loc; nil is UTC. What a page derives
// from it, such as a chart's steps, is in loc too.
func (s *server) nowIn(loc *time.Location) time.Time {
	if loc == nil {
		loc = time.UTC
	}
	return s.now().In(loc)
}

func (s *server) nowFor(r *http.Request) time.Time { return s.nowIn(zoneOf(r)) }

// stamp is t as a date and time in its own zone, named when that is UTC.
func stamp(t time.Time) string {
	text := t.Format("2 Jan 2006, 15:04")
	if zone, _ := t.Zone(); zone == "UTC" {
		text += " UTC"
	}
	return text
}

// zoneNote says which zone a page's times are in.
func zoneNote(loc *time.Location) string {
	if loc == time.UTC {
		return "Times are UTC."
	}
	return "Times are in your browser’s time zone, " + loc.String() + "."
}
