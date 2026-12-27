// Outages: the times a hostname or the tunnel was down, read from the stored
// events (monitor.EventDetector: two failed checks in a row and it is down,
// two good ones and it is up).
package main

import (
	"fmt"
	"slices"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// outage is one stretch of downtime; Open while it goes on, with To now.
type outage struct {
	From, To time.Time
	Open     bool
}

// historyWindow is further back than anything the store keeps.
const historyWindow = 90 * 24 * time.Hour

// pairOutages pairs the down and up events of evs, oldest first. An up with
// no down before it ends an outage whose start the history no longer has: it
// starts at from.
func pairOutages(evs []monitor.Event, down, up monitor.EventKind, host string, from, now time.Time) []outage {
	var out []outage
	seen := false
	for _, e := range evs {
		if e.Hostname != host {
			continue
		}
		open := len(out) > 0 && out[len(out)-1].Open
		switch {
		case e.Kind == down && !open:
			out = append(out, outage{From: e.At, To: now, Open: true})
		case e.Kind == up && open:
			out[len(out)-1].To, out[len(out)-1].Open = e.At, false
		case e.Kind == up && !seen:
			out = append(out, outage{From: from, To: e.At})
		}
		seen = seen || e.Kind == down || e.Kind == up
	}
	return out
}

// tunnelOutages are the tunnel's.
func tunnelOutages(r monitor.Reader, now time.Time) []outage {
	from := now.Add(-historyWindow)
	evs := r.Events(from, now.Add(time.Minute))
	out, _ := sinceGood(r, evs, monitor.MetricTunnelUp, monitor.EventTunnelDown, monitor.EventTunnelUp, "", from, now)
	return out
}

// sinceGood are the outages of host, or of the tunnel as "", and the hours of
// its checks. Like the store's count of those checks, the outages start with
// the first good one, so setting it up is no outage, whether or not the
// history says when that began.
func sinceGood(r monitor.Reader, evs []monitor.Event, m monitor.Metric, down, up monitor.EventKind, host string, from, now time.Time) ([]outage, []monitor.Point) {
	out := pairOutages(evs, down, up, host, from, now)
	if len(out) == 0 {
		return nil, nil
	}
	hours := r.Range(monitor.Series{Metric: m, Hostname: host}, from.UTC().Truncate(time.Hour), now.Add(time.Hour), time.Hour)
	i := slices.IndexFunc(hours, func(p monitor.Point) bool { return p.N > 0 })
	if i < 0 { // never up
		return nil, nil
	}
	first := hours[i].T
	switch o := &out[0]; {
	case o.From.Equal(from) && o.To.Before(first.Add(time.Hour)), // up for the first time
		o.From.After(from) && o.From.Before(first.Add(time.Hour)) && !hadEarlier(evs, down, up, host, o.From):
		out = out[1:]
	case o.From.Equal(from) && first.After(from): // down since before the events kept
		o.From = first
	}
	return out, hours
}

// hostOutages are host's. evs are all stored events.
func hostOutages(r monitor.Reader, evs []monitor.Event, host string, now time.Time) []outage {
	out, hours := sinceGood(r, evs, monitor.MetricAvailability, monitor.EventHostnameDown, monitor.EventHostnameUp, host, now.Add(-historyWindow), now)
	// Unpublished while it was down and published again later: no event ended
	// that outage, but the checks since did.
	if n := len(out); n > 0 && out[n-1].Open {
		if p, ok := r.LatestProbe(host); ok && p.Up {
			o := &out[n-1]
			o.To, o.Open = p.At, false
			for _, h := range hours {
				if h.T.After(o.From) && h.N > 0 && h.V == 1 {
					o.To = h.T
					break
				}
			}
		}
	}
	return out
}

// hadEarlier reports whether host has a down or an up before at.
func hadEarlier(evs []monitor.Event, down, up monitor.EventKind, host string, at time.Time) bool {
	return slices.ContainsFunc(evs, func(e monitor.Event) bool {
		return e.Hostname == host && e.At.Before(at) && (e.Kind == down || e.Kind == up)
	})
}

// merge joins outages that overlap, so the tunnel failing under five
// hostnames is one.
func merge(all []outage) []outage {
	slices.SortStableFunc(all, func(a, b outage) int { return a.From.Compare(b.From) })
	var out []outage
	for _, o := range all {
		if n := len(out); n > 0 && !o.From.After(out[n-1].To) {
			if o.To.After(out[n-1].To) {
				out[n-1].To = o.To
			}
			out[n-1].Open = out[n-1].Open || o.Open
			continue
		}
		out = append(out, o)
	}
	return out
}

// clip keeps what of the outages is within [from, now].
func clip(all []outage, from, now time.Time) []outage {
	var out []outage
	for _, o := range all {
		if o.From.Before(from) {
			o.From = from
		}
		if o.To.After(now) {
			o.To = now
		}
		if o.To.After(o.From) || o.Open {
			out = append(out, o)
		}
	}
	return out
}

// spans is the longest outage and all of them together.
func spans(all []outage) (longest, sum time.Duration) {
	for _, o := range all {
		d := o.To.Sub(o.From)
		longest, sum = max(longest, d), sum+d
	}
	return longest, sum
}

// outageText is the outages in a few words.
func outageText(all []outage) string {
	if len(all) == 0 {
		return "no outages"
	}
	longest, sum := spans(all)
	open := all[len(all)-1].Open
	switch {
	case len(all) == 1 && open:
		return "1 outage, going on for " + shortSpan(longest)
	case len(all) == 1:
		return "1 outage of " + shortSpan(longest)
	}
	t := fmt.Sprintf("%d outages, the longest %s, %s in all", len(all), shortSpan(longest), shortSpan(sum))
	if open {
		t += ", one going on now"
	}
	return t
}
