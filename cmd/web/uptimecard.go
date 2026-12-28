// The Dashboard's first card: how much of the time the sites were reachable,
// the same for the link between home and the VPS right under it, and in one
// line whether an outage came from the link or from a site.
package main

import (
	"fmt"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/web/chart"
)

// linkLabel names the tunnel's uptime, here and on the Edge page.
const linkLabel = "Link between home and the VPS"

// uptimeCard is the card; avail is all of hosts' availability.
func uptimeCard(w window, r monitor.Reader, hosts []string, avail []monitor.Point, now time.Time) dashHero {
	up := w.pts(monitor.MetricTunnelUp, "")
	p := chart.Pair{Title: "Your sites and the link, last " + w.rg.Label, Name: "Your sites", Second: linkLabel, Value: "–",
		Top: slotsOf(w.rg, avail, "reachable"), Bottom: slotsOf(w.rg, up, "connected"), Width: 360, TopH: 36, BottomH: 14}
	v, linked := average(up)
	if linked {
		p.Value = percent(v)
	}
	h := dashHero{Value: "–"}
	switch v, ok := average(avail); {
	case ok:
		h.Value = percent(v)
		evs := r.Events(now.Add(-historyWindow), now.Add(time.Minute))
		per := make([][]outage, len(hosts))
		for i, host := range hosts {
			per[i] = hostOutages(r, evs, host, now)
		}
		p.Alert, p.Note = outageNote(hosts, per, tunnelOutages(r, now), linked, w.from, now)
	case len(hosts) == 0:
		p.Note = "No hostnames published yet"
	default:
		p.Note = plural(len(hosts), "hostname") + ", no checks in this range yet"
	}
	h.Strips = chart.UptimePair(p)
	return h
}

// linkSlack is how far apart the checks of the link and of a hostname can
// notice the same failure.
const linkSlack = 2 * time.Minute

// fromLink reports whether the link was down when o began. A site that was
// down before the link was has its own reason.
func fromLink(o outage, link []outage) bool {
	for _, l := range link {
		if !l.From.After(o.From.Add(linkSlack)) && !l.To.Before(o.From.Add(-linkSlack)) {
			return true
		}
	}
	return false
}

// outageNote says what is down now, in alert with the rest of the sentence in
// note, or else counts the outages since from by what they came from. per is
// each host's outages; linked is false when the link was never checked.
func outageNote(hosts []string, per [][]outage, link []outage, linked bool, from, now time.Time) (alert, note string) {
	var ofLink, own []outage
	var name string // the one host in own; "" when there are more
	var downName string
	var down int
	var longest time.Duration
	for i, outs := range per {
		for _, o := range outs {
			if o.Open {
				down, downName, longest = down+1, hosts[i], max(longest, now.Sub(o.From))
			}
			c := clip([]outage{o}, from, now)
			switch {
			case len(c) == 0:
			case fromLink(o, link):
				ofLink = append(ofLink, c...)
			default:
				if len(own) == 0 {
					name = hosts[i]
				} else if name != hosts[i] {
					name = ""
				}
				own = append(own, c...)
			}
		}
	}

	if n := len(link); n > 0 && link[n-1].Open {
		alert = "The link has been down for " + shortSpan(now.Sub(link[n-1].From))
		switch {
		case down < len(hosts):
		case down == 1:
			note = ", so your site is down too"
		default:
			note = ", so every site is down too"
		}
		return alert, note
	}
	if down > 0 {
		alert = downName + " has been down for " + shortSpan(longest)
		if down > 1 {
			alert = fmt.Sprintf("%d of %d sites are down, the longest for %s", down, len(hosts), shortSpan(longest))
		}
		if linked {
			note = ". The link is up"
		}
		return alert, note
	}

	if !linked {
		return "", capital(outageText(merge(own)))
	}
	ofLink, own = merge(ofLink), merge(own)
	why := "with the link up"
	if name != "" && len(hosts) > 1 {
		why = "from " + name + " alone"
	}
	a, b := len(ofLink), len(own)
	switch {
	case a+b == 0:
		if l := clip(link, from, now); len(l) > 0 { // too short for the sites' checks
			return "", "No site outages. The link had " + outageText(l)
		}
		return "", "No outages · " + plural(len(hosts), "hostname")
	case a == 1 && b == 0:
		return "", capital(outageText(ofLink)) + ", from the link"
	case a == 0 && b == 1:
		return "", capital(outageText(own)) + ", " + why
	case b == 0:
		return "", fmt.Sprintf("%d outages, all from the link", a)
	case a == 0:
		return "", fmt.Sprintf("%d outages, all %s", b, why)
	}
	return "", fmt.Sprintf("%d outages: %d from the link, %d %s", a+b, a, b, why)
}
