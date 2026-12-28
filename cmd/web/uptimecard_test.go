package main

import (
	"strings"
	"testing"
	"time"
)

func TestOutageNote(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	from := now.Add(-24 * time.Hour)
	// out is an outage that began ago minutes ago, for long minutes; 0 goes on.
	out := func(ago, long int) outage {
		o := outage{From: now.Add(-time.Duration(ago) * time.Minute), To: now, Open: long == 0}
		if long > 0 {
			o.To = o.From.Add(time.Duration(long) * time.Minute)
		}
		return o
	}
	type outs = []outage
	three := []string{"a.example.net", "b.example.net", "c.example.net"}
	for _, c := range []struct {
		name     string
		hosts    []string
		per      [][]outage
		link     []outage
		unlinked bool
		want     string // alert|note
	}{
		{"none", three, [][]outage{nil, nil, nil}, nil, false, "|No outages · 3 hostnames"},
		{"link", three, [][]outage{{out(500, 30)}, {out(499, 30)}, {out(501, 30)}}, outs{out(500, 29)}, false, "|1 outage of 32 minutes, from the link"},
		{"links", three, [][]outage{{out(500, 30), out(90, 9)}, nil, nil}, outs{out(500, 29), out(91, 9)}, false, "|2 outages, all from the link"},
		{"one site", three, [][]outage{nil, {out(500, 30)}, nil}, nil, false, "|1 outage of 30 minutes, from b.example.net alone"},
		{"the only site", three[:1], [][]outage{{out(500, 30)}}, nil, false, "|1 outage of 30 minutes, with the link up"},
		{"both", three, [][]outage{{out(500, 30)}, {out(500, 30), out(90, 9)}, {out(500, 30)}}, outs{out(500, 30)}, false, "|2 outages: 1 from the link, 1 from b.example.net alone"},
		{"several sites", three, [][]outage{{out(500, 30)}, {out(90, 9)}, nil}, nil, false, "|2 outages, all with the link up"},
		// Down before the link was: not the link's.
		{"down before", three, [][]outage{{out(600, 300)}, {out(500, 5)}, nil}, outs{out(500, 5)}, false, "|2 outages: 1 from the link, 1 from a.example.net alone"},
		{"before the range", three, [][]outage{{out(3000, 30)}, nil, nil}, outs{out(3000, 30)}, false, "|No outages · 3 hostnames"},
		{"a short link outage", three, [][]outage{nil, nil, nil}, outs{out(500, 1)}, false, "|No site outages. The link had 1 outage of 1 minute"},
		{"link never checked", three, [][]outage{{out(500, 30)}, nil, nil}, nil, true, "|1 outage of 30 minutes"},
		{"link down", three, [][]outage{{out(11, 0)}, {out(12, 0)}, {out(12, 0)}}, outs{out(12, 0)}, false, "The link has been down for 12 minutes|, so every site is down too"},
		{"link just down", three, [][]outage{{out(1, 0)}, nil, nil}, outs{out(1, 0)}, false, "The link has been down for 1 minute|"},
		{"link down, one site", three[:1], [][]outage{{out(12, 0)}}, outs{out(12, 0)}, false, "The link has been down for 12 minutes|, so your site is down too"},
		{"site down", three, [][]outage{nil, {out(7, 0)}, nil}, nil, false, "b.example.net has been down for 7 minutes|. The link is up"},
		{"site down for days", three, [][]outage{nil, {out(3*1440, 0)}, nil}, nil, false, "b.example.net has been down for 3 days|. The link is up"},
		{"sites down", three, [][]outage{nil, {out(7, 0)}, {out(9, 0)}}, nil, false, "2 of 3 sites are down, the longest for 9 minutes|. The link is up"},
	} {
		alert, note := outageNote(c.hosts, c.per, c.link, !c.unlinked, from, now)
		if got := alert + "|" + note; got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// One card for both: two strips over the same times, one table, the link's
// figure between them; and no second card for the link.
func TestUptimeCard(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), true)
	body := d.page("/")
	i := strings.Index(body, `<div class="tile hero uptile">`)
	if i < 0 {
		t.Fatal("no uptime card")
	}
	card, rest, _ := strings.Cut(body[i:], "</figure>")
	if n, m := strings.Count(card, `data-chart="strip"`), strings.Count(card, "<details"); n != 2 || m != 1 {
		t.Errorf("%d strips and %d tables, want 2 and 1", n, m)
	}
	wantAll(t, "card", card, "Your sites, reachable · 24 hours", linkLabel, `<p class="chart-note">`)
	if strings.Contains(rest, linkLabel) {
		t.Error("the link has a card of its own too")
	}
	d.store.Reset()
	wantAll(t, "no data", d.page("/"), "no checks in this range yet", "<strong>–</strong>")
	if !strings.Contains(d.page("/"), `data-chart="strip"`) {
		t.Error("no strips without data")
	}
}
