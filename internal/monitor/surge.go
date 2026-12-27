package monitor

import (
	"slices"
	"time"
)

// A surge is an hour in which a hostname refuses, or doesn't find, far more
// requests than it usually does: somebody guessing passwords or scanning for
// weak spots, seen in the request counts alone (requestlog.go). It says which
// hostname, not who.

const (
	surgeTimes  = 3             // how many times the usual busiest hour
	surgeDays   = 7             // the days the usual is taken from
	surgeKnown  = 12            // hours counted in one of them before there is a usual
	surgeRepeat = 6 * time.Hour // between two events for one hostname and kind
	surgeEvery  = time.Minute   // between two looks at the counts
	surgeHour   = 60 * time.Minute
)

// surgeKind is what one kind of event counts. An hour under Min is never one:
// an app's own devices and a passing scanner reach that.
type surgeKind struct {
	Kind  EventKind
	Codes []int
	Min   float64
}

var surgeKinds = []surgeKind{
	{EventManyRefused, []int{401, 403, 429}, 60},
	{EventManyMissing, []int{404}, 200},
}

func (k surgeKind) points(r Reader, host string, from time.Time, hours int) []Point {
	var sum []Point
	for _, code := range k.Codes {
		p := r.Range(Series{Metric: MetricStatus(code), Hostname: host}, from, from.Add(time.Duration(hours)*surgeHour), surgeHour)
		if sum == nil {
			sum = p
			continue
		}
		for i := range min(len(p), len(sum)) {
			sum[i].V += p[i].V
			sum[i].N = max(sum[i].N, p[i].N)
		}
	}
	return sum
}

// find looks at the hour before now. usual is the median of the last days'
// busiest hours, so neither one bad day nor a job that runs every night
// changes what is unusual.
func (k surgeKind) find(r Reader, host string, now time.Time) (count, usual int, ok bool) {
	last := k.points(r, host, now.Truncate(time.Minute).Add(time.Minute-surgeHour), 1)
	if len(last) == 0 || last[0].N == 0 || last[0].V < k.Min {
		return 0, 0, false
	}
	// Whole hours up to the last full one, which the hour above may touch.
	end := now.Truncate(surgeHour).Add(-surgeHour)
	past := k.points(r, host, end.Add(-surgeDays*24*surgeHour), surgeDays*24)
	var peaks []float64
	for day := range slices.Chunk(past, 24) {
		known, peak := 0, 0.0
		for _, p := range day {
			if p.N > 0 {
				known, peak = known+1, max(peak, p.V)
			}
		}
		if known >= surgeKnown {
			peaks = append(peaks, peak)
		}
	}
	if len(peaks) == 0 {
		return 0, 0, false
	}
	slices.Sort(peaks)
	mid := peaks[(len(peaks)-1)/2]
	return int(last[0].V), int(mid), last[0].V >= surgeTimes*mid
}

// SurgePeak is the most requests of kind's that host had in one hour from
// from to to.
func SurgePeak(r Reader, kind EventKind, host string, from, to time.Time) int {
	peak := 0.0
	for _, k := range surgeKinds {
		if k.Kind != kind {
			continue
		}
		from = from.Truncate(time.Minute)
		for _, p := range k.points(r, host, from, int((to.Sub(from)+surgeHour-1)/surgeHour)) {
			if p.N > 0 {
				peak = max(peak, p.V)
			}
		}
	}
	return int(peak)
}

// checkSurges records an event for each surge that starts.
func (s *Sampler) checkSurges(hosts []string) {
	now := s.clock.Now()
	if d := now.Sub(s.surgesAt); d >= 0 && d < surgeEvery {
		return
	}
	s.surgesAt = now
	var recent []Event
	read := false
	for _, h := range hosts {
		for _, k := range surgeKinds {
			count, usual, ok := k.find(s.o.Store, h, now)
			if !ok {
				continue
			}
			if !read {
				recent, read = s.o.Store.Events(now.Add(-surgeRepeat), now.Add(time.Minute)), true
			}
			if !slices.ContainsFunc(recent, func(e Event) bool { return e.Kind == k.Kind && e.Hostname == h }) {
				s.o.Store.AddEvent(Event{At: now, Kind: k.Kind, Hostname: h, Count: count, Usual: usual})
			}
		}
	}
}
