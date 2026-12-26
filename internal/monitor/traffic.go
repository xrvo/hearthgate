package monitor

import (
	"math/bits"
	"time"
)

// The traffic series. The edge poll reads counters that only grow, until a
// container or the VPS restarts; the store keeps what they gained from one
// poll to the next, spread evenly over the time between the two. The last
// poll's counters are saved with the history, so what passed while
// Hearthgate was stopped is counted too.
//
// The counters are the edge's word: a hostile one can make the numbers
// wrong, never negative, infinite or overflowing.

// TrafficDays is the least the traffic series are kept, whatever
// Settings.HistoryDays is: a month's allowance needs the whole month.
const TrafficDays = 32

const (
	// maxCounter is the largest counter taken as a reading, 2^60 bytes, and
	// maxSlotBytes the most one slot holds.
	maxCounter   = 1 << 60
	maxSlotBytes = 1 << 62
	// bootSlack is how far apart two polls of a VPS that didn't restart may
	// put its boot: home's clock being set, and a slow connection.
	bootSlack = 10 * time.Minute
	maxSource = 64
)

type trafficSlot struct {
	TunnelN uint16 `json:"tn,omitempty"` // polls that added to Out and In
	Out     uint64 `json:"o,omitempty"`  // bytes from home through the tunnel
	In      uint64 `json:"i,omitempty"`  // bytes to home
	NetN    uint16 `json:"nn,omitempty"`
	Sent    uint64 `json:"s,omitempty"` // by the VPS's interface
	Recv    uint64 `json:"r,omitempty"`
}

func (sl trafficSlot) ok() bool {
	return sl.Out <= maxSlotBytes && sl.In <= maxSlotBytes && sl.Sent <= maxSlotBytes && sl.Recv <= maxSlotBytes
}

// trafficCounts are the counters of the last poll that had them. Each keeps
// its own time: a poll that couldn't read one leaves it for the next.
type trafficCounts struct {
	Tunnel counter `json:"tunnel,omitzero"`
	Net    counter `json:"net,omitzero"`
}

func (c trafficCounts) ok() bool { return c.Tunnel.ok() && c.Net.ok() }

// counter is one reading of a pair of counters.
type counter struct {
	At     time.Time `json:"at,omitzero"`
	Source string    `json:"source,omitempty"` // EdgeSample.Source
	// Start is when the counters started from zero: the container's start by
	// the VPS's clock, or the VPS's boot by home's. Zero when unknown.
	Start time.Time `json:"start,omitzero"`
	Rx    uint64    `json:"rx,omitempty"`
	Tx    uint64    `json:"tx,omitempty"`
}

func (c counter) ok() bool {
	return len(c.Source) <= maxSource && c.Rx <= maxCounter && c.Tx <= maxCounter
}

// gain is what a pair of counters gained, and since when.
type gain struct {
	from   time.Time
	rx, tx uint64
}

// follows reports whether cur can be compared with prev at all: a later
// reading of the same VPS.
func (prev counter) follows(cur counter) bool {
	return !prev.At.IsZero() && cur.At.After(prev.At) && cur.Source == prev.Source
}

// tunnelGain is what wg0's counters gained from prev to cur. They start over
// with the container, and when the tunnel is made anew inside it.
func tunnelGain(prev, cur counter) (gain, bool) {
	if !prev.follows(cur) {
		return gain{}, false
	}
	restarted := !cur.Start.IsZero() && !prev.Start.IsZero() && !cur.Start.Equal(prev.Start)
	if restarted || cur.Rx < prev.Rx || cur.Tx < prev.Tx {
		return gain{prev.At, cur.Rx, cur.Tx}, true
	}
	return gain{prev.At, cur.Rx - prev.Rx, cur.Tx - prev.Tx}, true
}

// netGain is what the VPS's interface counters gained from prev to cur. They
// start over when it boots. A VPS that booted earlier, but at another time
// than prev's, is another machine at the same address: nothing it counted
// before is this one's.
func netGain(prev, cur counter) (gain, bool) {
	if !prev.follows(cur) || cur.Start.IsZero() || prev.Start.IsZero() {
		return gain{}, false
	}
	switch d := cur.Start.Sub(prev.Start); {
	case cur.Start.After(prev.At):
		return gain{cur.Start, cur.Rx, cur.Tx}, true
	case d.Abs() > bootSlack, cur.Rx < prev.Rx, cur.Tx < prev.Tx:
		return gain{}, false
	}
	return gain{prev.At, cur.Rx - prev.Rx, cur.Tx - prev.Tx}, true
}

// addTrafficLocked adds what e's counters gained to the traffic series and
// keeps them for the next poll. e is installed and not ahead of the clock.
func (s *HistoryStore) addTrafficLocked(now time.Time, e *EdgeSample) {
	if e.HasTunnelBytes {
		c := counter{At: e.At.UTC(), Source: e.Source, Rx: e.TunnelRx, Tx: e.TunnelTx}
		for _, ct := range e.Containers {
			if ct.Service == "wireguard" {
				c.Start = ct.Started
			}
		}
		if c.ok() {
			if g, ok := tunnelGain(s.counts.Tunnel, c); ok {
				s.spreadLocked(now, g, c.At, func(sl *trafficSlot, rx, tx uint64) {
					inc16(&sl.TunnelN)
					sl.Out, sl.In = addBytes(sl.Out, rx), addBytes(sl.In, tx)
				})
			}
			s.counts.Tunnel = c
		}
	}
	if e.HasNet {
		c := counter{At: e.At.UTC(), Source: e.Source, Rx: e.NetRx, Tx: e.NetTx}
		if e.Uptime > 0 {
			c.Start = wireTime(e.At.Add(-e.Uptime))
		}
		if c.ok() {
			if g, ok := netGain(s.counts.Net, c); ok {
				s.spreadLocked(now, g, c.At, func(sl *trafficSlot, rx, tx uint64) {
					inc16(&sl.NetN)
					sl.Recv, sl.Sent = addBytes(sl.Recv, rx), addBytes(sl.Sent, tx)
				})
			}
			s.counts.Net = c
		}
	}
}

func addBytes(a, b uint64) uint64 { return min(a+b, maxSlotBytes) }

// spreadLocked spreads g evenly from g.from to to over the minute and the
// hourly slots, in shares that add up to g exactly. What falls before the
// history's start is dropped.
func (s *HistoryStore) spreadLocked(now time.Time, g gain, to time.Time, add func(sl *trafficSlot, rx, tx uint64)) {
	minCut, _ := s.cuts(now)
	spread(&s.traffic.Min, 60, minCut, g, to, add)
	spread(&s.traffic.Hour, 3600, s.trafficCut(now), g, to, add)
}

// spread is spreadLocked for one list, whose slots are unit seconds long and
// start at the key cut.
func spread(l *slotList[trafficSlot], unit, cut int64, g gain, to time.Time, add func(sl *trafficSlot, rx, tx uint64)) {
	a, b := g.from.Unix(), to.Unix()
	if b <= a { // within one second
		if k := floorDiv(b, unit); k >= cut {
			add(l.at(k), g.rx, g.tx)
		}
		return
	}
	span := uint64(b - a)
	// share is the part of v that passed by the time t.
	share := func(v uint64, t int64) uint64 {
		hi, lo := bits.Mul64(v, uint64(min(max(t, a), b)-a))
		q, _ := bits.Div64(hi, lo, span) // hi < span: the product is at most v·span
		return q
	}
	for k := max(floorDiv(a, unit), cut); k*unit < b; k++ {
		from, end := k*unit, (k+1)*unit
		add(l.at(k), share(g.rx, end)-share(g.rx, from), share(g.tx, end)-share(g.tx, from))
	}
}

// trafficCut is the first hour key of the traffic series still kept at now.
func (s *HistoryStore) trafficCut(now time.Time) int64 {
	return hourKey(now) - int64(max(s.days, TrafficDays))*24
}

func isTraffic(m Metric) bool {
	switch m {
	case MetricDataOut, MetricDataIn, MetricVPSSent, MetricVPSReceived:
		return true
	}
	return false
}

func combineTraffic(m Metric, slots []trafficSlot) (float64, int) {
	var sum float64
	var n int
	for _, sl := range slots {
		switch m {
		case MetricDataOut:
			sum, n = sum+float64(sl.Out), n+int(sl.TunnelN)
		case MetricDataIn:
			sum, n = sum+float64(sl.In), n+int(sl.TunnelN)
		case MetricVPSSent:
			sum, n = sum+float64(sl.Sent), n+int(sl.NetN)
		case MetricVPSReceived:
			sum, n = sum+float64(sl.Recv), n+int(sl.NetN)
		}
	}
	return sum, n
}
