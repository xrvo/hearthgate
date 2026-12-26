package monitor

import (
	"context"
	"log"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/internal/project"
)

// Limits that keep a hostile or buggy source from growing the store.
const (
	maxStoreHostnames = 512
	maxHostnameLen    = 253
	maxStoreEvents    = 20000
	// maxFutureSkew is how far ahead of the clock a sample's time may be.
	// Sources are hostile input: a forged time must not create slots.
	maxFutureSkew = 5 * time.Minute
)

// StoreOptions configure a HistoryStore.
type StoreOptions struct {
	// Dir is where the snapshot lives (the metrics directory inside the data
	// directory). Empty keeps the history in memory only: Save does nothing.
	Dir string
	// Clock is the store's time; SystemClock when nil.
	Clock Clock
	// HistoryDays is how long hourly slots and events are kept; 90 when 0.
	HistoryDays int
	// Logf receives the store's log lines (a discarded snapshot, a failed
	// save); log.Printf when nil.
	Logf func(format string, args ...any)
}

// HistoryStore is the Store: the history in memory, persisted to Dir as a
// gzip JSON snapshot. It is safe for concurrent use; the sampler is the one
// writer and everything else reads.
//
// The store keeps numbers only: counts, sums, times and enums. Addresses,
// paths, headers and keys never reach a slot, and the latest samples (which
// can hold a DNS answer or a finding's text) stay in memory and are not
// written to the snapshot. Events are the exception the contract makes:
// they are persisted as given.
type HistoryStore struct {
	Notifier

	clock Clock
	dir   string
	logf  func(string, ...any)

	fileMu sync.Mutex // serialises Save and Reset's file removal; taken before mu

	mu        sync.RWMutex
	days      int
	lastPrune int64 // the minute of the last prune
	dirty     bool
	loadErr   error

	probes  map[string]*tier[probeSlot]
	everUp  map[string]bool // hostnames that have had at least one Up probe
	gateway tier[gatewaySlot]
	tunUp   bool // the tunnel has been up at least once
	edge    tier[edgeSlot]
	traffic tier[trafficSlot]
	counts  trafficCounts // the last poll's counters
	events  []Event

	requests map[string]*tier[requestSlot]
	readTo   time.Time // how far the request log was counted

	maxJSON, maxFile int  // what Save keeps the snapshot within
	trimmed          bool // the last snapshot left something out; under fileMu

	latestProbe   map[string]ProbeSample
	latestGateway *GatewaySample
	latestEdge    *EdgeSample
}

var _ Store = (*HistoryStore)(nil)

// NewHistoryStore returns a store holding the snapshot in o.Dir, if there is
// one. A snapshot that can't be read starts an empty history: the reason is
// logged and kept in LoadError, and the file is moved aside to
// history.json.gz.corrupt.
func NewHistoryStore(o StoreOptions) *HistoryStore {
	s := &HistoryStore{
		clock: o.Clock,
		dir:   o.Dir,
		logf:  o.Logf,
		days:  o.HistoryDays,

		maxJSON: maxSnapshotJSON,
		maxFile: maxSnapshotFile,
	}
	if s.clock == nil {
		s.clock = SystemClock
	}
	if s.logf == nil {
		s.logf = log.Printf
	}
	if s.days <= 0 {
		s.days = DefaultHistoryDays
	}
	s.reset()
	s.loadSnapshot()
	return s
}

// SetHistoryDays changes how long hourly slots and events are kept (Settings
// → Monitoring) and drops what is now older.
func (s *HistoryStore) SetHistoryDays(days int) {
	if days <= 0 {
		return
	}
	s.mu.Lock()
	s.days = days
	s.pruneLocked(s.clock.Now(), true)
	s.dirty = true
	s.mu.Unlock()
}

// reset empties every series. Call with mu held, or before sharing s.
func (s *HistoryStore) reset() {
	s.probes = map[string]*tier[probeSlot]{}
	s.everUp = map[string]bool{}
	s.gateway, s.tunUp = tier[gatewaySlot]{}, false
	s.edge = tier[edgeSlot]{}
	s.traffic, s.counts = tier[trafficSlot]{}, trafficCounts{}
	s.requests, s.readTo = map[string]*tier[requestSlot]{}, time.Time{}
	s.events = nil
	s.latestProbe = map[string]ProbeSample{}
	s.latestGateway, s.latestEdge = nil, nil
}

// cuts returns the first minute and hour key still kept at now.
func (s *HistoryStore) cuts(now time.Time) (minCut, hourCut int64) {
	minCut = minuteKey(now) - int64(DetailRetention/time.Minute) + 1
	hourCut = hourKey(now) - int64(s.days)*24
	return
}

// pruneLocked drops what has aged out. It runs at most once a minute unless
// force is set.
func (s *HistoryStore) pruneLocked(now time.Time, force bool) {
	m := minuteKey(now)
	if !force && m == s.lastPrune {
		return
	}
	s.lastPrune = m
	minCut, hourCut := s.cuts(now)
	for h, t := range s.probes {
		t.prune(minCut, hourCut)
		if t.empty() {
			delete(s.probes, h)
			delete(s.everUp, h)
		}
	}
	s.gateway.prune(minCut, hourCut)
	s.edge.prune(minCut, hourCut)
	s.traffic.prune(minCut, s.trafficCut(now))
	for h, t := range s.requests {
		if t.prune(minCut, hourCut); t.empty() {
			delete(s.requests, h)
		}
	}
	evCut := now.Add(-time.Duration(s.days) * 24 * time.Hour)
	if n := firstEventAtOrAfter(s.events, evCut); n > 0 {
		s.events = slices.Clone(s.events[n:])
	}
}

func firstEventAtOrAfter(ev []Event, t time.Time) int {
	n, _ := slices.BinarySearchFunc(ev, t, func(e Event, t time.Time) int { return e.At.Compare(t) })
	return n
}

// update applies f to the minute and hour slot of t, when each is still kept.
func update[T any](s *HistoryStore, now time.Time, tr *tier[T], t time.Time, f func(*T)) {
	minCut, hourCut := s.cuts(now)
	if m := minuteKey(t); m >= minCut {
		f(tr.Min.at(m))
	}
	if h := hourKey(t); h >= hourCut {
		f(tr.Hour.at(h))
	}
}

func (s *HistoryStore) tooFuture(now, t time.Time) bool { return t.After(now.Add(maxFutureSkew)) }

func validHostname(h string) bool { return h != "" && len(h) <= maxHostnameLen }

// wireTime is t, read from a certificate or the edge, as the store keeps it:
// in UTC, and as no time when its year is outside 1-9999. JSON refuses such a
// year, and any zone 24 hours or more from UTC.
func wireTime(t time.Time) time.Time {
	t = t.UTC()
	if y := t.Year(); y < 1 || y > 9999 {
		return time.Time{}
	}
	return t
}

// ---------------------------------------------------------------------------
// Recorder

// AddProbe keeps smp as the latest for its hostname and adds it to the
// hostname's series. A failed probe before the hostname's first success is
// not counted in availability, so setup-time failures don't pull uptime
// down; latency, certificate expiry and LatestProbe still record it.
func (s *HistoryStore) AddProbe(smp ProbeSample) {
	now := s.clock.Now()
	smp = cloneProbe(smp)
	smp.CertExpiry, smp.CertIssued = wireTime(smp.CertExpiry), wireTime(smp.CertIssued)
	s.mu.Lock()
	s.pruneLocked(now, false)
	if _, known := s.latestProbe[smp.Hostname]; validHostname(smp.Hostname) && (known || len(s.latestProbe) < maxStoreHostnames) {
		s.latestProbe[smp.Hostname] = smp
		if !s.tooFuture(now, smp.At) {
			if smp.Up {
				s.everUp[smp.Hostname] = true
			}
			countAvail := s.everUp[smp.Hostname]
			certUnix := smp.CertExpiry.Unix()
			hasCert := !smp.CertExpiry.IsZero() && certUnix > 0 && certUnix <= math.MaxUint32
			tr := s.probes[smp.Hostname]
			if (countAvail || smp.Connect > 0 || smp.TLS > 0 || hasCert) && (tr != nil || len(s.probes) < maxStoreHostnames) {
				if tr == nil {
					tr = &tier[probeSlot]{}
					s.probes[smp.Hostname] = tr
				}
				update(s, now, tr, smp.At, func(sl *probeSlot) {
					if countAvail {
						inc16(&sl.N)
						if smp.Up {
							inc16(&sl.Up)
						}
					}
					if smp.Connect > 0 {
						inc16(&sl.ConnN)
						sl.Conn += float32(smp.Connect.Seconds())
					}
					if smp.TLS > 0 {
						inc16(&sl.TLSN)
						sl.TLS += float32(smp.TLS.Seconds())
						inc16(&sl.Hist[LatencyBucket(smp.TLS)])
					}
					if hasCert {
						sl.Cert = uint32(certUnix)
						inc16(&sl.CertN)
					}
				})
			}
		}
	}
	s.dirty = true
	s.mu.Unlock()
	s.Notify(ChangeProbe)
}

// AddGateway keeps g as the latest and adds it to the tunnel series: a
// round whose tunnel isn't up (GatewaySample.TunnelUp) counts against it,
// once it has been up: as with a hostname, the setup isn't downtime.
func (s *HistoryStore) AddGateway(g GatewaySample) {
	now := s.clock.Now()
	g.Agents = slices.Clone(g.Agents)
	s.mu.Lock()
	s.pruneLocked(now, false)
	s.latestGateway = &g
	if !s.tooFuture(now, g.At) {
		up := g.TunnelUp()
		s.tunUp = s.tunUp || up
		if s.tunUp {
			update(s, now, &s.gateway, g.At, func(sl *gatewaySlot) {
				inc16(&sl.N)
				if up {
					inc16(&sl.Up)
				}
			})
		}
	}
	s.dirty = true
	s.mu.Unlock()
	s.Notify(ChangeGateway)
}

// AddEdge keeps e as the latest and adds it to the VPS's series, and what
// its counters gained since the last poll to the traffic series.
func (s *HistoryStore) AddEdge(e EdgeSample) {
	now := s.clock.Now()
	e = cloneEdge(e)
	for i := range e.Containers {
		e.Containers[i].Started = wireTime(e.Containers[i].Started)
	}
	s.mu.Lock()
	s.pruneLocked(now, false)
	s.latestEdge = &e
	if e.Installed && !s.tooFuture(now, e.At) {
		update(s, now, &s.edge, e.At, func(sl *edgeSlot) {
			inc16(&sl.N)
			if e.HasLoad && finite(e.Load1) && e.Load1 >= 0 {
				inc16(&sl.LoadN)
				sl.Load += float32(e.Load1)
			}
			if r, ok := usedRatio(e.MemTotal, e.MemAvailable); ok {
				inc16(&sl.MemN)
				sl.Mem = max(sl.Mem, r)
			}
			if r, ok := usedRatio(e.DiskTotal, e.DiskAvailable); ok {
				inc16(&sl.DiskN)
				sl.Disk = max(sl.Disk, r)
			}
		})
		s.addTrafficLocked(now, &e)
	}
	s.dirty = true
	s.mu.Unlock()
	s.Notify(ChangeEdge)
}

func usedRatio(total, avail uint64) (float32, bool) {
	if total == 0 {
		return 0, false
	}
	if avail > total {
		avail = total
	}
	return float32(1 - float64(avail)/float64(total)), true
}

// truncateUTF8 returns s truncated to at most maxBytes UTF-8 bytes on a rune
// boundary.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return ""
	}
	n := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		n = i
	}
	return s[:n]
}

// truncateEventText caps s to maxBytes bytes, appending "…" when truncated.
func truncateEventText(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const ellipsis = "…"
	if maxBytes <= len(ellipsis) {
		return truncateUTF8(s, maxBytes)
	}
	return truncateUTF8(s, maxBytes-len(ellipsis)) + ellipsis
}

// capEventStrings clones and caps a persisted event string slice to match
// validEvents' limits.
func capEventStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	if len(in) > maxEventStrings {
		in = in[:maxEventStrings]
	}
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = truncateEventText(v, maxEventText)
	}
	return out
}

// AddEvent keeps e, in time order, until the history length passes. Fields
// are bounded to validEvents' snapshot limits so a persisted event can never
// cause history.json.gz to be discarded on reload.
func (s *HistoryStore) AddEvent(e Event) {
	now := s.clock.Now()
	if e.At.IsZero() {
		e.At = now
	}
	if s.tooFuture(now, e.At) {
		return
	}
	e.Kind = EventKind(truncateUTF8(string(e.Kind), maxEventKind))
	if e.Kind == "" {
		return
	}
	e.Hostname = truncateUTF8(e.Hostname, maxHostnameLen)
	e.Hop = project.Hop(truncateUTF8(string(e.Hop), maxEventKind))
	e.Message = truncateEventText(e.Message, maxEventText)
	e.By = truncateUTF8(e.By, maxEventKind)
	e.Operation = truncateUTF8(e.Operation, maxEventKind)
	e.Expiry = wireTime(e.Expiry)
	e.Addrs = capEventStrings(e.Addrs)
	e.Files = capEventStrings(e.Files)
	s.mu.Lock()
	s.pruneLocked(now, false)
	i, _ := slices.BinarySearchFunc(s.events, e.At, func(x Event, t time.Time) int {
		if c := x.At.Compare(t); c != 0 {
			return c
		}
		return -1 // after equal times: arrival order
	})
	s.events = slices.Insert(s.events, i, e)
	if over := len(s.events) - maxStoreEvents; over > 0 {
		s.events = slices.Clone(s.events[over:])
	}
	s.dirty = true
	s.mu.Unlock()
	s.Notify(ChangeEvents)
}

// Reset drops all history, events and the snapshot file.
func (s *HistoryStore) Reset() {
	s.fileMu.Lock()
	s.mu.Lock()
	s.reset()
	s.dirty = false
	s.mu.Unlock()
	s.removeSnapshots()
	s.fileMu.Unlock()
	s.Notify(ChangeAll)
}

// ---------------------------------------------------------------------------
// Reader

// Watch is the embedded Notifier's.
func (s *HistoryStore) Watch(ctx context.Context) <-chan Change { return s.Notifier.Watch(ctx) }

func (s *HistoryStore) LatestProbe(hostname string) (ProbeSample, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.latestProbe[hostname]
	return cloneProbe(p), ok
}

func (s *HistoryStore) LatestGateway() (GatewaySample, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.latestGateway == nil {
		return GatewaySample{}, false
	}
	g := *s.latestGateway
	g.Agents = slices.Clone(g.Agents)
	return g, true
}

func (s *HistoryStore) LatestEdge() (EdgeSample, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.latestEdge == nil {
		return EdgeSample{}, false
	}
	return cloneEdge(*s.latestEdge), true
}

func (s *HistoryStore) Events(from, to time.Time) []Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a := firstEventAtOrAfter(s.events, from)
	b := firstEventAtOrAfter(s.events, to)
	if a >= b {
		return nil
	}
	out := slices.Clone(s.events[a:b])
	for i := range out {
		out[i].Addrs = slices.Clone(out[i].Addrs)
		out[i].Files = slices.Clone(out[i].Files)
	}
	return out
}

func cloneProbe(p ProbeSample) ProbeSample {
	p.DNSAddrs = slices.Clone(p.DNSAddrs)
	if p.Finding != nil {
		f := *p.Finding
		f.Hints = slices.Clone(f.Hints)
		p.Finding = &f
	}
	return p
}

func cloneEdge(e EdgeSample) EdgeSample {
	e.Files = maps.Clone(e.Files)
	e.Containers = slices.Clone(e.Containers)
	return e
}

// Range returns s as Reader.Range describes. Steps that start within
// DetailRetention of now read the minute slots, older ones the hourly slots.
func (s *HistoryStore) Range(sr Series, from, to time.Time, step time.Duration) []Point {
	if step <= 0 || step%time.Minute != 0 || !to.After(from) {
		return nil
	}
	n := (to.Sub(from) + step - 1) / step
	if n > MaxRangePoints {
		return nil
	}
	now := s.clock.Now()
	out := make([]Point, n)

	s.mu.RLock()
	defer s.mu.RUnlock()
	minCut, hourCut := s.cuts(now)
	if isTraffic(sr.Metric) {
		hourCut = s.trafficCut(now)
	}
	for i := range out {
		t := from.Add(time.Duration(i) * step)
		out[i].T = t
		unit := int64(60)
		useMin := minuteKey(t) >= minCut
		if !useMin {
			unit = 3600
		}
		lo := ceilDiv(t.UnixNano(), unit*1e9)
		hi := ceilDiv(t.Add(step).UnixNano(), unit*1e9)
		if !useMin && hi <= hourCut {
			continue
		}
		v, cnt := s.combine(sr, useMin, lo, hi)
		if cnt > 0 && finite(v) {
			out[i].V, out[i].N = v, cnt
		}
	}
	return out
}

// combine reads the slots with keys in [lo, hi) of the minute (or hour) list
// and returns the Point's value and sample count.
func (s *HistoryStore) combine(sr Series, minute bool, lo, hi int64) (float64, int) {
	pick := func(l *tier[probeSlot]) []probeSlot {
		if l == nil {
			return nil
		}
		if minute {
			return l.Min.span(lo, hi)
		}
		return l.Hour.span(lo, hi)
	}
	switch sr.Metric {
	case MetricAvailability, MetricConnect, MetricTLS, MetricTLSP50, MetricTLSP95, MetricCertExpiry:
		return combineProbe(sr.Metric, pick(s.probes[sr.Hostname]))
	case MetricTunnelUp:
		if sr.Hostname != "" {
			return 0, 0
		}
		if minute {
			return combineGateway(sr.Metric, s.gateway.Min.span(lo, hi))
		}
		return combineGateway(sr.Metric, s.gateway.Hour.span(lo, hi))
	case MetricEdgeLoad, MetricEdgeMemUsed, MetricEdgeDiskUsed:
		if sr.Hostname != "" {
			return 0, 0
		}
		if minute {
			return combineEdge(sr.Metric, s.edge.Min.span(lo, hi))
		}
		return combineEdge(sr.Metric, s.edge.Hour.span(lo, hi))
	case MetricDataOut, MetricDataIn, MetricVPSSent, MetricVPSReceived:
		if sr.Hostname != "" {
			return 0, 0
		}
		if minute {
			return combineTraffic(sr.Metric, s.traffic.Min.span(lo, hi))
		}
		return combineTraffic(sr.Metric, s.traffic.Hour.span(lo, hi))
	case MetricRequests, MetricRequests4xx, MetricRequests5xx, MetricBytesSent, MetricAnswerP50, MetricAnswerP95:
		if sr.Hostname == "" {
			return 0, 0
		}
		t := s.requests[sr.Hostname]
		if t == nil {
			t = &tier[requestSlot]{}
		}
		if minute {
			return combineRequests(sr.Metric, t.Min.span(lo, hi))
		}
		return combineRequests(sr.Metric, t.Hour.span(lo, hi))
	}
	return 0, 0
}

func combineProbe(m Metric, slots []probeSlot) (float64, int) {
	var n, up, connN, tlsN, certN int
	var conn, tls float64
	var hist [LatencyBuckets]uint64
	var cert uint32
	for _, sl := range slots {
		n += int(sl.N)
		up += int(sl.Up)
		connN += int(sl.ConnN)
		conn += float64(sl.Conn)
		tlsN += int(sl.TLSN)
		tls += float64(sl.TLS)
		for i, c := range sl.Hist {
			hist[i] += uint64(c)
		}
		if sl.CertN > 0 {
			certN += int(sl.CertN)
			cert = sl.Cert // slots are in time order: the last one wins
		}
	}
	switch m {
	case MetricAvailability:
		if n > 0 {
			return float64(up) / float64(n), n
		}
	case MetricConnect:
		if connN > 0 {
			return conn / float64(connN), connN
		}
	case MetricTLS:
		if tlsN > 0 {
			return tls / float64(tlsN), tlsN
		}
	case MetricTLSP50, MetricTLSP95:
		q := 0.5
		if m == MetricTLSP95 {
			q = 0.95
		}
		if v, ok := histQuantile(&hist, q); ok {
			return v, tlsN
		}
	case MetricCertExpiry:
		if certN > 0 {
			return float64(cert), certN
		}
	}
	return 0, 0
}

func combineGateway(m Metric, slots []gatewaySlot) (float64, int) {
	var n, up int
	for _, sl := range slots {
		n += int(sl.N)
		up += int(sl.Up)
	}
	if m == MetricTunnelUp && n > 0 {
		return float64(up) / float64(n), n
	}
	return 0, 0
}

func combineEdge(m Metric, slots []edgeSlot) (float64, int) {
	var loadN, memN, diskN int
	var load float64
	var mem, disk float32
	for _, sl := range slots {
		ln := sl.LoadN
		if ln == 0 && sl.Load > 0 {
			ln = sl.N // saved before LoadN: every sample counted
		}
		loadN += int(ln)
		load += float64(sl.Load)
		if sl.MemN > 0 {
			memN += int(sl.MemN)
			mem = max(mem, sl.Mem)
		}
		if sl.DiskN > 0 {
			diskN += int(sl.DiskN)
			disk = max(disk, sl.Disk)
		}
	}
	switch m {
	case MetricEdgeLoad:
		if loadN > 0 {
			return load / float64(loadN), loadN
		}
	case MetricEdgeMemUsed:
		if memN > 0 {
			return float64(mem), memN
		}
	case MetricEdgeDiskUsed:
		if diskN > 0 {
			return float64(disk), diskN
		}
	}
	return 0, 0
}
