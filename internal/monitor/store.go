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
	// The access log is hostile input: a forged `ts` must not create slots.
	maxFutureSkew = 5 * time.Minute
	// maxBackfill is the longest gap between two AddTraffic reads that is
	// filled with "read, no requests" minutes. A longer gap means the reads
	// stopped, and the minutes in it stay gaps.
	maxBackfill = 10 * time.Minute
)

// StoreOptions configure a HistoryStore.
type StoreOptions struct {
	// Dir is where the snapshot lives (web-data/metrics). Empty keeps the
	// history in memory only: Save does nothing.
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

	probes     map[string]*tier[probeSlot]
	traffic    map[string]*tier[trafficSlot] // "" is every hostname together
	cov        tier[covSlot]
	lastReadTo time.Time
	gateway    tier[gatewaySlot]
	edge       tier[edgeSlot]
	lastRx     uint64
	lastTx     uint64
	haveCtrs   bool
	events     []Event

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

// LoadError is why the snapshot was discarded at start, or nil.
func (s *HistoryStore) LoadError() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadErr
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
	s.traffic = map[string]*tier[trafficSlot]{}
	s.cov = tier[covSlot]{}
	s.gateway = tier[gatewaySlot]{}
	s.edge = tier[edgeSlot]{}
	s.lastReadTo = time.Time{}
	s.lastRx, s.lastTx, s.haveCtrs = 0, 0, false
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
		}
	}
	for h, t := range s.traffic {
		t.prune(minCut, hourCut)
		if t.empty() {
			delete(s.traffic, h)
		}
	}
	s.cov.prune(minCut, hourCut)
	s.gateway.prune(minCut, hourCut)
	s.edge.prune(minCut, hourCut)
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

// ---------------------------------------------------------------------------
// Recorder

// AddProbe keeps smp as the latest for its hostname and adds it to the
// hostname's series.
func (s *HistoryStore) AddProbe(smp ProbeSample) {
	now := s.clock.Now()
	smp = cloneProbe(smp)
	s.mu.Lock()
	s.pruneLocked(now, false)
	if _, known := s.latestProbe[smp.Hostname]; validHostname(smp.Hostname) && (known || len(s.latestProbe) < maxStoreHostnames) {
		s.latestProbe[smp.Hostname] = smp
		if !s.tooFuture(now, smp.At) {
			tr := s.probes[smp.Hostname]
			if tr == nil {
				tr = &tier[probeSlot]{}
				s.probes[smp.Hostname] = tr
			}
			update(s, now, tr, smp.At, func(sl *probeSlot) {
				inc16(&sl.N)
				if smp.Up {
					inc16(&sl.Up)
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
				if u := smp.CertExpiry.Unix(); !smp.CertExpiry.IsZero() && u > 0 && u <= math.MaxUint32 {
					sl.Cert = uint32(u)
					inc16(&sl.CertN)
				}
			})
		}
	}
	s.dirty = true
	s.mu.Unlock()
	s.Notify(ChangeProbe)
}

// tunnelUp is the tunnel hop's state for one reading: the interface is up,
// the file is fresh and the handshake, aged to now, is recent.
func tunnelUp(g GatewaySample) bool {
	if g.Stale || !g.WG0Up || !g.HasHandshake {
		return false
	}
	return handshakeAgeNow(g) <= project.MaxHandshakeAge
}

func handshakeAgeNow(g GatewaySample) time.Duration {
	age := g.HandshakeAge
	if !g.Written.IsZero() && g.At.After(g.Written) {
		age += g.At.Sub(g.Written)
	}
	return age
}

// AddGateway keeps g as the latest and adds it to the tunnel series. A stale
// reading counts as the tunnel not being up, and adds no handshake age or
// byte counts.
func (s *HistoryStore) AddGateway(g GatewaySample) {
	now := s.clock.Now()
	g.Agents = slices.Clone(g.Agents)
	s.mu.Lock()
	s.pruneLocked(now, false)
	s.latestGateway = &g
	if !s.tooFuture(now, g.At) {
		var rx, tx uint64
		haveDelta := false
		if !g.Stale {
			if s.haveCtrs {
				// A decrease means the interface was recreated and the
				// counters restarted: what is there now is all new.
				rx, tx = g.RxBytes, g.TxBytes
				if g.RxBytes >= s.lastRx {
					rx = g.RxBytes - s.lastRx
				}
				if g.TxBytes >= s.lastTx {
					tx = g.TxBytes - s.lastTx
				}
				haveDelta = true
			}
			s.lastRx, s.lastTx, s.haveCtrs = g.RxBytes, g.TxBytes, true
		}
		up := tunnelUp(g)
		age := float32(handshakeAgeNow(g).Seconds())
		update(s, now, &s.gateway, g.At, func(sl *gatewaySlot) {
			inc16(&sl.N)
			if up {
				inc16(&sl.Up)
			}
			if g.HasHandshake && !g.Stale {
				inc16(&sl.AgeN)
				sl.MaxAge = max(sl.MaxAge, age)
			}
			if haveDelta {
				inc16(&sl.DN)
				sl.Rx += rx
				sl.Tx += tx
			}
		})
	}
	s.dirty = true
	s.mu.Unlock()
	s.Notify(ChangeGateway)
}

// AddTraffic adds the samples to their minutes, and counts the minutes the
// log has been read for as data (see Recorder).
func (s *HistoryStore) AddTraffic(readTo time.Time, samples []TrafficSample) {
	now := s.clock.Now()
	s.mu.Lock()
	s.pruneLocked(now, false)
	for _, t := range samples {
		minute := t.Minute.Truncate(time.Minute)
		if !validHostname(t.Hostname) || s.tooFuture(now, minute) {
			continue
		}
		host := s.trafficTier(t.Hostname)
		if host == nil {
			continue
		}
		add := func(sl *trafficSlot) {
			for i, c := range t.ByClass {
				add32(&sl.Req[i], c)
			}
			sl.Bytes += t.Bytes
			if t.DurationSum > 0 {
				sl.Dur += t.DurationSum.Seconds()
			}
			for i, c := range t.Latency {
				add32(&sl.Hist[i], c)
			}
		}
		update(s, now, host, minute, add)
		update(s, now, s.trafficTier(""), minute, add)
		s.markRead(now, minute)
	}
	if !s.tooFuture(now, readTo) && readTo.After(s.lastReadTo) {
		// The first read, or one after the reads stopped, covers only the
		// last whole minute before readTo.
		from := s.lastReadTo
		if from.IsZero() || readTo.Sub(from) > maxBackfill {
			from = readTo.Add(-time.Minute)
		}
		for m := from.Truncate(time.Minute); !m.Add(time.Minute).After(readTo); m = m.Add(time.Minute) {
			s.markRead(now, m)
		}
		s.lastReadTo = readTo
	}
	s.dirty = true
	s.mu.Unlock()
	s.Notify(ChangeTraffic)
}

func (s *HistoryStore) trafficTier(host string) *tier[trafficSlot] {
	tr := s.traffic[host]
	if tr == nil {
		if len(s.traffic) >= maxStoreHostnames+1 {
			return nil
		}
		tr = &tier[trafficSlot]{}
		s.traffic[host] = tr
	}
	return tr
}

// markRead records that the access log was read for the minute starting at m.
func (s *HistoryStore) markRead(now, m time.Time) {
	minCut, hourCut := s.cuts(now)
	mk := minuteKey(m)
	if mk < minCut || s.cov.Min.has(mk) {
		return
	}
	s.cov.Min.at(mk).N = 1
	if hk := hourKey(m); hk >= hourCut {
		inc16(&s.cov.Hour.at(hk).N)
	}
}

// AddEdge keeps e as the latest and adds it to the edge series.
func (s *HistoryStore) AddEdge(e EdgeSample) {
	now := s.clock.Now()
	e = cloneEdge(e)
	s.mu.Lock()
	s.pruneLocked(now, false)
	s.latestEdge = &e
	if e.Installed && !s.tooFuture(now, e.At) {
		update(s, now, &s.edge, e.At, func(sl *edgeSlot) {
			inc16(&sl.N)
			if finite(e.Load1) && e.Load1 >= 0 {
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

// AddEvent keeps e, in time order, until the history length passes.
func (s *HistoryStore) AddEvent(e Event) {
	now := s.clock.Now()
	e.Addrs = slices.Clone(e.Addrs)
	e.Files = slices.Clone(e.Files)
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
	minCut, hourCut := s.cuts(now)
	out := make([]Point, n)

	s.mu.RLock()
	defer s.mu.RUnlock()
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
	case MetricRequests, MetricRequests4xx, MetricRequests5xx, MetricBytesOut,
		MetricDurationMean, MetricDurationP50, MetricDurationP95:
		var slots []trafficSlot
		if tr := s.traffic[sr.Hostname]; tr != nil {
			if minute {
				slots = tr.Min.span(lo, hi)
			} else {
				slots = tr.Hour.span(lo, hi)
			}
		}
		var covered []covSlot
		if minute {
			covered = s.cov.Min.span(lo, hi)
		} else {
			covered = s.cov.Hour.span(lo, hi)
		}
		return combineTraffic(sr.Metric, slots, covered)
	case MetricTunnelUp, MetricHandshakeAge, MetricRx, MetricTx:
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

func combineTraffic(m Metric, slots []trafficSlot, covered []covSlot) (float64, int) {
	var n int
	for _, c := range covered {
		n += int(c.N)
	}
	if n == 0 {
		return 0, 0
	}
	var req, req4, req5, bytes uint64
	var dur float64
	var hist [LatencyBuckets]uint64
	for _, sl := range slots {
		for _, c := range sl.Req {
			req += uint64(c)
		}
		req4 += uint64(sl.Req[3])
		req5 += uint64(sl.Req[4])
		bytes += sl.Bytes
		dur += sl.Dur
		for i, c := range sl.Hist {
			hist[i] += uint64(c)
		}
	}
	switch m {
	case MetricRequests:
		return float64(req), n
	case MetricRequests4xx:
		return float64(req4), n
	case MetricRequests5xx:
		return float64(req5), n
	case MetricBytesOut:
		return float64(bytes), n
	case MetricDurationMean:
		if req > 0 {
			return dur / float64(req), n
		}
	case MetricDurationP50:
		v, _ := histQuantile(&hist, 0.5)
		return v, n
	case MetricDurationP95:
		v, _ := histQuantile(&hist, 0.95)
		return v, n
	}
	return 0, n
}

func combineGateway(m Metric, slots []gatewaySlot) (float64, int) {
	var n, up, ageN, dn int
	var age float32
	var rx, tx uint64
	for _, sl := range slots {
		n += int(sl.N)
		up += int(sl.Up)
		ageN += int(sl.AgeN)
		if sl.AgeN > 0 {
			age = max(age, sl.MaxAge)
		}
		dn += int(sl.DN)
		rx += sl.Rx
		tx += sl.Tx
	}
	switch m {
	case MetricTunnelUp:
		if n > 0 {
			return float64(up) / float64(n), n
		}
	case MetricHandshakeAge:
		if ageN > 0 {
			return float64(age), ageN
		}
	case MetricRx:
		if dn > 0 {
			return float64(rx), dn
		}
	case MetricTx:
		if dn > 0 {
			return float64(tx), dn
		}
	}
	return 0, 0
}

func combineEdge(m Metric, slots []edgeSlot) (float64, int) {
	var n, memN, diskN int
	var load float64
	var mem, disk float32
	for _, sl := range slots {
		n += int(sl.N)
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
		if n > 0 {
			return load / float64(n), n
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
