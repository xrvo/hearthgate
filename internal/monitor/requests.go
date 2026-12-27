package monitor

import (
	"math"
	"time"
)

// The request series: per hostname, what the request log's lines add up to
// (requestlog.go) and how often the log was read for it, which tells no
// requests from nothing known.

type requestSlot struct {
	N uint16                   `json:"n,omitempty"` // reads of the log
	C [5]uint32                `json:"c,omitzero"`  // requests by status, 1xx to 5xx
	S [len(StatusCodes)]uint32 `json:"s,omitzero"`  // requests by status, for StatusCodes
	B uint64                   `json:"b,omitempty"` // bytes of the answers
	U uint64                   `json:"u,omitempty"` // bytes of the requests
	X uint32                   `json:"x,omitempty"` // requests for scanners' pages
	H [LatencyBuckets]uint32   `json:"h,omitzero"`  // answer times
}

func (sl requestSlot) ok() bool { return sl.B <= maxSlotBytes && sl.U <= maxSlotBytes }

func add32(p *uint32, n uint64) {
	*p = uint32(min(uint64(*p)+min(n, math.MaxUint32), math.MaxUint32))
}

// AddRequests adds what the request log said of hosts between from and to; a
// zero from is to. A host without a sample had no requests then.
func (s *HistoryStore) AddRequests(from, to time.Time, hosts []string, samples []RequestSample) {
	now := s.clock.Now()
	if to.IsZero() || s.tooFuture(now, to) {
		return
	}
	if from.IsZero() || from.After(to) {
		from = to
	}
	s.mu.Lock()
	s.pruneLocked(now, false)
	series := func(host string) *tier[requestSlot] {
		tr := s.requests[host]
		if tr == nil && validHostname(host) && len(s.requests) < maxStoreHostnames {
			tr = &tier[requestSlot]{}
			s.requests[host] = tr
		}
		return tr
	}
	news := len(samples) > 0
	minCut, hourCut := s.cuts(now)
	for _, h := range hosts {
		tr := series(h)
		if tr == nil {
			continue
		}
		known := len(tr.Min.K)
		for k := max(minuteKey(from), minCut); k <= minuteKey(to); k++ {
			inc16(&tr.Min.at(k).N)
		}
		for k := max(hourKey(from), hourCut); k <= hourKey(to); k++ {
			inc16(&tr.Hour.at(k).N)
		}
		news = news || len(tr.Min.K) != known
	}
	for _, x := range samples {
		tr := series(x.Hostname)
		if tr == nil || s.tooFuture(now, x.Minute) {
			continue
		}
		update(s, now, tr, x.Minute, func(sl *requestSlot) {
			for i, n := range x.ByClass {
				add32(&sl.C[i], n)
			}
			for i, n := range x.ByCode {
				add32(&sl.S[i], n)
			}
			for i, n := range x.Latency {
				add32(&sl.H[i], n)
			}
			add32(&sl.X, x.Scans)
			sl.U = addBytes(sl.U, min(x.Received, maxSlotBytes))
			sl.B = addBytes(sl.B, min(x.Bytes, maxSlotBytes))
		})
	}
	if to.After(s.readTo) {
		s.readTo = to.UTC()
	}
	s.dirty = true
	s.mu.Unlock()
	if news { // else the pages would show the same
		s.Notify(ChangeRequests)
	}
}

// StopRequests forgets how far the log was counted: what comes until the next
// AddRequests isn't known, after a restart either.
func (s *HistoryStore) StopRequests() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.readTo.IsZero() {
		s.readTo, s.dirty = time.Time{}, true
	}
}

// RequestsReadTo is the to of the last AddRequests, from before a restart
// too; zero when there is none, or StopRequests came after it.
func (s *HistoryStore) RequestsReadTo() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.readTo
}

// isRequests reports whether m is one of the request series.
func isRequests(m Metric) bool {
	switch m {
	case MetricRequests, MetricRequests4xx, MetricRequests5xx, MetricRequestsSlow, MetricRequestsScan, MetricBytesSent, MetricBytesReceived, MetricAnswerP50, MetricAnswerP95:
		return true
	}
	_, ok := statusIndex(m)
	return ok
}

func combineRequests(m Metric, slots []requestSlot) (float64, int) {
	var c [5]uint64
	var hist [LatencyBuckets]uint64
	var codes [len(StatusCodes)]uint64
	var bytes, received, scans float64
	var all, timed uint64
	n := 0
	for _, sl := range slots {
		n += int(sl.N)
		for i, n := range sl.C {
			c[i] += uint64(n)
			all += uint64(n)
		}
		for i, n := range sl.H {
			hist[i] += uint64(n)
			timed += uint64(n)
		}
		for i, n := range sl.S {
			codes[i] += uint64(n)
		}
		bytes += float64(sl.B)
		received += float64(sl.U)
		scans += float64(sl.X)
	}
	if n == 0 && all > 0 {
		n = 1 // lines from before the first read
	}
	if i, ok := statusIndex(m); ok {
		return float64(codes[i]), n
	}
	switch m {
	case MetricRequests:
		return float64(all), n
	case MetricRequests4xx:
		return float64(c[3]), n
	case MetricRequests5xx:
		return float64(c[4]), n
	case MetricRequestsSlow:
		var slow uint64
		for _, x := range hist[LatencyBucket(SlowAnswer):] {
			slow += x
		}
		return float64(slow), n
	case MetricBytesSent:
		return bytes, n
	case MetricBytesReceived:
		return received, n
	case MetricRequestsScan:
		return scans, n
	case MetricAnswerP50, MetricAnswerP95:
		q := 0.5
		if m == MetricAnswerP95 {
			q = 0.95
		}
		if v, ok := histQuantile(&hist, q); ok {
			return v, int(min(timed, math.MaxInt32))
		}
	}
	return 0, 0
}
