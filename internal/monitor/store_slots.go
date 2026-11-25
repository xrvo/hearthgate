package monitor

import (
	"math"
	"slices"
	"sort"
	"time"
)

// The store keeps each series as two sorted lists of slots: one per minute
// (kept for DetailRetention) and one per hour (kept for the history length).
// Every write updates both, so the hourly slot is always the sum of its
// minutes and nothing has to be rolled up when the minutes expire. Lists
// hold only the slots that have data, so an idle hostname costs nothing.

// slotList is a list of slots sorted by key (minutes or hours since the
// Unix epoch). It encodes as two parallel arrays, which keeps the snapshot
// small.
type slotList[T any] struct {
	K []int64 `json:"k,omitempty"`
	V []T     `json:"v,omitempty"`
}

// at returns the slot for key, adding it when missing. The pointer is valid
// until the next at or dropBefore.
func (l *slotList[T]) at(key int64) *T {
	i := sort.Search(len(l.K), func(i int) bool { return l.K[i] >= key })
	if i < len(l.K) && l.K[i] == key {
		return &l.V[i]
	}
	var zero T
	l.K = slices.Insert(l.K, i, key)
	l.V = slices.Insert(l.V, i, zero)
	return &l.V[i]
}

// has reports whether a slot exists for key.
func (l *slotList[T]) has(key int64) bool {
	i := sort.Search(len(l.K), func(i int) bool { return l.K[i] >= key })
	return i < len(l.K) && l.K[i] == key
}

// span returns the slots with keys in [lo, hi).
func (l *slotList[T]) span(lo, hi int64) []T {
	a := sort.Search(len(l.K), func(i int) bool { return l.K[i] >= lo })
	b := sort.Search(len(l.K), func(i int) bool { return l.K[i] >= hi })
	if a >= b {
		return nil
	}
	return l.V[a:b]
}

// dropBefore removes the slots with keys below key.
func (l *slotList[T]) dropBefore(key int64) {
	n := sort.Search(len(l.K), func(i int) bool { return l.K[i] >= key })
	if n == 0 {
		return
	}
	l.K = slices.Clone(l.K[n:])
	l.V = slices.Clone(l.V[n:])
	if len(l.K) == 0 {
		l.K, l.V = nil, nil
	}
}

// dropFrom removes the slots with keys at or above key.
func (l *slotList[T]) dropFrom(key int64) {
	n := sort.Search(len(l.K), func(i int) bool { return l.K[i] >= key })
	if n == len(l.K) {
		return
	}
	l.K, l.V = l.K[:n:n], l.V[:n:n]
	if n == 0 {
		l.K, l.V = nil, nil
	}
}

// valid reports whether the list is well formed: equal lengths and strictly
// increasing keys. A snapshot that fails this is treated as corrupt.
func (l *slotList[T]) valid() bool {
	if len(l.K) != len(l.V) {
		return false
	}
	for i := 1; i < len(l.K); i++ {
		if l.K[i] <= l.K[i-1] {
			return false
		}
	}
	return true
}

// tier is one series' minute and hour slots.
type tier[T any] struct {
	Min  slotList[T] `json:"min"`
	Hour slotList[T] `json:"hour"`
}

func (t *tier[T]) empty() bool { return len(t.Min.K) == 0 && len(t.Hour.K) == 0 }

func (t *tier[T]) valid() bool { return t.Min.valid() && t.Hour.valid() }

func (t *tier[T]) prune(minCut, hourCut int64) {
	t.Min.dropBefore(minCut)
	t.Hour.dropBefore(hourCut)
}

// Slot types. Counts are small because a slot is at most an hour of samples;
// they saturate rather than wrap. Sums of durations are seconds.

type probeSlot struct {
	N     uint16                 `json:"n,omitempty"`  // probes
	Up    uint16                 `json:"u,omitempty"`  // probes that were up
	ConnN uint16                 `json:"cn,omitempty"` // probes with a connect time
	Conn  float32                `json:"c,omitempty"`  // sum of connect seconds
	TLSN  uint16                 `json:"tn,omitempty"`
	TLS   float32                `json:"t,omitempty"`
	Hist  [LatencyBuckets]uint16 `json:"h"`           // TLS times
	Cert  uint32                 `json:"e,omitempty"` // Unix seconds of the last certificate expiry seen
	CertN uint16                 `json:"en,omitempty"`
}

type trafficSlot struct {
	Req   [5]uint32              `json:"r"`
	Bytes uint64                 `json:"b,omitempty"`
	Dur   float64                `json:"d,omitempty"` // sum of request seconds
	Hist  [LatencyBuckets]uint32 `json:"h"`
}

// covSlot counts the minutes the access log was read for. In the minute
// list it is 0 or 1; in the hour list, up to 60.
type covSlot struct {
	N uint16 `json:"n,omitempty"`
}

type gatewaySlot struct {
	N      uint16  `json:"n,omitempty"`
	Up     uint16  `json:"u,omitempty"`
	AgeN   uint16  `json:"an,omitempty"`
	MaxAge float32 `json:"a,omitempty"`  // seconds
	DN     uint16  `json:"dn,omitempty"` // samples with a counter delta
	Rx     uint64  `json:"rx,omitempty"`
	Tx     uint64  `json:"tx,omitempty"`
}

type edgeSlot struct {
	N     uint16  `json:"n,omitempty"`
	Load  float32 `json:"l,omitempty"` // sum of Load1
	MemN  uint16  `json:"mn,omitempty"`
	Mem   float32 `json:"m,omitempty"` // largest used ratio
	DiskN uint16  `json:"dn,omitempty"`
	Disk  float32 `json:"d,omitempty"`
}

func inc16(p *uint16) {
	if *p < math.MaxUint16 {
		*p++
	}
}

func add32(p *uint32, v uint64) {
	if s := uint64(*p) + v; s < math.MaxUint32 {
		*p = uint32(s)
	} else {
		*p = math.MaxUint32
	}
}

func finite(f float64) bool { return !math.IsNaN(f) && !math.IsInf(f, 0) }

func minuteKey(t time.Time) int64 { return floorDiv(t.Unix(), 60) }
func hourKey(t time.Time) int64   { return floorDiv(t.Unix(), 3600) }

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

func ceilDiv(a, b int64) int64 { return -floorDiv(-a, b) }

// histQuantile returns the q-quantile (0 < q <= 1) of h in seconds, and
// false when h is empty. It interpolates linearly inside the bucket that
// holds the rank; the last bucket has no upper bound and reports its lower
// one.
func histQuantile(h *[LatencyBuckets]uint64, q float64) (float64, bool) {
	var total uint64
	for _, c := range h {
		total += c
	}
	if total == 0 {
		return 0, false
	}
	rank := q * float64(total)
	var cum float64
	for i, c := range h {
		if c == 0 {
			continue
		}
		if cum+float64(c) >= rank {
			var lo time.Duration
			if i > 0 {
				lo = LatencyBucketUpper(i - 1)
			}
			if i == LatencyBuckets-1 {
				return lo.Seconds(), true
			}
			frac := (rank - cum) / float64(c)
			frac = math.Max(0, math.Min(1, frac))
			hi := LatencyBucketUpper(i)
			return (lo + time.Duration(float64(hi-lo)*frac)).Seconds(), true
		}
		cum += float64(c)
	}
	return LatencyBucketUpper(LatencyBuckets - 2).Seconds(), true
}
