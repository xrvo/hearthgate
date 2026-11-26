// Package monitor watches a running Hearthgate setup and keeps its history
// (plan B step 3, tickets M1–M7).
//
// This file is the contract the M tickets build against, and what the rest of
// the UI reads (ticket C0). It defines:
//
//   - the sources (Probe, GatewayStatus, AccessLog, EdgePoll), the samples
//     they return, and the Clock they run on;
//   - the Store: Recorder for writes (the sampler), Reader for everything
//     else (MapState, the pages, the SSE hub), with a Change notification;
//   - Events (B7), Settings and Control (the sampler, as the UI sees it);
//   - OpLock, the one operation lock shared by the UI's operations and the
//     edge poll;
//   - the two file formats read from the home stack: the gateway's status
//     file (B3) and Caddy's access log (B4). The prose spec is spikes/formats.md
//     in the plan folder; the constants here are the same spec in Go.
//
// Every source has a fake in internal/monitor/fake for tests.
//
// Times are time.Time from the Clock, durations are time.Duration, sizes are
// bytes, counts are plain integers. A Point's V is the one exception: a
// float64 whose unit each Metric states (seconds, not Durations, there).
package monitor

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

// Cadences and limits shared by the sampler (M7), the home-stack writers (H1,
// H2) and whatever shows freshness (V2, the pages).
const (
	// GatewayStatusInterval is how often the gateway's watcher rewrites the
	// status file (H2), and how often the sampler reads it (M7).
	GatewayStatusInterval = 10 * time.Second
	// AgentProbeInterval is how often the gateway's watcher probes each agent
	// port with `nc -z` (H2). Between probes it rewrites the last result.
	AgentProbeInterval = 5 * time.Minute
	// DNSCacheTTL is how long the probe reuses a DNS answer (M5).
	DNSCacheTTL = 5 * time.Minute
	// ProbeTimeout bounds each step of one probe (M5).
	ProbeTimeout = 10 * time.Second
	// StaleAfter is how many cadences may pass before a number counts as
	// stale and turns grey (B11). See Stale.
	StaleAfter = 3
	// DetailRetention is how long 1-minute slots are kept; older history
	// exists only as hourly slots (B6).
	DetailRetention = 48 * time.Hour
	// ProbeUserAgentPrefix starts the probe's User-Agent, followed by the
	// version: "Hearthgate-probe/0.2.0". Caddy's log_skip matches on
	// "Hearthgate-probe/*" (H1), so probes never reach the request counts.
	ProbeUserAgentPrefix = "Hearthgate-probe/"
)

// Stale reports whether a value taken at at is too old to show as current at
// now, for a source that runs every cadence: older than StaleAfter cadences.
// A zero at is always stale. A stalled sampler must never look healthy.
func Stale(at, now time.Time, cadence time.Duration) bool {
	return at.IsZero() || now.Sub(at) > StaleAfter*cadence
}

// ---------------------------------------------------------------------------
// Clock

// Clock is where everything in this package gets the time and waits. M7's
// sampler and the sources take one; production code passes SystemClock and
// tests pass fake.Clock, which only moves when told to.
// Implementations are safe for concurrent use.
type Clock interface {
	Now() time.Time
	// After is time.After on this clock.
	After(d time.Duration) <-chan time.Time
	// NewTimer is time.NewTimer on this clock. Prefer it to After in loops
	// that can stop early, so a fake clock doesn't count abandoned waiters.
	NewTimer(d time.Duration) Timer
}

// Timer is the part of *time.Timer a Clock hands out.
type Timer interface {
	C() <-chan time.Time
	// Stop and Reset behave as (*time.Timer).Stop and Reset (Go 1.23 and
	// later: no stale value is left in C after either).
	Stop() bool
	Reset(d time.Duration) bool
}

// SystemClock is the real clock.
var SystemClock Clock = systemClock{}

type systemClock struct{}

func (systemClock) Now() time.Time                         { return time.Now() }
func (systemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }
func (systemClock) NewTimer(d time.Duration) Timer         { return systemTimer{time.NewTimer(d)} }

type systemTimer struct{ t *time.Timer }

func (t systemTimer) C() <-chan time.Time        { return t.t.C }
func (t systemTimer) Stop() bool                 { return t.t.Stop() }
func (t systemTimer) Reset(d time.Duration) bool { return t.t.Reset(d) }

// ---------------------------------------------------------------------------
// Probe (B2): implemented by M5, called by M7 for each published hostname.

// Probe checks one published hostname from home the way a visitor reaches
// it: DNS (cached for DNSCacheTTL), TCP to cfg.EdgeAddress:cfg.HTTPSPort, TLS
// with the hostname as SNI, then HEAD / with the probe's User-Agent.
// Implementations are safe for concurrent use, one call per hostname at a
// time.
type Probe interface {
	// Probe never returns an error: every failure is a classified sample.
	// When ctx is cancelled the sample is meaningless; callers check
	// ctx.Err() and drop it. Each step is bounded by ProbeTimeout.
	Probe(ctx context.Context, cfg *config.Config, t ProbeTarget) ProbeSample
}

// ProbeTarget is one hostname to probe.
type ProbeTarget struct {
	Hostname string // one of cfg.Publish
	// HandshakeOnly stops after the TLS handshake: no HTTP request, for
	// apps that shouldn't be poked (Settings.HandshakeOnly).
	HandshakeOnly bool
}

// DNSResult is how a hostname's DNS answer compares with the edge's address.
type DNSResult string

const (
	DNSUnknown   DNSResult = ""          // not looked up, or edge.address doesn't resolve so there is nothing to compare
	DNSEdge      DNSResult = "edge"      // every address is the edge's
	DNSElsewhere DNSResult = "elsewhere" // at least one address isn't the edge's
	DNSMissing   DNSResult = "missing"   // no record, or the lookup failed
)

// ProbeSample is one probe of one hostname. Produced by M5; recorded by M7
// into the Store; read back through Reader.LatestProbe (V2's map, P2's
// install step, P5, P7).
type ProbeSample struct {
	Hostname string
	At       time.Time // when the probe started, from the Clock
	// Up is true when a visitor's request through the edge works: every hop
	// from the edge's port to the app passed. In handshake-only mode, a valid
	// handshake is up. DNS doesn't decide Up, because the probe dials
	// edge.address directly; DNS problems show in DNS and Finding.
	Up bool
	// Finding is the first hop that failed or warned, with ctl check's
	// message and hints (from R2's classification), or nil when every hop
	// passed. Up can be true with a StatusWarn finding (DNS elsewhere).
	Finding *project.Finding

	DNS      DNSResult
	DNSAddrs []string // the hostname's public DNS answer, canonical (netip String, IPv4-mapped unmapped), sorted; nil when none

	// Times of each step; zero when the step wasn't reached.
	Connect time.Duration // TCP connect to the edge's public port: home to the VPS
	TLS     time.Duration // TLS handshake: through the edge and the tunnel to Caddy at home and back ("round trip through the edge")
	Request time.Duration // HEAD / until the status line; zero in handshake-only mode

	HTTPStatus    int       // the HEAD answer's status; 0 when there was none
	CertExpiry    time.Time // the leaf certificate's NotAfter; zero when none was seen
	HandshakeOnly bool      // the mode this sample was taken in
}

// ---------------------------------------------------------------------------
// GatewayStatus (B3): implemented by M3, read by M7 every GatewayStatusInterval.

// GatewayStatus reads the gateway's status file (format: StatusFile*
// constants below and spikes/formats.md). The file comes from a container the
// edge can talk to, so the implementation treats it as hostile.
// Implementations are safe for concurrent use.
type GatewayStatus interface {
	// Read returns the current status. It returns an error, and no sample,
	// when the file is missing, over StatusFileMaxSize, or invalid as the
	// spec defines it. A valid but old file is a sample with Stale set.
	Read(ctx context.Context) (GatewaySample, error)
}

// GatewaySample is the home gateway's view of the tunnel, read from the
// status file. Produced by M3; recorded by M7; read through
// Reader.LatestGateway (V2's map: the tunnel hop and the agents).
type GatewaySample struct {
	At      time.Time // when the UI read the file, from the Clock
	Written time.Time // the file's own `time`: when the gateway wrote it
	// Stale is set when Written is more than StaleAfter ×
	// GatewayStatusInterval before At: the watcher has stopped.
	Stale bool

	WG0Up          bool // wg0 exists and is up
	FirewallLoaded bool // the default-deny INPUT policy is in place

	// HasHandshake is false when the tunnel has never completed a
	// handshake; HandshakeAge is then zero and means nothing.
	HasHandshake bool
	// HandshakeAge is Written minus the last handshake, never negative. The
	// age now is HandshakeAge + (now - Written). The tunnel is up when WG0Up
	// and the age now is at most project.MaxHandshakeAge.
	HandshakeAge time.Duration

	// RxBytes and TxBytes are wg0's cumulative counters for the edge peer.
	// They restart from zero when the interface is recreated; the store
	// treats a decrease as a reset, not a negative delta.
	RxBytes uint64
	TxBytes uint64

	// AgentsAt is when the agent ports were last probed; zero when not yet,
	// or when there are no agents.
	AgentsAt time.Time
	Agents   []AgentPort // sorted by Port; nil when there are no agents
}

// AgentPort is one agent's port, as probed from the gateway's namespace
// through the tunnel (`nc -z <edge ip> <port>`). Agent names are not in the
// status file; match Port against config.Agent.Listen.
type AgentPort struct {
	Port int // 1–65535
	Open bool
}

// ---------------------------------------------------------------------------
// AccessLog (B4): implemented by M4, read by M7.

// AccessLog tails Caddy's filtered access log (format: AccessLogEntry and
// spikes/formats.md) and counts requests per hostname and minute. The log
// comes from a container the edge can talk to, so the implementation treats
// it as hostile. Not safe for concurrent use: one sampler goroutine calls it.
type AccessLog interface {
	// Collect reads what was appended since the previous call, following
	// Caddy's roll (rename, then a new file), and returns the counts, at most
	// one sample per hostname and minute. Requests for hostnames not in
	// cfg.Publish are dropped. A minute can appear again in the next call
	// when its lines arrive later; the store adds the two.
	//
	// A missing log file (monitoring.traffic off, or nothing logged yet)
	// returns nil and no error.
	Collect(ctx context.Context, cfg *config.Config) ([]TrafficSample, error)
}

// TrafficSample is the requests Caddy logged for one hostname in one minute.
// Produced by M4; recorded by M7 with Recorder.AddTraffic. Only counts are
// kept: no addresses, paths or headers ever reach this package.
type TrafficSample struct {
	Hostname string    // lower case, port removed, one of cfg.Publish
	Minute   time.Time // the start of the minute, UTC, from the lines' `ts`
	// ByClass counts requests by status class: [0] is 1xx ... [4] is 5xx.
	// Lines with a status outside 100–599 are skipped, not counted.
	ByClass     [5]uint64
	Bytes       uint64                 // sum of `size`: response bytes sent to visitors
	DurationSum time.Duration          // sum of `duration`
	Latency     [LatencyBuckets]uint64 // `duration` histogram; see LatencyBucket
}

// Requests is the total over all status classes.
func (t TrafficSample) Requests() uint64 {
	var n uint64
	for _, c := range t.ByClass {
		n += c
	}
	return n
}

// LatencyBuckets is the number of buckets in a latency histogram: powers of
// two from 1 ms to 16.384 s, plus one for anything slower. M4 fills them for
// Caddy's durations, M1 keeps them (and may use them for probe TLS times) and
// derives the P50 and P95 metrics from them.
const LatencyBuckets = 16

// LatencyBucket returns the histogram bucket for d: 0 for d < 1 ms, i for
// 2^(i-1) ms <= d < 2^i ms (1 <= i <= 14), and 15 for d >= 16.384 s.
// Negative durations count as 0.
func LatencyBucket(d time.Duration) int {
	for i := 0; i < LatencyBuckets-1; i++ {
		if d < LatencyBucketUpper(i) {
			return i
		}
	}
	return LatencyBuckets - 1
}

// LatencyBucketUpper returns the exclusive upper bound of bucket i: 2^i ms.
// The last bucket has no upper bound and returns the largest Duration.
func LatencyBucketUpper(i int) time.Duration {
	if i >= LatencyBuckets-1 {
		return time.Duration(1<<63 - 1)
	}
	return time.Millisecond << i
}

// ---------------------------------------------------------------------------
// EdgePoll (B5, SSH only): implemented by M6, called by M7.

// EdgePoll asks the VPS, over one SSH command, for the state of the edge.
// The edge is untrusted: implementations parse its output into the numbers
// and enums below and never keep text from it. Each call takes the OpLock
// for as long as SSH is in use, so it waits while an operation runs.
// Implementations are safe for concurrent use.
type EdgePoll interface {
	// Poll returns an error when edge.ssh is unset (without running
	// anything), when ssh fails, or when ctx ends while waiting for the
	// lock. paths are the edge bundle's files to checksum, relative to
	// edge.dir, as render.Files.WithPrefix(render.EdgeDir).Paths() gives
	// them.
	//
	// A failed poll (ssh exits 255 when the VPS drops the connection, see
	// spikes/S4.md) is not retried in a loop: the sampler records nothing,
	// LatestEdge keeps the previous sample until it goes stale, and the next
	// tick or Kick reconnects. Retrying once without multiplexing is M6's
	// own business.
	Poll(ctx context.Context, cfg *config.Config, paths []string) (EdgeSample, error)
}

// EdgeSample is one poll of the edge. Produced by M6 (extending R3's
// edge-state result); recorded by M7; read through Reader.LatestEdge (P7's
// container rows and meters, P8's file marks).
type EdgeSample struct {
	At        time.Time // when the poll started, from the Clock
	Installed bool      // edge.dir holds a docker-compose.yml; when false, nothing below is set

	// Files maps each requested path that exists on the edge to its
	// SHA-256, lower-case hex. A missing file has no entry.
	Files map[string]string

	Containers []EdgeContainer // the edge's services, sorted by Service

	// The edge's own view of the tunnel, as GatewaySample's fields.
	HasHandshake bool
	HandshakeAge time.Duration

	Load1, Load5, Load15 float64 // /proc/loadavg; non-negative
	MemTotal             uint64  // bytes, /proc/meminfo MemTotal
	MemAvailable         uint64  // bytes, /proc/meminfo MemAvailable
	DiskTotal            uint64  // bytes, `df -P` of edge.dir
	DiskAvailable        uint64  // bytes, `df -P` of edge.dir
}

// EdgeContainer is one of the edge stack's containers.
type EdgeContainer struct {
	Service  string    // a compose service of the edge bundle ("tunnel", "proxy"); anything else is dropped
	Running  bool      //
	Started  time.Time // when it last started; zero when unknown or never
	Restarts int       // Docker's restart count, non-negative
	// Image is the image reference the container runs, kept only when it
	// matches a strict image-reference pattern (else ""), so it can be
	// compared with home's HEARTHGATE_*_IMAGE and shown escaped.
	Image string
}

// ---------------------------------------------------------------------------
// The store (B6): implemented by M1. M7 writes; everything else reads.

// Metric names a numeric series in the store. Each one states its unit, what
// Hostname means for it, and how slots combine into one Point.
type Metric string

const (
	// Per hostname, from the probe. Series.Hostname is required.

	MetricAvailability Metric = "availability"  // ratio 0–1: probes up / probes, over the step
	MetricConnect      Metric = "connect"       // seconds, mean of ProbeSample.Connect
	MetricTLS          Metric = "tls"           // seconds, mean of ProbeSample.TLS: the dashboard's "round trip"
	MetricTLSP50       Metric = "tls_p50"       // seconds, median TLS time over the step
	MetricTLSP95       Metric = "tls_p95"       // seconds, 95th percentile TLS time over the step
	MetricCertExpiry   Metric = "cert_expiry"   // Unix seconds of CertExpiry, the last value in the step
	MetricRequests     Metric = "requests"      // count of requests in the step, all classes (traffic metrics below take Hostname "" for all hostnames together)
	MetricRequests4xx  Metric = "requests_4xx"  // count, 4xx only
	MetricRequests5xx  Metric = "requests_5xx"  // count, 5xx only: the dashboard's "server errors"
	MetricBytesOut     Metric = "bytes_out"     // bytes sent to visitors in the step ("data out")
	MetricDurationMean Metric = "duration_mean" // seconds, mean request duration
	MetricDurationP50  Metric = "duration_p50"  // seconds, from the latency histogram
	MetricDurationP95  Metric = "duration_p95"  // seconds, from the latency histogram

	// The tunnel, read at home. Series.Hostname must be "".

	MetricTunnelUp     Metric = "tunnel_up"     // ratio 0–1: gateway samples with the tunnel up (WG0Up, fresh handshake), over the step
	MetricHandshakeAge Metric = "handshake_age" // seconds, the largest age seen in the step
	MetricRx           Metric = "rx"            // bytes received through the tunnel in the step (resets handled)
	MetricTx           Metric = "tx"            // bytes sent through the tunnel in the step

	// The edge VPS, from the SSH poll. Series.Hostname must be "".

	MetricEdgeLoad     Metric = "edge_load"      // mean Load1
	MetricEdgeMemUsed  Metric = "edge_mem_used"  // ratio 0–1: 1 - MemAvailable/MemTotal, the largest in the step
	MetricEdgeDiskUsed Metric = "edge_disk_used" // ratio 0–1: 1 - DiskAvailable/DiskTotal, the largest in the step
)

// Series names one stored series.
type Series struct {
	Metric   Metric
	Hostname string // see the Metric; "" for setup-wide series
}

// Point is one step of a Series.
type Point struct {
	T time.Time // the start of the step
	V float64   // the value, in the Metric's unit; 0 when N is 0. Never NaN or Inf.
	// N is how many samples (minute slots, for traffic) went into V; 0 means
	// no data for the step, which charts draw as a gap, not as zero. A
	// traffic minute the log was read for, but with no requests, counts
	// (V 0, N > 0).
	N int
}

// MaxRangePoints caps how many points one Reader.Range call returns.
const MaxRangePoints = 5000

// Reader is the store's read side. Consumed by V2 (MapState), L1 (Watch),
// P2, P5, P6, P7 and P8. Implementations are safe for concurrent use, and
// everything returned is a copy the caller may keep and change.
type Reader interface {
	// LatestProbe returns the newest sample for hostname, false when there
	// is none.
	LatestProbe(hostname string) (ProbeSample, bool)
	// LatestGateway returns the newest status file reading, false when there
	// is none.
	LatestGateway() (GatewaySample, bool)
	// LatestEdge returns the newest edge poll, false when there is none.
	LatestEdge() (EdgeSample, bool)

	// Range returns s from from to to (exclusive) at step: one Point at each
	// from + k×step before to, combining every stored slot that starts in
	// [T, T+step) as the Metric says. step is a whole number of minutes;
	// from is used as given, so callers truncate it to the step for stable
	// buckets. Past DetailRetention only hourly slots exist, so with a step
	// under an hour there, only a point whose [T, T+step) holds an hour's
	// start has data (that whole hour's); the rest have N 0. Callers that
	// want a smooth line past DetailRetention use a step of an hour or more.
	// It returns nil when step is not
	// a positive whole number of minutes, to is not after from, or more than
	// MaxRangePoints points would come back.
	Range(s Series, from, to time.Time, step time.Duration) []Point

	// Events returns the events with At in [from, to), oldest first.
	Events(from, to time.Time) []Event

	// Watch returns a channel that delivers what changed after each write,
	// until ctx ends, when it is closed. Writes never wait for a slow
	// reader: changes that pile up arrive as one value, their union. See
	// Notifier.
	Watch(ctx context.Context) <-chan Change
}

// Recorder is the store's write side. Called by M7's sampler for samples, by
// M2's detector for transitions, and by P1 (operations, applied changes) and
// P8 (edge files marked) for events. Each method notifies watchers with its
// Change bit before it returns. Implementations are safe for concurrent use.
type Recorder interface {
	AddProbe(ProbeSample)
	AddGateway(GatewaySample)
	// AddTraffic adds the samples to their minutes. readTo is how far the
	// log has been read: minutes before it with no sample had no requests,
	// and count as data (V 0) rather than gaps.
	AddTraffic(readTo time.Time, samples []TrafficSample)
	AddEdge(EdgeSample)
	// AddEvent keeps e with the history; it is persisted in the same
	// snapshot and dropped with it after the history length.
	AddEvent(e Event)
	// Reset drops all history and events (Settings → Monitoring → Reset
	// history), keeping nothing in memory or in web-data/metrics/.
	Reset()
}

// Store is the whole store: M1 implements it, M7 creates it.
type Store interface {
	Reader
	Recorder
}

// Change is a set of things that changed, as bits. The store uses the bits
// below; bits from 16 up are free for other producers (cmd/web/view's
// topics), which reuse Notifier for them.
type Change uint32

const (
	ChangeProbe   Change = 1 << iota // AddProbe
	ChangeGateway                    // AddGateway
	ChangeTraffic                    // AddTraffic
	ChangeEdge                       // AddEdge
	ChangeEvents                     // AddEvent
	// ChangeAll is what Reset sends: everything may be different.
	ChangeAll = ChangeProbe | ChangeGateway | ChangeTraffic | ChangeEdge | ChangeEvents
)

// Has reports whether c holds any bit of other.
func (c Change) Has(other Change) bool { return c&other != 0 }

// Notifier fans Changes out to watchers, coalescing: Notify never blocks,
// and a watcher that is slow to receive gets one value holding every change
// since it last received. M1 embeds one to implement Reader.Watch; cmd/web
// uses another for page topics. The zero value is ready to use, and all
// methods are safe for concurrent use. A Notifier must not be copied after
// first use.
type Notifier struct {
	mu   sync.Mutex
	subs map[*watcher]struct{}
}

type watcher struct {
	pending Change
	wake    chan struct{} // capacity 1: something is pending
}

// Notify records c for every current watcher. A zero c does nothing.
func (n *Notifier) Notify(c Change) {
	if c == 0 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for w := range n.subs {
		w.pending |= c
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
}

// Watch returns a channel that receives the changes notified after this call
// returns, coalesced, until ctx ends; then it is closed. Each Watch costs one
// goroutine for as long as ctx lives.
func (n *Notifier) Watch(ctx context.Context) <-chan Change {
	w := &watcher{wake: make(chan struct{}, 1)}
	n.mu.Lock()
	if n.subs == nil {
		n.subs = map[*watcher]struct{}{}
	}
	n.subs[w] = struct{}{}
	n.mu.Unlock()

	out := make(chan Change)
	go func() {
		defer close(out)
		defer func() {
			n.mu.Lock()
			delete(n.subs, w)
			n.mu.Unlock()
		}()
		for {
			select {
			case <-ctx.Done():
				return
			case <-w.wake:
			}
			n.mu.Lock()
			c := w.pending
			w.pending = 0
			n.mu.Unlock()
			if c == 0 {
				continue
			}
			select {
			case out <- c:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

// ---------------------------------------------------------------------------
// Events (B7)

// EventKind is what happened. The string is stored in snapshots: never
// rename one.
type EventKind string

// The kinds, with the Event fields each one sets besides At and Kind.
// Transitions are produced by M2 (debounced: DebounceSamples in a row);
// the others by the ticket named.
const (
	EventHostnameDown     EventKind = "hostname.down"            // Hostname, Hop (the failing hop), Message (ctl check's)
	EventHostnameUp       EventKind = "hostname.up"              // Hostname
	EventTunnelDown       EventKind = "tunnel.down"              //
	EventTunnelUp         EventKind = "tunnel.up"                //
	EventCertRenewed      EventKind = "certificate.renewed"      // Hostname, Expiry (the new one): the expiry jumped forward
	EventCertNotRenewing  EventKind = "certificate.not_renewing" // Hostname, Expiry: within project.CertificateRenewalWarning
	EventDNSChanged       EventKind = "dns.changed"              // Hostname, Addrs (the new answer; nil when it no longer resolves)
	EventEdgeFilesChanged EventKind = "edge.files_changed"       // Files: generated/edge files changed at home, waiting to be copied (P4)
	EventEdgeFilesCopied  EventKind = "edge.files_copied"        // Files, By: marked copied by the user, an SSH push or the poll (P4, P1)
	EventEdgeFilesSeen    EventKind = "edge.files_seen"          // Files, By: marked copied because home observed their effect (B9, P8)
	EventOperation        EventKind = "operation"                // Operation, OK, Message: an operation finished (P1)
	EventApplied          EventKind = "config.applied"           // Message: a change to hearthgate.yml was applied (P1)
)

// DebounceSamples is how many samples in a row it takes to change a state:
// two failed probes before "down", two good ones before "up" (B7).
const DebounceSamples = 2

// Category groups event kinds for Activity's filters (P6).
type Category string

const (
	CategoryProblems     Category = "problems"     // hostnames and the tunnel, down and back up
	CategoryChanges      Category = "changes"      // DNS, edge files, applied config
	CategoryOperations   Category = "operations"   // operations run from the UI
	CategoryCertificates Category = "certificates" // renewals and certificates not renewing
)

// Category returns the filter k belongs to; "" for an unknown kind.
func (k EventKind) Category() Category {
	switch k {
	case EventHostnameDown, EventHostnameUp, EventTunnelDown, EventTunnelUp:
		return CategoryProblems
	case EventCertRenewed, EventCertNotRenewing:
		return CategoryCertificates
	case EventDNSChanged, EventEdgeFilesChanged, EventEdgeFilesCopied, EventEdgeFilesSeen, EventApplied:
		return CategoryChanges
	case EventOperation:
		return CategoryOperations
	}
	return ""
}

// Event is one entry in the activity log. Fields a kind doesn't use are zero.
// The JSON form is what the store persists; keep the tags stable.
//
// Message is written by the producer from trusted values (config, ctl's own
// wording), never from edge output, the status file or the access log; pages
// still escape it.
type Event struct {
	At        time.Time   `json:"at"`
	Kind      EventKind   `json:"kind"`
	Hostname  string      `json:"hostname,omitempty"`
	Hop       project.Hop `json:"hop,omitempty"`
	Message   string      `json:"message,omitempty"`
	Expiry    time.Time   `json:"expiry,omitzero"`
	Addrs     []string    `json:"addrs,omitempty"`
	Files     []string    `json:"files,omitempty"` // paths relative to generated/edge/, sorted
	By        string      `json:"by,omitempty"`    // who or what marked files: "user", "push", "poll", or for B9 "handshake", "port", "agent"
	Operation string      `json:"operation,omitempty"`
	OK        bool        `json:"ok,omitempty"`
}

// ---------------------------------------------------------------------------
// Settings and Control: the sampler (M7) as the UI sees it.

// The choices Settings → Monitoring offers (P6), and the defaults.
const (
	DefaultProbeInterval    = time.Minute     // 30 s, 1 min or 5 min
	DefaultEdgePollInterval = 5 * time.Minute // 1, 5 or 15 min, or 0: only when asked
	DefaultHistoryDays      = 90              // 30 or 90
)

// Settings are the monitoring settings kept in web-data (not hearthgate.yml)
// and applied without a restart. monitoring.traffic is not here: it is in
// hearthgate.yml, because it changes Caddy's config.
type Settings struct {
	ProbeInterval    time.Duration // 30 s, 1 min or 5 min
	EdgePollInterval time.Duration // 1, 5 or 15 min; 0 polls only when asked (Control.Kick) and after operations
	HistoryDays      int           // 30 or 90: how long hourly slots and events are kept
	// HandshakeOnly lists hostnames probed with a TLS handshake only, no
	// HTTP request, sorted. Hostnames no longer published are ignored.
	HandshakeOnly []string
}

// DefaultSettings returns the settings used until the user changes them.
func DefaultSettings() Settings {
	return Settings{
		ProbeInterval:    DefaultProbeInterval,
		EdgePollInterval: DefaultEdgePollInterval,
		HistoryDays:      DefaultHistoryDays,
	}
}

// Validate returns an error naming the first field outside its choices.
func (s Settings) Validate() error {
	switch s.ProbeInterval {
	case 30 * time.Second, time.Minute, 5 * time.Minute:
	default:
		return fmt.Errorf("probe interval %s: choose 30s, 1m or 5m", s.ProbeInterval)
	}
	switch s.EdgePollInterval {
	case 0, time.Minute, 5 * time.Minute, 15 * time.Minute:
	default:
		return fmt.Errorf("edge poll interval %s: choose 1m, 5m, 15m or only when asked", s.EdgePollInterval)
	}
	if s.HistoryDays != 30 && s.HistoryDays != 90 {
		return fmt.Errorf("history of %d days: choose 30 or 90", s.HistoryDays)
	}
	return nil
}

// Source names one of the sampler's sources, for Control.Kick.
type Source string

const (
	SourceProbe     Source = "probe"     // every published hostname
	SourceGateway   Source = "gateway"   // the status file
	SourceAccessLog Source = "accesslog" // Caddy's log
	SourceEdge      Source = "edge"      // the SSH poll; does nothing without edge.ssh
)

// Control is the sampler as the pages see it. M7 implements it; P1 kicks the
// edge poll and the probe after each operation, P2's install step kicks
// sources while it watches for the edge, P5 and P6 read and change Settings.
// Implementations are safe for concurrent use.
type Control interface {
	Settings() Settings
	// SetSettings validates s, saves it to web-data and applies it from the
	// next tick. On an error nothing changes.
	SetSettings(s Settings) error
	// Update runs f on a copy of the current settings while holding the lock
	// SetSettings takes, then saves and applies the result like SetSettings;
	// an error from f changes nothing. It is the read-modify-write, so
	// overlapping updates don't revert each other.
	Update(f func(*Settings) error) error
	// Kick runs src as soon as it can instead of at its next tick. It never
	// blocks; kicks that arrive while one is pending collapse into one, and
	// the sampler may hold a source to one kicked run every 5 seconds.
	Kick(src Source)
	// ResetHistory empties the store (Recorder.Reset) and its snapshot.
	ResetHistory() error
}

// ---------------------------------------------------------------------------
// OpLock

// OpLock is the one operation lock: the UI holds it for each operation (P1:
// one operation at a time), and the edge poll takes it around each SSH use
// (M6), so a poll never interleaves with a push or a restart. cmd/web creates
// one and passes it to both. The zero value is unlocked and ready to use;
// all methods are safe for concurrent use. An OpLock must not be copied
// after first use.
type OpLock struct {
	once sync.Once
	ch   chan struct{}
}

func (l *OpLock) init() { l.once.Do(func() { l.ch = make(chan struct{}, 1) }) }

// Lock waits until the lock is free and takes it, or returns ctx's error
// without it.
func (l *OpLock) Lock(ctx context.Context) error {
	l.init()
	select {
	case l.ch <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TryLock takes the lock if it is free and reports whether it did. P1 uses
// it to refuse a second operation instead of queueing it.
func (l *OpLock) TryLock() bool {
	l.init()
	select {
	case l.ch <- struct{}{}:
		return true
	default:
		return false
	}
}

// Unlock releases the lock. It panics when the lock is not held.
func (l *OpLock) Unlock() {
	l.init()
	select {
	case <-l.ch:
	default:
		panic("monitor: Unlock of an unlocked OpLock")
	}
}

// ---------------------------------------------------------------------------
// The gateway's status file (B3). Written by H2's watcher, parsed by M3.
// spikes/formats.md is the prose spec; these constants are the same spec.

// StatusFilePath is the status file's path in both containers: the
// gateway-status volume is mounted at its directory, read-write in the
// gateway and read-only in the UI (H4).
const StatusFilePath = "/run/hearthgate/status"

// The status file's keys, in the order the watcher writes them. Each line is
// "<key> <value>\n": one space, a value of ASCII digits only.
const (
	StatusFileKeyVersion    = "version"     // StatusFileVersion; always the first line
	StatusFileKeyTime       = "time"        // Unix seconds when the file was written
	StatusFileKeyWG0Up      = "wg0_up"      // 0 or 1
	StatusFileKeyFirewall   = "firewall"    // 0 or 1: INPUT policy is DROP
	StatusFileKeyHandshake  = "handshake"   // Unix seconds of the edge peer's latest handshake; 0 = never
	StatusFileKeyRx         = "rx_bytes"    // bytes received from the edge peer since wg0 came up
	StatusFileKeyTx         = "tx_bytes"    // bytes sent to the edge peer since wg0 came up
	StatusFileKeyAgentsTime = "agents_time" // Unix seconds of the last agent port probe; 0 = not yet
	// StatusFileAgentPrefix starts one line per agent port: "agent_51821 1"
	// (open) or "agent_51821 0" (closed). The port is 1–65535 in decimal.
	StatusFileAgentPrefix = "agent_"
)

// Limits a valid status file stays within. Anything outside them makes M3
// reject the whole file.
const (
	StatusFileVersion = 1
	StatusFileMaxSize = 8 << 10 // bytes; a larger file is not read at all
	StatusFileMaxLine = 64      // bytes per line, newline excluded
	// StatusFileMaxDigits bounds every value: at most 19 digits, and it must
	// fit an int64 (rx/tx: a uint64 below 2^63).
	StatusFileMaxDigits = 19
	// StatusFileMaxSkew is how far in the future `time` may be against the
	// UI's clock (same host, so only write and read timing) before the file
	// is rejected.
	StatusFileMaxSkew = 30 * time.Second
)

// ---------------------------------------------------------------------------
// Caddy's access log (B4). Written by Caddy with H1's snippet (filter
// encoder), tailed by M4. spikes/formats.md and spikes/S2.md are the prose
// spec.

// AccessLogPath is the log's path in both containers: the caddy-logs volume
// is mounted at its directory itself (never a subdirectory: Caddy would
// create it 0700), read-write in caddy and read-only in the UI (H4). Caddy
// writes it 0644.
const AccessLogPath = "/var/log/hearthgate/access.log"

const (
	// AccessLogMaxLine is the longest line M4 decodes, newline excluded;
	// longer lines are skipped whole.
	AccessLogMaxLine = 4 << 10
	// AccessLogRollSize is where Caddy rolls the file (roll_size 10MiB,
	// roll_keep 1, roll_uncompressed): it renames it to
	// access-<UTC time>-size.log and starts a new access.log.
	AccessLogRollSize = 10 << 20
)

// AccessLogEntry is the fixed struct M4 decodes each line into with
// encoding/json; every other field is ignored. Field meanings and the
// sanity checks M4 applies are in spikes/formats.md.
type AccessLogEntry struct {
	TS      float64 `json:"ts"` // Unix seconds, fractional
	Request struct {
		Host   string `json:"host"`   // the Host header: may carry ":port", any case
		Method string `json:"method"` // not counted by; kept to match the spec
	} `json:"request"`
	Status   int     `json:"status"`   // HTTP status, 100–599 counted
	Size     int64   `json:"size"`     // response body bytes, >= 0
	Duration float64 `json:"duration"` // seconds, >= 0
}

// AccessLogDeletedFields returns the fields H1's filter encoder deletes, in
// Caddy's `>` path syntax. H1's render test checks the Caddyfile deletes each
// one; Z3's e2e test checks none of their values reach the file.
func AccessLogDeletedFields() []string {
	return []string{
		"request>remote_ip",
		"request>remote_port",
		"request>client_ip",
		"request>uri",
		"request>headers",
		"request>tls",
		"resp_headers",
	}
}

// ErrNoSSH is what EdgePoll.Poll returns, without running anything, when
// edge.ssh is unset.
var ErrNoSSH = errors.New("edge.ssh is not set")
