// Package monitor watches a running Hearthgate setup and keeps its history.
//
// This file is the package's core contract, read by the rest of the UI. It
// defines:
//
//   - the sources (Probe, GatewayStatus, EdgePoll), the samples
//     they return, and the Clock they run on;
//   - the Store: Recorder for writes (the sampler), Reader for everything
//     else (MapState, the pages, the SSE hub), with a Change notification;
//   - Events, Settings and Control (the sampler, as the UI sees it);
//   - OpLock, the one operation lock shared by the UI's operations and the
//     edge poll;
//   - the probes of the path through home WireGuard (pathprobe.go and
//     pathloop.go).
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
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

// Cadences and limits shared by the sampler, probes, store and UI pages.
const (
	// GatewayStatusInterval is how often the sampler probes gateway:45899
	// for the tunnel status.
	GatewayStatusInterval = PathTunnelInterval
	// AgentProbeInterval is how often each agent's port is probed.
	AgentProbeInterval = PathAgentInterval
	// DNSCacheTTL is how long the probe reuses a DNS answer.
	DNSCacheTTL = 5 * time.Minute
	// ProbeTimeout bounds each step of one probe.
	ProbeTimeout = 10 * time.Second
	// StaleAfter is how many cadences may pass before a number counts as
	// stale and turns grey. See Stale.
	StaleAfter = 3
	// DetailRetention is how long 1-minute slots are kept; older history
	// exists only as hourly slots.
	DetailRetention = 48 * time.Hour
	// ProbeUserAgentPrefix starts the probe's User-Agent, followed by the
	// version: "Hearthgate-probe/0.2.0".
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

// Clock is where everything in this package gets the time and waits. The
// sampler and the sources take one; production code passes SystemClock and
// tests pass fake.Clock, which only moves when told to.
// Implementations are safe for concurrent use.
type Clock interface {
	Now() time.Time
	// NewTimer is time.NewTimer on this clock.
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

func (systemClock) Now() time.Time                 { return time.Now() }
func (systemClock) NewTimer(d time.Duration) Timer { return systemTimer{time.NewTimer(d)} }

type systemTimer struct{ t *time.Timer }

func (t systemTimer) C() <-chan time.Time        { return t.t.C }
func (t systemTimer) Stop() bool                 { return t.t.Stop() }
func (t systemTimer) Reset(d time.Duration) bool { return t.t.Reset(d) }

// ---------------------------------------------------------------------------
// Probe: implemented by PublicProbe, called by the sampler for each published hostname.

// Probe checks one published hostname from home the way a visitor reaches
// it: DNS (cached for DNSCacheTTL), TCP to cfg.Edge.Address:443, TLS
// with the hostname as SNI, then HEAD / with the probe's User-Agent.
// Implementations are safe for concurrent use, one call per hostname at a
// time.
type Probe interface {
	// Probe never returns an error: every failure is a classified sample.
	// When ctx is cancelled the sample is meaningless; callers check
	// ctx.Err() and drop it. Each step is bounded by ProbeTimeout.
	Probe(ctx context.Context, cfg *config.Settings, t ProbeTarget) ProbeSample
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

// ProbeSample is one probe of one hostname. Produced by PublicProbe; recorded
// by the sampler into the Store; read back through Reader.LatestProbe (the map,
// the setup install step, the dashboard, hostname and edge pages).
type ProbeSample struct {
	Hostname string
	At       time.Time // when the probe started, from the Clock
	// Up is true when a visitor's request through the edge works: every hop
	// from the edge's port to the app passed. In handshake-only mode, a valid
	// handshake is up. DNS doesn't decide Up, because the probe dials
	// edge.address directly; DNS problems show in DNS and Finding.
	Up bool
	// Finding is the first hop that failed or warned, with the check's
	// message and hints, or nil when every hop passed. Up can be true with
	// a StatusWarn finding (DNS elsewhere).
	Finding *project.Finding

	DNS      DNSResult
	DNSAddrs []string // the hostname's public DNS answer, canonical (netip String, IPv4-mapped unmapped), sorted; nil when none

	// Times of each step; zero when the step wasn't reached.
	Connect time.Duration // TCP connect to the edge's public port: home to the VPS
	TLS     time.Duration // TLS handshake: through the edge and the tunnel to Caddy at home and back ("round trip through the edge")
	Request time.Duration // HEAD / until the status line; zero in handshake-only mode

	HTTPStatus    int       // the HEAD answer's status; 0 when there was none
	CertExpiry    time.Time // the leaf certificate's NotAfter; zero when none was seen
	CertIssued    time.Time // the same certificate's NotBefore, for project.CertificateLate
	HandshakeOnly bool      // the mode this sample was taken in
}

// ---------------------------------------------------------------------------
// GatewayStatus: implemented by PathProber, read by the sampler every
// GatewayStatusInterval.

// GatewayStatus probes the path through home WireGuard from Hearthgate's
// mgmt address, as a hub reaches its agents: gateway:45899 on every Read,
// each agent's port every AgentProbeInterval. Implementations are safe for
// concurrent use.
type GatewayStatus interface {
	// Read returns the latest probes. It returns an error, and no sample,
	// only when ctx ends; a probe that couldn't run is a PathError in the
	// sample.
	Read(ctx context.Context) (GatewaySample, error)
}

// GatewaySample is one round of probes through home WireGuard. Produced by
// PathProber; recorded by the sampler; read through Reader.LatestGateway (the
// map's tunnel hop and agents, the Edge page's tiles).
type GatewaySample struct {
	At     time.Time    // when the probe of gateway:45899 started, from the Clock
	Tunnel PathProbe    // the probe of config.EdgeHashPort
	Status TunnelStatus // Tunnel read against the hash of the edge files last rendered (ReadTunnel)

	// AgentsAt is the oldest of the agents' latest probes; zero when there
	// are no agents.
	AgentsAt time.Time
	Agents   []AgentPort // sorted by Port; nil when there are no agents
}

// AgentPort is one agent's port: its latest probe, and what it means read
// with this sample's tunnel status (ReadAgent). Match Port against the
// agent's port in the settings.
type AgentPort struct {
	PathProbe
	Status AgentStatus
}

// LatencyBuckets is the number of buckets in a latency histogram: powers of
// two from 1 ms to 16.384 s, plus one for anything slower. HistoryStore fills
// them with probe TLS times and derives the P50 and P95 metrics from them.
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
// EdgePoll (SSH only): implemented by EdgePoller, called by the sampler.

// EdgePoll asks the VPS, over one SSH command, for the state of the edge.
// The edge is untrusted: implementations parse its output into the numbers
// and enums below and never keep text from it. Each call takes the OpLock
// for as long as SSH is in use, so it waits while an operation runs.
// Implementations are safe for concurrent use.
type EdgePoll interface {
	// Poll returns an error when edge.ssh is unset (without running
	// anything), when SSH fails, or when ctx ends while waiting for the
	// lock. paths are the edge bundle's files to checksum, relative to
	// edge.ssh.dir.
	//
	// A failed poll is not retried in a loop: the sampler records nothing,
	// LatestEdge keeps the previous sample until it goes stale, and the next
	// tick or Kick reconnects.
	Poll(ctx context.Context, cfg *config.Settings, paths []string) (EdgeSample, error)
}

// EdgeSample is one poll of the edge. Produced by EdgePoller; recorded by the
// sampler; read through Reader.LatestEdge (the Edge page's container rows,
// meters, and file marks).
type EdgeSample struct {
	At        time.Time // when the poll started, from the Clock
	Installed bool      // edge.ssh.dir holds a compose.yml; when false, nothing below is set

	// Files maps each requested path that exists on the edge to its
	// SHA-256, lower-case hex. A missing file has no entry.
	Files map[string]string

	// Owner is the ID of the Hearthgate that installed the edge last
	// (project.EdgeOwnerFile), "" when the edge doesn't say.
	Owner string

	Containers []EdgeContainer // the edge's services, sorted by Service

	// The edge's own view of the tunnel, as GatewaySample's fields.
	HasHandshake bool
	HandshakeAge time.Duration

	HasLoad              bool    // the poll read /proc/loadavg; without it the loads are zero and mean nothing
	Load1, Load5, Load15 float64 // /proc/loadavg; non-negative
	MemTotal             uint64  // bytes, /proc/meminfo MemTotal
	MemAvailable         uint64  // bytes, /proc/meminfo MemAvailable
	DiskTotal            uint64  // bytes, `df -P` of edge.ssh.dir
	DiskAvailable        uint64  // bytes, `df -P` of edge.ssh.dir

	// Counters, for the traffic series: the store keeps the differences
	// between polls (see traffic.go).

	// Source tells one polled VPS from another: a hash of the SSH target,
	// so no address reaches the store.
	Source string
	Uptime time.Duration // how long the VPS has been up; 0 when unknown

	HasTunnelBytes     bool
	TunnelRx, TunnelTx uint64 // bytes the edge got from home and sent to it, since its wireguard container started
	HasNet             bool
	NetRx, NetTx       uint64 // bytes the VPS's own network interface received and sent, since it booted
}

// EdgeContainer is one of the edge stack's containers.
type EdgeContainer struct {
	Service  string    // a compose service of the edge bundle ("wireguard", "nginx"); anything else is dropped
	Running  bool      //
	Started  time.Time // when it last started; zero when unknown or never
	Restarts int       // Docker's restart count, non-negative
	// Image is the image reference the container runs, kept only when it
	// matches a strict image-reference pattern (else ""), so it can be
	// compared with home's HEARTHGATE_*_IMAGE and shown escaped.
	Image string
}

// ---------------------------------------------------------------------------
// The store: implemented by HistoryStore. The sampler writes; everything else reads.

// Metric names a numeric series in the store. Each one states its unit, what
// Hostname means for it, and how slots combine into one Point.
type Metric string

const (
	// Per hostname, from the probe. Series.Hostname is required.

	MetricAvailability Metric = "availability" // ratio 0–1: probes up / probes, over the step
	MetricConnect      Metric = "connect"      // seconds, mean of ProbeSample.Connect
	MetricTLS          Metric = "tls"          // seconds, mean of ProbeSample.TLS: the dashboard's "round trip"
	MetricTLSP50       Metric = "tls_p50"      // seconds, median TLS time over the step
	MetricTLSP95       Metric = "tls_p95"      // seconds, 95th percentile TLS time over the step
	MetricCertExpiry   Metric = "cert_expiry"  // Unix seconds of CertExpiry, the last value in the step

	// The tunnel, read at home. Series.Hostname must be "".

	MetricTunnelUp Metric = "tunnel_up" // ratio 0–1: gateway samples with the tunnel up (GatewaySample.TunnelUp), over the step

	// The edge VPS, from the SSH poll. Series.Hostname must be "".

	MetricEdgeLoad     Metric = "edge_load"      // mean Load1
	MetricEdgeMemUsed  Metric = "edge_mem_used"  // ratio 0–1: 1 - MemAvailable/MemTotal, the largest in the step
	MetricEdgeDiskUsed Metric = "edge_disk_used" // ratio 0–1: 1 - DiskAvailable/DiskTotal, the largest in the step

	// Traffic, from the SSH poll's counters: the bytes that went by in the
	// step. Series.Hostname must be "". Kept for at least TrafficDays.

	MetricDataOut     Metric = "data_out"     // through the tunnel from home, for visitors
	MetricDataIn      Metric = "data_in"      // through the tunnel to home, from visitors
	MetricVPSSent     Metric = "vps_sent"     // by the VPS's own network interface, everything included
	MetricVPSReceived Metric = "vps_received" // by the VPS's own network interface

	// Requests per hostname, from Caddy's request log while they are counted
	// (Settings → Monitoring). Series.Hostname is required. N is 0 where
	// nothing was counted, so a 0 with an N is a step without requests.

	MetricRequests      Metric = "requests"       // how many
	MetricRequests4xx   Metric = "requests_4xx"   // answered 400 to 499
	MetricRequests5xx   Metric = "requests_5xx"   // answered 500 to 599
	MetricRequestsSlow  Metric = "requests_slow"  // that took SlowAnswer or longer
	MetricRequestsScan  Metric = "requests_scan"  // that asked for a page only scanners look for
	MetricBytesSent     Metric = "bytes_sent"     // bytes of the answers' bodies
	MetricBytesReceived Metric = "bytes_received" // bytes of the requests' bodies
	MetricAnswerP50     Metric = "answer_p50"     // seconds, median time Caddy took to answer
	MetricAnswerP95     Metric = "answer_p95"     // seconds, the 95th percentile
)

// SlowAnswer is the bound of a latency bucket closest to a second.
const SlowAnswer = 1024 * time.Millisecond

// StatusCodes are the statuses counted one by one (MetricStatus); the others
// are only in their class. Their place is what the history stores: add new
// ones at the end.
var StatusCodes = [...]int{400, 401, 403, 404, 405, 413, 429, 499, 500, 502, 503, 504}

// MetricStatus is how many requests were answered with code, which must be in
// StatusCodes.
func MetricStatus(code int) Metric { return Metric("status_" + strconv.Itoa(code)) }

// statusIndex is m's code's place in StatusCodes.
func statusIndex(m Metric) (int, bool) {
	s, ok := strings.CutPrefix(string(m), "status_")
	if !ok {
		return 0, false
	}
	code, err := strconv.Atoi(s)
	i := slices.Index(StatusCodes[:], code)
	return i, err == nil && i >= 0
}

// Series names one stored series.
type Series struct {
	Metric   Metric
	Hostname string // see the Metric; "" for setup-wide series
}

// Point is one step of a Series.
type Point struct {
	T time.Time // the start of the step
	V float64   // the value, in the Metric's unit; 0 when N is 0. Never NaN or Inf.
	// N is how many samples went into V; 0 means no data for the step, which
	// charts draw as a gap, not as zero.
	N int
}

// MaxRangePoints caps how many points one Reader.Range call returns.
const MaxRangePoints = 5000

// Reader is the store's read side, consumed by MapState, live updates, and
// the UI pages. Implementations are safe for concurrent use, and
// everything returned is a copy the caller may keep and change.
type Reader interface {
	// LatestProbe returns the newest sample for hostname, false when there
	// is none.
	LatestProbe(hostname string) (ProbeSample, bool)
	// LatestGateway returns the newest probe round, false when there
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

// Recorder is the store's write side. Called by the sampler for samples, by
// EventDetector for transitions, and by the UI for operations, applied
// changes, and edge-file marks. Each method notifies watchers with its
// Change bit before it returns. Implementations are safe for concurrent use.
type Recorder interface {
	AddProbe(ProbeSample)
	AddGateway(GatewaySample)
	AddEdge(EdgeSample)
	// AddRequests keeps what the request log said of hosts from from to to.
	AddRequests(from, to time.Time, hosts []string, samples []RequestSample)
	// StopRequests says that requests aren't counted from here on.
	StopRequests()
	// AddEvent keeps e with the history; it is persisted in the same
	// snapshot and dropped with it after the history length.
	AddEvent(e Event)
	// Reset drops all history and events (Settings → Monitoring → Reset
	// history), keeping nothing in memory or in the metrics directory.
	Reset()
}

// Store is the whole store: HistoryStore implements it.
type Store interface {
	Reader
	Recorder
	// RequestsReadTo is how far the request log has been counted; zero when
	// it never was.
	RequestsReadTo() time.Time
}

// Change is a set of things that changed, as bits. The store uses the bits
// below; bits from 16 up are free for other producers (cmd/web/view's
// topics), which reuse Notifier for them.
type Change uint32

const (
	ChangeProbe    Change = 1 << iota // AddProbe
	ChangeGateway                     // AddGateway
	ChangeEdge                        // AddEdge
	ChangeEvents                      // AddEvent
	ChangeRequests                    // AddRequests
	// ChangeAll is what Reset sends: everything may be different.
	ChangeAll = ChangeProbe | ChangeGateway | ChangeEdge | ChangeEvents | ChangeRequests
)

// Has reports whether c holds any bit of other.
func (c Change) Has(other Change) bool { return c&other != 0 }

// Notifier fans Changes out to watchers, coalescing: Notify never blocks,
// and a watcher that is slow to receive gets one value holding every change
// since it last received. HistoryStore embeds one to implement Reader.Watch; cmd/web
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
// Events

// EventKind is what happened. The string is stored in snapshots: never
// rename one.
type EventKind string

// The kinds, with the Event fields each one sets besides At and Kind.
// Transitions are produced by EventDetector (debounced: DebounceSamples in a
// row); the others are recorded by the UI.
const (
	EventHostnameDown     EventKind = "hostname.down"            // Hostname, Hop (the failing hop), Message (the check's)
	EventHostnameUp       EventKind = "hostname.up"              // Hostname
	EventTunnelDown       EventKind = "tunnel.down"              //
	EventTunnelUp         EventKind = "tunnel.up"                //
	EventCertRenewed      EventKind = "certificate.renewed"      // Hostname, Expiry (the new one): the expiry jumped forward
	EventCertNotRenewing  EventKind = "certificate.not_renewing" // Hostname, Expiry: project.CertificateLate
	EventDNSChanged       EventKind = "dns.changed"              // Hostname, Addrs (the new answer; nil when it no longer resolves)
	EventEdgeFilesChanged EventKind = "edge.files_changed"       // Files: edge bundle files changed at home, waiting to be copied
	EventEdgeFilesCopied  EventKind = "edge.files_copied"        // Files, By: marked copied by the user, an SSH push or the poll
	EventEdgeFilesSeen    EventKind = "edge.files_seen"          // Files, By: marked copied because home observed their effect
	EventOperation        EventKind = "operation"                // Operation, OK, Message: an operation finished
	EventApplied          EventKind = "config.applied"           // Message: a change to hearthgate.yml was applied
	EventManyRefused      EventKind = "requests.refused"         // Hostname, Count, Usual: far more requests refused in an hour than usual (surge.go)
	EventManyMissing      EventKind = "requests.missing"         // the same for pages that don't exist
)

// DebounceSamples is how many samples in a row it takes to change a state:
// two failed probes before "down", two good ones before "up".
const DebounceSamples = 2

// Category groups event kinds for Activity's filters.
type Category string

const (
	CategoryProblems     Category = "problems"     // hostnames and the tunnel, down and back up; surges
	CategoryChanges      Category = "changes"      // DNS, edge files, applied config
	CategoryOperations   Category = "operations"   // operations run from the UI
	CategoryCertificates Category = "certificates" // renewals and certificates not renewing
)

// Category returns the filter k belongs to; "" for an unknown kind.
func (k EventKind) Category() Category {
	switch k {
	case EventHostnameDown, EventHostnameUp, EventTunnelDown, EventTunnelUp, EventManyRefused, EventManyMissing:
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
// Message is written by the producer from trusted values (config, check
// wording), never from edge output; pages still escape it.
type Event struct {
	At        time.Time   `json:"at"`
	Kind      EventKind   `json:"kind"`
	Hostname  string      `json:"hostname,omitempty"`
	Hop       project.Hop `json:"hop,omitempty"`
	Message   string      `json:"message,omitempty"`
	Expiry    time.Time   `json:"expiry,omitzero"`
	Addrs     []string    `json:"addrs,omitempty"`
	Files     []string    `json:"files,omitempty"` // paths relative to edge.ssh.dir, sorted
	By        string      `json:"by,omitempty"`    // who or what marked files: "user", "push", "poll", or observed "handshake", "port", "agent"
	Operation string      `json:"operation,omitempty"`
	OK        bool        `json:"ok,omitempty"`
	Count     int         `json:"count,omitempty"` // requests in the hour before At
	Usual     int         `json:"usual,omitempty"` // in the usual busiest hour
}

// ---------------------------------------------------------------------------
// Settings and Control: the sampler as the UI sees it.

// The choices Settings → Monitoring offers, and the defaults.
const (
	DefaultProbeInterval    = time.Minute     // 30 s, 1 min or 5 min
	DefaultEdgePollInterval = 5 * time.Minute // 1, 5 or 15 min, or 0: only when asked
	DefaultHistoryDays      = 90              // 30 or 90
)

// Settings are the monitoring settings kept in the data directory (not
// hearthgate.yml) and applied without a restart.
type Settings struct {
	ProbeInterval    time.Duration // 30 s, 1 min or 5 min
	EdgePollInterval time.Duration // 1, 5 or 15 min; 0 polls only when asked (Control.Kick) and after operations
	HistoryDays      int           // 30 or 90: how long hourly slots and events are kept
	// HandshakeOnly lists hostnames probed with a TLS handshake only, no
	// HTTP request, sorted. Hostnames no longer published are ignored.
	HandshakeOnly []string

	// TrafficAllowance is what the VPS's provider includes a month, in bytes;
	// 0 when the user hasn't said. TrafficBoth counts what the VPS receives
	// too, not only what it sends. TrafficDay is the day of the month the
	// count starts over, 1 to 28; 0 is the 1st.
	TrafficAllowance uint64
	TrafficBoth      bool
	TrafficDay       int
}

// MaxTrafficAllowance is the most TrafficAllowance can be: 10^18 bytes.
const MaxTrafficAllowance = 1e18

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
	if s.TrafficAllowance > MaxTrafficAllowance {
		return fmt.Errorf("a traffic allowance of %d bytes: at most %d", s.TrafficAllowance, uint64(MaxTrafficAllowance))
	}
	if s.TrafficDay < 0 || s.TrafficDay > 28 {
		return fmt.Errorf("traffic counted from day %d: choose 1 to 28", s.TrafficDay)
	}
	return nil
}

// Source names one of the sampler's sources, for Control.Kick.
type Source string

const (
	SourceProbe   Source = "probe"   // every published hostname
	SourceGateway Source = "gateway" // the probes through home WireGuard
	SourceEdge    Source = "edge"    // the SSH poll; does nothing without edge.ssh
	// SourceRequests is the request log; does nothing while requests aren't
	// counted.
	SourceRequests Source = "requests"
)

// Control is the sampler as the pages see it. Sampler implements it;
// operations kick the edge poll and the probe after running, the setup install
// step kicks sources while it watches for the edge, and pages read and change
// Settings. Implementations are safe for concurrent use.
type Control interface {
	Settings() Settings
	// SetSettings validates s, saves it to the data directory and applies it
	// from the next tick. On an error nothing changes.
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

// OpLock is the one operation lock: the UI holds it for each operation (one
// operation at a time), and the edge poll takes it around each SSH use, so a
// poll never interleaves with a push or a restart. cmd/web creates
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

// TryLock takes the lock if it is free and reports whether it did. Operations
// use it to refuse a second operation instead of queueing it.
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

// ErrNoSSH is what EdgePoll.Poll returns, without running anything, when
// edge.ssh is unset.
var ErrNoSSH = errors.New("edge.ssh is not set")
