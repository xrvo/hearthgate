package monitor

import (
	"slices"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

// EventSink is where an EventDetector sends the events it finds. Recorder
// (and so Store and *HistoryStore) is one; the store keeps and persists them.
type EventSink interface {
	AddEvent(e Event)
}

// renewalJump is how far forward a certificate's expiry has to move to count
// as a renewal: more than any clock or rounding noise, less than any real
// renewal (Let's Encrypt renews about 30 days before a 90-day expiry).
const renewalJump = 24 * time.Hour

// EventDetector turns samples into transition events, debounced:
// a state changes only after DebounceSamples samples in a row agree, so one
// failed probe makes no incident and a flapping hostname makes no storm.
//
//   - hostname.down / hostname.up from ProbeSample.Up, with the failing hop
//     and the check's message from the sample's Finding;
//   - tunnel.down / tunnel.up from GatewaySample.TunnelUp, as the store's
//     tunnel series reads it;
//   - certificate.renewed when a hostname's certificate expiry moves forward
//     by more than renewalJump (not for tls.ca internal, whose short-lived
//     certificates renew several times a day);
//   - certificate.not_renewing once per certificate, when it has under
//     project.CertificateLate and tls.ca is letsencrypt (the
//     same rule as the checks);
//   - dns.changed when a hostname's public DNS answer changes.
//
// The first state seen after start sets a baseline and makes no event,
// except a hostname or the tunnel found down, which is an incident. Call
// Resume with the stored events first so a restart doesn't repeat them.
// Times are the samples' At (from the Clock); a transition's At is the first
// sample of the run that confirmed it. Samples older than the previous one
// for the same hostname (or the tunnel) are ignored.
//
// Usage: NewEventDetector(store), then Resume(store.Events(...)) once,
// then Probe(cfg, s) after each recorded ProbeSample and Gateway(g) after
// each recorded GatewaySample; Retain(published) when the config changes.
// It is safe for concurrent use.
type EventDetector struct {
	sink EventSink

	mu     sync.Mutex
	hosts  map[string]*hostEvents
	tunnel debounce[bool]
	tunAt  time.Time
}

type hostEvents struct {
	last time.Time // At of the latest sample used

	up debounce[bool]

	cert     debounce[time.Time]
	certCA   string    // tls.ca when cert's baseline was set
	notified time.Time // the expiry certificate.not_renewing was sent for

	dns debounce[[]string]
}

// NewEventDetector returns a detector that sends its events to sink.
func NewEventDetector(sink EventSink) *EventDetector {
	return &EventDetector{sink: sink, hosts: map[string]*hostEvents{}}
}

// Resume restores the states the stored events end in (oldest first, as
// Reader.Events returns them), so after a restart a hostname that was down
// and still is makes no second hostname.down, and a certificate already
// reported as not renewing isn't reported again.
func (d *EventDetector) Resume(events []Event) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, e := range events {
		switch e.Kind {
		case EventTunnelDown, EventTunnelUp:
			d.tunnel.set(e.Kind == EventTunnelUp)
		case EventHostnameDown, EventHostnameUp:
			if h := d.host(e.Hostname); h != nil {
				h.up.set(e.Kind == EventHostnameUp)
			}
		case EventCertNotRenewing:
			if h := d.host(e.Hostname); h != nil {
				h.notified = e.Expiry
			}
		case EventDNSChanged:
			if h := d.host(e.Hostname); h != nil {
				h.dns.set(slices.Clone(e.Addrs))
			}
		}
	}
}

// Retain forgets every hostname not in published, so one that is published
// again later starts from a new baseline.
func (d *EventDetector) Retain(published []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for name := range d.hosts {
		if !slices.Contains(published, name) {
			delete(d.hosts, name)
		}
	}
}

// Reset forgets all tracked state so ongoing incidents and baselines are
// re-established into a fresh history.
func (d *EventDetector) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	clear(d.hosts)
	d.tunnel = debounce[bool]{}
	d.tunAt = time.Time{}
}

// Probe feeds one probe of one hostname; cfg is the config it was probed
// with (only tls.ca is read).
func (d *EventDetector) Probe(cfg *config.Settings, s ProbeSample) {
	d.mu.Lock()
	h := d.host(s.Hostname)
	if h == nil || s.At.Before(h.last) {
		d.mu.Unlock()
		return
	}
	h.last = s.At
	var out []Event

	if changed, initial, at := h.up.feed(s.Up, s.At, boolEq); changed && !(initial && s.Up) {
		e := Event{At: at, Kind: EventHostnameUp, Hostname: s.Hostname}
		if !s.Up {
			e.Kind = EventHostnameDown
			if s.Finding != nil {
				e.Hop, e.Message = s.Finding.Hop, s.Finding.Message
			}
		}
		out = append(out, e)
	}

	out = append(out, h.certEvents(cfg, s)...)

	// DNSUnknown with no addresses is a probe that didn't look the name up.
	if s.DNS != DNSUnknown || len(s.DNSAddrs) > 0 {
		addrs := slices.Clone(s.DNSAddrs)
		if len(addrs) == 0 {
			addrs = nil
		}
		if changed, initial, at := h.dns.feed(addrs, s.At, slices.Equal[[]string]); changed && !initial {
			out = append(out, Event{At: at, Kind: EventDNSChanged, Hostname: s.Hostname, Addrs: slices.Clone(addrs)})
		}
	}
	d.mu.Unlock()
	d.send(out)
}

func (h *hostEvents) certEvents(cfg *config.Settings, s ProbeSample) []Event {
	if s.CertExpiry.IsZero() {
		return nil
	}
	// A certificate the probe failed on (wrong name, expired, untrusted) may
	// not be the hostname's own: its expiry says nothing about renewals.
	if f := s.Finding; f != nil && f.Hop == project.HopCertificate && f.Status == project.StatusFail {
		return nil
	}
	ca := ""
	if cfg != nil {
		ca = cfg.TLS.CA
	}
	if ca != h.certCA {
		// A different CA issues a different certificate: a new baseline,
		// not a renewal.
		h.cert = debounce[time.Time]{}
		h.certCA = ca
	}
	old, had := h.cert.cur, h.cert.have
	changed, _, at := h.cert.feed(s.CertExpiry, s.At, time.Time.Equal)
	if !h.cert.have {
		return nil
	}
	var out []Event
	expiry := h.cert.cur
	if changed && had && ca != config.CAInternal && expiry.Sub(old) > renewalJump {
		out = append(out, Event{At: at, Kind: EventCertRenewed, Hostname: s.Hostname, Expiry: expiry})
	}
	issued := s.CertIssued // the debounced expiry may be an earlier sample's
	if !s.CertExpiry.Equal(expiry) {
		issued = time.Time{}
	}
	if ca == config.CALetsEncrypt && project.CertificateLate(issued, expiry, s.At) && !h.notified.Equal(expiry) {
		h.notified = expiry
		out = append(out, Event{At: s.At, Kind: EventCertNotRenewing, Hostname: s.Hostname, Expiry: expiry})
	}
	return out
}

// Gateway feeds one round of probes through home WireGuard.
func (d *EventDetector) Gateway(g GatewaySample) {
	d.mu.Lock()
	if g.At.Before(d.tunAt) {
		d.mu.Unlock()
		return
	}
	d.tunAt = g.At
	up := g.TunnelUp()
	var out []Event
	if changed, initial, at := d.tunnel.feed(up, g.At, boolEq); changed && !(initial && up) {
		kind := EventTunnelDown
		if up {
			kind = EventTunnelUp
		}
		out = append(out, Event{At: at, Kind: kind})
	}
	d.mu.Unlock()
	d.send(out)
}

func (d *EventDetector) send(events []Event) {
	for _, e := range events {
		d.sink.AddEvent(e)
	}
}

// host returns name's state, creating it; nil for an unusable name.
func (d *EventDetector) host(name string) *hostEvents {
	if !validHostname(name) {
		return nil
	}
	h := d.hosts[name]
	if h == nil {
		h = &hostEvents{}
		d.hosts[name] = h
	}
	return h
}

func boolEq(a, b bool) bool { return a == b }

// debounce is a value that changes only after DebounceSamples samples in a
// row agree on a new one.
type debounce[T any] struct {
	have bool // cur is set
	cur  T

	cand  T         // the value the current run agrees on
	n     int       // the run's length; 0 when the last sample agreed with cur
	first time.Time // the run's first sample
}

// set makes v the state, as if confirmed, and drops any run.
func (b *debounce[T]) set(v T) {
	*b = debounce[T]{have: true, cur: v}
}

// feed adds one sample. changed is true when it confirms a new state;
// initial is then true when there was no state before, and at is when the
// run began.
func (b *debounce[T]) feed(v T, at time.Time, eq func(a, b T) bool) (changed, initial bool, since time.Time) {
	if b.have && eq(v, b.cur) {
		b.n = 0
		return false, false, time.Time{}
	}
	if b.n > 0 && eq(v, b.cand) {
		b.n++
	} else {
		b.cand, b.n, b.first = v, 1, at
	}
	if b.n < DebounceSamples {
		return false, false, time.Time{}
	}
	initial = !b.have
	since = b.first
	b.set(b.cand)
	return true, initial, since
}
