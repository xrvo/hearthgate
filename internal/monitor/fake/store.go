package fake

import (
	"context"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// Store is a monitor.Store that keeps what it is given and aggregates
// nothing. Pages, MapState and the SSE hub test against it with SetSeries for
// the charts and the Add methods for the latest samples and events.
//
// Range lays out the same grid of points the real store does, and fills each
// point with the last point given to SetSeries whose T falls in that step;
// steps with none have N 0.
type Store struct {
	monitor.Notifier

	mu      sync.Mutex
	probes  map[string]monitor.ProbeSample
	gateway *monitor.GatewaySample
	edge    *monitor.EdgeSample
	series  map[monitor.Series][]monitor.Point
	events  []monitor.Event
	resets  int

	requests []monitor.RequestSample
	readTo   time.Time
}

var _ monitor.Store = (*Store)(nil)

// SetSeries replaces the stored points of s. It notifies nothing: call it
// before the code under test reads.
func (st *Store) SetSeries(s monitor.Series, points []monitor.Point) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.series == nil {
		st.series = map[monitor.Series][]monitor.Point{}
	}
	p := slices.Clone(points)
	sort.SliceStable(p, func(i, j int) bool { return p[i].T.Before(p[j].T) })
	st.series[s] = p
}

// AddProbe keeps s as the latest for its hostname.
func (st *Store) AddProbe(s monitor.ProbeSample) {
	st.mu.Lock()
	if st.probes == nil {
		st.probes = map[string]monitor.ProbeSample{}
	}
	st.probes[s.Hostname] = s
	st.mu.Unlock()
	st.Notify(monitor.ChangeProbe)
}

// AddGateway keeps s as the latest.
func (st *Store) AddGateway(s monitor.GatewaySample) {
	st.mu.Lock()
	s.Agents = slices.Clone(s.Agents)
	st.gateway = &s
	st.mu.Unlock()
	st.Notify(monitor.ChangeGateway)
}

// AddEdge keeps s as the latest.
func (st *Store) AddEdge(s monitor.EdgeSample) {
	s = copyEdge(s)
	st.mu.Lock()
	st.edge = &s
	st.mu.Unlock()
	st.Notify(monitor.ChangeEdge)
}

// AddRequests keeps to and the samples (Requests).
func (st *Store) AddRequests(_, to time.Time, _ []string, samples []monitor.RequestSample) {
	st.mu.Lock()
	st.readTo = to
	st.requests = append(st.requests, samples...)
	st.mu.Unlock()
	st.Notify(monitor.ChangeRequests)
}

// StopRequests forgets the last AddRequests' to.
func (st *Store) StopRequests() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.readTo = time.Time{}
}

// Requests returns the samples given to AddRequests.
func (st *Store) Requests() []monitor.RequestSample {
	st.mu.Lock()
	defer st.mu.Unlock()
	return slices.Clone(st.requests)
}

// RequestsReadTo is the to of the last AddRequests.
func (st *Store) RequestsReadTo() time.Time {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.readTo
}

// AddEvent keeps e.
func (st *Store) AddEvent(e monitor.Event) {
	st.mu.Lock()
	st.events = append(st.events, e)
	st.mu.Unlock()
	st.Notify(monitor.ChangeEvents)
}

// Reset forgets everything, SetSeries included.
func (st *Store) Reset() {
	st.mu.Lock()
	st.probes, st.gateway, st.edge, st.series, st.events = nil, nil, nil, nil, nil
	st.requests, st.readTo = nil, time.Time{}
	st.resets++
	st.mu.Unlock()
	st.Notify(monitor.ChangeAll)
}

// Resets returns how many times Reset was called.
func (st *Store) Resets() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.resets
}

// LatestProbe returns the last sample added for hostname.
func (st *Store) LatestProbe(hostname string) (monitor.ProbeSample, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	s, ok := st.probes[hostname]
	s.DNSAddrs = slices.Clone(s.DNSAddrs)
	if s.Finding != nil {
		f := *s.Finding
		f.Hints = slices.Clone(f.Hints)
		s.Finding = &f
	}
	return s, ok
}

// LatestGateway returns the last sample added.
func (st *Store) LatestGateway() (monitor.GatewaySample, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.gateway == nil {
		return monitor.GatewaySample{}, false
	}
	s := *st.gateway
	s.Agents = slices.Clone(s.Agents)
	return s, true
}

// LatestEdge returns the last sample added.
func (st *Store) LatestEdge() (monitor.EdgeSample, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.edge == nil {
		return monitor.EdgeSample{}, false
	}
	return copyEdge(*st.edge), true
}

// Range returns the grid the real store would, filled from SetSeries (see
// Store), with the same argument checks.
func (st *Store) Range(s monitor.Series, from, to time.Time, step time.Duration) []monitor.Point {
	if step <= 0 || step%time.Minute != 0 || !to.After(from) {
		return nil
	}
	n := int((to.Sub(from) + step - 1) / step)
	if n > monitor.MaxRangePoints {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	out := make([]monitor.Point, n)
	for i := range out {
		out[i].T = from.Add(time.Duration(i) * step)
	}
	index := func(t time.Time) (int, bool) {
		if t.Before(from) || !t.Before(to) {
			return 0, false
		}
		return int(t.Sub(from) / step), true
	}
	for _, p := range st.series[s] {
		if i, ok := index(p.T); ok {
			out[i].V, out[i].N = p.V, p.N
		}
	}
	return out
}

// Events returns the events added with At in [from, to), oldest first.
func (st *Store) Events(from, to time.Time) []monitor.Event {
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []monitor.Event
	for _, e := range st.events {
		if !e.At.Before(from) && e.At.Before(to) {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

// Watch is the embedded Notifier's.
func (st *Store) Watch(ctx context.Context) <-chan monitor.Change {
	return st.Notifier.Watch(ctx)
}

// Control is a monitor.Control that records what the pages ask of it.
type Control struct {
	// Store, when set, is Reset by ResetHistory.
	Store *Store
	// Err, when set, is returned by SetSettings and ResetHistory, which then
	// change nothing.
	Err error

	mu       sync.Mutex
	settings *monitor.Settings
	kicks    []monitor.Source
}

var _ monitor.Control = (*Control)(nil)

// Settings returns the last settings set, or the defaults.
func (c *Control) Settings() monitor.Settings {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.settings == nil {
		return monitor.DefaultSettings()
	}
	s := *c.settings
	s.HandshakeOnly = slices.Clone(s.HandshakeOnly)
	return s
}

// SetSettings validates s like the real one, then keeps it.
func (c *Control) SetSettings(s monitor.Settings) error {
	if c.Err != nil {
		return c.Err
	}
	if err := s.Validate(); err != nil {
		return err
	}
	s.HandshakeOnly = slices.Clone(s.HandshakeOnly)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.settings = &s
	return nil
}

// Update edits a copy of the current settings under the lock, and keeps it
// if it validates.
func (c *Control) Update(f func(*monitor.Settings) error) error {
	if c.Err != nil {
		return c.Err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	s := monitor.DefaultSettings()
	if c.settings != nil {
		s = *c.settings
	}
	s.HandshakeOnly = slices.Clone(s.HandshakeOnly)
	if err := f(&s); err != nil {
		return err
	}
	if err := s.Validate(); err != nil {
		return err
	}
	c.settings = &s
	return nil
}

// Kick records src.
func (c *Control) Kick(src monitor.Source) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.kicks = append(c.kicks, src)
}

// Kicks returns every source kicked so far, in order.
func (c *Control) Kicks() []monitor.Source {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.kicks)
}

// ResetHistory resets Store, when set.
func (c *Control) ResetHistory() error {
	if c.Err != nil {
		return c.Err
	}
	if c.Store != nil {
		c.Store.Reset()
	}
	return nil
}
