package fake

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
)

// Probe is a monitor.Probe that returns what Set gave it for each hostname.
// A hostname with nothing set is up, with no times.
type Probe struct {
	// Clock, when set, stamps samples whose At is zero.
	Clock monitor.Clock

	mu      sync.Mutex
	results map[string]monitor.ProbeSample
	calls   []monitor.ProbeTarget
}

var _ monitor.Probe = (*Probe)(nil)

// Set makes later probes of s.Hostname return s.
func (p *Probe) Set(s monitor.ProbeSample) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.results == nil {
		p.results = map[string]monitor.ProbeSample{}
	}
	p.results[s.Hostname] = s
}

// Probe returns the sample set for t.Hostname, with Hostname and
// HandshakeOnly taken from t.
func (p *Probe) Probe(ctx context.Context, cfg *config.Config, t monitor.ProbeTarget) monitor.ProbeSample {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, t)
	s, ok := p.results[t.Hostname]
	if !ok {
		s = monitor.ProbeSample{Up: true}
	}
	s.Hostname, s.HandshakeOnly = t.Hostname, t.HandshakeOnly
	if s.At.IsZero() && p.Clock != nil {
		s.At = p.Clock.Now()
	}
	return s
}

// Calls returns every target probed so far, in order.
func (p *Probe) Calls() []monitor.ProbeTarget {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.calls)
}

// GatewayStatus is a monitor.GatewayStatus that returns what Set gave it.
// Until Set is called, Read returns an error, like a missing status file.
type GatewayStatus struct {
	mu     sync.Mutex
	set    bool
	sample monitor.GatewaySample
	err    error
	reads  int
}

var _ monitor.GatewayStatus = (*GatewayStatus)(nil)

// ErrNoStatusFile is what GatewayStatus.Read returns before Set.
var ErrNoStatusFile = errors.New("fake: no status file")

// Set makes later reads return s and err.
func (g *GatewayStatus) Set(s monitor.GatewaySample, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.set, g.sample, g.err = true, s, err
}

// Read returns what Set gave it.
func (g *GatewayStatus) Read(ctx context.Context) (monitor.GatewaySample, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.reads++
	if !g.set {
		return monitor.GatewaySample{}, ErrNoStatusFile
	}
	if g.err != nil {
		return monitor.GatewaySample{}, g.err
	}
	s := g.sample
	s.Agents = slices.Clone(s.Agents)
	return s, nil
}

// Reads returns how many times Read was called.
func (g *GatewayStatus) Reads() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reads
}

// AccessLog is a monitor.AccessLog that hands out queued samples: each
// Collect returns everything queued since the previous one.
type AccessLog struct {
	mu     sync.Mutex
	queued []monitor.TrafficSample
	err    error
}

var _ monitor.AccessLog = (*AccessLog)(nil)

// Queue adds samples for the next Collect.
func (a *AccessLog) Queue(s ...monitor.TrafficSample) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.queued = append(a.queued, s...)
}

// Fail makes the next Collect return err (and nothing); nil clears it.
func (a *AccessLog) Fail(err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.err = err
}

// Collect returns and forgets the queued samples, or the error set by Fail.
func (a *AccessLog) Collect(ctx context.Context, cfg *config.Config) ([]monitor.TrafficSample, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.err; err != nil {
		a.err = nil
		return nil, err
	}
	out := a.queued
	a.queued = nil
	return out, nil
}

// EdgePoll is a monitor.EdgePoll that returns what Set gave it. Like the
// real one, it returns monitor.ErrNoSSH when cfg.SSH is empty, and takes
// Lock, when set, for the length of the call.
type EdgePoll struct {
	Lock *monitor.OpLock

	mu     sync.Mutex
	sample monitor.EdgeSample
	err    error
	paths  [][]string
}

var _ monitor.EdgePoll = (*EdgePoll)(nil)

// Set makes later polls return s and err.
func (e *EdgePoll) Set(s monitor.EdgeSample, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sample, e.err = s, err
}

// Poll returns what Set gave it.
func (e *EdgePoll) Poll(ctx context.Context, cfg *config.Config, paths []string) (monitor.EdgeSample, error) {
	if cfg == nil || cfg.SSH == "" {
		return monitor.EdgeSample{}, monitor.ErrNoSSH
	}
	if e.Lock != nil {
		if err := e.Lock.Lock(ctx); err != nil {
			return monitor.EdgeSample{}, err
		}
		defer e.Lock.Unlock()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.paths = append(e.paths, slices.Clone(paths))
	if e.err != nil {
		return monitor.EdgeSample{}, e.err
	}
	return copyEdge(e.sample), nil
}

// Polls returns the paths of every poll that ran, in order.
func (e *EdgePoll) Polls() [][]string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.paths)
}

func copyEdge(s monitor.EdgeSample) monitor.EdgeSample {
	if s.Files != nil {
		files := make(map[string]string, len(s.Files))
		for k, v := range s.Files {
			files[k] = v
		}
		s.Files = files
	}
	s.Containers = slices.Clone(s.Containers)
	return s
}
