package monitor

import (
	"context"
	"errors"
	"io/fs"
	"log"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

// KickMinGap is the least time between two kicked runs of one source
// (Control.Kick): a kick sooner after the previous run waits until then.
const KickMinGap = 5 * time.Second

// edgeCloseTimeout bounds closing the shared SSH connection (EdgePoller.Close),
// which waits for the OpLock.
const edgeCloseTimeout = 30 * time.Second

// SamplerOptions configure NewSampler.
type SamplerOptions struct {
	// Store is where samples go; required. When it also has
	// SetHistoryDays(int) (*HistoryStore does), history-length changes are
	// applied to it.
	Store Store
	// Config returns the current hearthgate.yml, read on every run of every
	// source; required. While it fails (not set up yet) nothing is sampled.
	Config func() (*config.Settings, error)

	// The sources. A nil one is not run.
	Probe   Probe
	Gateway GatewayStatus
	// Edge is the SSH poll. When it also has Close(context.Context) error
	// (*EdgePoller does), it is closed, ending the shared SSH connection,
	// when edge.ssh changes and when Run returns.
	Edge EdgePoll
	// EdgePaths returns the edge bundle's paths to checksum (EdgePoll.Poll).
	EdgePaths func() []string
	// Requests is the request log. Counting returns the hostnames whose
	// requests Caddy logs now, none while they aren't counted.
	Requests RequestLog
	Counting func() []string

	// SettingsRoot is the data directory, where the settings live
	// (SettingsName). Nil keeps them in memory only.
	SettingsRoot *os.Root

	// Clock is the sampler's time; SystemClock when nil.
	Clock Clock
	// Logf receives the sampler's log lines; log.Printf when nil.
	Logf func(format string, args ...any)
}

// Sampler runs every source at its cadence and feeds the store and the
// event detector, from Run until its context ends, whether or not anyone is
// signed in. Only the edge poll takes the OpLock (inside EdgePoll), so
// the probes keep running during operations. It is the
// Control the pages use, and safe for concurrent use.
type Sampler struct {
	o      SamplerOptions
	clock  Clock
	logf   func(string, ...any)
	events *EventDetector

	kicks map[Source]chan struct{}

	// saveMu serialises the settings writers (SetSettings, Update, the
	// HandshakeOnly prune), so the file is written without holding mu.
	// Lock order: saveMu, then mu.
	saveMu sync.Mutex

	mu        sync.Mutex
	settings  Settings
	loadErr   error
	changed   chan struct{}     // closed and replaced when settings change
	gen       uint64            // counts settings changes
	armed     map[Source]uint64 // per running loop, the gen its timer was last armed under (tests wait on it)
	published []string          // hostnames last seen in the config, for Retain
	ssh       string            // cfg.SSHTarget() last seen
	sawConfig bool
	cfg       *config.Settings  // the config last read
	errs      map[string]string // the last error logged per source, so a streak logs once

	// Only runRequests uses these. The request log was read up to readTo, for
	// counted; zero when that isn't known, or it isn't counted. offAt is when
	// it was last found off, and offRuns how often since it was on.
	readTo, offAt time.Time
	counted       []string
	offRuns       int
	surgesAt      time.Time // checkSurges' last look

	wg sync.WaitGroup // background work started outside the loops (closing the shared SSH connection)
}

var _ Control = (*Sampler)(nil)

// NewSampler returns a sampler with the settings loaded from
// o.SettingsRoot. A settings file that can't be used starts from the
// defaults; SettingsError says why. The store gets the history length now.
func NewSampler(o SamplerOptions) (*Sampler, error) {
	if o.Store == nil || o.Config == nil {
		return nil, errors.New("sampler: Store and Config are required")
	}
	s := &Sampler{
		o:       o,
		clock:   o.Clock,
		logf:    o.Logf,
		events:  NewEventDetector(o.Store),
		changed: make(chan struct{}),
		errs:    map[string]string{},
		kicks:   map[Source]chan struct{}{},
		armed:   map[Source]uint64{},
	}
	if s.clock == nil {
		s.clock = SystemClock
	}
	if s.logf == nil {
		s.logf = log.Printf
	}
	for _, src := range []Source{SourceProbe, SourceGateway, SourceEdge, SourceRequests} {
		s.kicks[src] = make(chan struct{}, 1)
	}
	s.settings = DefaultSettings()
	if o.SettingsRoot != nil {
		s.settings, s.loadErr = LoadSettings(o.SettingsRoot)
		if s.loadErr != nil {
			s.logf("monitor: using the default monitoring settings: %v", s.loadErr)
		}
	}
	s.applyHistoryDays(s.settings.HistoryDays)
	return s, nil
}

// SettingsError is why the settings file was not used at start, or nil.
func (s *Sampler) SettingsError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadErr
}

// Settings implements Control.
func (s *Sampler) Settings() Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.settings
	st.HandshakeOnly = slices.Clone(st.HandshakeOnly)
	return st
}

// SetSettings implements Control: it normalizes st, saves it to the data
// directory, then applies it at once: the cadences re-arm from each source's
// last run, and the store keeps the new history length.
func (s *Sampler) SetSettings(st Settings) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	return s.set(st)
}

// Update implements Control: f edits a copy of the current settings with
// the other settings writers held off, then the result is saved and applied
// like SetSettings, so overlapping updates can't revert each other.
func (s *Sampler) Update(f func(*Settings) error) error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	st := s.settings
	s.mu.Unlock()
	st.HandshakeOnly = slices.Clone(st.HandshakeOnly)
	if err := f(&st); err != nil {
		return err
	}
	return s.set(st)
}

// set is SetSettings with s.saveMu held: the file is written, and the store
// told the history length, outside s.mu, which the loops take.
func (s *Sampler) set(st Settings) error {
	st, err := st.Normalize()
	if err != nil {
		return err
	}
	if s.o.SettingsRoot != nil {
		if err := SaveSettings(s.o.SettingsRoot, st); err != nil {
			return err
		}
	}
	s.mu.Lock()
	days := s.settings.HistoryDays
	s.settings, s.loadErr = st, nil
	close(s.changed)
	s.changed = make(chan struct{})
	s.gen++
	s.mu.Unlock()
	if st.HistoryDays != days {
		s.applyHistoryDays(st.HistoryDays)
	}
	return nil
}

func (s *Sampler) applyHistoryDays(days int) {
	if h, ok := s.o.Store.(interface{ SetHistoryDays(int) }); ok {
		h.SetHistoryDays(days)
	}
}

// Kick implements Control.
func (s *Sampler) Kick(src Source) {
	if src == SourceGateway {
		if inv, ok := s.o.Gateway.(interface{ InvalidateAgents() }); ok {
			inv.InvalidateAgents()
		}
	}
	if ch, ok := s.kicks[src]; ok {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// ResetHistory implements Control.
func (s *Sampler) ResetHistory() error {
	s.o.Store.Reset()
	s.events.Reset()
	return nil
}

// AgentPorts returns the agent listen ports of the config last read, for
// PathProberOptions.AgentPorts. Nil before the first config was read.
func (s *Sampler) AgentPorts() []int {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	if cfg == nil {
		return nil
	}
	ports := make([]int, 0, len(cfg.Agents))
	for _, a := range cfg.Agents {
		ports = append(ports, a.Port)
	}
	return ports
}

// Run samples until ctx ends, then closes the shared SSH connection and
// returns once every source has stopped. Call it once.
func (s *Sampler) Run(ctx context.Context) {
	now := s.clock.Now()
	s.events.Resume(s.o.Store.Events(time.Time{}, now.Add(maxFutureSkew)))

	var loops sync.WaitGroup
	start := func(src Source, ok bool, run func(context.Context)) {
		if ok {
			loops.Go(func() { s.loop(ctx, src, run) })
		}
	}
	start(SourceProbe, s.o.Probe != nil, s.runProbes)
	start(SourceGateway, s.o.Gateway != nil, s.runGateway)
	start(SourceEdge, s.o.Edge != nil, s.runEdge)
	start(SourceRequests, s.o.Requests != nil && s.o.Counting != nil, s.runRequests)
	loops.Wait()
	s.mu.Lock()
	clear(s.armed)
	s.mu.Unlock()

	s.closeEdge(context.WithoutCancel(ctx))
	s.wg.Wait()
}

// loop runs src at once (unless it runs only when asked), then every
// cadence from the start of the previous run, and as soon as it can after a
// kick (KickMinGap after the previous run at the earliest). A run that takes
// longer than the cadence delays the next one; runs never overlap, and a
// late run doesn't make the following ones bunch up.
func (s *Sampler) loop(ctx context.Context, src Source, run func(context.Context)) {
	// A zero timer is never registered as a waiter, so a fake clock's
	// BlockUntil counts only armed loops.
	t := s.clock.NewTimer(0)
	t.Stop()
	defer t.Stop()
	var last time.Time // the start of the previous run
	kicked := false
	for {
		s.mu.Lock()
		every := s.interval(src)
		changed, gen := s.changed, s.gen
		s.mu.Unlock()

		now := s.clock.Now()
		armed, d := false, time.Duration(0)
		if every > 0 {
			armed = true
			if !last.IsZero() {
				d = last.Add(every).Sub(now)
			}
		}
		if kicked {
			k := time.Duration(0)
			if !last.IsZero() {
				k = last.Add(Scaled(KickMinGap)).Sub(now)
			}
			if !armed || k < d {
				d = k
			}
			armed = true
		}
		if armed {
			t.Reset(d)
		} else {
			t.Stop()
		}
		s.mu.Lock()
		s.armed[src] = gen
		s.mu.Unlock()

		select {
		case <-ctx.Done():
			return
		case <-s.kicks[src]:
			kicked = true
			continue
		case <-changed:
			continue
		case fired := <-t.C():
			// Keep to the cadence's grid: the next run is due a cadence after
			// this one was due, unless this one is a whole cadence late (a
			// run overran it) or was kicked.
			now := s.clock.Now()
			if kicked || every <= 0 || now.Sub(fired) >= every || fired.After(now) {
				fired = now
			}
			last, kicked = fired, false
		}
		run(ctx)
	}
}

// interval is src's cadence under the current settings; 0 runs it only when
// kicked. Call with mu held.
func (s *Sampler) interval(src Source) time.Duration {
	switch src {
	case SourceProbe:
		return Scaled(s.settings.ProbeInterval)
	case SourceGateway:
		return GatewayStatusInterval
	case SourceEdge:
		return Scaled(s.settings.EdgePollInterval)
	case SourceRequests:
		return Scaled(RequestLogInterval)
	}
	return 0
}

// config reads the current config, and acts on what changed since the last
// read: hostnames no longer published are forgotten by the detector, and a
// change of edge.ssh closes the shared SSH connection (switching SSH off
// leaves Poll running nothing, and a different login must not reuse the old
// connection).
func (s *Sampler) config(ctx context.Context) *config.Settings {
	cfg, err := s.o.Config()
	if err != nil || cfg == nil {
		if err == nil {
			err = errors.New("no configuration")
		}
		if !errors.Is(err, fs.ErrNotExist) {
			s.report("config", err)
		}
		return nil
	}
	s.report("config", nil)
	published := make([]string, 0, len(cfg.Publish))
	for _, p := range cfg.Publish {
		published = append(published, p.Hostname)
	}
	ssh := cfg.SSHTarget()
	s.mu.Lock()
	retain := s.sawConfig && !slices.Equal(published, s.published)
	sshChanged := s.sawConfig && ssh != s.ssh
	s.published, s.ssh, s.sawConfig, s.cfg = published, ssh, true, cfg
	s.mu.Unlock()
	s.pruneHandshakeOnly(published)
	if retain {
		s.events.Retain(published)
	}
	if sshChanged {
		s.wg.Go(func() { s.closeEdge(context.WithoutCancel(ctx)) })
	}
	return cfg
}

// closeEdge closes the edge poll's shared SSH connection, if it has one.
func (s *Sampler) closeEdge(ctx context.Context) {
	c, ok := s.o.Edge.(interface{ Close(context.Context) error })
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, edgeCloseTimeout)
	defer cancel()
	if err := c.Close(ctx); err != nil {
		s.logf("monitor: ending the edge's SSH connection: %v", err)
	}
}

// report logs the first error of a streak for key, and once when it ends.
func (s *Sampler) report(key string, err error) {
	s.mu.Lock()
	prev, had := s.errs[key]
	switch {
	case err == nil && had:
		delete(s.errs, key)
	case err != nil && prev != err.Error():
		s.errs[key] = err.Error()
	default:
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	if err != nil {
		s.logf("monitor: %s: %v", key, err)
	} else {
		s.logf("monitor: %s: working again", key)
	}
}

// pruneHandshakeOnly drops HandshakeOnly entries for hostnames no longer
// published, so a hostname added again later is probed in full, not silently
// TLS-only. The pruned settings are saved too (outside s.mu), unless the
// settings file was ignored at start (that file is left as it is; the prune
// then stays in memory).
func (s *Sampler) pruneHandshakeOnly(published []string) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	st, save := s.settings, s.o.SettingsRoot != nil && s.loadErr == nil
	s.mu.Unlock()
	keep := make([]string, 0, len(st.HandshakeOnly))
	for _, h := range st.HandshakeOnly {
		if slices.ContainsFunc(published, func(p string) bool { return strings.EqualFold(p, h) }) {
			keep = append(keep, h)
		}
	}
	if len(keep) == len(st.HandshakeOnly) {
		return
	}
	st.HandshakeOnly = keep
	if save {
		if err := SaveSettings(s.o.SettingsRoot, st); err != nil {
			s.logf("monitor: couldn't save the pruned settings: %v", err)
		}
	}
	s.mu.Lock()
	s.settings = st
	s.mu.Unlock()
}

// runProbes probes every published hostname at once (each probe waits its
// own jitter first) and records each sample as it arrives.
func (s *Sampler) runProbes(ctx context.Context) {
	cfg := s.config(ctx)
	if cfg == nil {
		return
	}
	ho := s.Settings().HandshakeOnly
	var wg sync.WaitGroup
	for _, p := range cfg.Publish {
		t := ProbeTarget{Hostname: p.Hostname, HandshakeOnly: slices.Contains(ho, strings.ToLower(p.Hostname))}
		wg.Go(func() {
			smp := s.o.Probe.Probe(ctx, cfg, t)
			if ctx.Err() != nil {
				return
			}
			s.o.Store.AddProbe(smp)
			s.events.Probe(cfg, smp)
		})
	}
	wg.Wait()
}

// runGateway probes the path through home WireGuard. A probe that couldn't
// run (gateway didn't resolve) is recorded, as an unknown tunnel, and
// logged once per streak. Without a configuration nothing runs (before
// setup there is no tunnel to probe).
func (s *Sampler) runGateway(ctx context.Context) {
	if s.config(ctx) == nil {
		return
	}
	g, err := s.o.Gateway.Read(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		s.report(string(SourceGateway), err)
		return
	}
	var probeErr error
	if g.Tunnel.Result == PathError {
		probeErr = errors.New("probing the tunnel: " + g.Tunnel.Detail)
	}
	s.report(string(SourceGateway), probeErr)
	s.o.Store.AddGateway(g)
	s.events.Gateway(g)
}

// runEdge polls the edge over SSH; without edge.ssh nothing runs. A failed
// poll records nothing: the last sample stays until it goes stale.
func (s *Sampler) runEdge(ctx context.Context) {
	cfg := s.config(ctx)
	if cfg == nil {
		return
	}
	var paths []string
	if s.o.EdgePaths != nil {
		paths = s.o.EdgePaths()
	}
	e, err := s.o.Edge.Poll(ctx, cfg, paths)
	if ctx.Err() != nil {
		return
	}
	if errors.Is(err, ErrNoSSH) {
		s.report(string(SourceEdge), nil)
		return
	}
	s.report(string(SourceEdge), err)
	if err == nil {
		s.o.Store.AddEdge(e)
	}
}

// lastRequestReads is how many more times the log is read once it is off: for
// what came since the last read, and what Caddy finished as it reloaded.
const lastRequestReads = 2

// runRequests counts what Caddy logged since the last run, and, on the first
// one, since Hearthgate last ran. While requests aren't logged nothing is
// recorded: that time stays unknown.
func (s *Sampler) runRequests(ctx context.Context) {
	if s.config(ctx) == nil {
		return
	}
	hosts := s.o.Counting()
	if len(hosts) > 0 {
		s.counted, s.offRuns = hosts, 0
	} else {
		if s.readTo.IsZero() || s.offRuns >= lastRequestReads {
			s.readTo, s.offAt = time.Time{}, s.clock.Now()
			s.o.Store.StopRequests()
			return
		}
		s.offRuns++
		hosts = s.counted
	}
	defer func() {
		if ctx.Err() == nil {
			s.checkSurges(hosts)
		}
	}()
	after := s.o.Store.RequestsReadTo()
	if s.offAt.After(after) {
		after = s.offAt // turned on since
	} else if s.readTo.IsZero() {
		s.readTo = after
	}
	for {
		now := s.clock.Now()
		b, err := s.o.Requests.Collect(ctx, hosts, after)
		if ctx.Err() == nil {
			s.report(string(SourceRequests), err)
		}
		to := now
		if b.Last.After(to) || b.More || err != nil {
			to = b.Last // no further than what was read
		}
		if b.Gap.After(s.readTo) && !s.readTo.IsZero() {
			s.readTo = b.Gap
		}
		if !to.IsZero() {
			s.o.Store.AddRequests(s.readTo, to, hosts, b.Samples)
			s.readTo = to
		}
		if !b.More || err != nil || ctx.Err() != nil {
			return
		}
	}
}
