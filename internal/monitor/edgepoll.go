package monitor

// The edge poll: one SSH command, over a connection shared between polls, that
// returns everything the edge pages show about the VPS.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
)

// EdgePollTimeout bounds the SSH part of one poll, from when it holds the
// OpLock. A silent drop fails in about 30 s with the keep-alives.
const EdgePollTimeout = 40 * time.Second

// EdgePollMaxOutput is the most the edge may print to one poll, on each of
// standard output and standard error. A real answer is a few kilobytes.
const EdgePollMaxOutput = 1 << 20

// maxHandshakeAge is the oldest handshake taken as a reading; an older one
// comes from a clock or an answer that is wrong.
const maxHandshakeAge = 10 * 365 * 24 * time.Hour

// EdgePollConfig is what NewEdgePoller needs.
type EdgePollConfig struct {
	// Project is the project directory.
	Project *project.Project
	// Keys is where the poll's SSH client finds its key and known_hosts, as
	// for the operations.
	Keys project.KeySource
	// Lock is the one operation lock, shared with the UI's operations.
	Lock *OpLock
	// Clock stamps each sample; nil means the system clock.
	Clock Clock
}

// EdgePoller is the EdgePoll over SSH. Make one with NewEdgePoller and Close
// it at shutdown, or when SSH is switched off, to end the shared connection.
type EdgePoller struct {
	cfg     EdgePollConfig
	clock   Clock
	timeout time.Duration

	// last is the client of the last poll, which Close disconnects; used
	// only while holding cfg.Lock. The connection is remote's shared one,
	// which already ends itself when the key or known_hosts changes.
	last *remote.Client
}

var _ EdgePoll = (*EdgePoller)(nil)

// NewEdgePoller returns the edge poll. cfg.Project and cfg.Lock must be set.
func NewEdgePoller(cfg EdgePollConfig) *EdgePoller {
	clock := cfg.Clock
	if clock == nil {
		clock = SystemClock
	}
	return &EdgePoller{cfg: cfg, clock: clock, timeout: EdgePollTimeout}
}

// Poll runs EdgePollScript on the edge and parses its answer. It takes the
// OpLock first, waiting while an operation runs, and holds it while the
// command runs. See EdgePoll.
func (p *EdgePoller) Poll(ctx context.Context, cfg *config.Settings, paths []string) (EdgeSample, error) {
	if cfg == nil || cfg.Edge.SSH == nil {
		return EdgeSample{}, ErrNoSSH
	}
	if err := p.cfg.Lock.Lock(ctx); err != nil {
		return EdgeSample{}, err
	}
	defer p.cfg.Lock.Unlock()
	at := p.clock.Now()

	c := p.cfg.Project.Client(cfg, p.cfg.Keys, io.Discard)
	c.MaxOutput = EdgePollMaxOutput
	if p.last != nil && (p.last.Target != c.Target || p.last.Port != c.Port) {
		p.last.Disconnect() // the edge moved: end the old connection now
	}
	p.last = c
	runCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	st, err := project.PollEdge(runCtx, c, cfg, paths)
	if err != nil {
		return EdgeSample{}, fmt.Errorf("edge poll: %w", err)
	}
	smp := sampleOf(at, st, paths)
	smp.Source = pollSource(c)
	return smp, nil
}

// Close ends the shared connection. It waits for the OpLock, or returns
// ctx's error without closing.
func (p *EdgePoller) Close(ctx context.Context) error {
	if err := p.cfg.Lock.Lock(ctx); err != nil {
		return err
	}
	defer p.cfg.Lock.Unlock()
	if p.last != nil {
		p.last.Disconnect()
		p.last = nil
	}
	return nil
}

// pollSource is EdgeSample.Source for c's target.
func pollSource(c *remote.Client) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s\n%d", c.Target, c.Port))
	return hex.EncodeToString(sum[:8])
}

// sampleOf turns a parsed answer into a sample, keeping only the requested
// files and well-formed checksums.
func sampleOf(at time.Time, st *project.EdgeState, paths []string) EdgeSample {
	s := EdgeSample{At: at, Installed: st.Installed}
	if !st.Installed {
		return s
	}
	s.Owner = st.Owner
	s.Files = map[string]string{}
	for _, path := range paths {
		if sum, ok := st.Files[path]; ok && len(sum) == sha256.Size*2 {
			s.Files[path] = sum
		}
	}
	for _, c := range st.Containers {
		s.Containers = append(s.Containers, EdgeContainer{
			Service: c.Service, Running: c.Running, Started: c.Started, Restarts: c.Restarts, Image: c.Image,
		})
	}
	sort.Slice(s.Containers, func(i, j int) bool { return s.Containers[i].Service < s.Containers[j].Service })
	if age, err := st.HandshakeAge(); err == nil && age >= 0 && age <= maxHandshakeAge {
		s.HasHandshake, s.HandshakeAge = true, age
	}
	if st.HasLoad {
		s.HasLoad, s.Load1, s.Load5, s.Load15 = true, st.Load[0], st.Load[1], st.Load[2]
	}
	if st.HasMem {
		s.MemTotal, s.MemAvailable = st.MemTotal, st.MemAvailable
	}
	if st.HasDisk {
		s.DiskTotal, s.DiskAvailable = st.DiskTotal, st.DiskAvailable
	}
	if st.HasUptime {
		s.Uptime = st.Uptime
	}
	s.HasTunnelBytes, s.TunnelRx, s.TunnelTx = st.HasTunnelBytes, st.TunnelRx, st.TunnelTx
	s.HasNet, s.NetRx, s.NetTx = st.HasNet, st.NetRx, st.NetTx
	return s
}
