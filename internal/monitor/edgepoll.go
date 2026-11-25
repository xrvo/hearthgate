package monitor

// The edge poll (plan B, Decision B5; ticket M6): one SSH command, over a
// connection shared between polls, that returns everything the edge pages
// show about the VPS. spikes/S4.md in the plan folder is the evidence for
// the connection handling below.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
)

// EdgePollTimeout bounds the SSH part of one poll, from when it holds the
// OpLock. A silent drop fails in about 30 s with the keep-alives (the worst
// case in spikes/S4.md was 29.5 s).
const EdgePollTimeout = 40 * time.Second

// EdgePollMaxOutput is the most the edge may print to one poll, on each of
// standard output and standard error. A real answer is a few kilobytes.
const EdgePollMaxOutput = 1 << 20

// maxHandshakeAge is the oldest handshake taken as a reading; an older one
// comes from a clock or an answer that is wrong.
const maxHandshakeAge = 10 * 365 * 24 * time.Hour

// EdgePollConfig is what NewEdgePoller needs.
type EdgePollConfig struct {
	// Project is the project directory: the poll trusts host keys in its
	// generated/known_hosts, as ctl and the operations do.
	Project *project.Project
	// Keys is where the poll's SSH client finds keys, as for the operations.
	Keys project.KeySource
	// Lock is the one operation lock, shared with the UI's operations.
	Lock *OpLock
	// Clock stamps each sample; nil means the system clock.
	Clock Clock
	// ControlDir is the directory for the shared connection's socket, on a
	// tmpfs (for example /tmp/hg-ssh): created with mode 0700 if missing, at
	// most remote.MaxControlDir bytes. "" polls over a new connection each
	// time.
	ControlDir string
	// Logf, when set, receives the poll's own notices (never the edge's
	// text), such as falling back to a plain connection.
	Logf func(format string, args ...any)
}

// EdgePoller is the EdgePoll over SSH. Make one with NewEdgePoller and Close
// it at shutdown, or when SSH is switched off, to end the shared connection.
type EdgePoller struct {
	cfg     EdgePollConfig
	clock   Clock
	timeout time.Duration

	// The rest is used only while holding cfg.Lock.
	client  *remote.Client
	inputs  [sha256.Size]byte // what the client's login was made from
	noMux   bool              // the control socket could not be created
	logged  bool              // noMux has been logged
	dirDone bool              // ControlDir was created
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
// OpLock first, waiting while an operation runs, and holds it while ssh
// runs. See EdgePoll.
func (p *EdgePoller) Poll(ctx context.Context, cfg *config.Config, paths []string) (EdgeSample, error) {
	if cfg == nil || cfg.SSH == "" {
		return EdgeSample{}, ErrNoSSH
	}
	if err := p.cfg.Lock.Lock(ctx); err != nil {
		return EdgeSample{}, err
	}
	defer p.cfg.Lock.Unlock()
	at := p.clock.Now()

	c := p.clientFor(ctx, cfg)
	runCtx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()
	st, err := project.PollEdge(runCtx, c, cfg, paths)
	if errors.Is(err, remote.ErrMultiplexUnavailable) {
		// Nothing ran; try once more over a plain connection, and keep
		// doing so.
		p.disableMux(c, "ssh could not create its control socket")
		st, err = project.PollEdge(runCtx, c, cfg, paths)
	}
	// The poll may have added a host key to known_hosts; that is this
	// client's own doing, not a reason to end its connection next time.
	p.inputs = p.loginInputs(cfg)
	if err != nil {
		// A half-dead master would fail the next poll too: end it, so the
		// next poll starts with a fresh login.
		c.ExitMaster(context.WithoutCancel(ctx))
		return EdgeSample{}, fmt.Errorf("edge poll: %w", err)
	}
	return sampleOf(at, st, paths), nil
}

// Close ends the shared connection and removes the client's key copies. It
// waits for the OpLock, or returns ctx's error without closing.
func (p *EdgePoller) Close(ctx context.Context) error {
	if err := p.cfg.Lock.Lock(ctx); err != nil {
		return err
	}
	defer p.cfg.Lock.Unlock()
	p.dropClient(ctx)
	return nil
}

// clientFor returns the client for cfg's edge, reusing the last one while
// the login inputs are unchanged. When they changed, it ends the old
// connection first: the control socket's name hashes the host, port and
// user, but not the key or known_hosts, so a live master would otherwise go
// on serving a key that was replaced or a host key that is no longer
// trusted.
func (p *EdgePoller) clientFor(ctx context.Context, cfg *config.Config) *remote.Client {
	inputs := p.loginInputs(cfg)
	if p.client != nil && inputs == p.inputs {
		return p.client
	}
	p.dropClient(ctx)
	c := p.cfg.Project.Client(cfg, p.cfg.Keys, io.Discard)
	c.MaxOutput = EdgePollMaxOutput
	if !p.noMux && p.cfg.ControlDir != "" {
		c.ControlDir = p.cfg.ControlDir
		if err := p.makeControlDir(); err != nil {
			p.disableMux(c, err.Error())
		}
	}
	p.client, p.inputs = c, inputs
	return c
}

func (p *EdgePoller) dropClient(ctx context.Context) {
	if p.client == nil {
		return
	}
	p.client.ExitMaster(context.WithoutCancel(ctx))
	p.client.Close()
	p.client = nil
}

// disableMux makes c, and every later client, use plain connections, and
// says so once.
func (p *EdgePoller) disableMux(c *remote.Client, why string) {
	c.ControlDir = ""
	p.noMux = true
	if !p.logged && p.cfg.Logf != nil {
		p.logged = true
		p.cfg.Logf("edge poll: %s; polling over a new SSH connection each time", why)
	}
}

// makeControlDir creates ControlDir with mode 0700, and tightens it if it
// exists: the socket inside lets anyone who can reach it run commands on
// the VPS.
func (p *EdgePoller) makeControlDir() error {
	if p.dirDone {
		return nil
	}
	dir := p.cfg.ControlDir
	if _, err := remote.MultiplexOptions(dir); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("cannot create %s: %v", dir, errors.Unwrap(err))
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("cannot restrict %s: %v", dir, errors.Unwrap(err))
	}
	p.dirDone = true
	return nil
}

// loginInputs is a hash of what the SSH login is made from: the target and
// port, the key files, the agent's socket and known_hosts. Files that cannot
// be read count as empty.
func (p *EdgePoller) loginInputs(cfg *config.Config) [sha256.Size]byte {
	h := sha256.New()
	field := func(b []byte) {
		h.Write([]byte(strconv.Itoa(len(b)) + ":"))
		h.Write(b)
	}
	field([]byte(cfg.SSH))
	field([]byte(strconv.Itoa(cfg.SSHPort)))
	field([]byte(p.cfg.Keys.AgentSock))
	kh, _ := os.ReadFile(filepath.Join(p.cfg.Project.Dir, "generated", "known_hosts"))
	field(kh)
	field([]byte(p.cfg.Keys.KeyDir))
	if p.cfg.Keys.KeyDir != "" {
		entries, _ := os.ReadDir(p.cfg.Keys.KeyDir)
		for _, e := range entries {
			if !e.Type().IsRegular() && e.Type()&fs.ModeSymlink == 0 {
				continue
			}
			data, _ := readCapped(filepath.Join(p.cfg.Keys.KeyDir, e.Name()), 1<<20)
			field([]byte(e.Name()))
			field(data)
		}
	}
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

// sampleOf turns a parsed answer into a sample, keeping only the requested
// files and well-formed checksums.
func sampleOf(at time.Time, st *project.EdgeState, paths []string) EdgeSample {
	s := EdgeSample{At: at, Installed: st.Installed}
	if !st.Installed {
		return s
	}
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
		s.Load1, s.Load5, s.Load15 = st.Load[0], st.Load[1], st.Load[2]
	}
	if st.HasMem {
		s.MemTotal, s.MemAvailable = st.MemTotal, st.MemAvailable
	}
	if st.HasDisk {
		s.DiskTotal, s.DiskAvailable = st.DiskTotal, st.DiskAvailable
	}
	return s
}
