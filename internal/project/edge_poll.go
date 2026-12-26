package project

// This file extends the edge-state query with the sections the web UI's edge
// poll needs: each container's state, the
// VPS's load, memory and the disk holding edge.ssh.dir. Everything is parsed
// into numbers and enums; the edge's text is never kept, because the edge is
// not trusted.

import (
	"context"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

// EdgeContainer is one container of the edge stack, as the edge reports it.
type EdgeContainer struct {
	Service  string    // one of EdgeServices
	Running  bool      //
	Started  time.Time // when it last started; zero when never or unknown
	Restarts int       // Docker's restart count, 0 to MaxRestarts
	// Image is the image the container was created from, kept only when it
	// passes the check home's own images pass (else ""), so it can be
	// compared with them and shown escaped.
	Image string
}

// Bounds on what the edge may claim. Anything outside them is dropped, not
// clamped: a value that large is not a reading.
const (
	MaxRestarts = 1 << 20
	MaxLoad     = 1 << 20
	// maxKiB is 2^50 KiB, an exbibyte: room for any disk or memory, and far
	// from overflowing a uint64 once multiplied by 1024.
	maxKiB = 1 << 50
	// maxCounter is 2^60 bytes, an exbibyte: room for any traffic counter, and
	// far from overflowing a uint64 once some are added.
	maxCounter = 1 << 60
	// maxUptime is a hundred years, in seconds.
	maxUptime = 100 * 365 * 24 * 3600
)

// pollSections are the shell lines EdgePollScript adds to EdgeStateScript.
// They run in edge.ssh.dir, after the tunnel section. The docker inspect format
// prints one line per container: service, running, start time, restart
// count, image.
const pollSections = `echo ::containers
docker inspect --format '{{index .Config.Labels "com.docker.compose.service"}} {{.State.Running}} {{.State.StartedAt}} {{.RestartCount}} {{.Config.Image}}' $(docker compose ps -aq 2>/dev/null) 2>/dev/null
echo ::loadavg
cat /proc/loadavg 2>/dev/null
echo ::meminfo
grep -E '^(MemTotal|MemAvailable):' /proc/meminfo 2>/dev/null
echo ::df
df -Pk . 2>/dev/null
echo ::uptime
cat /proc/uptime 2>/dev/null
echo ::transfer
docker compose exec -T wireguard wg show wg0 transfer 2>/dev/null
echo ::route
cat /proc/net/route 2>/dev/null
echo ::netdev
cat /proc/net/dev 2>/dev/null
`

// EdgePollScript is EdgeStateScript with the edge poll's sections: one
// command returns all of it. dir and paths are as for
// EdgeStateScript, from the config and the renderer, never from the edge,
// and are checked the same way.
func EdgePollScript(dir string, paths []string) (string, error) {
	return edgeStateScript(dir, paths, pollSections)
}

// PollEdge is QueryEdge with EdgePollScript: in one connection, what is
// installed and running, each container's state, the VPS's load, memory and
// disk, and the bytes that went through the tunnel and the VPS's network
// interface.
func PollEdge(ctx context.Context, c CheckRemote, cfg *config.Settings, paths []string) (*EdgeState, error) {
	if cfg.Edge.SSH == nil {
		return nil, errEdgeNoSSH
	}
	script, err := EdgePollScript(cfg.SSHDir(), paths)
	if err != nil {
		return nil, err
	}
	out, err := c.Run(ctx, script, nil)
	if err != nil {
		return nil, err
	}
	return ParseEdgeState(string(out)), nil
}

// pollParser reads the sections of pollSections for ParseEdgeState. Each
// section counts only its first well-formed answer; everything else is
// skipped.
type pollParser struct {
	memTotal, memAvail int64   // KiB
	memSeen            [2]bool // MemTotal, MemAvailable read
	dfUnit             bool    // the df header said 1024-blocks

	iface  string // the interface of the default route with the lowest metric; "" before one was seen
	metric uint64
}

func (p *pollParser) line(st *EdgeState, section, line string) {
	switch section {
	case "::containers":
		if c, ok := parseContainer(line); ok && !slices.ContainsFunc(st.Containers, func(o EdgeContainer) bool { return o.Service == c.Service }) {
			st.Containers = append(st.Containers, c)
		}
	case "::loadavg":
		if !st.HasLoad {
			st.Load, st.HasLoad = parseLoad(line)
		}
	case "::meminfo":
		f := strings.Fields(line)
		if len(f) != 3 || f[2] != "kB" {
			return
		}
		v, ok := parseKiB(f[1])
		if !ok {
			return
		}
		switch f[0] {
		case "MemTotal:":
			if !p.memSeen[0] {
				p.memSeen[0], p.memTotal = true, v
			}
		case "MemAvailable:":
			if !p.memSeen[1] {
				p.memSeen[1], p.memAvail = true, v
			}
		}
	case "::df":
		f := strings.Fields(line)
		switch {
		case len(f) >= 2 && f[0] == "Filesystem":
			p.dfUnit = f[1] == "1024-blocks"
		case p.dfUnit && !st.HasDisk && len(f) >= 6:
			total, ok1 := parseKiB(f[1])
			avail, ok2 := parseKiB(f[3])
			if ok1 && ok2 && avail <= total {
				st.HasDisk, st.DiskTotal, st.DiskAvailable = true, uint64(total)*1024, uint64(avail)*1024
			}
		}
	case "::uptime": // "350735.47 234388.90"
		if f := strings.Fields(line); len(f) == 2 && !st.HasUptime {
			whole, _, _ := strings.Cut(f[0], ".")
			if v, ok := parseCount(whole, maxUptime); ok {
				st.HasUptime, st.Uptime = true, time.Duration(v)*time.Second
			}
		}
	case "::transfer": // "<peer's public key>\t<received>\t<sent>"; the edge has one peer, home
		if f := strings.Fields(line); len(f) == 3 && !st.HasTunnelBytes {
			rx, ok1 := parseCount(f[1], maxCounter)
			tx, ok2 := parseCount(f[2], maxCounter)
			if ok1 && ok2 {
				st.HasTunnelBytes, st.TunnelRx, st.TunnelTx = true, rx, tx
			}
		}
	case "::route": // Iface Destination Gateway Flags RefCnt Use Metric Mask …
		if f := strings.Fields(line); len(f) >= 8 && f[1] == "00000000" && f[7] == "00000000" {
			if m, ok := parseCount(f[6], math.MaxUint32); ok && (p.iface == "" || m < p.metric) {
				p.iface, p.metric = f[0], m
			}
		}
	case "::netdev": // "eth0: <received bytes> … (8 columns) <sent bytes> …"
		name, rest, ok := strings.Cut(line, ":")
		if !ok || st.HasNet || p.iface == "" || strings.TrimSpace(name) != p.iface {
			return
		}
		if f := strings.Fields(rest); len(f) >= 16 {
			rx, ok1 := parseCount(f[0], maxCounter)
			tx, ok2 := parseCount(f[8], maxCounter)
			if ok1 && ok2 {
				st.HasNet, st.NetRx, st.NetTx = true, rx, tx
			}
		}
	}
}

func (p *pollParser) finish(st *EdgeState) {
	if p.memSeen[0] && p.memSeen[1] && p.memAvail <= p.memTotal {
		st.HasMem, st.MemTotal, st.MemAvailable = true, uint64(p.memTotal)*1024, uint64(p.memAvail)*1024
	}
}

// parseContainer reads one line of the docker inspect format in
// pollSections.
func parseContainer(line string) (EdgeContainer, bool) {
	f := strings.Fields(line)
	if len(f) != 5 || !slices.Contains(EdgeServices, f[0]) {
		return EdgeContainer{}, false
	}
	c := EdgeContainer{Service: f[0]}
	switch f[1] {
	case "true":
		c.Running = true
	case "false":
	default:
		return EdgeContainer{}, false
	}
	// Docker prints 0001-01-01T00:00:00Z for a container that never started.
	if t, err := time.Parse(time.RFC3339Nano, f[2]); err == nil && t.Year() >= 2000 && t.Year() < 10000 {
		c.Started = t.UTC()
	}
	n, err := strconv.Atoi(f[3])
	if err != nil || n < 0 || n > MaxRestarts || f[3] != strconv.Itoa(n) {
		return EdgeContainer{}, false
	}
	c.Restarts = n
	if reImage.MatchString(f[4]) { // as home's images are checked
		c.Image = f[4]
	}
	return c, true
}

// parseLoad reads /proc/loadavg: "0.12 0.34 0.56 1/234 5678".
func parseLoad(line string) ([3]float64, bool) {
	var load [3]float64
	f := strings.Fields(line)
	if len(f) < 3 {
		return load, false
	}
	for i := range load {
		v, err := strconv.ParseFloat(f[i], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > MaxLoad {
			return [3]float64{}, false
		}
		load[i] = v
	}
	return load, true
}

// parseKiB reads a size in KiB: decimal digits only, at most maxKiB.
func parseKiB(s string) (int64, bool) {
	v, ok := parseCount(s, maxKiB)
	return int64(v), ok
}

// parseCount reads a count: decimal digits only, at most limit.
func parseCount(s string, limit uint64) (uint64, bool) {
	if s == "" || len(s) > 19 || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || v > limit {
		return 0, false
	}
	return v, true
}
