package monitor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"time"
)

// GatewayStatusOptions configure NewGatewayStatusFile.
type GatewayStatusOptions struct {
	// Path is the status file; StatusFilePath when empty.
	Path string
	// Clock gives the read time, the skew limit and staleness; SystemClock
	// when nil.
	Clock Clock
	// AgentPorts returns the agent listen ports in the current config
	// (config.Agent.Listen). agent_ lines for other ports are ignored. Nil
	// keeps every well-formed agent_ line.
	AgentPorts func() []int
}

// GatewayStatusFile is the GatewayStatus of B3: it reads and checks the file
// H2's watcher writes. Make one with NewGatewayStatusFile; it holds no state
// between reads and is safe for concurrent use.
type GatewayStatusFile struct {
	path  string
	clock Clock
	ports func() []int
}

var _ GatewayStatus = (*GatewayStatusFile)(nil)

// NewGatewayStatusFile returns a reader of the status file at o.Path.
func NewGatewayStatusFile(o GatewayStatusOptions) *GatewayStatusFile {
	g := &GatewayStatusFile{path: o.Path, clock: o.Clock, ports: o.AgentPorts}
	if g.path == "" {
		g.path = StatusFilePath
	}
	if g.clock == nil {
		g.clock = SystemClock
	}
	return g
}

// Read reads the status file and returns it as a sample. It returns an error
// when the file is missing, not a regular file (a link, a FIFO, a device),
// over StatusFileMaxSize, or invalid as spikes/formats.md defines it. A valid
// but old file is a sample with Stale set.
func (g *GatewayStatusFile) Read(ctx context.Context) (GatewaySample, error) {
	if err := ctx.Err(); err != nil {
		return GatewaySample{}, err
	}
	data, err := readStatusFile(g.path)
	if err != nil {
		return GatewaySample{}, err
	}
	var ports []int
	if g.ports != nil {
		ports = g.ports()
		if ports == nil {
			ports = []int{}
		}
	}
	return ParseGatewayStatus(data, g.clock.Now(), ports)
}

// readStatusFile reads path, which must be a regular file (not a link) of at
// most StatusFileMaxSize bytes. Errors name the path, never the content.
func readStatusFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("gateway status: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("gateway status: %s is not a regular file", path)
	}
	if fi.Size() > StatusFileMaxSize {
		return nil, fmt.Errorf("gateway status: %s is over %d bytes", path, StatusFileMaxSize)
	}
	// The open flags refuse a link and don't wait on a FIFO swapped in
	// after the Lstat; the Fstat below catches anything else swapped in.
	f, err := os.OpenFile(path, os.O_RDONLY|statusOpenFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("gateway status: %w", err)
	}
	defer f.Close()
	ffi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("gateway status: %w", err)
	}
	if !ffi.Mode().IsRegular() {
		return nil, fmt.Errorf("gateway status: %s is not a regular file", path)
	}
	if ffi.Size() > StatusFileMaxSize {
		return nil, fmt.Errorf("gateway status: %s is over %d bytes", path, StatusFileMaxSize)
	}
	data, err := io.ReadAll(io.LimitReader(f, StatusFileMaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("gateway status: %w", err)
	}
	if len(data) > StatusFileMaxSize {
		return nil, fmt.Errorf("gateway status: %s is over %d bytes", path, StatusFileMaxSize)
	}
	return data, nil
}

// ErrInvalidStatusFile wraps every parse error, so callers can tell a bad
// file from a missing one.
var ErrInvalidStatusFile = errors.New("gateway status: invalid file")

func statusErr(line int, format string, a ...any) error {
	return fmt.Errorf("%w: line %d: %s", ErrInvalidStatusFile, line, fmt.Sprintf(format, a...))
}

// ParseGatewayStatus checks a status file's content against spikes/formats.md
// and returns it as a sample read at now. ports are the agent listen ports
// in the current config; agent_ lines for other ports are ignored, and a nil
// ports keeps them all. Errors never quote the content.
func ParseGatewayStatus(data []byte, now time.Time, ports []int) (GatewaySample, error) {
	if len(data) > StatusFileMaxSize {
		return GatewaySample{}, fmt.Errorf("%w: over %d bytes", ErrInvalidStatusFile, StatusFileMaxSize)
	}
	if len(data) == 0 {
		return GatewaySample{}, fmt.Errorf("%w: empty", ErrInvalidStatusFile)
	}
	for _, c := range data {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			return GatewaySample{}, fmt.Errorf("%w: a byte outside printable ASCII", ErrInvalidStatusFile)
		}
	}
	if data[len(data)-1] != '\n' {
		return GatewaySample{}, fmt.Errorf("%w: the last line has no newline", ErrInvalidStatusFile)
	}

	vals := map[string]int64{}
	var agents []AgentPort
	for i, line := range bytes.Split(data[:len(data)-1], []byte{'\n'}) {
		n := i + 1
		if len(line) > StatusFileMaxLine {
			return GatewaySample{}, statusErr(n, "over %d bytes", StatusFileMaxLine)
		}
		key, val, ok := splitStatusLine(line)
		if !ok {
			return GatewaySample{}, statusErr(n, "not a key, one space and digits")
		}
		v, ok := parseStatusValue(val)
		if !ok {
			return GatewaySample{}, statusErr(n, "value over %d digits or out of range", StatusFileMaxDigits)
		}
		if n == 1 && key != StatusFileKeyVersion {
			return GatewaySample{}, statusErr(n, "%s is not the first line", StatusFileKeyVersion)
		}
		if _, dup := vals[key]; dup {
			return GatewaySample{}, statusErr(n, "a repeated key")
		}
		vals[key] = v
		switch key {
		case StatusFileKeyVersion:
			if v != StatusFileVersion {
				return GatewaySample{}, statusErr(n, "version is not %d", StatusFileVersion)
			}
		case StatusFileKeyWG0Up, StatusFileKeyFirewall:
			if v > 1 {
				return GatewaySample{}, statusErr(n, "%s is not 0 or 1", key)
			}
		case StatusFileKeyTime:
			if v == 0 {
				return GatewaySample{}, statusErr(n, "%s is 0", key)
			}
		}
		if p, isAgent := bytes.CutPrefix([]byte(key), []byte(StatusFileAgentPrefix)); isAgent {
			port, ok := parseAgentPort(p)
			if !ok {
				return GatewaySample{}, statusErr(n, "an agent port outside 1-65535")
			}
			if v > 1 {
				return GatewaySample{}, statusErr(n, "an agent flag that is not 0 or 1")
			}
			if ports == nil || slices.Contains(ports, port) {
				agents = append(agents, AgentPort{Port: port, Open: v == 1})
			}
		}
		// Any other key of the right shape is ignored: room for a later
		// version to add keys.
	}
	for _, k := range []string{StatusFileKeyTime, StatusFileKeyWG0Up, StatusFileKeyFirewall,
		StatusFileKeyHandshake, StatusFileKeyRx, StatusFileKeyTx} {
		if _, ok := vals[k]; !ok {
			return GatewaySample{}, fmt.Errorf("%w: no %s line", ErrInvalidStatusFile, k)
		}
	}

	written := time.Unix(vals[StatusFileKeyTime], 0)
	if written.Sub(now) > StatusFileMaxSkew {
		return GatewaySample{}, fmt.Errorf("%w: time is over %s ahead", ErrInvalidStatusFile, StatusFileMaxSkew)
	}
	s := GatewaySample{
		At:             now,
		Written:        written,
		Stale:          Stale(written, now, GatewayStatusInterval),
		WG0Up:          vals[StatusFileKeyWG0Up] == 1,
		FirewallLoaded: vals[StatusFileKeyFirewall] == 1,
		RxBytes:        uint64(vals[StatusFileKeyRx]),
		TxBytes:        uint64(vals[StatusFileKeyTx]),
	}
	if hs := vals[StatusFileKeyHandshake]; hs != 0 {
		s.HasHandshake = true
		s.HandshakeAge = max(written.Sub(time.Unix(hs, 0)), 0)
	}
	if at := vals[StatusFileKeyAgentsTime]; at != 0 {
		s.AgentsAt = time.Unix(at, 0)
	}
	if len(agents) > 0 {
		slices.SortFunc(agents, func(a, b AgentPort) int { return a.Port - b.Port })
		s.Agents = agents
	}
	return s, nil
}

// splitStatusLine splits "key value": a key of lower-case letters, digits
// and underscores starting with a letter, exactly one space, and a value of
// one or more ASCII digits.
func splitStatusLine(line []byte) (key string, val []byte, ok bool) {
	sp := bytes.IndexByte(line, ' ')
	if sp < 1 {
		return "", nil, false
	}
	k, v := line[:sp], line[sp+1:]
	if k[0] < 'a' || k[0] > 'z' {
		return "", nil, false
	}
	for _, c := range k {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return "", nil, false
		}
	}
	if len(v) == 0 {
		return "", nil, false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return "", nil, false
		}
	}
	return string(k), v, true
}

// parseStatusValue parses at most StatusFileMaxDigits digits into an int64.
func parseStatusValue(v []byte) (int64, bool) {
	if len(v) > StatusFileMaxDigits {
		return 0, false
	}
	n, err := strconv.ParseInt(string(v), 10, 64)
	return n, err == nil
}

// parseAgentPort parses the part of an agent_ key after the prefix: 1–65535
// in decimal, no leading zero.
func parseAgentPort(p []byte) (int, bool) {
	if len(p) == 0 || len(p) > 5 || p[0] == '0' {
		return 0, false
	}
	n := 0
	for _, c := range p {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n >= 1 && n <= 65535
}
