package project

// This file holds the edge operations (ticket R3): asking the edge what it
// runs, and starting, stopping, restarting it and reading its logs over SSH.
// ctl's `edge` and `status` commands and the web UI's Remote control panel
// (P4) both call them; M6's edge poll extends the edge-state query.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// KeySource is where a remote.Client finds the SSH key it offers the edge
// and the host keys it trusts. ctl passes the folder mounted at /ssh; the web
// UI passes its own data folder, which holds its key and known_hosts.
type KeySource struct {
	// KeyDir holds the private keys (id_ed25519, id_ecdsa, id_rsa); it may
	// not exist.
	KeyDir string
	// KeyDirName is what to call KeyDir in messages, such as the host's path
	// to a folder mounted in the container; "" names KeyDir itself.
	KeyDirName string
	// KnownHosts is the known_hosts file holding the pinned host keys; ""
	// means the project's generated/known_hosts, ctl's. CH1: the agent
	// socket went with OpenSSH.
	KnownHosts string
}

// Client returns the client for the edge of cfg, with keys from keys.
// stderr receives the edge's standard error and notices; with nil, the
// operations below report them as edge log events. Clients for the same
// edge share one connection (remote's conn.go).
func (p *Project) Client(cfg *config.Config, keys KeySource, stderr io.Writer) *remote.Client {
	known := keys.KnownHosts
	if known == "" {
		known = filepath.Join(p.Dir, "generated", "known_hosts")
	}
	return &remote.Client{
		Target:     cfg.SSH,
		Port:       cfg.SSHPort,
		Dir:        cfg.EdgeDir,
		KnownHosts: known,
		KeyDir:     keys.KeyDir,
		KeyDirName: keys.KeyDirName,
		Stderr:     stderr,
	}
}

// EdgeServices are the services of the S3 edge stack, as named in its
// compose.yml (render's s3-edge-compose.yml.tmpl). CH3: renamed from tunnel
// and proxy.
var EdgeServices = []string{"wireguard", "nginx"}

// errEdgeNoSSH is returned, before anything runs, by an operation that needs
// SSH when edge.ssh is unset. Callers check cfg.SSH first and say it in their
// own words; this only keeps an unchecked call from running ssh with no
// target.
var errEdgeNoSSH = errors.New("edge.ssh is not set, so the edge cannot be reached")

// EdgeState is what one query of the edge returns. It is parsed from the
// edge's output, which is not trusted: everything here is for comparing and
// counting, never for showing as it is. M6's edge poll extends it with the
// rest of what B5 lists.
type EdgeState struct {
	// Installed is false when edge.dir on the VPS holds no compose.yml;
	// nothing below is set then.
	Installed bool
	// Files maps each file the query asked about to its SHA-256 on the edge,
	// in lower-case hex. A missing file has no entry.
	Files map[string]string
	// Running holds the services of EdgeServices that are running.
	Running map[string]bool
	// HandshakeRaw is the output of `wg show wg0 latest-handshakes` inside
	// the wireguard container, then a line "now" and the edge's Unix time;
	// empty when the wireguard container did not answer. It is edge text: read
	// it only through HandshakeAge.
	HandshakeRaw string

	// The rest is set only from the sections EdgePollScript adds (M6's edge
	// poll); see edge_poll.go.

	// Containers holds the edge stack's containers, at most one per service
	// of EdgeServices, in the order the edge listed them.
	Containers []EdgeContainer
	// Load is /proc/loadavg's 1, 5 and 15 minute averages, when HasLoad.
	HasLoad bool
	Load    [3]float64
	// MemTotal and MemAvailable are /proc/meminfo's, in bytes, when HasMem.
	HasMem                 bool
	MemTotal, MemAvailable uint64
	// DiskTotal and DiskAvailable are `df -P` of edge.dir, in bytes, when
	// HasDisk.
	HasDisk                  bool
	DiskTotal, DiskAvailable uint64
}

// HandshakeAge is how long ago home last completed a handshake with the
// edge, as the edge sees it: ParseHandshakeAge of HandshakeRaw. Its error
// quotes the edge's answer with %q, escaped, as ctl has always shown it.
func (s *EdgeState) HandshakeAge() (time.Duration, error) {
	return ParseHandshakeAge(s.HandshakeRaw)
}

// EdgeStateScript is the shell script QueryEdge runs on the edge. It prints
// sections that each start with a "::name" line, which ParseEdgeState reads;
// M6 appends its own sections before the final exit. dir is edge.dir and
// paths are bundle paths, both from the config and the renderer, never from
// the edge. Neither reaches the shell unchecked: dir must pass the ssh.dir
// grammar and is double-quoted (remote.QuoteDir), and each path must pass
// validEdgePath; otherwise no script is made.
func EdgeStateScript(dir string, paths []string) (string, error) {
	return edgeStateScript(dir, paths, "")
}

// edgeStateScript is EdgeStateScript with extra, lines of shell that each
// end in a newline, run before the final exit. extra is a constant of this
// package.
func edgeStateScript(dir string, paths []string, extra string) (string, error) {
	qdir, err := remote.QuoteDir(dir)
	if err != nil {
		return "", err
	}
	for _, p := range paths {
		if !validEdgePath(p) {
			return "", fmt.Errorf("edge file path %q is not a plain relative path", p)
		}
	}
	return fmt.Sprintf(`cd %s 2>/dev/null || { echo ::absent; exit 0; }
test -f compose.yml || { echo ::absent; exit 0; }
echo ::files
sha256sum %s 2>/dev/null
echo ::running
docker compose ps --services --status running || exit $?
echo ::tunnel
docker compose exec -T wireguard sh -c "wg show wg0 latest-handshakes; echo now; date +%%s" 2>/dev/null
%sexit 0`, qdir, strings.Join(append([]string{"/dev/null"}, paths...), " "), extra), nil
}

// reEdgePath is what a bundle path may be on the shell line that checksums
// it: relative, made of name characters and '/', at most 255 bytes.
var reEdgePath = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_./-]{0,254}$`)

// validEdgePath reports whether p may go on the poll's shell line: it passes
// reEdgePath and has no ".." element.
func validEdgePath(p string) bool {
	return reEdgePath.MatchString(p) && !slices.Contains(strings.Split(p, "/"), "..")
}

// QueryEdge asks the edge, in one connection, what is installed and running.
// paths are the bundle files to checksum, relative to edge.dir. Its output
// is parsed, never shown: the edge is not trusted.
func QueryEdge(ctx context.Context, c CheckRemote, cfg *config.Config, paths []string) (*EdgeState, error) {
	if cfg.SSH == "" {
		return nil, errEdgeNoSSH
	}
	script, err := EdgeStateScript(cfg.EdgeDir, paths)
	if err != nil {
		return nil, err
	}
	out, err := c.Run(ctx, script, nil)
	if err != nil {
		return nil, err
	}
	return ParseEdgeState(string(out)), nil
}

// ParseEdgeState reads the output of EdgeStateScript. A line that starts
// with "::" starts a section; lines of sections it does not know are
// skipped, so new sections can be added to the script.
func ParseEdgeState(out string) *EdgeState {
	st := &EdgeState{Installed: true, Files: map[string]string{}, Running: map[string]bool{}}
	section := ""
	var tunnel []string
	var poll pollParser
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "::absent" {
			return &EdgeState{Files: map[string]string{}, Running: map[string]bool{}}
		}
		if strings.HasPrefix(line, "::") {
			section = line
			continue
		}
		switch section {
		case "::files":
			if f := strings.Fields(line); len(f) == 2 && isHex(f[0]) {
				st.Files[strings.TrimPrefix(f[1], "*")] = f[0]
			}
		case "::running":
			s := strings.TrimSpace(line)
			for _, svc := range EdgeServices {
				if s == svc {
					st.Running[s] = true
				}
			}
		case "::tunnel":
			tunnel = append(tunnel, line)
		default:
			poll.line(st, section, line)
		}
	}
	st.HandshakeRaw = strings.Join(tunnel, "\n")
	poll.finish(st)
	return st
}

func isHex(s string) bool {
	for _, r := range s {
		if !('0' <= r && r <= '9' || 'a' <= r && r <= 'f') {
			return false
		}
	}
	return s != ""
}

// Differing lists the bundle files whose checksum on the edge is missing or
// different, in path order. sums is EdgeState.Files.
func Differing(bundle render.Files, sums map[string]string) []string {
	var out []string
	for _, p := range bundle.Paths() {
		sum := sha256.Sum256(bundle[p].Content)
		if sums[p] != hex.EncodeToString(sum[:]) {
			out = append(out, p)
		}
	}
	return out
}

// EdgeUp starts the edge stack as it is installed on the VPS.
func EdgeUp(ctx context.Context, c *remote.Client, cfg *config.Config, p Progress) error {
	return edgeCompose(ctx, c, cfg, p, "edge-up", "Starting the edge stack", "up -d --remove-orphans")
}

// EdgeDown stops the edge stack: every published hostname goes offline until
// it starts again. Nothing is deleted. Callers ask for confirmation first.
func EdgeDown(ctx context.Context, c *remote.Client, cfg *config.Config, p Progress) error {
	return edgeCompose(ctx, c, cfg, p, "edge-down", "Stopping the edge stack", "stop")
}

// EdgeRestart restarts the edge stack.
func EdgeRestart(ctx context.Context, c *remote.Client, cfg *config.Config, p Progress) error {
	return edgeCompose(ctx, c, cfg, p, "edge-restart", "Restarting the edge stack", "restart")
}

// edgeCompose runs one compose command on the edge, reporting its output as
// it arrives. args is a constant of this file.
func edgeCompose(ctx context.Context, c *remote.Client, cfg *config.Config, p Progress, step, what, args string) error {
	if cfg.SSH == "" {
		return errEdgeNoSSH
	}
	defer edgeStderr(c, p, step)()
	p.Emit(Event{Kind: EventStep, Step: step, Title: what})
	p.Emit(Event{Kind: EventLog, Step: step, Text: fmt.Sprintf("%s on %s ...", what, cfg.SSH)})
	return c.ComposeStream(ctx, args, func(line string) {
		p.Emit(Event{Kind: EventLog, Step: step, Text: line, Edge: true})
	})
}

// MaxLogTail is the most log lines EdgeLogs shows from the end.
const MaxLogTail = 100000

// ValidateLogs checks EdgeLogs' arguments: service is "" (all) or one of
// EdgeServices, and tail is 0 to MaxLogTail.
func ValidateLogs(service string, tail int) error {
	if service != "" && !slices.Contains(EdgeServices, service) {
		return fmt.Errorf("unknown service %q: the edge runs %s", service, strings.Join(EdgeServices, " and "))
	}
	if tail < 0 || tail > MaxLogTail {
		return fmt.Errorf("-tail %d is out of range", tail)
	}
	return nil
}

// EdgeLogs reports the last tail lines of the edge's logs, of one service or
// of both, each as an edge log event. With follow it keeps reporting new
// lines until ctx ends, which is how following stops: that returns nil.
func EdgeLogs(ctx context.Context, c *remote.Client, cfg *config.Config, service string, tail int, follow bool, p Progress) error {
	if err := ValidateLogs(service, tail); err != nil {
		return err
	}
	if cfg.SSH == "" {
		return errEdgeNoSSH
	}
	const step = "edge-logs"
	defer edgeStderr(c, p, step)()
	p.Emit(Event{Kind: EventStep, Step: step, Title: "Edge logs"})
	args := fmt.Sprintf("logs --no-color --tail %d", tail)
	if follow {
		args += " -f"
	}
	if service != "" {
		args += " " + service
	}
	err := c.ComposeStream(ctx, args, func(line string) {
		p.Emit(Event{Kind: EventLog, Step: step, Text: line, Edge: true})
	})
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// edgeStderr sends ssh's own messages to p, as edge log events of step,
// when the caller gave c nowhere else to write them. It returns the function
// that undoes it.
func edgeStderr(c *remote.Client, p Progress, step string) func() {
	if c.Stderr != nil || p == nil {
		return func() {}
	}
	w := &eventWriter{p: p, step: step}
	c.Stderr = w
	return func() {
		w.flush()
		c.Stderr = nil
	}
}

// eventWriter turns what is written to it into one edge log event per line.
type eventWriter struct {
	p    Progress
	step string
	buf  []byte
}

var _ io.Writer = (*eventWriter)(nil)

func (w *eventWriter) Write(b []byte) (int, error) {
	w.buf = append(w.buf, b...)
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			return len(b), nil
		}
		w.emit(string(w.buf[:i]))
		w.buf = w.buf[i+1:]
	}
}

func (w *eventWriter) flush() {
	if len(w.buf) > 0 {
		w.emit(string(w.buf))
		w.buf = nil
	}
}

func (w *eventWriter) emit(line string) {
	w.p.Emit(Event{Kind: EventLog, Step: w.step, Text: remote.Clean(line), Edge: true})
}
