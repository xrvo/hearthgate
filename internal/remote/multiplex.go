package remote

// This file holds the opt-in connection sharing the web UI's edge poll uses
// (plan B, Decision B5; spikes/S4.md in the plan folder). ctl never sets
// Client.ControlDir, so none of it changes ctl's ssh command.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MaxControlDir is the longest Client.ControlDir accepted. The socket path
// is the directory, "/", 40 hex characters (%C) and a 17-character
// temporary suffix, and a Unix socket path must fit 108 bytes.
const MaxControlDir = 48

// ControlPersist is how long the shared connection stays up after its last
// command: longer than the longest poll interval (15 minutes), or every
// poll would be a new login.
const ControlPersist = "20m"

var reControlDir = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)

// ErrMultiplexUnavailable is returned when ssh could not create the control
// socket (an unwritable or missing directory, or a path too long for a Unix
// socket). Nothing ran on the edge; the same command can be run again
// without ControlDir.
var ErrMultiplexUnavailable = errors.New("cannot create the SSH control socket, so the connection cannot be shared")

// ErrTooMuchOutput is returned when a command printed more than
// Client.MaxOutput bytes.
var ErrTooMuchOutput = errors.New("the edge sent more output than expected")

// MultiplexOptions returns the ssh options that share one connection
// through a control socket in dir: a master that stays up for
// ControlPersist, keep-alives that end a silently dropped connection in
// about 15 seconds instead of never, and no password prompts. dir is checked
// first, because ssh expands "%" and "~" in ControlPath.
func MultiplexOptions(dir string) ([]string, error) {
	if err := checkControlDir(dir); err != nil {
		return nil, err
	}
	return []string{
		"-o", "ControlMaster=auto",
		"-o", "ControlPath=" + controlPath(dir),
		"-o", "ControlPersist=" + ControlPersist,
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=2",
		"-o", "BatchMode=yes",
	}, nil
}

func checkControlDir(dir string) error {
	if len(dir) > MaxControlDir || !reControlDir.MatchString(dir) || strings.Contains(dir, "..") || dir == "/" {
		return fmt.Errorf("SSH control directory %q: use an absolute path of at most %d letters, digits and ._/-", dir, MaxControlDir)
	}
	return nil
}

// controlPath is the socket's path: %C is a hash of the local host, the
// edge's host, port and user. It does not cover the key or known_hosts, so
// callers end the master (ExitMaster) when those change.
func controlPath(dir string) string {
	return strings.TrimRight(dir, "/") + "/%C"
}

// multiplexFailed reports whether ssh's standard error says it could not
// create the control socket. ssh exits 255 then and runs nothing. "disabling
// multiplexing" (another command made the socket first) is harmless and not
// matched.
func multiplexFailed(stderr string) bool {
	return strings.Contains(stderr, "cannot bind to path") || strings.Contains(stderr, "too long for Unix domain socket")
}

// ExitMasterTimeout bounds ExitMaster.
const ExitMasterTimeout = 5 * time.Second

// ExitMaster ends the shared connection, if there is one, so the next
// command makes a new login. It does nothing without ControlDir and ignores
// errors: with no master, ssh only says it found no socket.
func (c *Client) ExitMaster(ctx context.Context) {
	if c.ControlDir == "" || checkControlDir(c.ControlDir) != nil {
		return
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, ExitMasterTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ssh", c.exitArgs()...)
	cmd.Env = c.env()
	_ = cmd.Run()
}

// exitArgs is the `ssh -O exit` command line. The port and target go in
// because %C hashes them.
func (c *Client) exitArgs() []string {
	return []string{
		"-F", "/dev/null",
		"-p", strconv.Itoa(c.Port),
		"-o", "ControlPath=" + controlPath(c.ControlDir),
		"-O", "exit",
		c.Target,
	}
}

// capWriter passes on at most max bytes, then fails every write, which
// closes the pipe and ends the command.
type capWriter struct {
	w    io.Writer
	n    int
	max  int
	over bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.over || w.n+len(p) > w.max {
		w.over = true
		return 0, ErrTooMuchOutput
	}
	w.n += len(p)
	return w.w.Write(p)
}
