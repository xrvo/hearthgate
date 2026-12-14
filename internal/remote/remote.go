// Package remote talks to the edge server over SSH, with
// golang.org/x/crypto/ssh: Hearthgate runs no ssh program (plan C decision
// 9). Clients for the same edge share one connection (conn.go).
package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/xrvo/hearthgate/internal/config"
)

// DefaultMaxOutput caps standard output and standard error on every command
// when Client.MaxOutput is zero, so a compromised VPS cannot exhaust memory.
const DefaultMaxOutput = 4 << 20

// maxClassifyOutput bounds the tail kept for error classification on
// streaming commands (RunStream, ComposeStream) and on standard error.
const maxClassifyOutput = 64 << 10

// Client runs commands on the edge server. It describes the login; the
// connection itself is shared by every Client for the same user, host and
// port (conn.go). Host keys are always verified strictly against KnownHosts
// (SR1: no accept-new mode).
type Client struct {
	Target     string // user@host, already validated by the config package
	Port       int
	Dir        string    // remote directory, already validated; checked again before use
	KnownHosts string    // known_hosts file holding the pinned host keys
	KeyDir     string    // directory holding the private key (the web UI's: its own id_ed25519)
	KeyDirName string    // what to call KeyDir in messages
	Stderr     io.Writer // receives the edge's standard error and notices; nil drops them

	// MaxOutput caps the bytes a command may print on each of standard output
	// and standard error; past it the command is ended and fails with
	// ErrTooMuchOutput. Zero uses DefaultMaxOutput.
	MaxOutput int

	auth *authState // what the last login offered, for explainAuth
}

// ErrTooMuchOutput is returned when a command printed more than
// Client.MaxOutput bytes.
var ErrTooMuchOutput = errors.New("the edge sent more output than expected")

// The edge directory's grammar (formats.md, ssh.dir): it reaches the remote
// shell, so it is checked here too, and quoted all the same.
var reDir = regexp.MustCompile(`^[a-zA-Z0-9_/.-]{1,128}$`)

func validDir(d string) bool {
	return reDir.MatchString(d) && !strings.Contains(d, "..") && !strings.HasPrefix(d, "-")
}

// quotedDir is a valid Dir for a shell command line. The grammar admits no
// quote, $, ` or \, so double quotes keep it one word.
func quotedDir(d string) string { return `"` + d + `"` }

// QuoteDir is quotedDir for a script built outside this package that runs
// in the edge directory (project's edge poll): it refuses a directory that
// fails the grammar instead of quoting it. CH3: added.
func QuoteDir(d string) (string, error) {
	if !validDir(d) {
		return "", fmt.Errorf("edge directory %q may only contain letters, digits, '/', '_', '.', '-', and no '..'", d)
	}
	return quotedDir(d), nil
}

// check refuses a client whose target, port or directory would not be safe
// to use: the user, host and port must pass the settings grammar
// (formats.md: ssh.user, ssh.host as edge.address, ssh.port) and the
// directory reDir. The config package validated them; this keeps an
// unchecked caller from reaching the network or a shell with them.
func (c *Client) check() error {
	user, host, ok := strings.Cut(c.Target, "@")
	switch {
	case !ok || !config.ValidSSHUser(user) || !config.ValidAddress(host):
		return fmt.Errorf("SSH target %q is not user@host", c.Target)
	case c.Port < 1 || c.Port > 65535:
		return fmt.Errorf("SSH port %d is not a valid port", c.Port)
	case c.Dir != "" && !validDir(c.Dir):
		return fmt.Errorf("edge directory %q may only contain letters, digits, '/', '_', '.', '-', and no '..'", c.Dir)
	}
	return nil
}

// checkDir is check for a command that runs in Dir.
func (c *Client) checkDir() error {
	if c.Dir == "" {
		return errors.New("no edge directory")
	}
	return c.check()
}

// Run executes a shell script on the edge and returns its standard output.
// When it fails, the error says what went wrong and what to try.
func (c *Client) Run(ctx context.Context, script string, stdin io.Reader) ([]byte, error) {
	return c.run(ctx, script, stdin, nil)
}

// RunStream is Run for a script whose output is the point (project's
// SendEdge): each line of standard output is handed to onLine as it
// arrives. CH2: added; the script redirects its standard error itself.
func (c *Client) RunStream(ctx context.Context, script string, stdin io.Reader, onLine func(string)) error {
	_, err := c.run(ctx, script, stdin, onLine)
	return err
}

// errSessionTimeout: the VPS answered keepalives but never answered a
// session channel open in time (SR1).
var errSessionTimeout = errors.New("no SSH session answer in time")

// closeGrace is how long run waits for sess.Run to unblock after closing a
// cancelled or over-limit session before dropping the shared connection (SC1).
// Tests shorten it.
var closeGrace = time.Second

// openSession opens an SSH session on cl, bounded by ctx and timing.connect.
// If the VPS stalls the channel open, cl is dropped so NewSession unblocks
// instead of deadlocking callers holding OpLock (SR1).
func (c *Client) openSession(ctx context.Context, cl *ssh.Client) (*ssh.Session, error) {
	sctx, cancel := context.WithTimeout(ctx, timing.connect)
	defer cancel()
	type result struct {
		sess *ssh.Session
		err  error
	}
	res := make(chan result, 1)
	go func() {
		s, err := cl.NewSession()
		res <- result{s, err}
	}()
	select {
	case r := <-res:
		return r.sess, r.err
	case <-sctx.Done():
		conns.entry(c.poolKey()).drop(cl)
		r := <-res
		if r.sess != nil {
			r.sess.Close()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errSessionTimeout
	}
}

// run is Run, also handing each line of standard output to live as it
// arrives.
func (c *Client) run(ctx context.Context, script string, stdin io.Reader, live func(string)) ([]byte, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	l := c.readLogin()
	c.auth = l.auth
	if l.knownErr != nil {
		return nil, fmt.Errorf("reading %s: %w", c.KnownHosts, l.knownErr)
	}
	cl, release, err := c.acquire(ctx, l)
	if err != nil {
		return nil, c.connError(ctx, err, l)
	}
	sess, err := c.openSession(ctx, cl)
	if err != nil {
		release()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, errSessionTimeout) {
			return nil, c.connError(ctx, err, l)
		}
		// The shared connection died since its last use: log in again,
		// once.
		conns.entry(c.poolKey()).drop(cl)
		if cl, release, err = c.acquire(ctx, l); err != nil {
			return nil, c.connError(ctx, err, l)
		}
		if sess, err = c.openSession(ctx, cl); err != nil {
			release()
			return nil, c.connError(ctx, err, l)
		}
	}
	defer release()
	defer sess.Close()

	// SR1: serialize callbacks from stdout and stderr goroutines so callers
	// (project.Progress) never run concurrently, keep streaming memory
	// bounded with a tail buffer, and always enforce an output cap.
	var cbMu sync.Mutex
	var outBuf bytes.Buffer
	var outTail *tailBuffer
	var stdout io.Writer = &outBuf
	var stream *lineWriter
	if live != nil {
		outTail = &tailBuffer{max: maxClassifyOutput}
		stream = &lineWriter{fn: func(line string) {
			cbMu.Lock()
			defer cbMu.Unlock()
			live(line)
		}}
		stdout = io.MultiWriter(outTail, stream)
	}
	// The edge's standard error is shown as it comes, and a bounded tail is
	// kept to explain a failure.
	errBuf := &tailBuffer{max: maxClassifyOutput}
	shown := &lineWriter{fn: func(line string) {
		cbMu.Lock()
		defer cbMu.Unlock()
		fmt.Fprintln(c.stderr(), line)
	}}
	var stderr io.Writer = io.MultiWriter(shown, errBuf)
	maxOut := c.MaxOutput
	if maxOut <= 0 {
		maxOut = DefaultMaxOutput
	}
	overCh := make(chan struct{})
	var overOnce sync.Once
	end := func() { overOnce.Do(func() { close(overCh) }) }
	capOut := &capWriter{w: stdout, max: maxOut, over: end}
	capErr := &capWriter{w: stderr, max: maxOut, over: end}
	stdout, stderr = capOut, capErr
	sess.Stdout, sess.Stderr = stdout, stderr
	if stdin != nil {
		sess.Stdin = stdin
	}

	done := make(chan error, 1)
	go func() { done <- sess.Run(script) }()
	// SC1: a stalled/hostile VPS can keep answering keepalives while ignoring
	// exec/SIGKILL/CHANNEL_CLOSE, leaving sess.Run blocked after sess.Close.
	// Wait up to closeGrace, then drop the shared connection so both unblock.
	waitDone := func() error {
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			_ = sess.Signal(ssh.SIGKILL)
			_ = sess.Close()
		}()
		timer := time.NewTimer(closeGrace)
		defer timer.Stop()
		var err error
		select {
		case err = <-done:
			select {
			case <-closed:
				return err
			case <-timer.C:
			}
		case <-timer.C:
			conns.entry(c.poolKey()).drop(cl)
			err = <-done
			<-closed
			return err
		}
		conns.entry(c.poolKey()).drop(cl)
		<-closed
		return err
	}
	var runErr error
	select {
	case runErr = <-done:
	case <-overCh:
		runErr = waitDone()
		if runErr == nil {
			runErr = ErrTooMuchOutput
		}
	case <-ctx.Done():
		waitDone()
		runErr = ctx.Err()
	}
	shown.Flush()
	if stream != nil {
		stream.Flush()
	}

	if (capOut.exceeded.Load() || capErr.exceeded.Load()) && ctx.Err() == nil {
		return nil, fmt.Errorf("ssh %s: %w", c.Target, ErrTooMuchOutput)
	}
	if runErr == nil {
		return outBuf.Bytes(), nil
	}
	if ctx.Err() != nil {
		return outBuf.Bytes(), ctx.Err()
	}
	var exit *ssh.ExitError
	if !errors.As(runErr, &exit) {
		// No exit status: the connection dropped under the command.
		conns.entry(c.poolKey()).drop(cl)
		return outBuf.Bytes(), c.explainErr(problemDropped, "")
	}
	outText := outBuf.String()
	if outTail != nil {
		outText = outTail.String()
	}
	output := errBuf.String() + outText
	if err := c.explainErr(classify(output), output); err != nil {
		return outBuf.Bytes(), err
	}
	return outBuf.Bytes(), fmt.Errorf("ssh %s: the command on the edge failed (exit status %d)", c.Target, exit.ExitStatus())
}

// stderr is Stderr, or a writer that drops everything when it is nil: no
// path through the client may write to a nil writer.
func (c *Client) stderr() io.Writer {
	if c.Stderr == nil {
		return io.Discard
	}
	return c.Stderr
}

func (c *Client) host() string {
	_, host, _ := strings.Cut(c.Target, "@")
	return host
}

func (c *Client) user() string {
	user, _, _ := strings.Cut(c.Target, "@")
	return user
}

// Compose runs `docker compose <args>` in the edge directory. Arguments must
// be trusted: they are passed to the remote shell as written.
func (c *Client) Compose(ctx context.Context, args string) ([]byte, error) {
	if err := c.checkDir(); err != nil {
		return nil, err
	}
	return c.Run(ctx, fmt.Sprintf("cd %s && docker compose %s", quotedDir(c.Dir), args), nil)
}

// ComposeStream is Compose for commands whose output is the point: each line,
// from either stream, is handed to onLine as it arrives.
func (c *Client) ComposeStream(ctx context.Context, args string, onLine func(string)) error {
	if err := c.checkDir(); err != nil {
		return err
	}
	_, err := c.run(ctx, fmt.Sprintf("cd %s && docker compose %s 2>&1", quotedDir(c.Dir), args), nil, onLine)
	return err
}

// capWriter passes on at most max bytes. Past that it calls over once, which
// ends the session, and fails every write.
type capWriter struct {
	w        io.Writer
	n        int
	max      int
	over     func()
	exceeded atomic.Bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.exceeded.Load() || w.n+len(p) > w.max {
		if w.exceeded.CompareAndSwap(false, true) && w.over != nil {
			w.over()
		}
		return 0, ErrTooMuchOutput
	}
	w.n += len(p)
	return w.w.Write(p)
}

// tailBuffer keeps at most the last max bytes written to it.
type tailBuffer struct {
	max int
	buf []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	if t.max <= 0 {
		return len(p), nil
	}
	if len(p) >= t.max {
		t.buf = append(t.buf[:0], p[len(p)-t.max:]...)
		return len(p), nil
	}
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.max; over > 0 {
		copy(t.buf, t.buf[over:])
		t.buf = t.buf[:t.max]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string { return string(t.buf) }
