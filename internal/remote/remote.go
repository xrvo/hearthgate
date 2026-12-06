// Package remote talks to the edge server over SSH, with
// golang.org/x/crypto/ssh: Hearthgate runs no ssh program (plan C decision
// 9). Clients for the same edge share one connection (conn.go).
package remote

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
)

// HostKeyPolicy is what the client does with a host whose key is not pinned
// in KnownHosts. A key that differs from a pinned one is always refused.
type HostKeyPolicy int

const (
	// HostKeysStrict refuses any host without a pinned key. It is the zero
	// value: the web UI pins a key only after the user compared it
	// (CaptureHostKey, then HostKeyLine).
	HostKeysStrict HostKeyPolicy = iota
	// HostKeysAcceptNew pins a new host key on first use and announces its
	// fingerprint (StrictHostKeyChecking=accept-new), as ctl does.
	HostKeysAcceptNew
)

// Client runs commands on the edge server. It describes the login; the
// connection itself is shared by every Client for the same user, host and
// port (conn.go), and Close leaves it open.
type Client struct {
	Target     string // user@host, already validated by the config package
	Port       int
	Dir        string    // remote directory, already validated; checked again before use
	KnownHosts string    // known_hosts file holding the pinned host keys
	KeyDir     string    // directory holding the private key (the web UI's: its own id_ed25519)
	KeyDirName string    // what to call KeyDir in messages
	Stderr     io.Writer // receives the edge's standard error and notices; nil drops them

	// HostKeys says what to do with a host that has no pinned key.
	HostKeys HostKeyPolicy

	// MaxOutput, when positive, is the most bytes a command may print on
	// each of standard output and standard error; past it the command is
	// ended and fails with ErrTooMuchOutput.
	MaxOutput int

	auth *authState // what the last login offered, for explainAuth
}

// ErrTooMuchOutput is returned when a command printed more than
// Client.MaxOutput bytes.
var ErrTooMuchOutput = errors.New("the edge sent more output than expected")

// Close does nothing: the connection is shared, and ends by itself after
// IdleTimeout without a command. Disconnect ends it now.
func (c *Client) Close() {}

// The edge directory's grammar (formats.md, ssh.dir): it reaches the remote
// shell, so it is checked here too, and quoted all the same.
var reDir = regexp.MustCompile(`^[a-zA-Z0-9_/.-]{1,128}$`)

func validDir(d string) bool {
	return reDir.MatchString(d) && !strings.Contains(d, "..") && !strings.HasPrefix(d, "-")
}

// quotedDir is a valid Dir for a shell command line. The grammar admits no
// quote, $, ` or \, so double quotes keep it one word, and the whole command
// can still go inside a pair of single quotes (InstallScript).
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

// run is Run, also handing each line of standard output to live as it
// arrives.
func (c *Client) run(ctx context.Context, script string, stdin io.Reader, live func(string)) ([]byte, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	l := c.readLogin()
	c.auth = l.auth
	cl, release, err := c.acquire(ctx, l)
	if err != nil {
		return nil, c.connError(err, l)
	}
	sess, err := cl.NewSession()
	if err != nil {
		// The shared connection died since its last use: log in again,
		// once.
		release()
		conns.entry(c.poolKey()).drop(cl)
		if cl, release, err = c.acquire(ctx, l); err != nil {
			return nil, c.connError(err, l)
		}
		if sess, err = cl.NewSession(); err != nil {
			release()
			return nil, c.connError(err, l)
		}
	}
	defer release()
	defer sess.Close()

	var out, errBuf bytes.Buffer
	var stdout io.Writer = &out
	var stream *lineWriter
	if live != nil {
		stream = &lineWriter{fn: live}
		stdout = io.MultiWriter(&out, stream)
	}
	// The edge's standard error is shown as it comes, and kept to explain
	// a failure.
	shown := &lineWriter{fn: func(line string) { fmt.Fprintln(c.stderr(), line) }}
	var stderr io.Writer = io.MultiWriter(shown, &errBuf)
	var capOut, capErr *capWriter
	if c.MaxOutput > 0 {
		end := func() { sess.Close() }
		capOut = &capWriter{w: stdout, max: c.MaxOutput, over: end}
		capErr = &capWriter{w: stderr, max: c.MaxOutput, over: end}
		stdout, stderr = capOut, capErr
	}
	sess.Stdout, sess.Stderr = stdout, stderr
	if stdin != nil {
		sess.Stdin = stdin
	}

	done := make(chan error, 1)
	go func() { done <- sess.Run(script) }()
	var runErr error
	select {
	case runErr = <-done:
	case <-ctx.Done():
		sess.Signal(ssh.SIGKILL)
		sess.Close()
		<-done
		runErr = ctx.Err()
	}
	shown.Flush()
	if stream != nil {
		stream.Flush()
	}

	if capOut != nil && (capOut.exceeded || capErr.exceeded) && ctx.Err() == nil {
		return nil, fmt.Errorf("ssh %s: %w", c.Target, ErrTooMuchOutput)
	}
	if runErr == nil {
		return out.Bytes(), nil
	}
	if ctx.Err() != nil {
		return out.Bytes(), ctx.Err()
	}
	var exit *ssh.ExitError
	if !errors.As(runErr, &exit) {
		// No exit status: the connection dropped under the command.
		conns.entry(c.poolKey()).drop(cl)
		return out.Bytes(), c.explainErr(problemDropped, "")
	}
	output := errBuf.String() + out.String()
	if err := c.explainErr(classify(output), output); err != nil {
		return out.Bytes(), err
	}
	return out.Bytes(), fmt.Errorf("ssh %s: the command on the edge failed (exit status %d)", c.Target, exit.ExitStatus())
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

// MarkCopied is the line the push script prints once the bundle is unpacked
// on the edge, before it starts the stack.
const MarkCopied = "hearthgate:copied"

// Push installs the edge bundle and starts or updates the edge stack. Each
// line the edge prints is handed to onLine as it arrives.
func (c *Client) Push(ctx context.Context, bundle render.Files, onLine func(string)) error {
	if err := c.checkDir(); err != nil {
		return err
	}
	archive, err := Archive(bundle, time.Now())
	if err != nil {
		return err
	}
	script := "set -eu\n" + unpackScript(c.Dir) + "\necho " + MarkCopied + "\n" + startScript + " 2>&1"
	_, err = c.run(ctx, script, bytes.NewReader(archive), onLine)
	return err
}

// unpackScript unpacks the bundle into dir. CH1: no .env any more; the
// edge compose file names no PUID (CB9). CH2 replaces this with a
// checksum-driven update.
func unpackScript(dir string) string {
	return fmt.Sprintf("mkdir -p %[1]s && cd %[1]s && tar -xzf -", quotedDir(dir))
}

const startScript = "docker compose up -d --remove-orphans"

// InstallScript is the shell command that installs a bundle archive read from
// standard input into dir and starts the edge stack. dir must be validated.
// It contains no single quotes, so it can be passed to ssh inside a pair.
func InstallScript(dir string) string {
	return unpackScript(dir) + " && " + startScript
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

// Archive packs the bundle as a gzipped tarball.
func Archive(bundle render.Files, modTime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, p := range bundle.Paths() {
		f := bundle[p]
		hdr := &tar.Header{
			Name:    p,
			Mode:    int64(f.Mode.Perm()),
			Size:    int64(len(f.Content)),
			ModTime: modTime,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.Content); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// capWriter passes on at most max bytes. Past that it calls over once, which
// ends the session, and fails every write.
type capWriter struct {
	w        io.Writer
	n        int
	max      int
	over     func()
	exceeded bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.exceeded || w.n+len(p) > w.max {
		if !w.exceeded {
			w.exceeded = true
			if w.over != nil {
				w.over()
			}
		}
		return 0, ErrTooMuchOutput
	}
	w.n += len(p)
	return w.w.Write(p)
}
