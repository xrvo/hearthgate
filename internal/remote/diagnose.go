package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/xrvo/hearthgate/internal/config"
)

// maxLineBytes caps what lineWriter buffers without seeing a newline, so a
// newline-free stream from a compromised VPS cannot grow memory unboundedly.
const maxLineBytes = 16 << 10

// lineWriter hands what is written to it to fn one line at a time, cleaned.
type lineWriter struct {
	fn  func(string)
	buf []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		room := maxLineBytes - len(w.buf)
		if room <= 0 {
			w.fn(Clean(string(w.buf)))
			w.buf = w.buf[:0]
			room = maxLineBytes
		}
		chunk := p
		if len(chunk) > room {
			chunk = p[:room]
		}
		w.buf = append(w.buf, chunk...)
		p = p[len(chunk):]
		for {
			i := bytes.IndexByte(w.buf, '\n')
			if i < 0 {
				break
			}
			w.fn(Clean(string(w.buf[:i])))
			w.buf = w.buf[i+1:]
		}
		if len(w.buf) >= maxLineBytes {
			w.fn(Clean(string(w.buf)))
			w.buf = w.buf[:0]
		}
	}
	return total, nil
}

// Flush hands over a last line that had no newline.
func (w *lineWriter) Flush() {
	if len(w.buf) > 0 {
		w.fn(Clean(string(w.buf)))
		w.buf = nil
	}
}

// Clean removes control characters from text that came from the edge. The
// edge is not trusted, and escape sequences printed to a terminal can rewrite
// what the user sees on it.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' {
			return r
		}
		// Bytes that are not valid UTF-8 go too: 0x9b alone starts an escape
		// sequence on an 8-bit terminal.
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
}

// maxTextRunes bounds text from the edge quoted in a message.
const maxTextRunes = 300

// CleanText makes text from the edge fit to quote in a message: one line
// (line breaks become spaces), Clean, and at most maxTextRunes runes.
func CleanText(s string) string {
	s = Clean(strings.NewReplacer("\r", " ", "\n", " ").Replace(s))
	s = strings.TrimSpace(s)
	n := 0
	for i := range s {
		if n++; n > maxTextRunes {
			return s[:i] + "…"
		}
	}
	return s
}

// problem is a failure the client can explain.
type problem int

const (
	problemUnknown problem = iota
	problemAuth
	problemTimeout
	problemNoAnswer
	problemRefused
	problemNoRoute
	problemUnresolved
	problemHostKeyChanged
	problemHostKeyUnknown
	problemClosed
	problemDropped
	problemNoDocker
	problemDockerDenied
	problemDockerDown
	problemNoCompose
	problemOldCompose
	problemPortInUse
	problemSubnetOverlap
	problemNetworkBusy
	problemNotInstalled
	problemUnhealthy
)

var (
	reNoDocker  = regexp.MustCompile(`docker: (command )?not found`)
	rePortInUse = regexp.MustCompile(`(?:Bind for|listen (?:tcp|udp)\d?) \S*:(\d{1,5})(?: failed: port is already allocated|: bind: address already in use)`)
)

// classifyConn recognises why a connection failed, from the error's type
// (no OpenSSH text to match any more).
func classifyConn(err error) problem {
	var keyErr *knownhosts.KeyError
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case errors.As(err, &keyErr) && len(keyErr.Want) == 0:
		return problemHostKeyUnknown
	case errors.As(err, &keyErr):
		return problemHostKeyChanged
	case errors.Is(err, errHandshakeTimeout), errors.Is(err, errSessionTimeout):
		return problemNoAnswer
	case errors.As(err, &dnsErr):
		return problemUnresolved
	case errors.Is(err, syscall.ECONNREFUSED):
		return problemRefused
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return problemNoRoute
	case errors.As(err, &netErr) && netErr.Timeout():
		return problemTimeout
	// x/crypto has no type for these; its own words are stable.
	case strings.Contains(err.Error(), "unable to authenticate"):
		return problemAuth
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET),
		strings.Contains(err.Error(), "connection reset"):
		return problemClosed
	}
	return problemUnknown
}

// connError explains a failed connection, wrapping a sentinel where callers
// need one. l is what the login offered, or nil. A cancelled or expired
// caller context is returned verbatim rather than unwrapped into a generic
// timeout message. An error with nothing to explain can carry the VPS's own
// words (its disconnect message), so its text is cleaned; the error itself
// stays wrapped.
func (c *Client) connError(ctx context.Context, err error, l *login) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	if err == context.Canceled || err == context.DeadlineExceeded {
		return err
	}
	var a *authState
	if l != nil {
		a = l.auth
	}
	if e := c.explainErr(classifyConn(err), "", a); e != nil {
		return e
	}
	return &explainedError{msg: fmt.Sprintf("ssh %s port %d: %s", c.Target, c.Port, CleanText(err.Error())), kind: err}
}

// classify recognises a failed command from what the edge printed.
func classify(output string) problem {
	has := func(subs ...string) bool {
		for _, s := range subs {
			if strings.Contains(output, s) {
				return true
			}
		}
		return false
	}
	lower := strings.ToLower(output)
	switch {
	case has("cd: can't cd to", "no configuration file provided"),
		strings.Contains(output, "cd: ") && strings.Contains(output, "No such file or directory"):
		return problemNotInstalled
	case strings.Contains(lower, "permission denied while trying to connect to the docker"):
		return problemDockerDenied
	case strings.Contains(lower, "cannot connect to the docker daemon"):
		return problemDockerDown
	case reNoDocker.MatchString(output):
		return problemNoDocker
	case has("is not a docker command", "unknown shorthand flag: 'd' in -d"):
		return problemNoCompose
	case strings.Contains(lower, "additional propert") && strings.Contains(lower, "not allowed"):
		return problemOldCompose
	case has("port is already allocated", "address already in use"):
		return problemPortInUse
	case has("Pool overlaps with other one"):
		return problemSubnetOverlap
	case has("has active endpoints"):
		return problemNetworkBusy
	case has("dependency failed to start", "is unhealthy"):
		return problemUnhealthy
	}
	return problemUnknown
}

func (c *Client) keyDirName() string {
	if c.KeyDirName != "" {
		return c.KeyDirName
	}
	return c.KeyDir
}

// sshCommand is the plain ssh command a user can run to test the connection.
func (c *Client) sshCommand() string {
	if c.Port != 22 {
		return fmt.Sprintf("ssh -p %d %s", c.Port, c.Target)
	}
	return "ssh " + c.Target
}

// explain turns a recognised problem into a message that says what happened
// and what to try. It returns "" for problems it has nothing to say about.
// output is what the remote command printed; a is what the login offered,
// or nil.
func (c *Client) explain(p problem, output string, a *authState) string {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }
	settings := fmt.Sprintf("edge.ssh (%s, port %d) in hearthgate.yml", c.Target, c.Port)

	switch p {
	case problemAuth:
		c.explainAuth(&b, a)

	case problemTimeout, problemNoRoute:
		line("Could not reach %s on port %d: no answer.", c.host(), c.Port)
		line("What to check:")
		line("  - %s", settings)
		line("  - the VPS is running, and its firewall or the provider's security group allows SSH from this network")
		line("  - `%s` works from this machine", c.sshCommand())

	case problemNoAnswer:
		line("%s accepted a connection on port %d but sent no SSH greeting within %d seconds.", c.host(), c.Port, int(timing.connect.Seconds()))
		line("What to check:")
		line("  - port %d is the VPS's SSH port, not another service (%s)", c.Port, settings)
		line("  - the SSH server on the VPS is not overloaded or stuck; `%s` works from this machine", c.sshCommand())

	case problemRefused:
		line("%s is reachable, but nothing accepts SSH connections on port %d.", c.host(), c.Port)
		line("What to check:")
		line("  - the SSH port, if the VPS runs SSH on another one (%s)", settings)
		line("  - the SSH server is running on the VPS")
		line("  - `%s` works from this machine", c.sshCommand())

	case problemUnresolved:
		line("The name %q could not be resolved, so there is nowhere to connect to.", c.host())
		line("What to check:")
		line("  - the spelling of the SSH host (%s)", settings)
		line("  - DNS works on this machine; an IP address avoids the lookup")
		line("  - names from ~/.ssh/config are not used: write the real host name or address")

	case problemClosed:
		line("%s accepted the connection on port %d and then closed it before signing in.", c.host(), c.Port)
		line("What to check:")
		line("  - port %d is really SSH, not another service (%s)", c.Port, settings)
		line("  - the VPS is not blocking this address, for example with fail2ban after failed attempts")
		line("  - `%s` works from this machine", c.sshCommand())

	case problemDropped:
		line("The connection to %s dropped while the command ran: the VPS stopped answering.", c.host())
		line("The command may or may not have finished there. Hearthgate connects again for the next one.")
		line("What to check:")
		line("  - the VPS is running and reachable; try again in a moment")

	case problemHostKeyUnknown:
		line("Hearthgate has no trusted host key for %s on port %d, so it did not connect.", c.host(), c.Port)
		line("Run the connection test on the Edge page: it pins the key the VPS presents.")
		line("This is expected after the VPS address or the SSH port changed.")

	case problemHostKeyChanged:
		line("%s presented a different host key from the one Hearthgate trusts. Nothing was sent.", c.host())
		line("  - If you reinstalled or replaced the VPS, this is expected: on the Edge page, turn SSH access")
		line("    off and set it up again. The connection test shows the new key for you to compare and trust.")
		line("  - If you did not, something may be intercepting the connection. Find out before continuing.")

	case problemNoDocker:
		line("Signed in to %s, but there is no `docker` command for user %q.", c.host(), c.user())
		line("What to try:")
		line("  - install Docker with the Compose plugin on the VPS: https://docs.docker.com/engine/install/")
		line("  - if it is installed, check that `%s docker version` works: the command must be", c.sshCommand())
		line("    on the PATH of a non-interactive shell")

	case problemDockerDenied:
		line("Signed in to %s, but user %q is not allowed to use Docker there.", c.host(), c.user())
		line("What to try, on the VPS:")
		line("  - sudo usermod -aG docker %s    (then sign out and in again for it to take effect)", c.user())
		line("  - or set edge.ssh.user in hearthgate.yml to a user who can already run `docker ps`")

	case problemDockerDown:
		line("Signed in to %s, but the Docker daemon is not running there.", c.host())
		line("What to try, on the VPS:")
		line("  - sudo systemctl enable --now docker")

	case problemNotInstalled:
		line("The edge is not installed on %s yet: there is no bundle in %s there.", c.host(), c.Dir)
		line("What to try:")
		line("  - install it from the Edge page")
		line("  - if it is installed somewhere else, set the edge directory (edge.ssh.dir) to that directory")

	case problemUnhealthy:
		line("The edge's wireguard container did not come up on %s, so the rest of the stack was not started.", c.host())
		line("The files were copied; only the start failed.")
		line("What to try:")
		line("  - read why, in its own words: the wireguard container's logs on the Edge page")
		line("  - the usual cause is a kernel without WireGuard: on the VPS, `uname -r` should show 5.6 or newer")

	case problemNoCompose:
		line("Docker on %s has no Compose plugin: `docker compose` is not a command there.", c.host())
		line("What to try, on the VPS:")
		line("  - install it: sudo apt-get install docker-compose-plugin, or see https://docs.docker.com/compose/install/linux/")
		line("  - the older `docker-compose`, with a hyphen, is a different program and is not enough")

	case problemOldCompose:
		line("The Compose plugin on %s is too old to read the edge's compose file.", c.host())
		line("Hearthgate needs Compose 2.17 or newer.")
		line("What to try, on the VPS:")
		line("  - see the version: docker compose version")
		line("  - update it: sudo apt-get update && sudo apt-get install docker-compose-plugin, or see")
		line("    https://docs.docker.com/compose/install/linux/")

	case problemPortInUse:
		port, pattern := "a port it needs", ":<port> "
		if m := rePortInUse.FindStringSubmatch(output); m != nil {
			port, pattern = "port "+m[1], ":"+m[1]+" "
		}
		line("Docker on %s could not start the edge: %s is already in use there.", c.host(), port)
		line("The files were copied; only the start failed.")
		line("What to try, on the VPS:")
		line("  - find what holds it: sudo ss -ltnup | grep '%s'", pattern)
		line("    It is often a web server (nginx, Apache, Caddy) or another container (docker ps).")
		line("  - stop or move that program, then run this command again")

	case problemSubnetOverlap:
		line("Docker on %s could not create the %s network: another Docker network", c.host(), config.EdgeNetwork)
		line("there already uses an overlapping address range.")
		line("Hearthgate's subnets are fixed, so the other network has to move or go.")
		line("What to try, on the VPS:")
		line("  - find it: docker network ls, then docker network inspect <name>")

	case problemNetworkBusy:
		line("Docker on %s could not replace a network, because containers are still attached to it.", c.host())
		line("What to try, on the VPS:")
		line("  - see what is attached: docker network inspect %s", config.EdgeNetwork)
		line("  - stop those containers, run this command again, then start them")

	default:
		return ""
	}
	return strings.TrimRight(b.String(), "\n")
}

// explainAuth describes a sign-in the server refused: what the client had to
// offer (a; nil when unknown), and the likely ways to fix it given that.
func (c *Client) explainAuth(b *strings.Builder, a *authState) {
	line := func(format string, args ...any) { fmt.Fprintf(b, format+"\n", args...) }
	if a == nil {
		a = &authState{dirMissing: true}
	}
	dir := c.keyDirName()

	line("%s refused the sign-in as %q.", c.host(), c.user())
	usable := 0
	for _, k := range a.keys {
		if !k.encrypted {
			usable++
		}
	}
	if usable > 0 {
		line("Hearthgate offered:")
	} else {
		line("Hearthgate had no key it could offer:")
	}
	for _, k := range a.keys {
		note := ""
		if k.encrypted {
			note = ", protected by a passphrase, so not used"
		}
		line("  - %s from %s%s", k.name, dir, note)
	}
	switch {
	case len(a.keys) > 0:
	case a.dirMissing:
		line("  - the key folder %s does not exist", dir)
	case a.dirEmpty:
		line("  - the key folder %s is empty", dir)
	default:
		line("  - %s has no %s", dir, strings.Join(keyNames, ", "))
	}
	for _, u := range a.unreadable {
		line("  - could not read %s", u)
	}

	line("What to try:")
	if usable > 0 {
		k := a.keys[0]
		line("  - authorise the key on the VPS: add its public half (%s.pub in %s) to ~/.ssh/authorized_keys", k.name, dir)
		line("    of user %q there; the Edge page shows the line and a command that adds it", c.user())
		line("  - check the SSH user (%s): it must be the account that key signs in to", c.Target)
	} else {
		line("  - open the SSH setup on the Edge page: Hearthgate makes its own key there")
	}
	line("  - check that ~/.ssh and ~/.ssh/authorized_keys on the VPS belong to %q and are not writable by others", c.user())
}

// Sentinels for SSH failures that waiting cannot fix. An error returned for
// one of these wraps it, so callers use errors.Is rather than matching the
// message. The sentinels' own text is never shown: the explained message is.
var (
	// ErrAuthRefused: the server refused the sign-in.
	ErrAuthRefused = errors.New("ssh sign-in refused")
	// ErrHostKeyChanged: the edge presented a different host key.
	ErrHostKeyChanged = errors.New("ssh host key changed")
	// ErrHostKeyUnknown: there is no saved host key for the edge.
	ErrHostKeyUnknown = errors.New("no saved ssh host key")
)

// explainedError shows msg and wraps kind, a sentinel or the original error.
type explainedError struct {
	msg  string
	kind error
}

func (e *explainedError) Error() string { return e.msg }
func (e *explainedError) Unwrap() error { return e.kind }

// explainErr is explain as an error: nil when there is nothing to say,
// otherwise the message, wrapping a sentinel for the problems that have one.
func (c *Client) explainErr(p problem, output string, a *authState) error {
	msg := c.explain(p, output, a)
	if msg == "" {
		return nil
	}
	var kind error
	switch p {
	case problemAuth:
		kind = ErrAuthRefused
	case problemHostKeyChanged:
		kind = ErrHostKeyChanged
	case problemHostKeyUnknown:
		kind = ErrHostKeyUnknown
	default:
		return errors.New(msg)
	}
	return &explainedError{msg: msg, kind: kind}
}
