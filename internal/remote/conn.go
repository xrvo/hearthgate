package remote

// The SSH connection. Hearthgate speaks SSH itself, with golang.org/x/crypto/ssh: clients
// for the same user, host and port share one connection, kept alive and
// closed after IdleTimeout without a command, when a keepalive goes
// unanswered, or when the key or known_hosts it was made from changes.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/xrvo/hearthgate/internal/config"
)

// Connection timing: ConnectTimeout covers dial and SSH handshake,
// IdleTimeout closes an unused shared connection, and KeepaliveInterval /
// KeepaliveMisses detect a silent peer.
const (
	ConnectTimeout    = 15 * time.Second
	IdleTimeout       = 20 * time.Minute
	KeepaliveInterval = 5 * time.Second
	KeepaliveMisses   = 2
)

// timing is what the code uses; tests shorten it.
var timing = struct {
	connect, idle, keepalive time.Duration
	misses                   int
}{ConnectTimeout, IdleTimeout, KeepaliveInterval, KeepaliveMisses}

// checkSSHEndpoint refuses disallowed resolved IPs (loopback, link-local,
// internal subnets, etc.) before dialing the edge over SSH.
func checkSSHEndpoint(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("invalid endpoint address %q", address)
	}
	ip := ap.Addr().Unmap()
	if !config.ValidEndpointIP(ip) {
		return fmt.Errorf("endpoint address %s is not allowed", ip)
	}
	return nil
}

// DialContext opens the TCP connection to the edge. Tests replace it.
var DialContext = (&net.Dialer{Control: checkSSHEndpoint}).DialContext

// maxKnownHosts and maxKeyFile cap what is read from those files.
const (
	maxKnownHosts = 1 << 20
	maxKeyFile    = 64 << 10
)

// keyNames is the private key looked for in KeyDir (the web UI generates
// id_ed25519 only).
var keyNames = []string{"id_ed25519"}

// identity is a private key found in KeyDir.
type identity struct {
	name      string
	encrypted bool // protected by a passphrase, so not usable
}

// authState is what the client found to sign in with, kept to explain a
// refused sign-in.
type authState struct {
	keys       []identity
	unreadable []string // "id_ed25519: permission denied"
	dirMissing bool
	dirEmpty   bool
}

// login is what one connection is made from, read afresh for each command.
type login struct {
	auth     *authState
	signers  []ssh.Signer
	known    []byte // known_hosts as read; nil when missing
	knownErr error  // non-nil when known_hosts exists but could not be read or exceeded maxKnownHosts
	sum      [sha256.Size]byte
}

// readLogin reads the keys and known_hosts. Files that are missing are noted,
// not errors: the connection attempt explains them. A known_hosts file that
// exceeds maxKnownHosts or cannot be read is recorded in knownErr so the
// client fails closed instead of silently truncating pinned keys.
func (c *Client) readLogin() *login {
	l := &login{auth: &authState{}}
	h := sha256.New()
	field := func(b []byte) {
		h.Write([]byte(strconv.Itoa(len(b)) + ":"))
		h.Write(b)
	}
	field([]byte(c.KnownHosts))
	if data, err := readCapped(c.KnownHosts, maxKnownHosts); err == nil {
		l.known = data
	} else if !errors.Is(err, fs.ErrNotExist) {
		l.knownErr = err
		field([]byte(err.Error()))
	}
	field(l.known)

	a := l.auth
	if c.KeyDir == "" {
		a.dirMissing = true
	} else if entries, err := os.ReadDir(c.KeyDir); errors.Is(err, fs.ErrNotExist) {
		a.dirMissing = true
	} else if err != nil {
		a.unreadable = append(a.unreadable, reason(err))
	} else {
		a.dirEmpty = len(entries) == 0
		for _, name := range keyNames {
			data, err := readCapped(filepath.Join(c.KeyDir, name), maxKeyFile)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				a.unreadable = append(a.unreadable, name+": "+reason(err))
				continue
			}
			field([]byte(name))
			field(data)
			signer, err := ssh.ParsePrivateKey(data)
			var missing *ssh.PassphraseMissingError
			switch {
			case errors.As(err, &missing):
				a.keys = append(a.keys, identity{name: name, encrypted: true})
			case err != nil:
				a.unreadable = append(a.unreadable, name+": not a private key Hearthgate can read")
			default:
				a.keys = append(a.keys, identity{name: name})
				l.signers = append(l.signers, signer)
			}
		}
	}
	copy(l.sum[:], h.Sum(nil))
	return l
}

func readCapped(path string, max int64) ([]byte, error) {
	if path == "" {
		return nil, fs.ErrNotExist
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", filepath.Base(path), max)
	}
	return data, nil
}

func reason(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

// ---------------------------------------------------------------------------
// Host keys

// KnownHostsName is how known_hosts names an address: host, or [host]:port,
// with IP literals canonicalized.
func KnownHostsName(host string, port int) string {
	if a, err := netip.ParseAddr(host); err == nil {
		host = a.Unmap().String()
	}
	return knownhosts.Normalize(net.JoinHostPort(host, strconv.Itoa(port)))
}

// normalizeKnownHost normalizes one host pattern from a known_hosts entry
// (e.g. [host]:22 -> host, canonicalizing IPv6 literals).
func normalizeKnownHost(h string) string {
	if host, portStr, err := net.SplitHostPort(h); err == nil {
		if p, err := strconv.Atoi(portStr); err == nil && p >= 1 && p <= 65535 {
			return KnownHostsName(host, p)
		}
	}
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return h
}

// PinnedKeys returns the keys a known_hosts file (data) holds for host and
// port, in file order. Lines that do not parse are skipped; keys marked
// @revoked for host and port are excluded.
func PinnedKeys(data []byte, host string, port int) []ssh.PublicKey {
	want := KnownHostsName(host, port)
	var keys, revoked []ssh.PublicKey
	for len(data) > 0 {
		marker, hosts, key, _, rest, err := ssh.ParseKnownHosts(data)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			// Skip only the malformed line instead of aborting the rest of the file.
			if nl := bytes.IndexByte(data, '\n'); nl >= 0 {
				data = data[nl+1:]
				continue
			}
			break
		}
		data = rest
		matched := false
		for _, h := range hosts {
			if strings.EqualFold(normalizeKnownHost(h), want) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		switch marker {
		case "":
			keys = append(keys, key)
		case "revoked", "@revoked":
			revoked = append(revoked, key)
		}
	}
	if len(revoked) == 0 {
		return keys
	}
	out := keys[:0]
	for _, k := range keys {
		km := k.Marshal()
		isRevoked := false
		for _, r := range revoked {
			if bytes.Equal(km, r.Marshal()) {
				isRevoked = true
				break
			}
		}
		if !isRevoked {
			out = append(out, k)
		}
	}
	return out
}

// hostKeyAlgorithms restricts the handshake to what is pinned: left to
// its default order, x/crypto asks for ECDSA or RSA first, and a host that
// offers them as well as its pinned ED25519 key would look changed. RSA keys
// are asked for with SHA-2 signatures only.
func hostKeyAlgorithms(pinned []ssh.PublicKey) []string {
	var algos []string
	add := func(a ...string) {
		for _, s := range a {
			if !contains(algos, s) {
				algos = append(algos, s)
			}
		}
	}
	for _, k := range pinned {
		if k.Type() == ssh.KeyAlgoRSA {
			add(ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
			continue
		}
		add(k.Type())
	}
	return algos
}

// firstContactAlgorithms is the order asked for when nothing is pinned:
// ED25519 first, the key the docs tell the user to compare.
var firstContactAlgorithms = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// HostKey is a host key the VPS presented on first contact. Nothing trusts
// it until the user compares it and it is pinned (HostKeyLine).
type HostKey struct {
	Key         ssh.PublicKey
	Line        string // its known_hosts line for the host and port
	Type        string // "ED25519", "ECDSA" or "RSA"
	Fingerprint string // "SHA256:…", as ssh-keygen -lf prints it
	// KeygenCmd prints the same fingerprint on the VPS.
	KeygenCmd string
	// Pinned is set when known_hosts already pins this key for the host.
	Pinned bool
}

// HostKeyLine is the known_hosts line that pins key for host and port, in
// OpenSSH's format: "host type base64", or "[host]:port type base64".
func HostKeyLine(host string, port int, key ssh.PublicKey) string {
	return knownhosts.Line([]string{KnownHostsName(host, port)}, key)
}

// DescribeHostKey is key as the UI shows it, for host and port.
func DescribeHostKey(host string, port int, key ssh.PublicKey) *HostKey {
	kind := "ed25519"
	switch t := key.Type(); {
	case t == ssh.KeyAlgoRSA:
		kind = "rsa"
	case strings.HasPrefix(t, "ecdsa-"):
		kind = "ecdsa"
	case t != ssh.KeyAlgoED25519:
		kind = t
	}
	return &HostKey{
		Key:         key,
		Line:        HostKeyLine(host, port, key),
		Type:        strings.ToUpper(kind),
		Fingerprint: ssh.FingerprintSHA256(key),
		KeygenCmd:   "ssh-keygen -lf /etc/ssh/ssh_host_" + kind + "_key.pub",
	}
}

// errCaptured stops a first-contact handshake once the host key is seen.
var errCaptured = errors.New("host key captured, not trusted")

// CaptureHostKey connects, records the host key the VPS presents and hangs
// up before signing in: it trusts nothing and sends no credentials
// (empty signers). It prefers the key types known_hosts pins for the host (so
// a host offering others shows the pinned one), followed by
// firstContactAlgorithms so a reinstalled VPS that changed host-key
// algorithm can still be captured. Errors are explained as Run's are.
func (c *Client) CaptureHostKey(ctx context.Context) (*HostKey, error) {
	var seen ssh.PublicKey
	cb := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		seen = key
		return errCaptured
	}
	l := c.readLogin()
	if l.knownErr != nil {
		return nil, fmt.Errorf("reading %s: %w", c.KnownHosts, l.knownErr)
	}
	pinned := PinnedKeys(l.known, c.host(), c.Port)
	algos := firstContactAlgorithms
	if len(pinned) > 0 {
		algos = append([]string(nil), hostKeyAlgorithms(pinned)...)
		for _, a := range firstContactAlgorithms {
			if !contains(algos, a) {
				algos = append(algos, a)
			}
		}
	}
	cl, err := c.dial(ctx, &login{}, cb, algos)
	if cl != nil {
		cl.Close()
	}
	if seen != nil {
		hk := DescribeHostKey(c.host(), c.Port, seen)
		for _, k := range pinned {
			if bytes.Equal(k.Marshal(), seen.Marshal()) {
				hk.Pinned = true
			}
		}
		return hk, nil
	}
	if err == nil {
		err = errors.New("the VPS presented no host key")
	}
	return nil, c.connError(ctx, err, nil)
}

// hostKeyCheck is the callback and algorithm list for l: only pinned keys
// pass (strict host-key verification unconditionally).
func (c *Client) hostKeyCheck(l *login) (ssh.HostKeyCallback, []string) {
	pinned := PinnedKeys(l.known, c.host(), c.Port)
	if len(pinned) > 0 {
		return pinnedCallback(pinned), hostKeyAlgorithms(pinned)
	}
	return func(string, net.Addr, ssh.PublicKey) error {
		return &knownhosts.KeyError{}
	}, firstContactAlgorithms
}

// pinnedCallback accepts only the pinned keys. Another key is a
// *knownhosts.KeyError whose Want lists them, as knownhosts reports a
// changed key.
func pinnedCallback(pinned []ssh.PublicKey) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		got := key.Marshal()
		want := make([]knownhosts.KnownKey, 0, len(pinned))
		for _, k := range pinned {
			if bytes.Equal(k.Marshal(), got) {
				return nil
			}
			want = append(want, knownhosts.KnownKey{Key: k})
		}
		return &knownhosts.KeyError{Want: want}
	}
}

// ---------------------------------------------------------------------------
// Dialling

// errHandshakeTimeout: the TCP connection opened but the SSH handshake did
// not finish in time (ClientConfig.Timeout alone would wait forever).
var errHandshakeTimeout = errors.New("no SSH answer in time")

// dial opens a connection with a deadline over the TCP connect and the whole
// handshake.
func (c *Client) dial(ctx context.Context, l *login, cb ssh.HostKeyCallback, algos []string) (*ssh.Client, error) {
	if err := c.check(); err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(c.host(), strconv.Itoa(c.Port))
	callerDeadline, hasCallerDeadline := ctx.Deadline()
	dctx, cancel := context.WithTimeout(ctx, timing.connect)
	defer cancel()
	conn, err := DialContext(dctx, "tcp", addr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	deadline, _ := dctx.Deadline()
	conn.SetDeadline(deadline)
	// A cancel (not the deadline, which the connection enforces itself)
	// ends the handshake at once.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	cfg := &ssh.ClientConfig{
		User:              c.user(),
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(l.signers...)},
		HostKeyCallback:   cb,
		HostKeyAlgorithms: algos,
		Timeout:           timing.connect,
	}
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		var ne net.Error
		switch {
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case errors.As(err, &ne) && ne.Timeout():
			// If the socket deadline came from the caller's context rather
			// than timing.connect, report DeadlineExceeded even when the
			// socket timer fires microseconds before ctx.Err() updates.
			if hasCallerDeadline && deadline.Equal(callerDeadline) { // SE3: a later one didn't end it
				return nil, context.DeadlineExceeded
			}
			return nil, fmt.Errorf("%w: %w", errHandshakeTimeout, err)
		}
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return ssh.NewClient(sc, chans, reqs), nil
}

// ---------------------------------------------------------------------------
// The shared connections

// pool holds one connection per user, host and port. Entries with no
// connection are pruned as other keys are looked up, so edges no longer used
// leave nothing behind.
type pool struct {
	mu    sync.Mutex
	conns map[string]*shared
}

var conns = &pool{conns: map[string]*shared{}}

// shared is one edge's connection. Its mutex is held while dialling, so
// commands for the same edge wait for one login rather than make several.
type shared struct {
	mu      sync.Mutex
	client  *ssh.Client
	inputs  [sha256.Size]byte
	busy    int // commands running on client
	idle    *time.Timer
	idleGen uint64 // bumped on every schedule/cancel so stale idle callbacks are no-ops
	gone    bool   // pruned from the pool: lock (below) looks the key up again
}

// entry returns key's entry, made when missing, and prunes the other
// entries that hold no connection and that no one has locked. A caller that
// sets client uses lock, which skips a pruned entry; one that only closes or
// drops may use a pruned entry, which holds nothing.
func (p *pool) entry(key string) *shared {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, o := range p.conns {
		if k == key || !o.mu.TryLock() {
			continue
		}
		if o.client == nil {
			o.gone = true
			delete(p.conns, k)
		}
		o.mu.Unlock()
	}
	s := p.conns[key]
	if s == nil {
		s = &shared{}
		p.conns[key] = s
	}
	return s
}

// lock returns key's entry, locked, and never one pruned meanwhile.
func (p *pool) lock(key string) *shared {
	for {
		s := p.entry(key)
		s.mu.Lock()
		if !s.gone {
			return s
		}
		s.mu.Unlock()
	}
}

func (c *Client) poolKey() string {
	return c.Target + "|" + strconv.Itoa(c.Port)
}

// acquire returns the edge's connection, made from l, and a function that
// gives it back. A connection made from other keys or another known_hosts is
// closed first.
func (c *Client) acquire(ctx context.Context, l *login) (*ssh.Client, func(), error) {
	s := conns.lock(c.poolKey())
	defer s.mu.Unlock()
	if s.client != nil && s.inputs != l.sum {
		s.closeLocked()
	}
	if s.client == nil {
		cb, algos := c.hostKeyCheck(l)
		cl, err := c.dial(ctx, l, cb, algos)
		if err != nil {
			return nil, nil, err
		}
		s.client, s.inputs, s.busy = cl, l.sum, 0
		go s.watch(cl, timing.keepalive, timing.misses)
	}
	s.busy++
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
		s.idleGen++
	}
	cl := s.client
	var once sync.Once
	return cl, func() { once.Do(func() { s.release(cl) }) }, nil
}

func (s *shared) release(cl *ssh.Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.client != cl {
		return
	}
	s.busy--
	if s.busy <= 0 {
		s.busy = 0
		s.idleGen++
		gen := s.idleGen
		s.idle = time.AfterFunc(timing.idle, func() { s.idleExpire(cl, gen) })
	}
}

// idleExpire closes cl only when it is still the shared connection, idle, and
// belongs to this timer generation, so a concurrent acquire is never killed.
func (s *shared) idleExpire(cl *ssh.Client, gen uint64) {
	s.mu.Lock()
	if s.client != cl || s.busy > 0 || s.idleGen != gen {
		s.mu.Unlock()
		return
	}
	s.closeLocked()
	s.mu.Unlock()
}

// drop closes cl, and forgets it if it is still the shared connection.
func (s *shared) drop(cl *ssh.Client) {
	s.mu.Lock()
	if s.client == cl {
		s.closeLocked()
	}
	s.mu.Unlock()
	cl.Close()
}

func (s *shared) closeLocked() {
	if s.idle != nil {
		s.idle.Stop()
		s.idle = nil
	}
	s.idleGen++
	if s.client != nil {
		s.client.Close()
	}
	s.client, s.busy = nil, 0
}

// watch sends keepalive@openssh.com every interval and drops cl after
// maxMisses unanswered ones, or when the connection ends. acquire passes
// timing's values, read under its lock, so a test restoring timing doesn't
// race this goroutine.
func (s *shared) watch(cl *ssh.Client, interval time.Duration, maxMisses int) {
	ended := make(chan struct{})
	go func() {
		cl.Wait()
		close(ended)
	}()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	var pending chan error
	misses := 0
	for {
		select {
		case <-ended:
			s.drop(cl)
			return
		case <-tick.C:
		}
		if pending != nil {
			select {
			case err := <-pending:
				if err != nil {
					s.drop(cl)
					return
				}
				pending, misses = nil, 0
			default:
				misses++
				if misses >= maxMisses {
					s.drop(cl)
					return
				}
				continue
			}
		}
		pending = make(chan error, 1)
		go func(ch chan error) {
			_, _, err := cl.SendRequest("keepalive@openssh.com", true, nil)
			ch <- err
		}(pending)
	}
}

// Disconnect closes the shared connection to c's edge, if there is one. The
// next command logs in again. Commands running on it fail.
func (c *Client) Disconnect() {
	s := conns.entry(c.poolKey())
	s.mu.Lock()
	s.closeLocked()
	s.mu.Unlock()
}

// connected reports whether there is a shared connection to c's edge; for
// tests.
func (c *Client) connected() *ssh.Client {
	s := conns.entry(c.poolKey())
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.client
}
