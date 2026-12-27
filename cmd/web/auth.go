// Authentication: one account whose password is a PBKDF2 hash in Hearthgate's
// data volume, in-memory sessions, a backoff on wrong passwords (per known
// device, and per client and global for the rest), and CSRF tokens.
//
// Sessions: a 256-bit random token in the cookie __Host-hg (Secure,
// HttpOnly, SameSite=Strict, Path=/); 1 h idle and 12 h absolute timeouts.
// The server keeps only the token's SHA-256, which is also the session's
// view.SessionID, so nothing it hands the live layer is a credential. A
// session answers only to the client (clientKey) that signed in; from any
// other address its token is no session, and the session goes on. Each
// session remembers a stamp of the password file it was made under; when the
// file changes or goes (a password change here, `docker compose exec hearthgate hearthgate reset-password`
// from another process), every session with an older stamp has ended.
//
// Signing in also gives the browser a device cookie, __Host-hg-device, for
// 90 days. It is not a sign-in: it only gives the browser a backoff of its
// own (§ Known devices).
//
// Every session that ends is reported on s.ends after it is gone: sign-out
// (EndLogout), a password change or reset (EndPasswordChanged) and the
// timeouts (EndExpired), which the sweep notices even for a session that
// makes no requests.
package main

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/xrvo/hearthgate/cmd/web/view"
)

const (
	cookieName = "__Host-hg"
	// deviceCookieName marks a browser that has signed in under the current
	// password.
	deviceCookieName = "__Host-hg-device"
	deviceMax        = 90 * 24 * time.Hour
	// csrfField is the hidden form field that carries the session's CSRF
	// token on every POST.
	csrfField = "csrf"

	sessionIdle = time.Hour
	sessionMax  = 12 * time.Hour
	// sweepEvery is how often the sweep looks for sessions that have timed
	// out or whose password changed under them, so their streams end.
	sweepEvery = 30 * time.Second

	minPasswordRunes = 12
	maxPasswordBytes = 1024
	// maxSessions bounds the in-memory session map.
	maxSessions = 64
)

// pbkdf2Iterations is the PBKDF2-HMAC-SHA256 cost. The hash records its own
// count, so tests may lower this.
var pbkdf2Iterations = 600_000

// ---------------------------------------------------------------------------
// Password hashes

// A hash file is one line: pbkdf2-sha256$<iterations>$<salt>$<key>, the salt
// (16 bytes) and the key (32 bytes) in unpadded standard base64.
const hashScheme = "pbkdf2-sha256"

var (
	b64        = base64.RawStdEncoding
	hashFormat = regexp.MustCompile(`^pbkdf2-sha256\$([1-9][0-9]{0,7})\$([A-Za-z0-9+/]{22})\$([A-Za-z0-9+/]{43})\n?$`)
)

// hashPassword returns the hash file's content for pw.
func hashPassword(pw string) ([]byte, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iterations, 32)
	if err != nil {
		return nil, err
	}
	return fmt.Appendf(nil, "%s$%d$%s$%s\n", hashScheme, pbkdf2Iterations, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// checkPassword reports whether pw matches the hash file's content. Anything
// not in hashPassword's exact format, or longer than maxPasswordBytes,
// matches nothing.
func checkPassword(stored []byte, pw string) bool {
	if len(pw) > maxPasswordBytes {
		return false
	}
	m := hashFormat.FindSubmatch(stored)
	if m == nil {
		return false
	}
	iter, err := strconv.Atoi(string(m[1]))
	if err != nil {
		return false
	}
	salt, err1 := b64.DecodeString(string(m[2]))
	want, err2 := b64.DecodeString(string(m[3]))
	if err1 != nil || err2 != nil || len(salt) != 16 || len(want) != 32 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// passwordProblem says what is wrong with a new password, or "".
func passwordProblem(pw, again string) string {
	switch {
	case !utf8.ValidString(pw) || len(pw) > maxPasswordBytes:
		return "That password can't be used. Use at most 1024 bytes of text."
	case utf8.RuneCountInString(pw) < minPasswordRunes:
		return fmt.Sprintf("Use at least %d characters for the password.", minPasswordRunes)
	case subtle.ConstantTimeCompare([]byte(pw), []byte(again)) != 1:
		return "The two passwords are different."
	}
	return ""
}

// readPassword returns the hash file's content; ok is false without one.
func (s *server) readPassword() (data []byte, ok bool) {
	f, err := s.state.Open(filePassword)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err = io.ReadAll(io.LimitReader(f, 4096))
	return data, err == nil && len(data) > 0
}

// passwordStamp identifies the current password file. ok is false without
// one or while a setup-code claim/reset is open: then no session is valid.
func (s *server) passwordStamp() (stamp [32]byte, ok bool) {
	if s.claimOpen() {
		return stamp, false
	}
	data, ok := s.readPassword()
	if !ok {
		return stamp, false
	}
	return sha256.Sum256(data), true
}

// savePassword replaces the hash file atomically, mode 0600.
func (s *server) savePassword(hash []byte) error {
	return writeFileAtomic(s.state, filePassword, hash, 0o600)
}

func (s *server) claimOpen() bool { return s.code != nil && s.code.Open() }

// ---------------------------------------------------------------------------
// Backoff

// backoff is one limit on wrong passwords: a few free tries,
// then a wait that doubles with each wrong one up to a minute, during which
// nothing is checked. Failures are forgotten after a quiet quarter of an hour
// or a success.
type backoff struct {
	failures int
	last     time.Time // the last failure
	until    time.Time // no checks before this
}

const (
	freeFailures = 3
	maxWait      = time.Minute
	forgetAfter  = 15 * time.Minute

	// Each client (remote address) has its own backoff, and a global backoff
	// with globalFreeFailures free tries bounds guesses across all of them
	// together: once tripped, they get at most one check a minute between
	// them. A known device (below) is held only by its own wrong guesses, so
	// a browser the owner has signed in with is never kept waiting by others.
	globalFreeFailures = 30
	// maxClients bounds the table of clients and devices; the oldest entry
	// goes first.
	maxClients = 4096
)

// wait returns how long checks are still refused.
func (b *backoff) wait(now time.Time) time.Duration {
	if now.Before(b.until) {
		return b.until.Sub(now)
	}
	return 0
}

func (b *backoff) fail(now time.Time) { b.failAfter(now, freeFailures) }

// failAfter counts a failure; the first free are not penalised.
func (b *backoff) failAfter(now time.Time, free int) {
	if now.Sub(b.last) > forgetAfter {
		b.failures = 0
	}
	b.failures++
	b.last = now
	if n := b.failures - free; n > 0 {
		d := maxWait
		if n <= 6 {
			d = min(time.Second<<(n-1), maxWait)
		}
		b.until = now.Add(d)
	}
}

func (b *backoff) succeed() { *b = backoff{} }

// bucket names whose backoff a check counts against: a client's (clientKey)
// or a known device's (its cookie's ID).
type bucket struct {
	key    string
	device bool
}

// limiter is the backoff of every check: one per client or known device, and
// a global one for the clients. Callers hold s.authMu. The zero value is ready.
type limiter struct {
	global  backoff
	clients map[bucket]*backoff
}

// clientKey names the client of r by the connection's remote address, never
// by a header: compose publishes the UI's port directly, so X-Forwarded-For
// would be the attacker's to choose. Behind a reverse proxy (httpport.go)
// everyone who comes through it is therefore one client. IPv6 addresses count by their /64, which one subscriber controls whole.
func clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	ip = ip.WithZone("").Unmap()
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		return p.String()
	}
	return ip.String()
}

// wait returns how long checks for b are refused: its own wait, or for a
// client the global one if that is longer.
func (l *limiter) wait(b bucket, now time.Time) time.Duration {
	var d time.Duration
	if !b.device {
		d = l.global.wait(now)
	}
	if c := l.clients[b]; c != nil {
		d = max(d, c.wait(now))
	}
	return d
}

func (l *limiter) fail(b bucket, now time.Time) {
	if !b.device {
		l.global.failAfter(now, globalFreeFailures)
	}
	c := l.clients[b]
	if c == nil {
		if l.clients == nil {
			l.clients = map[bucket]*backoff{}
		}
		if len(l.clients) >= maxClients {
			l.evict(now)
		}
		c = &backoff{}
		l.clients[b] = c
	}
	c.fail(now)
}

// evict makes room: it drops the entries forgotten by now, or if there are
// none the one whose last failure is oldest.
func (l *limiter) evict(now time.Time) {
	oldest, oldestKey := now, bucket{}
	for k, c := range l.clients {
		if now.Sub(c.last) > forgetAfter {
			delete(l.clients, k)
		} else if oldestKey == (bucket{}) || c.last.Before(oldest) {
			oldest, oldestKey = c.last, k
		}
	}
	if len(l.clients) >= maxClients {
		delete(l.clients, oldestKey)
	}
}

// succeed forgets b's failures. The global count stays: it is the sum of
// every client's, and only a quiet spell clears it.
func (l *limiter) succeed(b bucket) { delete(l.clients, b) }

// tooMany answers a check refused by the backoff. Callers hold s.authMu.
func (s *server) tooMany(w http.ResponseWriter, r *http.Request, d time.Duration, form string, f authForm) {
	secs := int((d + time.Second - 1) / time.Second)
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	f.Error = fmt.Sprintf("Too many wrong attempts. Wait %d seconds, then try again.", secs)
	s.renderForm(w, r, http.StatusTooManyRequests, form, f)
}

// ---------------------------------------------------------------------------
// Known devices

// A device cookie is <id>.<expiry>.<mac>: a random 16-byte ID, the Unix time
// it stops counting, and an HMAC-SHA256 of both keyed by the password file's
// content. Nothing about it is stored, and a new password makes every device
// unknown. The file holds a random salt and a derived key, so a cookie gives
// no way to test guesses at the password.
//
// The cookie grants nothing: it only picks the bucket a wrong password counts
// against. Never log it.
var deviceFormat = regexp.MustCompile(`^([A-Za-z0-9_-]{22})\.([1-9][0-9]{0,11})\.([A-Za-z0-9_-]{43})$`)

// deviceMAC authenticates a device's ID and expiry under the password file's
// content, stored.
func deviceMAC(stored []byte, id, expiry string) string {
	m := hmac.New(sha256.New, stored)
	io.WriteString(m, "hearthgate device 1\n"+id+"."+expiry)
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// newDevice makes a device cookie's value under stored.
func newDevice(stored []byte, now time.Time) string {
	b := make([]byte, 16)
	rand.Read(b)
	id, expiry := base64.RawURLEncoding.EncodeToString(b), strconv.FormatInt(now.Add(deviceMax).Unix(), 10)
	return id + "." + expiry + "." + deviceMAC(stored, id, expiry)
}

// deviceID returns the ID in a device cookie's value; ok is false for one that
// has expired or wasn't made under stored.
func deviceID(stored []byte, value string, now time.Time) (id string, ok bool) {
	m := deviceFormat.FindStringSubmatch(value)
	if m == nil || !hashFormat.Match(stored) { // without a real hash there is no key
		return "", false
	}
	if !hmac.Equal([]byte(m[3]), []byte(deviceMAC(stored, m[1], m[2]))) {
		return "", false
	}
	expiry, err := strconv.ParseInt(m[2], 10, 64)
	if err != nil || now.Unix() >= expiry {
		return "", false
	}
	return m[1], true
}

// bucketOf returns the bucket for a password check of r against stored: its
// device's if the browser is known, else its client's.
func (s *server) bucketOf(r *http.Request, stored []byte) bucket {
	if c, err := r.Cookie(deviceCookieName); err == nil {
		if id, ok := deviceID(stored, c.Value, s.now()); ok {
			return bucket{key: id, device: true}
		}
	}
	return bucket{key: clientKey(r)}
}

// ---------------------------------------------------------------------------
// Sessions

type session struct {
	id      view.SessionID // hex SHA-256 of the cookie's token
	client  string         // clientKey of the sign-in, the only one it answers to
	csrf    string
	created time.Time
	seen    time.Time // the last request, not counting /live
	stamp   [32]byte  // passwordStamp when the session was made
}

type ended struct {
	id  view.SessionID
	why view.EndReason
}

// sessionStore holds the sessions. Its methods return the sessions they
// removed; the caller reports them with endAll, outside the store's lock.
type sessionStore struct {
	mu    sync.Mutex
	now   func() time.Time
	stamp func() ([32]byte, bool) // read under mu, so a change and a check can't interleave
	m     map[view.SessionID]*session
}

func newSessionStore(now func() time.Time, stamp func() ([32]byte, bool)) *sessionStore {
	return &sessionStore{now: now, stamp: stamp, m: map[view.SessionID]*session{}}
}

var tokenFormat = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func idOf(token string) view.SessionID {
	sum := sha256.Sum256([]byte(token))
	return view.SessionID(hex.EncodeToString(sum[:]))
}

// create starts a session for client under the current password and returns
// its token.
func (st *sessionStore) create(client string) (token string, sess session, err error) {
	token, sess, _, err = st.createEvicting(client)
	return token, sess, err
}

// createEvicting starts a session for client under the current password, capping the
// store at maxSessions by sweeping ended sessions first and then evicting
// the least-recently-seen session.
func (st *sessionStore) createEvicting(client string) (token string, sess session, evicted []ended, err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	stamp, ok := st.stamp()
	if !ok {
		return "", session{}, nil, errors.New("no password is set")
	}
	now := st.now()
	if len(st.m) >= maxSessions {
		for id, p := range st.m {
			if why := st.endReason(p, now, stamp, ok); why != 0 {
				delete(st.m, id)
				evicted = append(evicted, ended{id, why})
			}
		}
		for len(st.m) >= maxSessions {
			var oldestID view.SessionID
			var oldestSeen time.Time
			for id, p := range st.m {
				if oldestID == "" || p.seen.Before(oldestSeen) || (p.seen.Equal(oldestSeen) && id < oldestID) {
					oldestID, oldestSeen = id, p.seen
				}
			}
			delete(st.m, oldestID)
			evicted = append(evicted, ended{oldestID, view.EndExpired})
		}
	}
	token = randomToken()
	p := &session{id: idOf(token), client: client, csrf: randomToken(), created: now, seen: now, stamp: stamp}
	st.m[p.id] = p
	return token, *p, evicted, nil
}

// endReason says why p has ended by now, or 0 if it hasn't. Holds st.mu.
func (st *sessionStore) endReason(p *session, now time.Time, stamp [32]byte, stampOK bool) view.EndReason {
	switch {
	case !stampOK || p.stamp != stamp:
		return view.EndPasswordChanged
	case now.Sub(p.created) >= sessionMax || now.Sub(p.seen) >= sessionIdle:
		return view.EndExpired
	}
	return 0
}

// get returns the session for token, asked for by client. For any client but
// the one that signed in there is none, and the session is left as it was.
// touch counts the request as activity.
func (st *sessionStore) get(token, client string, touch bool) (session, []ended, bool) {
	if !tokenFormat.MatchString(token) {
		return session{}, nil, false
	}
	id := idOf(token)
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.m[id]
	if p == nil || p.client != client {
		return session{}, nil, false
	}
	now := st.now()
	stamp, ok := st.stamp()
	if why := st.endReason(p, now, stamp, ok); why != 0 {
		delete(st.m, id)
		return session{}, []ended{{id, why}}, false
	}
	if touch {
		p.seen = now
	}
	return *p, nil, true
}

// alive reports whether id is a session that hasn't ended.
func (st *sessionStore) alive(id view.SessionID) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.m[id]
	if p == nil {
		return false
	}
	stamp, ok := st.stamp()
	return st.endReason(p, st.now(), stamp, ok) == 0
}

// remove ends id, if it is a session.
func (st *sessionStore) remove(id view.SessionID) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	_, ok := st.m[id]
	delete(st.m, id)
	return ok
}

// sweep removes every session that has ended.
func (st *sessionStore) sweep() []ended {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	stamp, ok := st.stamp()
	var out []ended
	for id, p := range st.m {
		if why := st.endReason(p, now, stamp, ok); why != 0 {
			delete(st.m, id)
			out = append(out, ended{id, why})
		}
	}
	return out
}

var errSessionEnded = errors.New("session ended before password change")

// replacePassword checks that keep (when non-empty) is still valid under the
// current password stamp before running write, then ends every session. keep
// goes on as a new one, with a new token and CSRF token, the same client and
// the same age; replacePassword returns its token, or "" without one. Nothing
// can check a session in between, and an out-of-process reset-password cannot
// be undone.
func (st *sessionStore) replacePassword(keep view.SessionID, write func() error) (token string, gone []ended, err error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	var next session
	if keep != "" {
		p := st.m[keep]
		stamp, ok := st.stamp()
		var why view.EndReason
		if p != nil {
			why = st.endReason(p, st.now(), stamp, ok)
		}
		if p == nil || why != 0 {
			var out []ended
			if p != nil {
				delete(st.m, keep)
				out = append(out, ended{keep, why})
			}
			return "", out, errSessionEnded
		}
		next = *p
	}
	if err := write(); err != nil {
		return "", nil, err
	}
	for id := range st.m {
		delete(st.m, id)
		gone = append(gone, ended{id, view.EndPasswordChanged})
	}
	if stamp, ok := st.stamp(); ok && keep != "" {
		token = randomToken()
		next.id, next.csrf, next.stamp = idOf(token), randomToken(), stamp
		st.m[next.id] = &next
	}
	return token, gone, nil
}

// endAll reports sessions that have ended, in a fixed order.
func (s *server) endAll(list []ended) {
	slices.SortFunc(list, func(a, b ended) int { return strings.Compare(string(a.id), string(b.id)) })
	for _, e := range list {
		s.ends.End(e.id, e.why)
	}
}

// sweepLoop runs the sweep until ctx ends.
func (s *server) sweepLoop(ctx context.Context) {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.endAll(s.sessions.sweep())
		}
	}
}

type sessionKey struct{}

// authenticate returns the request's session, if it comes from the client
// that signed in. touch counts the request as
// activity for the idle timeout.
func (s *server) authenticate(r *http.Request, touch bool) (session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return session{}, false
	}
	sess, gone, ok := s.sessions.get(c.Value, clientKey(r), touch)
	s.endAll(gone)
	return sess, ok
}

// sessionOf returns the session ServeHTTP found for r.
func sessionOf(r *http.Request) (session, bool) {
	sess, ok := r.Context().Value(sessionKey{}).(session)
	return sess, ok
}

// mustSession is sessionOf for a route that needs a session.
func mustSession(r *http.Request) session {
	sess, ok := sessionOf(r)
	if !ok {
		panic("web: no session on a signed-in route")
	}
	return sess
}

// secretEqual compares a submitted secret with the expected one in constant
// time; an empty expected value matches nothing.
func secretEqual(got, want string) bool {
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func setCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: token, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// setDeviceCookie makes w's browser a known device under stored.
func (s *server) setDeviceCookie(w http.ResponseWriter, stored []byte) {
	http.SetCookie(w, &http.Cookie{Name: deviceCookieName, Value: newDevice(stored, s.now()), Path: "/",
		MaxAge: int(deviceMax / time.Second), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// signIn starts a session for w, ending the one r came with, if any, and
// makes the browser a known device under stored, the password file's content.
func (s *server) signIn(w http.ResponseWriter, r *http.Request, stored []byte) error {
	if old, ok := s.authenticate(r, false); ok && s.sessions.remove(old.id) {
		s.endAll([]ended{{old.id, view.EndLogout}})
	}
	token, _, evicted, err := s.sessions.createEvicting(clientKey(r))
	if err != nil {
		return err
	}
	s.endAll(evicted)
	setCookie(w, token)
	s.setDeviceCookie(w, stored)
	return nil
}

// ---------------------------------------------------------------------------
// Pages: claim, sign in, sign out, change password

// authForm is the data of the claim, sign-in and password forms.
type authForm struct {
	Error  string
	Done   bool // the password was changed
	MinLen int
}

func (s *server) renderForm(w http.ResponseWriter, r *http.Request, status int, name string, f authForm) {
	f.MinLen = minPasswordRunes
	p := page{Data: f}
	switch name {
	case "claim":
		p.Title = "Choose a password"
	case "signin":
		p.Title = "Sign in"
	case "password":
		p.Title, p.Nav = "Change the password", "settings"
		if !s.setupDone() {
			p.Nav = "password"
		}
	}
	s.render(w, r, status, name, p)
}

func (s *server) claimPage(w http.ResponseWriter, r *http.Request) {
	if !s.claimOpen() {
		s.toSignedInOr(w, r, "/login")
		return
	}
	s.renderForm(w, r, http.StatusOK, "claim", authForm{})
}

// toSignedInOr sends a signed-in browser home (homePath) and others to path.
func (s *server) toSignedInOr(w http.ResponseWriter, r *http.Request, path string) {
	if _, ok := s.authenticate(r, false); ok {
		path = s.homePath()
	}
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func (s *server) claim(w http.ResponseWriter, r *http.Request) {
	if !s.claimOpen() {
		s.toSignedInOr(w, r, "/login")
		return
	}
	pw := r.PostFormValue("password")
	if msg := passwordProblem(pw, r.PostFormValue("confirm")); msg != "" {
		s.renderForm(w, r, http.StatusBadRequest, "claim", authForm{Error: msg})
		return
	}

	// No backoff: the code's 80 random bits are out of reach of guessing, and
	// reset-password must always let the owner back in. The hash is made only
	// once the code is right, so wrong codes cost the server nothing.
	s.authMu.Lock()
	defer s.authMu.Unlock()
	var gone []ended
	var stored []byte
	var splitReset bool
	err := s.code.Use(r.PostFormValue("code"), func() error {
		hash, err := hashPassword(pw)
		if err != nil {
			return err
		}
		stored = hash
		_, gone, err = s.sessions.replacePassword("", func() error {
			if err := s.savePassword(hash); err != nil {
				return err
			}
			// If reset-password created fileSetupCode while claim ran,
			// undo the write so no split-brain password file survives beside
			// it, without letting s.code.Use renew and overwrite that code.
			if s.claimOpen() {
				_ = s.state.Remove(filePassword)
				splitReset = true
			}
			return nil
		})
		return err
	})
	s.endAll(gone)
	if err == nil && (splitReset || s.claimOpen()) {
		_ = s.state.Remove(filePassword)
		http.Redirect(w, r, "/claim", http.StatusSeeOther)
		return
	}
	switch {
	case err == nil:
	case errors.Is(err, ErrClaimClosed):
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	case errors.Is(err, ErrSetupCodeWrong):
		s.renderForm(w, r, http.StatusForbidden, "claim", authForm{Error: "That setup code is not right. Copy it again from the server's log."})
		return
	default:
		s.log.Printf("claiming: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The password wasn't saved",
			"Something went wrong saving it. If the server's log shows a new setup code, use it to try again.")
		return
	}
	if err := s.signIn(w, r, stored); err != nil {
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, s.homePath(), http.StatusSeeOther) // the wizard until setup is done
}

func (s *server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authenticate(r, false); ok {
		http.Redirect(w, r, s.homePath(), http.StatusSeeOther)
		return
	}
	if s.claimOpen() {
		http.Redirect(w, r, "/claim", http.StatusSeeOther)
		return
	}
	s.renderForm(w, r, http.StatusOK, "signin", authForm{})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	pw := r.PostFormValue("password")
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.claimOpen() {
		http.Redirect(w, r, "/claim", http.StatusSeeOther)
		return
	}
	stored, set := s.readPassword()
	if !set {
		s.renderForm(w, r, http.StatusForbidden, "signin", authForm{Error: "No password is set. Run docker compose exec hearthgate hearthgate reset-password on the server for a setup code."})
		return
	}
	from := s.bucketOf(r, stored)
	if d := s.limit.wait(from, s.now()); d > 0 {
		s.tooMany(w, r, d, "signin", authForm{})
		return
	}
	if !checkPassword(stored, pw) {
		s.limit.fail(from, s.now())
		s.renderForm(w, r, http.StatusForbidden, "signin", authForm{Error: "That password is not right."})
		return
	}
	s.limit.succeed(from)
	if err := s.signIn(w, r, stored); err != nil {
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, s.homePath(), http.StatusSeeOther) // the wizard until setup is done
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	sess := mustSession(r)
	if s.sessions.remove(sess.id) {
		s.endAll([]ended{{sess.id, view.EndLogout}})
	}
	clearCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *server) passwordPage(w http.ResponseWriter, r *http.Request) {
	s.renderForm(w, r, http.StatusOK, "password", authForm{Done: r.URL.Query().Get("changed") == "1"})
}

func (s *server) changePassword(w http.ResponseWriter, r *http.Request) {
	sess := mustSession(r)
	pw := r.PostFormValue("password")
	if msg := passwordProblem(pw, r.PostFormValue("confirm")); msg != "" {
		s.renderForm(w, r, http.StatusBadRequest, "password", authForm{Error: msg})
		return
	}
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.claimOpen() {
		s.needSignIn(w, r)
		return
	}
	stored, _ := s.readPassword()
	from := s.bucketOf(r, stored)
	if d := s.limit.wait(from, s.now()); d > 0 {
		s.tooMany(w, r, d, "password", authForm{})
		return
	}
	if !checkPassword(stored, r.PostFormValue("current")) {
		s.limit.fail(from, s.now())
		s.renderForm(w, r, http.StatusForbidden, "password", authForm{Error: "Your current password is not right."})
		return
	}
	s.limit.succeed(from)
	hash, err := hashPassword(pw)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	token, gone, err := s.sessions.replacePassword(sess.id, func() error {
		if err := s.savePassword(hash); err != nil {
			return err
		}
		// If reset-password created fileSetupCode while savePassword ran,
		// undo the write so no split-brain password file survives beside it.
		if s.claimOpen() {
			_ = s.state.Remove(filePassword)
			return errSessionEnded
		}
		return nil
	})
	s.endAll(gone)
	if errors.Is(err, errSessionEnded) || (err == nil && token == "") { // reset-password ran meanwhile
		s.needSignIn(w, r)
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	setCookie(w, token)
	s.setDeviceCookie(w, hash)
	http.Redirect(w, r, "/password?changed=1", http.StatusSeeOther)
}

func (s *server) internal(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Printf("%s %s: %v", r.Method, r.URL.Path, err)
	s.message(w, r, http.StatusInternalServerError, "Something went wrong", "The server's log says what. Try again.")
}
