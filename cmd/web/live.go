// The SSE hub and /live.
//
// server.go's /live route has already checked the session and the view and
// cut the query down to the view's parameters; it hands the stream to
// serveStream (serveLive). One hub per server watches the store and the page
// topics and fans their changes out to every open stream; each stream keeps
// its own union of what changed, so a slow one never holds the others up.
//
// A stream renders a region again when one of the region's topics changes,
// at most once per region per liveMinGap: changes inside the gap collapse
// into one render at its end, of the state as it is then. Every connect
// starts with `retry: 3000` and each region's current HTML; Last-Event-ID is
// ignored. A comment (`: hb`) every liveHeartbeat keeps proxies and the
// browser from timing out. Before every write the handler sets a write
// deadline of liveWriteGrace and flushes after it, so the server's
// WriteTimeout doesn't cut the stream; a writer that can't do both is
// refused before anything is sent.
//
// Wire format, for app.js: each push is the default event type (EventSource's
// onmessage) with one `id:` line and one `data:` line holding a view.Message
// as single-line JSON:
//
//	id: 7
//	data: {"region":"ops-strip","html":"…"}
//
// A stream ends when the client goes, when its session ends (sign-out, a
// password change or reset, expiry: s.ends), when the server shuts down
// (s.ctx), or on any write error. A session has at most liveMaxStreams open
// at once; another gets 429.
//
// Fragments are pages in pieces: Render holds the rules, and as a last check
// a fragment that matches any secret pattern or contains a secret from
// state.json, edge-applied.json, password or setup-code hashes, or the
// SSH/TLS private keys (raw or escaped) is dropped and logged.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/state"
)

const (
	liveMaxStreams = 4                // per session
	liveMinGap     = time.Second      // between two pushes of one region
	liveHeartbeat  = 25 * time.Second // between comments
	liveWriteGrace = 10 * time.Second // the deadline set before each write
	liveRetry      = 3000             // ms, EventSource's reconnect delay
)

func init() { serveLive = (*server).serveStream }

// liveHub is one server's fan-out. The zero value is ready; it starts on the
// first stream, so it listens on whatever s.ends and s.store are by then.
// Tests may set the durations before the first stream; zero means the
// constant above.
type liveHub struct {
	minGap, heartbeat, grace time.Duration

	once sync.Once
	mu   sync.Mutex
	subs map[*liveSub]struct{}
	per  map[view.SessionID]int
}

// liveSub is one open stream.
type liveSub struct {
	session view.SessionID
	end     context.CancelFunc
	pending view.Topic    // under the hub's mu
	wake    chan struct{} // capacity 1: something is pending
}

func (h *liveHub) start(s *server) {
	h.once.Do(func() {
		h.subs = map[*liveSub]struct{}{}
		h.per = map[view.SessionID]int{}
		stop := s.ends.Listen(h.endSession)
		context.AfterFunc(s.ctx, stop)

		pages := topics.Watch(s.ctx)
		var store <-chan monitor.Change
		if s.store != nil {
			store = s.store.Watch(s.ctx)
		}
		s.goBG(func() {
			for pages != nil || store != nil {
				var c monitor.Change
				var ok bool
				select {
				case c, ok = <-pages:
					if !ok {
						pages = nil
					}
				case c, ok = <-store:
					if !ok {
						store = nil
					}
				}
				if ok {
					h.fanOut(c)
				}
			}
		})
	})
}

func (h *liveHub) fanOut(c view.Topic) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for sub := range h.subs {
		sub.pending |= c
		select {
		case sub.wake <- struct{}{}:
		default:
		}
	}
}

// add registers a stream for session, or returns nil when the session has
// its liveMaxStreams already.
func (h *liveHub) add(session view.SessionID, end context.CancelFunc) *liveSub {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.per[session] >= liveMaxStreams {
		return nil
	}
	sub := &liveSub{session: session, end: end, wake: make(chan struct{}, 1)}
	h.subs[sub] = struct{}{}
	h.per[session]++
	return sub
}

func (h *liveHub) remove(sub *liveSub) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.subs[sub]; !ok {
		return
	}
	delete(h.subs, sub)
	if h.per[sub.session]--; h.per[sub.session] <= 0 {
		delete(h.per, sub.session)
	}
}

// take returns and clears what changed for sub.
func (h *liveHub) take(sub *liveSub) view.Topic {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := sub.pending
	sub.pending = 0
	return c
}

// endSession ends every stream of id. It runs on s.ends' goroutine and only
// cancels contexts.
func (h *liveHub) endSession(id view.SessionID, _ view.EndReason) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for sub := range h.subs {
		if sub.session == id {
			sub.end()
		}
	}
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// serveStream is /live's stream (serveLive).
func (s *server) serveStream(w http.ResponseWriter, r *http.Request, lr liveRequest) {
	h := &s.hub
	h.start(s)
	gap, beat, grace := orDefault(h.minGap, liveMinGap), orDefault(h.heartbeat, liveHeartbeat), orDefault(h.grace, liveWriteGrace)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(s.ctx, cancel)()

	// Listen first, then check: a session that ends in between is caught by
	// the listener.
	sub := h.add(lr.Session, cancel)
	if sub == nil {
		http.Error(w, "too many live streams for this session", http.StatusTooManyRequests)
		return
	}
	defer h.remove(sub)
	if !s.sessionAlive(lr.Session) {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}

	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(time.Now().Add(grace)); err != nil {
		s.log.Printf("live: the response writer can't stream: %v", err)
		http.Error(w, "live updates are not available", http.StatusInternalServerError)
		return
	}
	hd := w.Header()
	hd.Set("Content-Type", "text/event-stream")
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	write := func(frame string) error {
		if err := rc.SetWriteDeadline(time.Now().Add(grace)); err != nil {
			return err
		}
		if _, err := io.WriteString(w, frame); err != nil {
			return err
		}
		return rc.Flush()
	}
	if write(fmt.Sprintf("retry: %d\n\n", liveRetry)) != nil {
		return
	}

	regions := lr.View.Regions
	last := make([]time.Time, len(regions))
	dirty := make([]bool, len(regions))
	var id uint64
	// push renders and sends the regions due now and returns when the next
	// dirty one is due (zero: none).
	push := func(force bool) (time.Time, error) {
		if !s.sessionAlive(lr.Session) {
			return time.Time{}, errLiveSession
		}
		now := time.Now()
		var next time.Time
		var secrets []string
		loaded := false
		for i, reg := range regions {
			if !force && !dirty[i] {
				continue
			}
			if due := last[i].Add(gap); !force && now.Before(due) {
				if next.IsZero() || due.Before(next) {
					next = due
				}
				continue
			}
			dirty[i], last[i] = false, now
			frag, err := reg.Render(ctx, s, lr.Input)
			if ctx.Err() != nil {
				return time.Time{}, ctx.Err()
			}
			if err != nil {
				s.log.Printf("live: view %s, region %s: %v", lr.View.Name, reg.ID, err)
				continue
			}
			if !loaded {
				secrets, loaded = s.liveSecrets(), true
			}
			if holdsSecret(string(frag), secrets) {
				s.log.Printf("live: view %s, region %s: dropped a fragment holding key material", lr.View.Name, reg.ID)
				continue
			}
			data, err := json.Marshal(view.Message{Region: reg.ID, HTML: string(frag)})
			if err != nil {
				continue
			}
			id++
			if err := write(fmt.Sprintf("id: %d\ndata: %s\n\n", id, data)); err != nil {
				return time.Time{}, err
			}
		}
		return next, nil
	}

	if _, err := push(true); err != nil {
		return
	}
	hb := time.NewTicker(beat)
	defer hb.Stop()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	schedule := func(next time.Time) {
		timer.Stop()
		if !next.IsZero() {
			timer.Reset(time.Until(next))
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-sub.wake:
			c := h.take(sub)
			for i, reg := range regions {
				if reg.On&c != 0 {
					dirty[i] = true
				}
			}
			next, err := push(false)
			if err != nil {
				return
			}
			schedule(next)
		case <-timer.C:
			next, err := push(false)
			if err != nil {
				return
			}
			schedule(next)
		case <-hb.C:
			if !s.sessionAlive(lr.Session) {
				return
			}
			if write(": hb\n\n") != nil {
				return
			}
		}
	}
}

var (
	errLiveSession     = errors.New("live: session ended")
	liveSecretPatterns = []*regexp.Regexp{
		supportPEM,
		supportPEMTruncated,
		supportKeyValue,
		supportKeyField,
		supportKeyFieldEscaped,
		supportHash,
	}
)

// liveSecrets returns expanded secret needles from every support root: the
// WireGuard keys in state.json (with regex fallback when corrupt) and
// edge-applied.json, the password and setup-code hashes, and the SSH and TLS
// private keys' PEM needles. Session CSRF tokens are excluded because SSE HTML
// fragments legitimately carry them in forms.
func (s *server) liveSecrets() []string {
	var roots []*os.Root
	if s.state != nil {
		roots = s.supportRoots()
	} else if s.dir != "" {
		if rt, err := os.OpenRoot(s.dir); err == nil {
			roots = []*os.Root{rt}
		}
	}
	defer func() {
		for _, rt := range roots {
			if rt != s.state {
				rt.Close()
			}
		}
	}()
	if len(roots) == 0 {
		return nil
	}
	var raw, pemNeedles []string
	for _, b := range readAllSupportFiles(roots, project.StateFile) {
		if st, err := state.Parse(b, project.StateFile); err == nil {
			raw = append(raw, st.HomePrivate, st.EdgePrivate, st.Preshared)
		} else {
			for _, m := range supportCorruptStateKey.FindAllSubmatch(b, -1) {
				raw = append(raw, string(m[1]))
			}
		}
	}
	if s.state != nil {
		if edge, err := s.readEdgeFiles(); err == nil {
			for _, f := range edge {
				for _, m := range supportKeyValueExtract.FindAllSubmatch(f.Content, -1) {
					raw = append(raw, string(m[1]))
				}
			}
		}
	}
	for _, name := range []string{filePassword, fileSetupCode} {
		for _, b := range readAllSupportFiles(roots, name) {
			raw = append(raw, strings.TrimSpace(string(b)))
		}
	}
	for _, name := range []string{project.SSHKeyFile, fileTLSKey} {
		for _, b := range readAllSupportFiles(roots, name) {
			pemNeedles = appendPEMNeedles(pemNeedles, b)
		}
	}
	return expandSupportNeedles(raw, pemNeedles)
}

// reRedactedWGKey matches diff.Redact's exact WireGuard key placeholder so
// redacted wg0.conf diffs in the Changes panel aren't falsely flagged by
// supportKeyValue. Real secrets are still checked against raw frag and plain.
var reRedactedWGKey = regexp.MustCompile(`(?i)\b(?:Private|Preshared)Key[ \t]*=[ \t]*(?:&lt;|<)redacted [0-9a-f]{8}(?:&gt;|>)(?:[\s<]|$)`)

// holdsSecret reports whether frag holds a secret, either matching a secret
// pattern (PEM private key block or truncated header, WireGuard key line,
// JSON key field, password hash) or containing one of secrets, as written or
// behind HTML escapes (html/template writes '+' as &#43;).
func holdsSecret(frag string, secrets []string) bool {
	plain := html.UnescapeString(frag)
	for _, k := range secrets {
		if k != "" && (strings.Contains(frag, k) || (plain != frag && strings.Contains(plain, k))) {
			return true
		}
	}
	patFrag := reRedactedWGKey.ReplaceAllString(frag, "")
	patPlain := patFrag
	if plain != frag {
		patPlain = reRedactedWGKey.ReplaceAllString(plain, "")
	}
	for _, re := range liveSecretPatterns {
		if re.MatchString(patFrag) || (patPlain != patFrag && re.MatchString(patPlain)) {
			return true
		}
	}
	return false
}
