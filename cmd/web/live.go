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
// Fragments are pages in pieces: Render holds the rules, and redactLive is a
// last check. Text that looks like a secret (a PEM private key, a WireGuard
// key line, a JSON key field, a password hash) is replaced by <redacted> and
// the region still updates. A fragment that then still holds a secret from
// state.json, edge-applied.json, the password or setup-code hashes, or the
// SSH/TLS private keys (raw or escaped) is dropped. Both are logged, at most
// once per liveNoteGap for a region.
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
	"slices"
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
	liveNoteGap    = time.Hour        // between two log lines on one region's secrets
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

	noted map[string]time.Time // when note last logged each line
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

// note logs line unless it did so within liveNoteGap: a region renders again
// every few seconds and would repeat it each time. Lines name a view and a
// region, so there are few.
func (h *liveHub) note(s *server, line string) {
	now := s.now()
	h.mu.Lock()
	last, seen := h.noted[line]
	quiet := seen && now.Sub(last) < liveNoteGap
	if !quiet {
		if h.noted == nil {
			h.noted = map[string]time.Time{}
		}
		h.noted[line] = now
	}
	h.mu.Unlock()
	if !quiet {
		s.log.Print(line)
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
			body, redacted, ok := redactLive(string(frag), secrets)
			if !ok {
				h.note(s, fmt.Sprintf("live: view %s, region %s: not updated, because it holds one of Hearthgate's stored secrets", lr.View.Name, reg.ID))
				continue
			}
			if redacted {
				h.note(s, fmt.Sprintf("live: view %s, region %s: sent with text that looks like a key or password hash redacted", lr.View.Name, reg.ID))
			}
			data, err := json.Marshal(view.Message{Region: reg.ID, HTML: body})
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
	errLiveSession = errors.New("live: session ended")
	// liveSecretPatterns match unescaped text. When a pattern has groups,
	// the secret is what follows the first one.
	liveSecretPatterns = []*regexp.Regexp{
		supportPEM,
		supportPEMTruncated,
		liveKeyValue,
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

var (
	// liveKeyValue is supportKeyValue whose value may start with diff.Redact's
	// placeholder and runs on past a backslash, unless that starts an escaped
	// line break, tab or quote.
	liveKeyValue = regexp.MustCompile(`(?i)\b((?:Private|Preshared)Key(?:[ \t]|\\t)*=(?:[ \t]|\\t)*)(?:<redacted [0-9a-f]{8}>)?(?:[^\s"\\]|\\[^\snrt"])*`)
	// liveKeyPlaceholder is a value diff.Redact has replaced already, as in
	// the Changes panel's wg0.conf diff.
	liveKeyPlaceholder = regexp.MustCompile(`^<redacted [0-9a-f]{8}>$`)
	// liveTag is one HTML tag; a '>' inside a quoted attribute doesn't end it.
	liveTag    = regexp.MustCompile(`<[^<>"']*(?:"[^"]*"[^<>"']*|'[^']*'[^<>"']*)*>`)
	liveQuoted = regexp.MustCompile(`"[^"]*"|'[^']*'`)
)

// redactLive returns frag with supportMarker in place of everything that
// matches a secret pattern, and whether there was any. ok is false when what
// remains holds one of secrets, or a part of one that a match cut through:
// frag must not be sent then.
//
// Patterns run on the unescaped text of one run at a time: the text between
// two tags, or one quoted attribute value. A match so never takes markup with
// it or reaches into the text after it, and a run is escaped again when it
// changes. (html/template quotes nothing itself, but the templates quote every
// attribute that holds a value.)
func redactLive(frag string, secrets []string) (out string, redacted, ok bool) {
	ok = true
	run := func(b *strings.Builder, text string) {
		clean, changed, whole := redactRun(text, secrets)
		b.WriteString(clean)
		redacted = redacted || changed
		ok = ok && whole
	}
	var b strings.Builder
	at := 0
	for _, tag := range liveTag.FindAllStringIndex(frag, -1) {
		run(&b, frag[at:tag[0]])
		in := tag[0]
		for _, q := range liveQuoted.FindAllStringIndex(frag[tag[0]:tag[1]], -1) {
			from, to := tag[0]+q[0]+1, tag[0]+q[1]-1 // inside the quotes
			b.WriteString(frag[in:from])
			run(&b, frag[from:to])
			in = to
		}
		b.WriteString(frag[in:tag[1]])
		at = tag[1]
	}
	run(&b, frag[at:])
	out = b.String()
	return out, redacted, ok && !holdsSecret(out, secrets)
}

// redactRun is redactLive for one run of escaped text. whole is false when a
// match covers only a part of one of secrets, whose rest would remain.
func redactRun(text string, secrets []string) (clean string, changed, whole bool) {
	plain := html.UnescapeString(text)
	var spans [][2]int
	for _, re := range liveSecretPatterns {
		for _, m := range re.FindAllStringSubmatchIndex(plain, -1) {
			from, to := m[0], m[1]
			if len(m) > 2 {
				from = m[3]
			}
			if from < to && !liveKeyPlaceholder.MatchString(plain[from:to]) {
				spans = append(spans, [2]int{from, to})
			}
		}
	}
	if len(spans) == 0 {
		return text, false, true
	}
	slices.SortFunc(spans, func(a, b [2]int) int { return a[0] - b[0] })
	merged := spans[:1]
	for _, sp := range spans[1:] {
		if last := &merged[len(merged)-1]; sp[0] <= last[1] {
			last[1] = max(last[1], sp[1])
		} else {
			merged = append(merged, sp)
		}
	}
	var b strings.Builder
	at := 0
	for _, sp := range merged {
		b.WriteString(plain[at:sp[0]] + supportMarker)
		at = sp[1]
	}
	b.WriteString(plain[at:])
	return html.EscapeString(b.String()), true, !cutsSecret(plain, merged, secrets)
}

// cutsSecret reports whether one of spans covers a part, but not all, of one
// of secrets in plain.
func cutsSecret(plain string, spans [][2]int, secrets []string) bool {
	for _, k := range secrets {
		for at := 0; k != ""; at++ {
			i := strings.Index(plain[at:], k)
			if i < 0 {
				break
			}
			at += i
			for _, sp := range spans {
				if at < sp[1] && sp[0] < at+len(k) && (at < sp[0] || at+len(k) > sp[1]) {
					return true
				}
			}
		}
	}
	return false
}

// holdsSecret reports whether frag holds one of secrets, as written or behind
// HTML escapes (html/template writes '+' as &#43;).
func holdsSecret(frag string, secrets []string) bool {
	plain := html.UnescapeString(frag)
	for _, k := range secrets {
		if k != "" && (strings.Contains(frag, k) || (plain != frag && strings.Contains(plain, k))) {
			return true
		}
	}
	return false
}
