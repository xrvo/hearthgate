// Package view is the contract between the web UI's pages, its server core
// and its live layer (ticket C0; plan B step 7, Decision B8).
//
// A page that updates live is a View: a name, the query parameters it takes,
// and Regions. Each Region is a piece of the page with an id and a Render
// function, the same template the page itself uses for that piece. The SSE
// hub (L1) re-renders a region when one of its Topics changes and pushes
// {region, html} (Message) to the browser, where app.js (L2) swaps it in.
// Without JavaScript the page simply doesn't update by itself.
//
// # Wiring in cmd/web
//
// W2 declares, in cmd/web/server.go, the three shared values every other
// ticket uses by these names:
//
//	var views view.Registry[*server] // pages register here; /live's allowlist
//	var topics monitor.Notifier      // page topics (TopicProgress, ...): producers Notify, L1 Watches
//	var sessionEnds view.SessionEnds // W2 calls End; L1 Listens
//
// A page registers its view from its own file, so no shared file changes:
//
//	func init() { views.Register(view.View[*server]{Name: "dashboard", ...}) }
//
// L1 serves GET /live?view=<name>&<params>: it looks the view up in views
// (an unknown name is a 404), keeps only the params the view declares (Pick),
// renders a region when the store's Watch or topics' Watch reports one of
// its Topics, at most once a second per region, and ends the stream when
// sessionEnds reports its session.
//
// # Page markup
//
// The page's <main> element carries AttrView with the view's name and
// AttrQuery with its parameters (View.Query). Each region is an element with
// id="<Region.ID>" and the AttrRegion attribute, whose children are exactly
// what Region.Render returns: app.js replaces the children, never the
// element, so the id and attributes stay. Anything showing an age carries
// AttrSince and AttrStaleAfter, which app.js reads to keep "N s ago" ticking
// and to add ClassStale when no update has arrived in time (B11: a stalled
// sampler must never look healthy).
package view

import (
	"context"
	"fmt"
	"html/template"
	"net/url"
	"regexp"
	"sort"
	"sync"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// Topic is a set of things that can change, as bits; a Region names the
// ones it depends on. The store's bits are monitor.ChangeProbe,
// ChangeGateway, ChangeTraffic, ChangeEdge and ChangeEvents, delivered by
// monitor.Reader.Watch; the page bits below are delivered by the topics
// Notifier in cmd/web. Being the same type, both come out of a
// monitor.Notifier and combine with |.
type Topic = monitor.Change

// The page topics: changes that don't come from the store. Each is notified
// on cmd/web's topics Notifier by the ticket named.
const (
	// TopicProgress: an operation started, moved to a new step, logged a
	// line or finished (P1's runner). The progress strip depends on it.
	TopicProgress Topic = 1 << (16 + iota)
	// TopicPending: hearthgate.yml or the generated files changed, so the
	// pending-changes tray and the edge file marks may be different (P0, P1,
	// P4, P8).
	TopicPending
	// TopicEdgeLog: new lines arrived from an edge log being followed (P7).
	TopicEdgeLog
)

// Input is what a region's Render gets besides the server.
type Input struct {
	// Params are the view's declared query parameters as the browser sent
	// them, first value each, missing ones absent. They come from the
	// browser: Render validates each one (a hostname in publish, a range
	// among 24h/7d/30d) and renders an error state, not a 500, when one is
	// wrong.
	Params map[string]string
	// CSRF is the session's CSRF token, for forms inside the region, so a
	// pushed region's forms post like the page's.
	CSRF string
}

// Region is one live piece of a page.
type Region[D any] struct {
	// ID is the element id in the page and the region in each Message:
	// a lower-case letter, then up to 31 lower-case letters, digits or
	// hyphens. Unique within the view.
	ID string
	// On lists the topics that make this region render again. Non-zero.
	On Topic
	// Render returns the region's inner HTML from the same template the page
	// uses. It is called by L1 on its own goroutine, possibly concurrently
	// for different regions and sessions, so it must only read d. ctx ends
	// when the stream does. It must hold nothing the page wouldn't show to
	// the same session, and never the edge's keys (they stay behind "Show
	// the keys", outside every region).
	Render func(ctx context.Context, d D, in Input) (template.HTML, error)
}

// View is a page's live contract. D is cmd/web's server type, so Render can
// reach the store, the config and the templates.
type View[D any] struct {
	// Name is the `view` parameter of /live: a lower-case letter, then up to
	// 31 lower-case letters, digits or hyphens.
	Name string
	// Params are the query parameter names this view takes, beside `view`
	// (for example "host" and "range"); same pattern as Name. Every other
	// parameter is dropped before Render sees it.
	Params []string
	// Regions in page order. At least one.
	Regions []Region[D]
}

// Region returns the region with id.
func (v View[D]) Region(id string) (Region[D], bool) {
	for _, r := range v.Regions {
		if r.ID == id {
			return r, true
		}
	}
	return Region[D]{}, false
}

// Pick returns the first value of each declared parameter present in q.
func (v View[D]) Pick(q url.Values) map[string]string {
	out := map[string]string{}
	for _, p := range v.Params {
		if vals, ok := q[p]; ok && len(vals) > 0 {
			out[p] = vals[0]
		}
	}
	return out
}

// Query encodes the declared parameters in params for the page's AttrQuery,
// sorted by name; undeclared ones are left out.
func (v View[D]) Query(params map[string]string) string {
	q := url.Values{}
	for _, p := range v.Params {
		if val, ok := params[p]; ok {
			q.Set(p, val)
		}
	}
	return q.Encode()
}

// Registry holds every live view by name. Pages register in init(); W2
// checks /live's view parameter against it; L1 looks views up. The zero
// value is ready to use and all methods are safe for concurrent use.
type Registry[D any] struct {
	mu    sync.RWMutex
	views map[string]View[D]
}

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// Register adds v. It panics when v breaks a rule in View's or Region's
// field comments or its name is taken: a page's mistake, found at start-up.
func (r *Registry[D]) Register(v View[D]) {
	if err := check(v); err != nil {
		panic("view: " + err.Error())
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.views[v.Name]; dup {
		panic(fmt.Sprintf("view: %q registered twice", v.Name))
	}
	if r.views == nil {
		r.views = map[string]View[D]{}
	}
	r.views[v.Name] = v
}

func check[D any](v View[D]) error {
	if !namePattern.MatchString(v.Name) {
		return fmt.Errorf("bad view name %q", v.Name)
	}
	seen := map[string]bool{"view": true}
	for _, p := range v.Params {
		if !namePattern.MatchString(p) || seen[p] {
			return fmt.Errorf("view %q: bad or repeated parameter %q", v.Name, p)
		}
		seen[p] = true
	}
	if len(v.Regions) == 0 {
		return fmt.Errorf("view %q has no regions", v.Name)
	}
	ids := map[string]bool{}
	for _, reg := range v.Regions {
		switch {
		case !namePattern.MatchString(reg.ID) || ids[reg.ID]:
			return fmt.Errorf("view %q: bad or repeated region id %q", v.Name, reg.ID)
		case reg.On == 0:
			return fmt.Errorf("view %q: region %q depends on no topic", v.Name, reg.ID)
		case reg.Render == nil:
			return fmt.Errorf("view %q: region %q has no Render", v.Name, reg.ID)
		}
		ids[reg.ID] = true
	}
	return nil
}

// Lookup returns the view called name.
func (r *Registry[D]) Lookup(name string) (View[D], bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.views[name]
	return v, ok
}

// Names returns the registered names, sorted.
func (r *Registry[D]) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.views))
	for n := range r.views {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Message is one SSE push: the JSON in a `data:` line of the default event
// type. L1 produces it; app.js parses it and swaps the region with id Region,
// through its one Trusted Types policy (hg-swap).
type Message struct {
	Region string `json:"region"`
	HTML   string `json:"html"` // the region's inner HTML, as Render returned it
}

// Attributes and classes in page markup that app.js depends on.
const (
	AttrView   = "data-live-view"  // on <main>: the view's name
	AttrQuery  = "data-live-query" // on <main>: View.Query's output, appended to /live?view=<name>&
	AttrRegion = "data-live"       // on each region's element (no value), beside its id
	// AttrSince holds a time in RFC 3339 on an element whose text app.js
	// replaces with "N s ago" (or min, h) each second.
	AttrSince = "data-since"
	// AttrStaleAfter, beside AttrSince, is the age in whole seconds past
	// which app.js adds ClassStale to the element: StaleAfter times the
	// source's cadence. The server adds ClassStale itself when the value is
	// already stale at render time.
	AttrStaleAfter = "data-stale-after"
	ClassStale     = "stale"
)

// SessionID names a session to the live layer. W2 picks it: an opaque value
// that is never the cookie's secret (a hash of it, or a separate random
// id), so no listener holds a credential.
type SessionID string

// EndReason says why a session ended.
type EndReason int

const (
	EndLogout          EndReason = iota + 1 // the user signed out
	EndPasswordChanged                      // the password changed: W2 ends every other session
	EndExpired                              // idle (1 h) or absolute (12 h) timeout
)

func (r EndReason) String() string {
	switch r {
	case EndLogout:
		return "logout"
	case EndPasswordChanged:
		return "password changed"
	case EndExpired:
		return "expired"
	}
	return fmt.Sprintf("EndReason(%d)", int(r))
}

// SessionEnds is the session-end hook. W2 calls End for every session that
// ends, whatever the reason, after it has removed the session, so a stream
// that reconnects fails auth. That includes expiry: W2 must notice a timeout
// with a timer or a sweep, not only on the session's next request, because
// an open stream makes no requests. An SSE stream doesn't count as activity
// for the idle timeout. L1 listens and closes that session's streams.
//
// The zero value is ready to use; all methods are safe for concurrent use.
// A SessionEnds must not be copied after first use.
type SessionEnds struct {
	mu        sync.Mutex
	next      int
	listeners map[int]func(SessionID, EndReason)
}

// Listen calls fn for every session that ends from now on, until cancel is
// called. fn runs on End's goroutine and must not block: close channels or
// cancel contexts, nothing slower.
func (s *SessionEnds) Listen(fn func(SessionID, EndReason)) (cancel func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listeners == nil {
		s.listeners = map[int]func(SessionID, EndReason){}
	}
	id := s.next
	s.next++
	s.listeners[id] = fn
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.listeners, id)
	}
}

// End tells every listener, in the order they started listening, that id
// ended, and returns once they all have returned.
func (s *SessionEnds) End(id SessionID, why EndReason) {
	s.mu.Lock()
	keys := make([]int, 0, len(s.listeners))
	for k := range s.listeners {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	fns := make([]func(SessionID, EndReason), 0, len(keys))
	for _, k := range keys {
		fns = append(fns, s.listeners[k])
	}
	s.mu.Unlock()
	for _, fn := range fns {
		fn(id, why)
	}
}
