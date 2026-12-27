// The server core: HTTP dispatch, headers, session auth, CSRF/Origin checks,
// template rendering and /live routing.
//
// The route table is fixed when newServer runs: exact paths only, no
// patterns, and no route takes a path or a file name (arguments travel in
// the query or the form). Only the core table below may hold public routes,
// and those are exactly publicPaths; everything else needs a session. Pages
// add their routes from their own file's init(), like their views:
//
//	func init() {
//		addRoute("GET", "/hostnames", (*server).hostnames)
//		addSSHRoute("POST", "/edge/restart", (*server).edgeRestart) // refused while edge.ssh is unset
//		views.Register(view.View[*server]{Name: "hostnames", ...})
//	}
package main

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
)

// Shared live-update registries used across cmd/web.
var (
	// views holds every live view; pages register in init(). /live takes
	// only a name registered here.
	views view.Registry[*server]
	// topics carries the page topics (view.TopicProgress, ...): producers
	// Notify, live.go watches.
	topics monitor.Notifier
	// sessionEnds is told about every session that ends, after it is gone:
	// sign-out, a password change or reset (every other session) and expiry.
	// live.go listens.
	sessionEnds view.SessionEnds
)

// maxBodyBytes caps every request body. Forms are small; the one upload,
// a backup to restore, is capped lower by backup.MaxSize. A body over
// this gets parseTooLarge's message, not the CSRF refusal. The HTTP
// server's own limits and timeouts are in main.go (newHTTPServer).
const maxBodyBytes = 1 << 20

// csp is the UI's Content-Security-Policy.
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; " +
	"connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; " +
	"require-trusted-types-for 'script'; trusted-types hg-swap"

// server is the web UI. Pages are methods on it.
type server struct {
	ctx     context.Context // ends with Close or the process's shutdown
	state   *os.Root        // Hearthgate's data volume (/data): password, TLS cert, UI state
	dir     string          // Hearthgate's data directory (/data): hearthgate.yml and state.json
	logsDir string          // the caddy-logs volume; empty is project.CaddyLogsDir, tests have their own
	out     string          // home volumes Apply writes into (Startup.Out)
	code    *SetupCode
	log     *log.Logger
	hsts    bool // send Strict-Transport-Security (Startup.OwnCert)

	// Monitoring, for the pages. store and control are wired by
	// newMonitoredServer (nil in lightweight unit tests; pages test against
	// internal/monitor/fake). opLock is the one operation lock, shared with
	// the edge poll.
	store   monitor.Reader
	control monitor.Control
	opLock  *monitor.OpLock
	ops     *opsState // operations runner, pending tray and Apply
	hub     liveHub   // SSE hub (live.go)
	// Opt-in update check (updatecheck.go).
	updates   *updateCheck
	route     *routeView            // the default route is wrong (routecheck.go); nil when fine
	addrwatch *monitor.AddressWatch // changed VPS address watch (tunnelstatus.go); nil without monitoring
	// monitored closes once the sampler and the store have stopped
	// (monitoring.go); nil without monitoring.
	monitored <-chan struct{}

	now     func() time.Time
	edgeSSH func() bool                 // whether edge.ssh is set; tests replace it
	views   *view.Registry[*server]     // &views; tests use their own
	ends    *view.SessionEnds           // &sessionEnds; tests use their own
	table   map[string]map[string]route // path, then method

	authMu   sync.Mutex // serialises password and code checks, and the backoff
	limit    limiter    // per-device, per-client and global backoff
	sessions *sessionStore

	pages map[string]*template.Template
	css   []byte
	js    []byte

	cancel context.CancelFunc

	// bg tracks the background goroutines s starts (goBG); Close waits for
	// them. bgClosed, under bgMu, refuses new ones once Close has begun, so
	// no Add races Wait.
	bgMu     sync.Mutex
	bgClosed bool
	bg       sync.WaitGroup

	parts serverParts // per-server helpers made on first use
}

// serverParts holds the helpers a server makes on first use. Each accessor
// (edge, follow, kicks, ...) makes its own under mu, a leaf lock: nothing
// else is locked while it is held.
type serverParts struct {
	mu     sync.Mutex
	edge   *edgeState
	follow *followState
	kicks  *kickState
	caa    *caaState
	config *configEditor
	agents *agentEdge
	marks  *edgeMarkControl
	wizard *wizard
	hold   *restoreHold // SE9: the opened backup (backup.go)
}

// part returns *field, making it with mk first when it is nil.
func part[T any](s *server, field **T, mk func() *T) *T {
	s.parts.mu.Lock()
	defer s.parts.mu.Unlock()
	if *field == nil {
		*field = mk()
	}
	return *field
}

// goBG runs f in a goroutine Close waits for. Once Close has begun it runs
// nothing and reports false.
func (s *server) goBG(f func()) bool {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	if s.bgClosed {
		return false
	}
	s.bg.Go(f)
	return true
}

// newServer builds the UI main.go serves: *server is an http.Handler, and
// Close stops its background work. It parses every template, so a broken one
// fails start-up, and starts the session expiry sweep, which stops with
// st.Context or Close.
func newServer(st Startup) (*server, error) {
	if st.State == nil {
		return nil, errors.New("no data directory")
	}
	if st.Context == nil {
		st.Context = context.Background()
	}
	if st.Log == nil {
		st.Log = os.Stderr
	}
	s := &server{
		state:  st.State,
		dir:    st.Dir,
		out:    st.Out,
		code:   st.Code,
		hsts:   st.OwnCert,
		route:  st.Route,
		log:    log.New(st.Log, "hearthgate: ", 0),
		opLock: new(monitor.OpLock),
		now:    time.Now,
		views:  &views,
		ends:   &sessionEnds,
	}
	s.edgeSSH = s.readEdgeSSH
	s.ops = newOpsState(s)
	// Hearthgate's SSH key is made at first start, in its data folder.
	if _, err := s.ensureDeployKey(); err != nil {
		s.log.Printf("making Hearthgate's SSH key: %v", err)
	}
	s.updates = newUpdateCheck(s.state, st.Version, func() time.Time { return s.now() }, s.log.Printf)
	s.sessions = newSessionStore(func() time.Time { return s.now() }, s.passwordStamp)

	var err error
	if s.table, err = buildTable(coreRoutes(), registeredRoutes()); err != nil {
		return nil, err
	}
	if s.pages, err = parsePages(embedded); err != nil {
		return nil, err
	}
	if s.css, err = embedded.ReadFile("static/app.css"); err != nil {
		return nil, err
	}
	if s.js, err = embedded.ReadFile("static/app.js"); err != nil {
		return nil, err
	}
	s.ctx, s.cancel = context.WithCancel(st.Context)
	s.goBG(func() { s.sweepLoop(s.ctx) })
	return s, nil
}

// Close stops the expiry sweep and ends s.ctx, then waits for monitoring to
// stop and save the history, and for every goroutine goBG started. It does
// not end sessions.
func (s *server) Close() error {
	s.cancel()
	s.bgMu.Lock()
	s.bgClosed = true
	s.bgMu.Unlock()
	if s.monitored != nil {
		<-s.monitored
	}
	s.bg.Wait()
	return nil
}

// ---------------------------------------------------------------------------
// The route table

// handler is a route's function; method expressions such as
// (*server).hostnames fit it.
type handler func(s *server, w http.ResponseWriter, r *http.Request)

type access int

const (
	public      access = iota + 1 // no session: only the core table, only publicPaths
	signedIn                      // a session, and on POST a CSRF token and a same-origin Origin
	signedInSSH                   // as signedIn, and refused while edge.ssh is unset
)

type route struct {
	method string // GET (which also answers HEAD) or POST
	path   string
	access access
	h      handler
}

// publicPaths is the auth allowlist. /claim's handlers serve the form only
// while the claim is open and send everyone to /login or / otherwise.
var publicPaths = map[string]bool{"/login": true, "/claim": true, "/static/app.css": true}

// coreRoutes is the server core's part of the route table.
func coreRoutes() []route {
	return []route{
		{"GET", "/claim", public, (*server).claimPage},
		{"POST", "/claim", public, (*server).claim},
		{"GET", "/login", public, (*server).loginPage},
		{"POST", "/login", public, (*server).login},
		{"GET", "/static/app.css", public, (*server).appCSS},
		{"GET", "/static/app.js", signedIn, (*server).appJS},
		{"POST", "/logout", signedIn, (*server).logout},
		{"GET", "/password", signedIn, (*server).passwordPage},
		{"POST", "/password", signedIn, (*server).changePassword},
		{"GET", "/live", signedIn, (*server).live},
	}
}

// reservedPath reports paths pages may not register: the core table's and
// everything under /static/.
func reservedPath(p string) bool {
	if strings.HasPrefix(p, "/static/") {
		return true
	}
	for _, r := range coreRoutes() {
		if r.path == p {
			return true
		}
	}
	return false
}

var pageRoutes struct {
	mu   sync.Mutex
	list []route
}

var routePath = regexp.MustCompile(`^/([a-z0-9]+(-[a-z0-9]+)*(/[a-z0-9]+(-[a-z0-9]+)*)*)?$`)

// addRoute adds a page's route, which needs a session. Call it from init().
// path is exact: lower-case words joined by '/' and '-', no trailing slash,
// nothing variable. It panics on a bad method or path, a core path, or a
// route added twice: a page's mistake, found at start-up.
func addRoute(method, path string, h handler) { addPageRoute(route{method, path, signedIn, h}) }

// addSSHRoute is addRoute for a route that uses SSH to the VPS: it answers
// 409 with an explanation while edge.ssh is unset, whatever the UI shows.
func addSSHRoute(method, path string, h handler) {
	addPageRoute(route{method, path, signedInSSH, h})
}

func addPageRoute(r route) {
	switch {
	case r.method != "GET" && r.method != "POST":
		panic(fmt.Sprintf("web: route %s %s: method must be GET or POST", r.method, r.path))
	case !routePath.MatchString(r.path):
		panic(fmt.Sprintf("web: route %s %q: not an exact lower-case path", r.method, r.path))
	case reservedPath(r.path):
		panic(fmt.Sprintf("hearthgate: route %s %s is reserved", r.method, r.path))
	case r.h == nil:
		panic(fmt.Sprintf("web: route %s %s has no handler", r.method, r.path))
	}
	pageRoutes.mu.Lock()
	defer pageRoutes.mu.Unlock()
	for _, e := range pageRoutes.list {
		if e.method == r.method && e.path == r.path {
			panic(fmt.Sprintf("web: route %s %s added twice", r.method, r.path))
		}
	}
	pageRoutes.list = append(pageRoutes.list, r)
}

func registeredRoutes() []route {
	pageRoutes.mu.Lock()
	defer pageRoutes.mu.Unlock()
	return append([]route(nil), pageRoutes.list...)
}

func buildTable(core, pages []route) (map[string]map[string]route, error) {
	t := map[string]map[string]route{}
	add := func(r route) error {
		if r.access == public && !publicPaths[r.path] {
			return fmt.Errorf("web: public route %s outside the allowlist", r.path)
		}
		if t[r.path] == nil {
			t[r.path] = map[string]route{}
		}
		if _, dup := t[r.path][r.method]; dup {
			return fmt.Errorf("web: route %s %s twice", r.method, r.path)
		}
		t[r.path][r.method] = r
		return nil
	}
	for _, r := range core {
		if err := add(r); err != nil {
			return nil, err
		}
	}
	for _, r := range pages {
		if r.access == public {
			return nil, fmt.Errorf("web: page route %s %s can't be public", r.method, r.path)
		}
		if err := add(r); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// ---------------------------------------------------------------------------
// Dispatch

// ServeHTTP is the whole UI: headers, then the route table, then auth,
// CSRF and the SSH gate, then the route.
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w.Header(), s.hsts)
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)

	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	byMethod := s.table[r.URL.Path]
	rt, found := byMethod[method]

	if found && rt.access == public {
		if !safeMethod(r.Method) {
			if !sameOrigin(r) {
				s.forbidden(w, r)
				return
			}
			// Bound public POSTs (/login, /claim) before handlers read the form,
			// so an oversized upload gets 413 instead of hashing "" and tripping backoff.
			if parseTooLarge(r) {
				s.message(w, r, http.StatusRequestEntityTooLarge, "That's too large",
					fmt.Sprintf("The form or file sent is larger than Hearthgate takes (%d KB at most). Nothing was changed.", maxBodyBytes>>10))
				return
			}
		}
		rt.h(s, w, r)
		return
	}

	// An SSE stream or static asset (such as app.js's session probe) is not
	// activity: the idle timeout keeps running.
	touch := r.URL.Path != "/live" && !strings.HasPrefix(r.URL.Path, "/static/")
	sess, ok := s.authenticate(r, touch)
	if !ok {
		s.needSignIn(w, r)
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), sessionKey{}, sess))
	switch {
	case byMethod == nil:
		s.message(w, r, http.StatusNotFound, "Not found", "There is no page here.")
		return
	case !found:
		allow := make([]string, 0, len(byMethod))
		for m := range byMethod {
			allow = append(allow, m)
		}
		sort.Strings(allow)
		w.Header().Set("Allow", strings.Join(allow, ", "))
		s.message(w, r, http.StatusMethodNotAllowed, "Not allowed", "This page doesn't take that kind of request.")
		return
	}
	if !safeMethod(r.Method) {
		if !sameOrigin(r) {
			s.forbidden(w, r)
			return
		}
		if parseTooLarge(r) {
			// Same-origin, but the token can't be read: refused, with
			// the reason, and nothing acted on.
			s.message(w, r, http.StatusRequestEntityTooLarge, "That's too large",
				fmt.Sprintf("The form or file sent is larger than Hearthgate takes (%d KB at most). Nothing was changed.", maxBodyBytes>>10))
			return
		}
		if !secretEqual(r.PostFormValue(csrfField), sess.csrf) {
			s.forbidden(w, r)
			return
		}
	}
	// The wizard first. Until setup is done, every page but a few
	// (setupgate.go) sends the browser to it, POSTs included.
	if !beforeSetup(r.URL.Path) && !s.setupDone() {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if rt.access == signedInSSH && !s.edgeSSH() {
		s.message(w, r, http.StatusConflict, "SSH access is off",
			"This needs SSH access to the VPS, which is turned off. Set it up on the Edge page, under Remote control.")
		return
	}
	rt.h(s, w, r)
}

// parseTooLarge parses the request's form, multipart or not, and reports
// whether its body was over maxBodyBytes. Any other parse error
// leaves the CSRF token unread, so the check refuses it.
func parseTooLarge(r *http.Request) bool {
	var err error
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt == "multipart/form-data" {
		err = r.ParseMultipartForm(maxBodyBytes)
	} else {
		err = r.ParseForm()
	}
	var tooLarge *http.MaxBytesError
	return errors.As(err, &tooLarge)
}

func safeMethod(m string) bool { return m == http.MethodGet || m == http.MethodHead }

// sameOrigin reports whether the request carries a single Origin header
// matching this server's HTTPS origin (treating an explicit :443 default
// port as equivalent to an omitted port). Every browser sends Origin on
// a POST; a request without one (or with duplicate Origin headers) is refused.
func sameOrigin(r *http.Request) bool {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || r.Host == "" {
		return false
	}
	rawOrigin := origins[0]
	if strings.ContainsAny(rawOrigin, "?# \t\r\n") || strings.ContainsAny(r.Host, "/?#@ \t\r\n") {
		return false
	}
	o, err := url.Parse(rawOrigin)
	if err != nil || !strings.EqualFold(o.Scheme, "https") || o.Host == "" ||
		strings.HasSuffix(o.Host, ":") || o.User != nil || o.Path != "" {
		return false
	}
	h, err := url.Parse("https://" + r.Host)
	if err != nil || h.Host == "" || strings.HasSuffix(h.Host, ":") || h.User != nil || h.Path != "" {
		return false
	}
	return strings.EqualFold(stripDefaultHTTPSPort(o), stripDefaultHTTPSPort(h))
}

func stripDefaultHTTPSPort(u *url.URL) string {
	host := u.Hostname()
	port := u.Port()
	if port == "" || port == "443" {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func setSecurityHeaders(h http.Header, hsts bool) {
	h.Set("Content-Security-Policy", csp)
	if hsts {
		h.Set("Strict-Transport-Security", "max-age=31536000")
	}
	h.Set("X-Content-Type-Options", "nosniff")
	// Same-origin, not no-referrer: with no-referrer browsers send
	// "Origin: null" on a same-origin form POST, which sameOrigin refuses.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}

// needSignIn answers a request without a valid session: /live gets 401
// (EventSource gives up, and app.js's probe sees it); everything else goes
// to the claim page while the claim is open, else to sign-in. Nothing
// reveals whether the path exists.
func (s *server) needSignIn(w http.ResponseWriter, r *http.Request) {
	// The cookie of a session bound to another address stays: that session
	// goes on, and the browser may return to its address.
	if c, err := r.Cookie(cookieName); err == nil && !s.sessions.alive(idOf(c.Value)) {
		clearCookie(w)
	}
	if r.URL.Path == "/live" {
		http.Error(w, "sign in first", http.StatusUnauthorized)
		return
	}
	to := "/login"
	if s.claimOpen() {
		to = "/claim"
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (s *server) forbidden(w http.ResponseWriter, r *http.Request) {
	text := "It may have expired, or another site sent it. Go back, reload the page and try again."
	if hint := proxyHint(r); hint != "" {
		text += " " + hint
	}
	s.message(w, r, http.StatusForbidden, "That form didn't come from this page", text)
}

// readEdgeSSH reports whether hearthgate.yml sets edge.ssh. It opens the
// file inside the data directory, so no link leads it elsewhere. An unreadable or
// invalid file counts as unset, so SSH routes stay refused.
func (s *server) readEdgeSSH() bool {
	if s.dir == "" {
		return false
	}
	f, err := os.OpenInRoot(s.dir, "hearthgate.yml") // in the data directory
	if err != nil {
		return false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return false
	}
	cfg, err := config.ParseSettings(data)
	return err == nil && cfg.Edge.SSH != nil
}

// ---------------------------------------------------------------------------
// /live (SSE stream behind session and view checks)

// liveRequest is what /live hands serveLive once the session and view check out.
type liveRequest struct {
	View view.View[*server]
	// Input.Params holds only the view's declared parameters, first value
	// each; Input.CSRF is the session's token,
	// Input.Zone the browser's time zone.
	Input   view.Input
	Session view.SessionID
}

// serveLive is the SSE stream handler (live.go's serveStream; tests may replace
// it). r's query has been cut down to view and the view's declared parameters.
// The handler must listen on s.ends before it checks s.sessionAlive(lr.Session),
// so an ending session can't slip between, and end its stream when s.ctx ends.
var serveLive = (*server).serveStream

func (s *server) live(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name := q.Get("view")
	v, ok := s.views.Lookup(name)
	if !ok || (!beforeSetupViews[v.Name] && !s.setupDone()) {
		http.Error(w, "no such view", http.StatusNotFound)
		return
	}
	v = withOps(v) // every page shows the strip and the tray
	params := v.Pick(q)
	clean := url.Values{"view": {v.Name}}
	for k, val := range params {
		clean.Set(k, val)
	}
	r2 := r.Clone(r.Context())
	r2.URL.RawQuery = clean.Encode()
	r2.RequestURI = r2.URL.RequestURI()
	r2.Form, r2.PostForm = nil, nil
	sess := mustSession(r)
	serveLive(s, w, r2, liveRequest{View: v, Input: view.Input{Params: params, CSRF: sess.csrf, Zone: zoneOf(r)}, Session: sess.id})
}

// sessionAlive reports whether the session id is still signed in.
func (s *server) sessionAlive(id view.SessionID) bool { return s.sessions.alive(id) }

// ---------------------------------------------------------------------------
// Templates and pages

//go:embed templates static
var embedded embed.FS

// templateFuncs are available to every template. Pages add theirs from
// init() with addTemplateFunc, before newServer parses.
var templateFuncs = template.FuncMap{}

// addTemplateFunc adds a template function; it panics on a name taken.
func addTemplateFunc(name string, fn any) {
	if _, dup := templateFuncs[name]; dup {
		panic("web: template func " + name + " added twice")
	}
	templateFuncs[name] = fn
}

// page is what the layout renders. A page's handler fills Title, Nav, Live
// and Data; render fills the rest.
type page struct {
	Title string // the page's name, before " · Hearthgate"
	// Nav is the section the page belongs to, a navItems key: dashboard,
	// hostnames, agents, edge, activity or settings.
	Nav string
	// Live, when set, puts the view's attributes on <main> (see liveOn).
	Live *liveMain
	Data any // the page's own data, for its "content" template

	CSRF     string      // the session's token; {{template "csrf" .}} writes the hidden field
	SignedIn bool        // a session: show the navigation and load app.js
	Ops      *opsBar     // the top-bar control and slide-over Changes panel
	Update   *updateView // update check, for the Dashboard's and Settings' notice
	Route    *routeView  // Hearthgate's default route is wrong (routecheck.go)
	Tunnel   *tunnelView // tunnel status messages, on the Dashboard and the Edge page (tunnelstatus.go)
	// NotSetUp: setup isn't done, so the navigation lists only the pages
	// that answer before it (setupgate.go).
	NotSetUp bool
}

type navItem struct{ Key, Label, Path string }

// navItems is the top bar, in order: the account's settings sit under
// Settings, with the pending-changes tray beside it.
var navItems = []navItem{
	{"dashboard", "Dashboard", "/"},
	{"hostnames", "Hostnames", "/hostnames"},
	{"agents", "Agents", "/agents"},
	{"edge", "Edge", "/edge"},
	{"activity", "Activity", "/activity"},
	{"settings", "Settings", "/settings"},
}

// setupNavItems is the top bar before setup is done: the wizard and
// the pages that answer before it.
var setupNavItems = []navItem{
	{"setup", "Set up", "/setup"},
	{"backup", "Backup", "/settings/backup"},
	{"support", "Support bundle", "/settings/support"},
	{"password", "Password", "/password"},
}

// NavItems is the navigation for the layout.
func (p page) NavItems() []navItem {
	if p.NotSetUp {
		return setupNavItems
	}
	return navItems
}

// liveMain is <main>'s data-live-view and data-live-query attributes.
type liveMain struct{ View, Query string }

// liveOn returns the Live value for the registered view name with the page's
// parameters; nil when no such view is registered.
func (s *server) liveOn(name string, params map[string]string) *liveMain {
	v, ok := s.views.Lookup(name)
	if !ok {
		return nil
	}
	return &liveMain{View: v.Name, Query: v.Query(params)}
}

// Core auth/message pages, rendered through the same layout as the others;
// their bodies are in templates/layout-auth.tmpl.
var corePages = map[string]string{
	"claim":    "claim-form",
	"signin":   "signin-form",
	"password": "password-form",
	"message":  "message-body",
}

// parsePages parses the templates. templates/layout*.tmpl and everything
// under templates/partials/ are shared by every page. Every other .tmpl file
// is a page, named by its path under templates/ without .tmpl
// ("dashboard/index"); it defines "content" and may define "head", and is
// parsed on its own copy of the shared set, so pages don't collide.
func parsePages(fsys fs.FS) (map[string]*template.Template, error) {
	var shared, pageFiles []string
	err := fs.WalkDir(fsys, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".tmpl") {
			return err
		}
		rel := strings.TrimPrefix(p, "templates/")
		if strings.HasPrefix(rel, "partials/") || (strings.HasPrefix(rel, "layout") && !strings.Contains(rel, "/")) {
			shared = append(shared, p)
		} else {
			pageFiles = append(pageFiles, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	base, err := template.New("").Funcs(templateFuncs).ParseFS(fsys, shared...)
	if err != nil {
		return nil, err
	}
	pages := map[string]*template.Template{}
	for name, body := range corePages {
		t, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := t.Parse(`{{define "content"}}{{template "` + body + `" .}}{{end}}`); err != nil {
			return nil, err
		}
		pages[name] = t
	}
	for _, p := range pageFiles {
		name := strings.TrimSuffix(strings.TrimPrefix(p, "templates/"), ".tmpl")
		if _, dup := pages[name]; dup {
			return nil, fmt.Errorf("hearthgate: page template %s is reserved", p)
		}
		t, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := t.ParseFS(fsys, p); err != nil {
			return nil, err
		}
		if t.Lookup("content") == nil {
			return nil, fmt.Errorf("web: %s defines no \"content\"", p)
		}
		pages[name] = t
	}
	return pages, nil
}

// render writes the page template name in the layout with status.
func (s *server) render(w http.ResponseWriter, r *http.Request, status int, name string, p page) {
	t := s.pages[name]
	if t == nil {
		s.log.Printf("no page template %q", name)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if sess, ok := sessionOf(r); ok {
		p.CSRF, p.SignedIn = sess.csrf, true
		p.NotSetUp = !s.setupDone()
		s.decorate(r, &p)
		if p.Update = s.updates.view(); p.Update != nil {
			p.Update.Checked = p.Update.Checked.In(zoneOf(r))
		}
		p.Route = s.route
		if name == dashPage || name == "edge/index" {
			p.Tunnel = s.tunnelView(p.CSRF)
		}
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", p); err != nil {
		s.log.Printf("rendering %s: %v", name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	buf.WriteTo(w)
}

type messageData struct {
	Text string
	Back string // a link back, or ""
}

// message renders a short page with a heading and one sentence.
func (s *server) message(w http.ResponseWriter, r *http.Request, status int, title, text string) {
	back := "/"
	if _, ok := sessionOf(r); !ok {
		back = ""
	}
	s.render(w, r, status, "message", page{Title: title, Data: messageData{Text: text, Back: back}})
}

func (s *server) appCSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Write(s.css)
}

func (s *server) appJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Write(s.js)
}

// The UI sits on hearthgate-mgmt to probe the tunnel, so apps
// there could reach its port directly (including over IPv6 link-local).
// refuseMgmt closes, with a reset and before TLS or HTTP, every connection
// whose peer address cannot be parsed or is in mgmt, DMZ, link-local, a prefix
// of an interface carrying a config.MgmtSubnet address, or carries such an
// interface's zone; LAN and loopback peers pass.
//
// The decision is by the peer only, whichever local address the
// connection reached. An earlier version also refused any connection arriving on the mgmt
// address, but Docker Desktop forwards the published port to the mgmt address
// at random per container start, which reset every LAN client for the
// container's lifetime. On Linux a peer outside mgmt and DMZ can't reach the
// mgmt address anyway: Docker isolates its bridge networks from each other and
// drops direct routing to container addresses (tests/e2e case 80).
func refuseMgmt(ln net.Listener) net.Listener {
	mgmt := netip.MustParsePrefix(config.MgmtSubnet)
	dmz := netip.MustParsePrefix(config.DMZSubnet)
	prefixes, zones := discoverMgmtInterfaces(mgmt)
	return mgmtRefusingListener{
		Listener:     ln,
		mgmt:         mgmt,
		dmz:          dmz,
		mgmtPrefixes: prefixes,
		mgmtZones:    zones,
	}
}

type mgmtRefusingListener struct {
	net.Listener
	mgmt         netip.Prefix
	dmz          netip.Prefix
	mgmtPrefixes []netip.Prefix // every network on an interface holding a mgmt address
	mgmtZones    map[string]struct{}
}

// Accept returns the next connection that didn't come from a refused network.
func (l mgmtRefusingListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !l.refuse(c) {
			return c, nil
		}
		if tc, ok := c.(*net.TCPConn); ok {
			tc.SetLinger(0) // reset, as a closed port would
		}
		c.Close()
	}
}

// refuse reports whether c must be rejected, by its peer address alone.
// An unparseable peer fails closed.
func (l mgmtRefusingListener) refuse(c net.Conn) bool {
	ip, zone, ok := parseConnAddr(c.RemoteAddr())
	if !ok {
		return true
	}
	if l.mgmt.Contains(ip) || l.dmz.Contains(ip) || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, p := range l.mgmtPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	if zone != "" {
		if _, ok := l.mgmtZones[zone]; ok {
			return true
		}
	}
	return false
}

func parseConnAddr(a net.Addr) (netip.Addr, string, bool) {
	if a == nil {
		return netip.Addr{}, "", false
	}
	switch a := a.(type) {
	case *net.TCPAddr:
		if a == nil {
			return netip.Addr{}, "", false
		}
		ip, ok := netip.AddrFromSlice(a.IP)
		if !ok {
			return netip.Addr{}, "", false
		}
		return ip.Unmap(), a.Zone, true
	default:
		ap, err := netip.ParseAddrPort(a.String())
		if err != nil {
			return netip.Addr{}, "", false
		}
		addr := ap.Addr()
		return addr.WithZone("").Unmap(), addr.Zone(), true
	}
}

// discoverMgmtInterfaces returns the networks (prefixes) and zones of every
// interface holding a mgmt address, so a peer on that interface's other
// networks (an IPv6 ULA, say) is refused like a mgmt peer.
func discoverMgmtInterfaces(mgmt netip.Prefix) ([]netip.Prefix, map[string]struct{}) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	var prefixes []netip.Prefix
	var zones map[string]struct{}
	for _, ifc := range ifaces {
		rawAddrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		var parsed []netip.Prefix
		hasMgmt := false
		for _, ra := range rawAddrs {
			if p, ok := ifacePrefix(ra); ok {
				parsed = append(parsed, p)
				if mgmt.Contains(p.Addr()) {
					hasMgmt = true
				}
			}
		}
		if !hasMgmt {
			continue
		}
		if zones == nil {
			zones = map[string]struct{}{}
		}
		if ifc.Name != "" {
			zones[ifc.Name] = struct{}{}
		}
		if ifc.Index > 0 {
			zones[strconv.Itoa(ifc.Index)] = struct{}{}
		}
		prefixes = append(prefixes, parsed...)
	}
	return prefixes, zones
}

// ifacePrefix turns an interface address into its masked network; an address
// without a mask stands for itself.
func ifacePrefix(a net.Addr) (netip.Prefix, bool) {
	switch v := a.(type) {
	case *net.IPNet:
		addr, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Prefix{}, false
		}
		ones, bits := v.Mask.Size()
		if bits == 0 {
			return netip.Prefix{}, false
		}
		if addr.Is4In6() && bits == 128 {
			ones -= 96
		}
		addr = addr.Unmap()
		if ones < 0 || ones > addr.BitLen() {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(addr, ones).Masked(), true
	case *net.IPAddr:
		addr, ok := netip.AddrFromSlice(v.IP)
		if !ok {
			return netip.Prefix{}, false
		}
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	return netip.Prefix{}, false
}
