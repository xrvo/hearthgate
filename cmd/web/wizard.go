// The setup wizard: three steps that ask (Your VPS, Hostname, Certificates),
// each a page of its own at /setup/<step>, then the install step's parts at
// /setup/install/<sub> (wizard_install.go), shown as steps of the same list;
// /setup sends the browser to the step to go on with.
//
// The first three steps fill in a draft held in memory: nothing is written
// until the Certificates step's Continue ("Generate" in this code), which saves hearthgate.yml through
// configedit_store.go (the one save allowed to start from no file), then runs
// project.Setup as an operation: both key pairs, the VPS address resolved into
// home's Endpoint, home's files written into the volumes and the edge files
// kept (edge-applied.json). Home's WireGuard watches for wg0.conf and brings
// the tunnel up from it by itself, so Generate leaves the user nothing to run
// at home. The draft's values are checked step by step with checkDoc, so the
// messages are config.ParseSettings's, shown by field.
//
// Once a config exists the wizard refuses to run (a redirect to /), except to
// finish the run that created it: Generate leaves a marker in Hearthgate's
// data volume (wizard-run) that allows stepping back to edit and re-generate
// (keeping existing keys) as well as finishing the install step, until Go live
// passes or "Skip for now" removes it. The install step watches for the edge
// by itself: it reads the store's latest probe and gateway samples and kicks
// the sampler while it waits (wizard_install.go).
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/state"
)

func init() {
	addRoute("GET", "/setup", (*server).setupIndex)
	for _, st := range wizSteps {
		addRoute("GET", "/setup/"+st.Key, (*server).setupPage)
	}
	addRoute("GET", "/setup/review", (*server).setupPage) // old Review step redirects to Certificates
	for _, sub := range wizSubKeys {                      // the install step's sub-steps
		addRoute("GET", subPath(sub), (*server).setupInstallSub)
	}
	addRoute("POST", "/setup/save", (*server).setupSave)
	addRoute("POST", "/setup/generate", (*server).setupGenerate)
	addRoute("POST", "/setup/options", (*server).setupOptions)
	addRoute("POST", "/setup/ssh/key", (*server).setupSSHKey)
	addRoute("POST", "/setup/ssh/test", (*server).setupSSHTest)
	addRoute("POST", "/setup/ssh/trust", (*server).setupSSHTrust)
	addRoute("POST", "/setup/ssh/cancel", (*server).setupSSHCancel)
	addRoute("POST", "/setup/ssh/deploy", (*server).setupSSHDeploy)
	addRoute("POST", "/setup/watch", (*server).setupWatch)
	addRoute("POST", "/setup/finish", (*server).setupFinish)
	views.Register(wizardLiveView())
}

// fileWizardRun, in Hearthgate's data volume, marks the run that generated
// this project: the wizard may finish its install step while it exists.
const fileWizardRun = project.WizardRunFile // project reads it for the certificate hold

// setupNeeded reports whether Hearthgate's data directory has no
// hearthgate.yml yet, so the dashboard offers a link to the wizard. A config
// that can't be read counts as a config.
func (s *server) setupNeeded() bool {
	f, err := s.configEdit().load()
	return err == nil && f.Missing()
}

// ---------------------------------------------------------------------------
// Steps

type wizStepKey struct{ Key, Label string }

var wizSteps = []wizStepKey{
	{"vps", "Your VPS"},
	{"hostname", "Hostname"},
	{"certificates", "Certificates"},
	{"install", "Install the edge"},
}

const (
	stepVPS = iota
	stepHostname
	stepCertificates
	stepInstall
)

func stepIndex(key string) int {
	for i, s := range wizSteps {
		if s.Key == key {
			return i
		}
	}
	return -1
}

// ---------------------------------------------------------------------------
// The draft

// wizDraft is what the first three steps collect. Values are kept as typed
// (trimmed), so a page shows them again; doc turns them into a configDoc.
type wizDraft struct {
	Addr, WG     string // the edge always serves 443 and 80
	Host, Target string
	CA           string
	CATouched    bool // the user picked an authority: the DNS result no longer decides
	Email        string
	DNS          *wizDNS
	// Reached is the furthest step shown, so /setup returns to it rather
	// than to a step with nothing left to answer.
	Reached int
	// Seeded is set when the draft was populated from an existing hearthgate.yml
	// after Generate, so stepping between draft steps keeps in-progress edits.
	Seeded bool
}

func newWizDraft() wizDraft {
	return wizDraft{WG: strconv.Itoa(config.DefaultWireGuardPort), CA: config.CALetsEncrypt}
}

// wizPort is a typed port, 0 (the default) when it isn't one: portErrors
// reports those.
func wizPort(raw string) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

func (d *wizDraft) portErrors() fieldErrors {
	var fe fieldErrors
	for _, p := range []struct{ raw, key, name string }{
		{d.WG, "edge.wireguard_port", "The tunnel port"},
	} {
		if raw := strings.TrimSpace(p.raw); raw != "" && wizPort(raw) == 0 {
			fe.add(p.key, p.name+" has to be a number from 1 to 65535.")
		}
	}
	return fe
}

// doc is the draft as a configDoc, hostname lower-cased.
func (d *wizDraft) doc() configDoc {
	doc := configDoc{
		EdgeAddress: d.Addr, WireGuardPort: wizPort(d.WG), TLSCA: d.CA, TLSEmail: d.Email,
	}
	if d.Host != "" && d.Target != "" {
		doc.Publish = []docHost{{strings.ToLower(d.Host), d.Target}}
	}
	return doc
}

// keyStep is the step that shows a config.ParseSettings problem by its key.
func keyStep(key string) int {
	switch {
	case strings.HasPrefix(key, "edge."):
		return stepVPS
	case key == "publish" || strings.HasPrefix(key, "publish."):
		return stepHostname
	case strings.HasPrefix(key, "tls."):
		return stepCertificates
	}
	return stepCertificates
}

// placeholderPublish stands in for a hostname not asked for yet, so the rest
// of the draft can be checked.
var placeholderPublish = []docHost{{"example.com", "app:80"}}

// errors returns the problems of steps 0 through upTo, by field.
func (d *wizDraft) errors(upTo int) fieldErrors {
	fe := d.portErrors()
	if d.Addr == "" {
		fe.add("edge.address", "Enter the VPS’s public IP address or hostname: home connects to it.")
	}
	doc := d.doc()
	if upTo >= stepHostname {
		if d.Host == "" {
			fe.add("publish", "Enter the public hostname, such as photos.yourdomain.com.")
		}
		if d.Target == "" {
			fe.add("publish", "Enter the home container and port, such as immich-server:2283.")
		}
	}
	if upTo < stepHostname || d.Host == "" || d.Target == "" {
		doc.Publish = placeholderPublish
	}
	_, _, parse, err := checkDoc(doc)
	if err != nil {
		fe.add("", err.Error())
	}
	for _, p := range parse {
		if keyStep(p.Key) <= upTo && !fe.Has(p.Key) {
			fe = append(fe, p)
		}
	}
	// Only the steps up to upTo.
	var out fieldErrors
	for _, e := range fe {
		if keyStep(e.Key) <= upTo {
			if e.Key == "edge.address" {
				e.Text = addressText(e.Text, d.Addr)
			}
			out = append(out, e)
		}
	}
	return out
}

// addressText says a problem with the VPS address in the wizard's words:
// config's messages start with the key edge.address, which the wizard never
// shows.
func addressText(msg, addr string) string {
	rest, ok := strings.CutPrefix(msg, "edge.address ")
	switch {
	case !ok:
		return msg
	case strings.Contains(rest, "is not a valid IP address or hostname"):
		return "“" + addr + "” isn’t an IP address or a hostname. Enter the VPS’s public IP address, such as 203.0.113.10, or its name, such as vps.example.com."
	case strings.HasPrefix(rest, "is required"):
		return "Enter the VPS’s public IP address or hostname: home connects to it."
	}
	return sentence("the VPS address " + rest)
}

// firstIncomplete returns the first step before n whose answers are missing
// or wrong, or n when they are all fine. When needDNS is true (before the
// first Generate), the certificate step also needs a DNS result for the
// hostname as it stands.
func (d *wizDraft) firstIncomplete(n int, needDNS bool) int {
	for i := 0; i < n && i <= stepCertificates; i++ {
		if len(d.errors(i)) > 0 {
			return i
		}
	}
	if needDNS && n >= stepCertificates && !d.DNS.matches(d.Addr, d.Host) {
		return stepHostname
	}
	return n
}

// seedDraft populates wz.d from cfg when no draft is held yet (after Generate
// or after a container restart mid-install). The caller holds wz.mu.
func (wz *wizard) seedDraft(cfg *config.Settings) {
	if wz.d.Seeded || cfg == nil {
		return
	}
	prevDNS := wz.d.DNS
	d := newWizDraft()
	d.Addr = cfg.Edge.Address
	if cfg.Edge.WireGuardPort > 0 {
		d.WG = strconv.Itoa(cfg.Edge.WireGuardPort)
	}
	if len(cfg.Publish) > 0 {
		d.Host = cfg.Publish[0].Hostname
		d.Target = cfg.Publish[0].Target.String()
	}
	if cfg.TLS.CA != "" {
		d.CA = cfg.TLS.CA
		d.CATouched = true
	}
	d.Email = cfg.TLS.Email
	if prevDNS.matches(d.Addr, d.Host) {
		d.DNS = prevDNS
	}
	d.Reached = stepCertificates
	d.Seeded = true
	wz.d = d
}

// applyCertificatesForm saves the certificates step's CA and email fields
// into wz.d when present in r. The caller holds wz.mu.
func (wz *wizard) applyCertificatesForm(r *http.Request) {
	if r.PostFormValue("step") != "certificates" && !r.PostForm.Has("ca") && !r.PostForm.Has("email") {
		return
	}
	d := &wz.d
	if ca := strings.TrimSpace(r.PostFormValue("ca")); validCA(ca) {
		d.CA = ca
		d.CATouched = ca != d.DNS.recommends(d.Addr, d.Host)
	}
	if r.PostForm.Has("email") {
		d.Email = strings.TrimSpace(r.PostFormValue("email"))
	}
}

// ---------------------------------------------------------------------------
// The wizard's state on a server

// wizard is the in-memory part of the setup: the draft, the watch for the
// edge, and what tests replace.
type wizard struct {
	s  *server
	mu sync.Mutex
	d  wizDraft
	// lookup resolves names for the DNS check; nil uses the system resolver.
	lookup project.Lookup
	// kickEvery is how often the watch asks the sampler for fresh samples.
	kickEvery time.Duration

	watching   bool
	watchUntil time.Time
	// edgeSince and tunnelSince are when the watch first saw the edge
	// answer and the tunnel come up; zero while it hasn't.
	edgeSince, tunnelSince time.Time
	settled                bool            // the edge files were marked after a manual install
	genEnd                 time.Time       // when the last Generate finished: only later samples show its files at work
	saving                 int             // saves of the wizard's own in flight
	saved                  bool            // the wizard's own save wrote hearthgate.yml
	completed              bool            // the checklist was done and the wizard closed itself
	install                wizInstallState // the edge install operation, as last seen
	installDir             string          // chosen edge directory before SSH is enabled (or on manual path)
	installPort            int             // chosen SSH port before SSH is enabled
	// leftTest and leftInstall are the passed SSH test and the finished
	// install whose next page was shown: Connect and Install don't go on by
	// themselves again when the user comes back to them.
	leftTest    uint64
	leftInstall string
}

func (wz *wizard) installOptions(cfg *config.Settings) (dir string, port int) {
	if cfg != nil && cfg.Edge.SSH != nil {
		return cfg.SSHDir(), cfg.SSHPort()
	}
	wz.mu.Lock()
	dir, port = wz.installDir, wz.installPort
	wz.mu.Unlock()
	if dir == "" {
		dir = config.DefaultSSHDir
	}
	if port == 0 {
		port = config.DefaultSSHPort
	}
	return dir, port
}

func (s *server) wizard() *wizard {
	return part(s, &s.parts.wizard, func() *wizard { return &wizard{s: s, d: newWizDraft(), kickEvery: wizKickEvery} })
}

// ---------------------------------------------------------------------------
// Which part of the wizard may run

type wizPhase int

const (
	phaseNone     wizPhase = iota // a config exists and no run of the wizard owns it: refuse
	phaseDraft                    // no config yet: steps 1 to 3
	phaseGenerate                 // saved, but the keys or files aren't there: Generate again
	phaseInstall                  // generated: the install step (and back to steps 1 to 3 to re-generate)
)

func (s *server) wizardMarked() bool {
	info, err := s.state.Lstat(fileWizardRun)
	return err == nil && info.Mode().IsRegular()
}

// wizardPhase says which part of the wizard may run now.
func (s *server) wizardPhase() (wizPhase, error) {
	f, err := s.configEdit().load()
	if err != nil {
		return phaseNone, err
	}
	switch {
	case f.Missing():
		return phaseDraft, nil
	case !s.wizardMarked():
		return phaseNone, nil
	}
	if s.ops.project().HasState() {
		if _, err := s.readEdgeFiles(); err == nil {
			return phaseInstall, nil
		}
	}
	return phaseGenerate, nil
}

// wizardGate returns the phase, or answers the request and returns false: a
// redirect to / when a config exists that the wizard didn't make.
func (s *server) wizardGate(w http.ResponseWriter, r *http.Request) (wizPhase, bool) {
	ph, err := s.wizardPhase()
	if err != nil {
		s.log.Printf("setup: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The setup can't start", sentence("hearthgate.yml can't be read: "+err.Error()))
		return phaseNone, false
	}
	if ph == phaseNone {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return phaseNone, false
	}
	return ph, true
}

// wizardInstallOnly is wizardGate for the install step's actions.
func (s *server) wizardInstallOnly(w http.ResponseWriter, r *http.Request) bool {
	ph, ok := s.wizardGate(w, r)
	if ok && ph != phaseInstall {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return false
	}
	return ok
}

// ---------------------------------------------------------------------------
// The page

// wizNote is the line at the top of a page.
type wizNote struct{ Class, Text string }

var wizMessages = map[string]wizNote{
	"bad-user":   {"bad", "Enter only the user name, such as ubuntu: the address comes from the first step."},
	"bad-host":   {"bad", "Enter a valid IP address or hostname for the SSH host, or leave it empty to use the VPS’s address."},
	"bad-port":   {"bad", "The SSH port has to be a number from 1 to 65535."},
	"bad-ssh":    {"bad", "Check the SSH user, host and port under Advanced."},
	"test-first": {"warn", "Verify SSH first."},
	"trusted":    {"ok", "The host key is saved in Hearthgate’s known_hosts."},
	"mismatch":   {"bad", "Not connected, and nothing was saved: find out why the keys differ before you go on, as something may be intercepting the connection to your VPS."},
	"saved":      {"ok", "Saved."},
	"key":        {"bad", "Hearthgate couldn’t make its SSH key."},
}

// wizStepView is one dot of the step list. State ("done", "current" or
// empty) is read out to screen readers after the label.
type wizStepView struct {
	Label, Class, State, Href string
	Num                       int
	Done                      bool
}

// wizPage is what templates/wizard/index.tmpl renders, for every step and for
// the install step's live regions.
type wizPage struct {
	CSRF  string
	Step  string
	Steps []wizStepView
	Note  *wizNote
	Errs  fieldErrors
	Top   []string // problems no field of this step shows

	Addr, WG     string
	Host, Target string
	PubErrs      []string
	Container    string
	DNS          wizDNSView
	DNSNote      string
	DNSMore      string // the reason behind DNSNote
	CAs          []wizCAView
	Email        string
	YAML         string
	Rerun        bool // already generated: Certificates writes the files again

	File    *configFile // the form hash, for saves over an existing hearthgate.yml
	Install *wizInstall
}

// wizStepViews lists the steps with cur current: the three that ask, then the
// install path's (how: "ssh" or "manual"). Those before cur are done, and link
// back while the wizard is open.
func wizStepViews(how string, cur int, links bool) []wizStepView {
	var out []wizStepView
	add := func(label, href string) {
		i := len(out)
		v := wizStepView{Label: label, Num: i + 1, Done: i < cur}
		switch {
		case i < cur:
			v.Class, v.State = "done", "done"
			if links {
				v.Href = href
			}
		case i == cur:
			v.Class, v.State = "cur", "current"
		}
		out = append(out, v)
	}
	for i, st := range wizSteps[:stepInstall] {
		add(st.Label, stepPath(i))
	}
	for _, st := range wizSubs[how] {
		add(st.Label, subPath(st.Key))
	}
	return out
}

// stepPath is step i's page.
func stepPath(i int) string { return "/setup/" + wizSteps[i].Key }

// withQuery is path with q, when q has any value.
func withQuery(path string, q url.Values) string {
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

// setupIndex is /setup: it sends the browser to the step to go on with, the
// first one not finished up to the furthest shown, or the install step once
// the draft is generated. An old link's ?step=x goes to /setup/x with the
// rest of its query, so bookmarks keep working.
func (s *server) setupIndex(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Has("step") {
		key := q.Get("step")
		q.Del("step")
		path := "/setup"
		switch {
		case key == "review":
			path = stepPath(stepCertificates)
		case stepIndex(key) >= 0:
			path = "/setup/" + key
		}
		http.Redirect(w, r, withQuery(path, q), http.StatusSeeOther)
		return
	}
	ph, ok := s.wizardGate(w, r)
	if !ok {
		return
	}
	n := stepInstall
	if ph == phaseDraft {
		wz := s.wizard()
		wz.mu.Lock()
		n = wz.d.firstIncomplete(min(wz.d.Reached, stepCertificates), true)
		wz.mu.Unlock()
	}
	http.Redirect(w, r, withQuery(stepPath(n), q), http.StatusSeeOther)
}

// setupPage is one step's page, /setup/<step>. A draft step whose earlier
// steps aren't answered sends the browser to the first that isn't; before
// Generate the install step has nothing to show, and after Generate the draft
// steps remain open (seeded from hearthgate.yml) to edit and generate again.
func (s *server) setupPage(w http.ResponseWriter, r *http.Request) {
	key := strings.TrimPrefix(r.URL.Path, "/setup/")
	ph, ok := s.wizardGate(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	if key == "review" {
		http.Redirect(w, r, withQuery(stepPath(stepCertificates), q), http.StatusSeeOther)
		return
	}
	n := stepIndex(key)
	if n < 0 {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if n == stepInstall {
		if ph == phaseDraft {
			http.Redirect(w, r, "/setup", http.StatusSeeOther)
			return
		}
		s.setupInstall(w, r, ph, "")
		return
	}
	var cur *configFile
	if ph != phaseDraft {
		var err error
		cur, err = s.configEdit().load()
		if err != nil {
			s.log.Printf("setup: %v", err)
			s.message(w, r, http.StatusInternalServerError, "The setup can't show this step", sentence("hearthgate.yml can't be read: "+err.Error()))
			return
		}
	}
	csrf := mustSession(r).csrf
	note := wizMessageOf(q.Get("msg"))
	wz := s.wizard()
	wz.mu.Lock()
	if ph != phaseDraft && cur != nil {
		wz.seedDraft(cur.Cfg)
	}
	if bad := wz.d.firstIncomplete(n, ph == phaseDraft); bad != n {
		wz.mu.Unlock()
		http.Redirect(w, r, stepPath(bad), http.StatusSeeOther)
		return
	}
	wz.d.Reached = max(wz.d.Reached, n)
	pg := wz.draftPage(csrf, n, nil, ph != phaseDraft, cur)
	wz.mu.Unlock()
	pg.Note = note
	s.renderWizard(w, r, http.StatusOK, pg, nil)
}

func wizMessageOf(key string) *wizNote {
	if m, ok := wizMessages[key]; ok {
		return &m
	}
	return nil
}

// renderWizard writes the wizard page. live is the install step's view
// attributes, nil for the draft steps.
func (s *server) renderWizard(w http.ResponseWriter, r *http.Request, status int, pg *wizPage, live *liveMain) {
	s.render(w, r, status, "wizard/index", page{Title: "Set up", Nav: "setup", Live: live, Data: pg})
}

// draftPage builds the page of step n from the draft. The caller holds wz.mu.
func (wz *wizard) draftPage(csrf string, n int, errs fieldErrors, rerun bool, file *configFile) *wizPage {
	d := &wz.d
	pg := &wizPage{
		CSRF: csrf, Step: wizSteps[n].Key, Steps: wizStepViews("ssh", n, true),
		Addr: d.Addr, WG: d.WG, Host: d.Host, Target: d.Target,
		Email: d.Email, Errs: errs, Rerun: rerun, File: file,
	}
	if c, _, ok := strings.Cut(d.Target, ":"); ok && strings.TrimSpace(c) != "" {
		pg.Container = strings.TrimSpace(c)
	}
	pg.DNS = d.DNS.view(d.Addr, d.Host)
	if d.DNS.matches(d.Addr, d.Host) && d.DNS.Kind != dnsOK {
		pg.DNSNote, pg.DNSMore = d.DNS.notReady()
	}
	pg.CAs = wizCAViews(d.CA, d.DNS.recommends(d.Addr, d.Host))
	if n == stepCertificates {
		if out, _, fe, err := checkDoc(d.doc()); err == nil && len(fe) == 0 {
			pg.YAML = string(out)
		}
	}
	for _, e := range errs {
		switch {
		case keyStep(e.Key) == stepHostname:
			pg.PubErrs = append(pg.PubErrs, e.Text)
		case e.Key == "" || keyStep(e.Key) != n:
			pg.Top = append(pg.Top, e.Text)
		}
	}
	return pg
}

// nopReader is a store with nothing in it: before the first sample, and in
// tests that wire no store.
type nopReader struct{}

func (nopReader) LatestProbe(string) (monitor.ProbeSample, bool) { return monitor.ProbeSample{}, false }
func (nopReader) LatestGateway() (monitor.GatewaySample, bool)   { return monitor.GatewaySample{}, false }
func (nopReader) LatestEdge() (monitor.EdgeSample, bool)         { return monitor.EdgeSample{}, false }
func (nopReader) Range(monitor.Series, time.Time, time.Time, time.Duration) []monitor.Point {
	return nil
}
func (nopReader) Events(time.Time, time.Time) []monitor.Event { return nil }
func (nopReader) Watch(ctx context.Context) <-chan monitor.Change {
	ch := make(chan monitor.Change)
	go func() { <-ctx.Done(); close(ch) }()
	return ch
}

// ---------------------------------------------------------------------------
// Saving a step

// setupSave takes one step's form. go=next checks the step and moves on,
// back moves back without checking, and check (hostname) looks the name up.
func (s *server) setupSave(w http.ResponseWriter, r *http.Request) {
	ph, ok := s.wizardGate(w, r)
	if !ok {
		return
	}
	n := stepIndex(r.PostFormValue("step"))
	if n < 0 || n > stepCertificates {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	var cur *configFile
	if ph != phaseDraft {
		var err error
		cur, err = s.configEdit().load()
		if err != nil {
			s.log.Printf("setup: %v", err)
			s.message(w, r, http.StatusInternalServerError, "Nothing was saved", sentence("hearthgate.yml can't be read: "+err.Error()))
			return
		}
	}
	csrf := mustSession(r).csrf
	wz := s.wizard()
	text := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }

	wz.mu.Lock()
	if ph != phaseDraft && cur != nil {
		wz.seedDraft(cur.Cfg)
	}
	d := &wz.d
	switch n {
	case stepVPS:
		d.Addr, d.WG = text("addr"), text("wg-port")
	case stepHostname:
		d.Host, d.Target = text("host"), text("target")
	case stepCertificates:
		wz.applyCertificatesForm(r)
	}
	goTo := func(i int) {
		d.Reached = max(d.Reached, i)
		wz.mu.Unlock()
		http.Redirect(w, r, stepPath(i), http.StatusSeeOther)
	}
	action := r.PostFormValue("go")
	if action == "back" && n > 0 {
		goTo(n - 1)
		return
	}
	if action == "preview" || action == "check" || action == "next" {
		if fe := d.errors(n); len(fe) > 0 {
			bad := n
			for _, e := range fe {
				bad = min(bad, keyStep(e.Key))
			}
			pg := wz.draftPage(csrf, bad, fe, ph != phaseDraft, cur)
			wz.mu.Unlock()
			s.renderWizard(w, r, http.StatusUnprocessableEntity, pg, nil)
			return
		}
	}
	switch {
	case n == stepHostname && (action == "check" || action == "next"):
		addr, host, ca := d.Addr, d.Host, d.CA
		wz.mu.Unlock()
		res := wz.checkDNS(r.Context(), addr, host, ca)
		wz.mu.Lock()
		if d.Addr == addr && d.Host == host {
			d.DNS = res
			if !d.CATouched {
				d.CA = res.recommended()
			}
		}
		if action == "check" {
			goTo(stepHostname)
		} else {
			goTo(stepCertificates)
		}
	default:
		goTo(min(n+1, stepCertificates))
	}
}

// ---------------------------------------------------------------------------
// Generate

// setupGenerate saves hearthgate.yml from the draft and starts init as an
// operation; from phaseGenerate (without draft fields) it only starts it again.
// In phaseInstall, posting from the certificates step updates hearthgate.yml
// and re-generates while keeping existing keys.
func (s *server) setupGenerate(w http.ResponseWriter, r *http.Request) {
	ph, ok := s.wizardGate(w, r)
	if !ok {
		return
	}
	saveDraft := ph == phaseDraft || r.PostFormValue("step") == "certificates"
	if ph == phaseInstall && !saveDraft && !s.ops.lastGenerate().Failed {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if saveDraft {
		var cur *configFile
		if ph != phaseDraft {
			var err error
			cur, err = s.configEdit().load()
			if err != nil {
				s.log.Printf("setup: %v", err)
				s.message(w, r, http.StatusInternalServerError, "Nothing was saved", sentence("hearthgate.yml can't be read: "+err.Error()))
				return
			}
		}
		wz := s.wizard()
		csrf := mustSession(r).csrf
		wz.mu.Lock()
		if ph != phaseDraft && cur != nil {
			wz.seedDraft(cur.Cfg)
		}
		wz.applyCertificatesForm(r)
		if fe := wz.d.errors(stepCertificates); len(fe) > 0 {
			bad := stepCertificates
			for _, e := range fe {
				bad = min(bad, keyStep(e.Key))
			}
			pg := wz.draftPage(csrf, bad, fe, ph != phaseDraft, cur)
			wz.mu.Unlock()
			s.renderWizard(w, r, http.StatusUnprocessableEntity, pg, nil)
			return
		}
		if bad := wz.d.firstIncomplete(stepCertificates, ph == phaseDraft); bad != stepCertificates {
			wz.mu.Unlock()
			http.Redirect(w, r, stepPath(bad), http.StatusSeeOther)
			return
		}
		doc := wz.d.doc()
		wz.saving++
		wz.mu.Unlock()
		defer func() {
			wz.mu.Lock()
			wz.saving--
			wz.mu.Unlock()
		}()

		if ph == phaseDraft {
			if err := writeFileAtomic(s.state, fileWizardRun, []byte("1\n"), 0o600); err != nil {
				s.log.Printf("setup: %v", err)
				s.message(w, r, http.StatusInternalServerError, "Nothing was saved", sentence("Hearthgate couldn't write to Hearthgate's data volume: "+err.Error()))
				return
			}
		}
		f := readConfigForm(r)
		err := s.configEdit().save(f, "Set up Hearthgate", func(d *configDoc) error {
			d.EdgeAddress = doc.EdgeAddress
			d.WireGuardPort = doc.WireGuardPort
			d.Publish = doc.Publish
			d.TLSCA = doc.TLSCA
			d.TLSEmail = doc.TLSEmail
			return nil
		})
		switch {
		case err == nil:
			s.configEdit().dropEdits()
		case errors.Is(err, errConfigInvalid):
			if ph == phaseDraft {
				s.state.Remove(fileWizardRun)
			}
			wz.mu.Lock()
			bad := stepCertificates
			for _, e := range f.Errs {
				bad = min(bad, keyStep(e.Key))
			}
			pg := wz.draftPage(csrf, bad, f.Errs, ph != phaseDraft, cur)
			wz.mu.Unlock()
			s.renderWizard(w, r, http.StatusUnprocessableEntity, pg, nil)
			return
		case errors.Is(err, errConfigStale):
			if ph == phaseDraft {
				// Another request saved it first. Unless it was one of the
				// wizard's own, the wizard doesn't own that file.
				wz.mu.Lock()
				own := wz.saved || wz.saving > 1
				wz.mu.Unlock()
				if !own {
					s.state.Remove(fileWizardRun)
				}
				http.Redirect(w, r, "/setup", http.StatusSeeOther)
				return
			}
			s.message(w, r, http.StatusConflict, "Nothing was saved", configRefusal(err))
			return
		default:
			if ph == phaseDraft {
				s.state.Remove(fileWizardRun)
			}
			if text := configRefusal(err); text != "" {
				s.message(w, r, http.StatusConflict, "Nothing was saved", text)
				return
			}
			s.log.Printf("setup: saving hearthgate.yml: %v", err)
			s.message(w, r, http.StatusInternalServerError, "Nothing was saved", sentence("hearthgate.yml couldn't be written: "+err.Error()))
			return
		}
		if cur != nil && cur.Cfg != nil && cur.Cfg.Edge.Address != doc.EdgeAddress {
			s.edge().setTest(nil)
		}
		wz.mu.Lock()
		prevDNS := wz.d.DNS
		wz.d = newWizDraft()
		wz.d.DNS = prevDNS
		wz.saved = true
		if ph != phaseDraft {
			wz.install = wizInstallState{}
		}
		wz.mu.Unlock()
	}
	if _, err := s.ops.start(s.generateSpec()); err != nil {
		s.message(w, r, http.StatusConflict, "Another operation is running",
			"hearthgate.yml is saved. Only one operation runs at a time: wait for the one at the top of the page to finish, then try again from the setup page.")
		return
	}
	// It usually takes less than a second: wait for it, so that the browser
	// lands on the next step instead of on a page that says to wait.
	s.waitGenerate(r.Context())
	http.Redirect(w, r, stepPath(stepInstall), http.StatusSeeOther)
}

// generateWait bounds waitGenerate: after it the install step's page shows how
// Generate stands, and goes on by itself.
const generateWait = 3 * time.Second

// waitGenerate waits for a running Generate to end, for at most generateWait.
func (s *server) waitGenerate(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, generateWait)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for s.ops.lastGenerate().Running {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// dropEdits forgets the saved edits: the wizard's own save isn't a change
// waiting for Apply.
func (e *configEditor) dropEdits() {
	e.mu.Lock()
	e.edits = nil
	e.mu.Unlock()
	e.changed()
}

// generateSpec is the first install as an operation (generateProject):
// both key pairs (kept when they exist: Generate again after a failed run
// changes no key), home's files and the edge files.
func (s *server) generateSpec() opSpec {
	return opSpec{
		Kind: "generate", Title: "Setting up Hearthgate", Done: "Hearthgate is set up",
		Steps: []opStep{{Key: project.StepKeys, Title: "Generate both key pairs"},
			{Key: project.StepRender, Title: "Resolve the VPS address and render both stacks"},
			{Key: project.StepSave, Title: "Save the keys"}, {Key: project.StepWrite, Title: "Write the home files"}},
		Run: func(ctx context.Context, p project.Progress) (opResult, error) {
			cfg, err := readConfig(s.dir)
			if err != nil {
				return opResult{}, fmt.Errorf("hearthgate.yml can't be read: %w", err)
			}
			defer func() {
				wz := s.wizard()
				wz.mu.Lock()
				wz.genEnd, wz.settled, wz.completed = s.now(), false, false
				wz.mu.Unlock()
			}()
			if err := s.generateProject(ctx, cfg, p); err != nil {
				return opResult{Link: stepPath(stepInstall)}, err
			}
			if s.control != nil {
				s.control.Kick(monitor.SourceGateway)
				s.control.Kick(monitor.SourceProbe)
			}
			topics.Notify(monitorChanges)
			return opResult{Text: "Home is set up, and the edge files are ready to install.",
				More: "Both key pairs are made and home’s files are written. Home’s WireGuard and Caddy pick up their files by themselves within a few seconds.",
				Link: stepPath(stepInstall)}, nil
		},
	}
}

// monitorChanges is every store change at once, for a region that should
// render again after the project changed on disk.
const monitorChanges = monitor.ChangeProbe | monitor.ChangeGateway | monitor.ChangeEdge

// generateProject is the first install (project.Setup): both key
// pairs unless state.json has them, the VPS address resolved, home's files
// written into the volumes and vps-ip.json, then the edge files kept in
// edge-applied.json for the install step. A name that doesn't resolve stops
// it before anything is saved.
func (s *server) generateProject(ctx context.Context, cfg *config.Settings, progress project.Progress) error {
	p := s.ops.project()
	// caddy.json asks for no certificate until Go live sees the path.
	if err := p.HoldCaddy(); err != nil {
		return err
	}
	plan, err := p.Setup(ctx, cfg, progress)
	if errors.Is(err, project.ErrInitialized) {
		// Generate again after a failed run: the keys stay.
		progress.Emit(project.Event{Kind: project.EventStep, Step: project.StepKeys, Title: "Use the key pairs already made"})
		var st *state.State
		if st, err = p.LoadState(); err != nil {
			return err
		}
		progress.Emit(project.Event{Kind: project.EventStep, Step: project.StepRender, Title: "Resolve the VPS address and render both stacks"})
		if plan, err = p.Prepare(ctx, cfg, st); err != nil {
			return err
		}
		_, err = p.ApplyPlan(plan, nil, false, progress)
	}
	if err != nil {
		return err
	}
	if err := s.saveEdgeApplied(plan.Files); err != nil {
		return fmt.Errorf("home's files are written, but the edge files couldn't be kept (%v): try again", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// The edge's directory and SSH port (the install step's Advanced toggles)

// wizardSaveOptions saves the install step's Advanced fields that the form
// has: edge.ssh.dir and, on the SSH path, edge.ssh.port. When SSH is already
// enabled they are saved to hearthgate.yml through configedit.go; before SSH
// is turned on (or on the manual path) they are validated against the same
// grammars and kept in memory until deploy writes edge.ssh.
func (s *server) wizardSaveOptions(r *http.Request) (*configForm, error) {
	f := readConfigForm(r)
	hasDir, hasPort := r.PostForm.Has("dir"), r.PostForm.Has("ssh-port")
	dir := f.Text("dir")
	port := 0
	if hasPort {
		port = f.Port("ssh-port", "edge.ssh.port")
	}
	if hasDir && dir != "" && !config.ValidSSHDir(dir) {
		f.Errs.add("edge.ssh.dir", fmt.Sprintf("edge.ssh.dir %q may only contain letters, digits, '/', '_', '.', '-', no '..', at most %d characters", dir, config.MaxSSHDirLen))
	}
	cur, err := s.configEdit().load()
	if err != nil {
		return f, err
	}
	switch {
	case f.Hash() != cur.Hash:
		return f, errConfigStale
	case cur.Outside():
		return f, errConfigOutside
	}
	if len(f.Errs) > 0 {
		return f, errConfigInvalid
	}
	if cur.Cfg != nil && cur.Cfg.Edge.SSH != nil {
		err = s.configEdit().save(f, "Change where the edge is installed", func(d *configDoc) error {
			if hasDir {
				d.SSH.Dir = dir
			}
			if hasPort {
				d.SSH.Port = port
			}
			return nil
		})
		return f, err
	}
	wz := s.wizard()
	oldDir, oldPort := wz.installOptions(cur.Cfg)
	wz.mu.Lock()
	if hasDir {
		wz.installDir = dir
	}
	if hasPort {
		wz.installPort = port
	}
	wz.mu.Unlock()
	if newDir, newPort := wz.installOptions(cur.Cfg); newDir != oldDir || newPort != oldPort {
		s.edge().setTest(nil)
	}
	return f, nil
}

// setupOptions saves the install step's Advanced fields on the copy-the-files
// path.
func (s *server) setupOptions(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	f, err := s.wizardSaveOptions(r)
	if !s.wizardOptionsDone(w, r, f, err) {
		return
	}
	http.Redirect(w, r, wizardSubRedirect(subDownload, "msg", "saved"), http.StatusSeeOther)
}

// wizardOptionsDone answers a failed save of the options and returns false;
// it returns true when the save went through.
func (s *server) wizardOptionsDone(w http.ResponseWriter, r *http.Request, f *configForm, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, errConfigInvalid):
		sub := subConnect
		if r.URL.Path == "/setup/options" {
			sub = subDownload
		}
		s.renderWizardInstall(w, r, http.StatusUnprocessableEntity, sub, r.PostFormValue("user"), f.Errs)
	case configRefusal(err) != "":
		s.message(w, r, http.StatusConflict, "Nothing was saved", configRefusal(err))
	default:
		s.log.Printf("setup: %v", err)
		s.message(w, r, http.StatusInternalServerError, "Nothing was saved", sentence("hearthgate.yml couldn't be written: "+err.Error()))
	}
	return false
}

// ---------------------------------------------------------------------------
// Leaving the wizard

// setupFinish ends the run: "Skip for now" (and any fallback POST). The
// wizard refuses to run again once it has. Only allowed once Generate has
// produced keys and edge files (phaseInstall).
func (s *server) setupFinish(w http.ResponseWriter, r *http.Request) {
	if !s.wizardInstallOnly(w, r) {
		return
	}
	s.wizard().settle()
	s.releaseCaddyHold("the setup was finished")
	if err := s.state.Remove(fileWizardRun); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.log.Printf("setup: %v", err)
	}
	s.startWatching()
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
