// Caddy's first certificate waits for the path, a kick makes Caddy
// try again now, and Caddy's TLS log says why a certificate fails.
//
// The hold (project/caddyhold.go): Generate sets it, so the caddy.json it
// writes asks for no certificate; the wizard's Go live releases it once the
// edge answers and the tunnel is up (wizard_install.go watch), and "Skip for
// now", the wizard closing itself, a restore and a start-up after setup
// release it too.
//
// The kick: once when the tunnel comes back up after being down and some
// published hostname's certificate fails (at most once per autoKickGap, a gap
// that doubles up to autoKickMax while kicks bring no certificate), or
// "Try again now" on the hostname page (at most once per manualKickGap).
// Never while a hostname is rate limited by Let's Encrypt and before its
// "retry after" time: that only earns another refusal.

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
)

func init() {
	addRoute("POST", "/hostname/cert/retry", (*server).hostnameCertRetry)
	caddyTLSLog.Store(&project.TLSLog{Path: project.CaddyTLSLogPath})
}

var (
	// caddyTLSLog is Caddy's TLS log, read only (the caddy-logs volume).
	// Tests point it at a file of their own.
	caddyTLSLog atomic.Pointer[project.TLSLog]

	autoKickGap   = 10 * time.Minute // after the first automatic kick
	autoKickMax   = 6 * time.Hour    // the most the gap grows to
	manualKickGap = time.Minute
)

// certLogs is what Caddy's TLS log says about cfg's hostnames; nothing when
// it can't be read.
func certLogs(cfg *config.Settings) project.CertLogs {
	if cfg == nil {
		return project.CertLogs{}
	}
	logs, _ := caddyTLSLog.Load().Logs(publishedNames(cfg))
	return logs
}

func publishedNames(cfg *config.Settings) []string {
	out := make([]string, 0, len(cfg.Publish))
	for _, p := range cfg.Publish {
		out = append(out, p.Hostname)
	}
	return out
}

// certCause is Caddy's reason host has no certificate, in a sentence, and
// the problem as the authority put it; ok is false when the log has none.
func (s *server) certCause(cfg *config.Settings, host string, now time.Time) (text, raw string, ok bool) {
	if cfg == nil {
		return "", "", false
	}
	return project.CertCause(certLogs(cfg)[host], host, cfg.TLS.CA, now)
}

// withCertCause adds Caddy's reason to a failing endpoint finding: the
// sentence first, the authority's own words after it (the certificate checks).
func withCertCause(cfg *config.Settings, now func() time.Time, next func(project.Finding)) func(project.Finding) {
	return func(f project.Finding) {
		if f.Status == project.StatusFail && f.Hostname != "" && (f.Hop == project.HopCertificate || f.Hop == project.HopGateway) {
			if text, raw, ok := project.CertCause(certLogs(cfg)[f.Hostname], f.Hostname, cfg.TLS.CA, now()); ok {
				f.Hints = append([]string{text, raw}, f.Hints...)
			}
		}
		next(f)
	}
}

// ---------------------------------------------------------------------------
// The hold

// releaseCaddyHold writes caddy.json without the hold, if it is held; why
// is for the log.
func (s *server) releaseCaddyHold(why string) {
	if s.dir == "" {
		return
	}
	p := s.ops.project()
	if !p.CaddyHeld() && !s.setupDone() {
		return
	}
	cfg, err := readConfig(s.dir)
	if err != nil {
		s.log.Printf("certificates: the hold stays: hearthgate.yml: %v", err)
		return
	}
	written, err := p.ReleaseCaddy(s.ctx, cfg)
	switch {
	case err != nil:
		s.log.Printf("certificates: the hold couldn't be released: %v", err)
	case written:
		s.log.Printf("certificates: Caddy may ask for certificates now (%s)", why)
	}
}

// holdSampled is the sampler's word of a new sample before setup is done:
// once the first hostname's edge answers and the tunnel is up, the hold
// ends, as on Go live, even with no one looking at the wizard.
func (s *server) holdSampled() {
	k := s.kicks()
	k.mu.Lock()
	busy := k.releasing
	k.releasing = true
	k.mu.Unlock()
	if busy {
		return
	}
	release := func() {
		k.mu.Lock()
		k.releasing = false
		k.mu.Unlock()
	}
	started := s.goBG(func() {
		defer release()
		if s.store == nil || s.setupDone() || !s.ops.project().CaddyHeld() {
			return
		}
		cfg, err := readConfig(s.dir)
		if err != nil || len(cfg.Publish) == 0 {
			return
		}
		now, set := s.now(), s.monitorSettings()
		p, okP := s.store.LatestProbe(cfg.Publish[0].Hostname)
		g, okG := s.store.LatestGateway()
		if okP && okG && !monitor.Stale(p.At, now, set.Cadence(monitor.SourceProbe)) && !monitor.Stale(g.At, now, set.Cadence(monitor.SourceGateway)) &&
			edgeAnswers(p) && tunnelUp(g) {
			s.releaseCaddyHold("the edge answers and the tunnel is up")
		}
	})
	if !started {
		release()
	}
}

// ---------------------------------------------------------------------------
// The kick

type kickState struct {
	mu        sync.Mutex
	lastAuto  time.Time     // the last automatic kick
	autoGap   time.Duration // how long to wait after it; autoKickGap when 0
	autoFor   string        // the certKey it was for
	releasing bool          // holdSampled's check runs
}

func (s *server) kicks() *kickState {
	return part(s, &s.parts.kicks, func() *kickState { return &kickState{} })
}

// errKick is why a kick didn't happen, in words for the page.
type errKick struct{ text string }

func (e errKick) Error() string { return e.text }

// certKey is what cfg's certificates depend on: the hostnames, whatever their
// order, and the certificate settings.
func certKey(cfg *config.Settings) string {
	names := publishedNames(cfg)
	slices.Sort(names)
	return fmt.Sprintf("%q %q", cfg.TLS, names)
}

// autoWait returns when the last automatic kick was and how long the next one
// waits after it. A kick makes Caddy try every hostname, so there is one gap
// for all. streak says the last kick still counts as failed: Caddy's log
// shows no certificate obtained since, and neither the hostnames nor the
// certificate settings have changed.
func (s *server) autoWait(cfg *config.Settings, logs project.CertLogs) (last time.Time, gap time.Duration, streak bool) {
	k := s.kicks()
	k.mu.Lock()
	last, gap, streak = k.lastAuto, k.autoGap, !k.lastAuto.IsZero() && k.autoFor == certKey(cfg)
	k.mu.Unlock()
	for _, h := range publishedNames(cfg) {
		streak = streak && !logs[h].OKAt.After(last)
	}
	if !streak || gap == 0 {
		gap = autoKickGap
	}
	return last, gap, streak
}

// autoKicked records an automatic kick, and doubles the gap when the one
// before it brought no certificate.
func (s *server) autoKicked(cfg *config.Settings) {
	_, gap, streak := s.autoWait(cfg, certLogs(cfg))
	if streak {
		gap = min(2*gap, autoKickMax)
	}
	k := s.kicks()
	k.mu.Lock()
	k.lastAuto, k.autoGap, k.autoFor = s.now(), gap, certKey(cfg)
	k.mu.Unlock()
}

// kickRefusal says why a kick can't happen now, or ""; limited says the
// reason is Let's Encrypt's rate limit.
func (s *server) kickRefusal(cfg *config.Settings, auto bool, now time.Time) (why string, limited bool) {
	if !s.setupDone() {
		return "The setup isn’t finished: Caddy asks for certificates once the wizard sees the path.", false
	}
	logs := certLogs(cfg)
	if host, until, ok := logs.RateLimited(publishedNames(cfg), now); ok {
		return "Let’s Encrypt is refusing new tries for " + host + " until " + project.ClockText(until, now) +
			", so Hearthgate won’t ask Caddy to try before then.", true
	}
	if auto {
		if last, gap, _ := s.autoWait(cfg, logs); !last.IsZero() && now.Sub(last) < gap {
			return "Caddy was asked at " + project.ClockText(last, now) + "; the next automatic try waits until " + project.ClockText(last.Add(gap), now) + ".", false
		}
		return "", false
	}
	if last := s.ops.project().LastCaddyKick(); !last.IsZero() && now.Sub(last) < manualKickGap {
		return "Caddy was asked to try again at " + project.ClockText(last, now) + ". Give it a minute.", false
	}
	return "", false
}

// kickCaddy asks Caddy to try for its certificates again now. written is
// false when caddy.json has changes waiting for Apply (Caddy tries again
// when Apply writes them).
func (s *server) kickCaddy(ctx context.Context, cfg *config.Settings, auto bool) (written bool, err error) {
	if why, _ := s.kickRefusal(cfg, auto, s.now()); why != "" {
		return false, errKick{why}
	}
	if !s.opLock.TryLock() {
		return false, errKick{"Another operation is running. Try again once it has finished."}
	}
	defer s.opLock.Unlock()
	if why, _ := s.kickRefusal(cfg, auto, s.now()); why != "" {
		return false, errKick{why}
	}
	written, err = s.ops.project().KickCaddy(ctx, cfg, s.now())
	if err == nil {
		if auto && written {
			s.autoKicked(cfg)
		}
		s.log.Printf("certificates: asked Caddy to try again (written: %v)", written)
	}
	return written, err
}

// certFailing reports whether host's certificate fails: Caddy's last word
// for it is a failure, or the latest probe saw a certificate that isn't
// valid.
func (s *server) certFailing(logs project.CertLogs, host string) bool {
	if logs[host].Failing() {
		return true
	}
	p, ok := s.reader().LatestProbe(host)
	return ok && p.Finding != nil && p.Finding.Hop == project.HopCertificate && p.Finding.Status == project.StatusFail
}

// onMonitorEvent is the sampler's events once setup is done: the tunnel
// back up after being down kicks Caddy when a certificate fails.
func (s *server) onMonitorEvent(e monitor.Event) {
	if e.Kind == monitor.EventTunnelDown && s.monitorSettings().EdgePollInterval > 0 {
		s.kickEdgePoll() // the edge knows why: stopped, or another Hearthgate's
	}
	if e.Kind != monitor.EventTunnelUp {
		return
	}
	s.goBG(s.kickAfterTunnel)
}

func (s *server) kickAfterTunnel() {
	cfg, err := readConfig(s.dir)
	if err != nil {
		return
	}
	logs := certLogs(cfg)
	failing := false
	for _, h := range publishedNames(cfg) {
		failing = failing || s.certFailing(logs, h)
	}
	if !failing {
		return
	}
	if _, err := s.kickCaddy(s.ctx, cfg, true); err != nil {
		s.log.Printf("certificates: no retry after the tunnel came back: %v", err)
	}
}

// hostRetry is the hostname page's "Try again now" for a failing
// certificate.
type hostRetry struct {
	Show bool
	Can  bool
	Text string // the cause, or why the button waits
	More string // the authority's own words
}

func (s *server) hostRetry(cfg *config.Settings, host string, now time.Time) hostRetry {
	logs := certLogs(cfg)
	if cfg == nil || !s.certFailing(logs, host) {
		return hostRetry{}
	}
	r := hostRetry{Show: true, Can: true, Text: "The last check found no valid certificate."}
	if text, raw, ok := project.CertCause(logs[host], host, cfg.TLS.CA, now); ok {
		r.Text, r.More = text, raw
	}
	if why, limited := s.kickRefusal(cfg, false, now); why != "" {
		r.Can = false
		if !limited || !logs[host].RateLimited(now) { // the cause says it already
			r.Text += " " + why
		}
	}
	return r
}

// hostnameCertRetry is "Try again now".
func (s *server) hostnameCertRetry(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("hostname")
	cfg, _ := s.dashConfig()
	if cfg == nil || hostEntry(cfg, name) < 0 {
		s.message(w, r, http.StatusNotFound, "No such hostname", "That hostname isn’t published, so there is no certificate to ask for.")
		return
	}
	name = cfg.Publish[hostEntry(cfg, name)].Hostname
	written, err := s.kickCaddy(r.Context(), cfg, false)
	var refused errKick
	switch {
	case errors.As(err, &refused):
		s.message(w, r, http.StatusConflict, "Not now", refused.text)
		return
	case err != nil:
		s.log.Printf("certificates: %v", err)
		s.message(w, r, http.StatusInternalServerError, "Caddy wasn’t asked", sentence("caddy.json couldn't be written: "+err.Error()))
		return
	}
	if s.control != nil {
		s.control.Kick(monitor.SourceProbe)
	}
	msg := "retry"
	if !written {
		msg = "retry-pending"
	}
	http.Redirect(w, r, "/hostname?name="+url.QueryEscape(name)+"&msg="+msg, http.StatusSeeOther)
}
