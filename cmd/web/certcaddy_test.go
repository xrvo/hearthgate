// UX14: the certificate hold, the kick and Caddy's reasons on the pages.

package main

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
)

// useTLSLog points Caddy's TLS log at a file of the test's, holding lines.
func useTLSLog(t *testing.T, lines ...string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tls.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := caddyTLSLog.Swap(&project.TLSLog{Path: path})
	t.Cleanup(func() { caddyTLSLog.Store(old) })
	return path
}

func connReset(host string, at time.Time) []string {
	ts := fmt.Sprintf("%d.5", at.Unix())
	return []string{
		`{"level":"error","ts":` + ts + `,"logger":"tls.obtain","msg":"could not get certificate from issuer","identifier":"` + host + `","issuer":"acme-v02.api.letsencrypt.org-directory","error":"HTTP 400 urn:ietf:params:acme:error:connection - 203.0.113.5: Fetching http://` + host + `/.well-known/acme-challenge/x: read: connection reset by peer"}`,
		`{"level":"error","ts":` + ts + `,"logger":"tls.obtain","msg":"will retry","error":"[` + host + `] Obtain: [` + host + `] solving challenge: x (ca=https://acme-v02.api.letsencrypt.org/directory)","attempt":2,"retrying_in":120,"elapsed":70,"max_duration":2592000}`,
	}
}

func rateLimited(host string, at, until time.Time) string {
	return `{"level":"error","ts":` + fmt.Sprint(at.Unix()) + `,"logger":"tls.obtain","msg":"could not get certificate from issuer","identifier":"` + host + `","issuer":"x","error":"HTTP 429 urn:ietf:params:acme:error:rateLimited - too many failed authorizations (5) for \"` + host + `\" in the last 1h0m0s, retry after ` + until.UTC().Format(time.DateTime) + ` UTC: see https://letsencrypt.org/docs/rate-limits/"}`
}

func (w *wizHarness) caddyJSON() string {
	w.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.s.out, "caddy", "caddy.json"))
	if err != nil {
		w.t.Fatal(err)
	}
	return string(data)
}

// pathUp puts the edge answering and the tunnel up in the store.
func (w *wizHarness) pathUp() {
	now := w.s.now()
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Connect: 40 * time.Millisecond, DNS: monitor.DNSEdge,
		Finding: &project.Finding{Hop: project.HopGateway, Hostname: wizHost, Status: project.StatusFail, Message: wizHost + ": home refused the secure connection"}})
	w.store.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelUp})
}

const holdText = `"disable_certificates": true`

// Generate's caddy.json asks for no certificate; Go live releases it once
// the edge answers and the tunnel is up, and says so.
func TestWizardHoldsCertificatesUntilGoLive(t *testing.T) {
	useTLSLog(t)
	w := newGeneratedHarness(t)
	if !strings.Contains(w.caddyJSON(), holdText) || !w.s.ops.project().CaddyHeld() {
		t.Fatalf("Generate's caddy.json isn't held:\n%s", w.caddyJSON())
	}
	// The edge alone: still held.
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: w.s.now(), Connect: 40 * time.Millisecond,
		Finding: &project.Finding{Hop: project.HopTunnel, Status: project.StatusFail}})
	w.page("/install/golive")
	if !strings.Contains(w.caddyJSON(), holdText) {
		t.Error("released before the tunnel is up")
	}
	w.pathUp()
	html := w.page("/install/golive")
	if strings.Contains(w.caddyJSON(), holdText) || w.s.ops.project().CaddyHeld() {
		t.Errorf("still held with the path up:\n%s", w.caddyJSON())
	}
	if !strings.Contains(html, "Asking Let’s Encrypt for "+wizHost+"’s certificate") {
		t.Errorf("no asking text:\n%s", html)
	}
	// Nothing is pending afterwards: Apply renders the same.
	if pd, err := w.s.ops.compute(); err != nil || len(pd.home()) != 0 {
		t.Errorf("pending after the release: %v %v", pd, err)
	}
	// Caddy's reason shows on the row, with its own words under More.
	w.advance(30 * time.Second)
	useTLSLog(t, connReset(wizHost, w.s.now())...)
	w.pathUp()
	html = w.page("/install/golive")
	if !strings.Contains(html, "Let&#39;s Encrypt couldn&#39;t reach "+wizHost+" through the edge (connection reset). Caddy will try again at 12:02 UTC.") ||
		!strings.Contains(html, "urn:ietf:params:acme:error:connection") {
		t.Errorf("no cause on the certificate row:\n%s", html)
	}
}

// "Skip for now" releases the hold too.
func TestWizardSkipReleasesTheHold(t *testing.T) {
	w := newGeneratedHarness(t)
	if !strings.Contains(w.caddyJSON(), holdText) {
		t.Fatal("not held")
	}
	wantRedirect(t, w.post("/setup/finish", nil), "/")
	if strings.Contains(w.caddyJSON(), holdText) {
		t.Error("still held after Skip for now")
	}
	if _, err := os.Lstat(filepath.Join(w.s.dir, project.CaddyHoldFile)); err == nil {
		t.Error("the hold mark is left")
	}
}

// The wizard closing by itself (every row done) releases it as well, and a
// setup that is done never holds, whatever mark is left.
func TestWizardCompleteReleasesTheHold(t *testing.T) {
	w := newGeneratedHarness(t)
	w.s.wizard().complete()
	if strings.Contains(w.caddyJSON(), holdText) {
		t.Error("still held after the wizard closed")
	}
	w.s.ops.project().HoldCaddy()
	if w.s.ops.project().CaddyHeld() {
		t.Error("a finished setup holds")
	}
}

// setUpHarness is a wizard harness after Skip for now.
func setUpHarness(t *testing.T) *wizHarness {
	w := newGeneratedHarness(t)
	wantRedirect(t, w.post("/setup/finish", nil), "/")
	return w
}

func lastKick(w *wizHarness) time.Time { return w.s.ops.project().LastCaddyKick() }

// The tunnel back up kicks Caddy once when a certificate fails, at most
// once per 10 minutes, never during a rate limit, and not when all is well.
func TestKickAfterTheTunnelComesBack(t *testing.T) {
	w := setUpHarness(t)
	useTLSLog(t) // no failure
	w.s.kickAfterTunnel()
	if !lastKick(w).IsZero() {
		t.Fatal("kicked with nothing failing")
	}
	useTLSLog(t, connReset(wizHost, w.s.now())...)
	w.s.onMonitorEvent(monitor.Event{Kind: monitor.EventTunnelDown})
	w.s.kickAfterTunnel()
	first := lastKick(w)
	if first.IsZero() || !strings.Contains(w.caddyJSON(), `"@id": "hg-kick-`+fmt.Sprint(w.s.now().Unix())+`"`) {
		t.Fatalf("no kick:\n%s", w.caddyJSON())
	}
	w.advance(9 * time.Minute)
	w.s.kickAfterTunnel()
	if !lastKick(w).Equal(first) {
		t.Error("kicked again within 10 minutes")
	}
	w.advance(2 * time.Minute)
	w.s.kickAfterTunnel()
	if !lastKick(w).After(first) {
		t.Error("no kick after 10 minutes")
	}
	// Rate limited: never.
	second := lastKick(w)
	w.advance(time.Hour)
	useTLSLog(t, rateLimited(wizHost, w.s.now(), w.s.now().Add(time.Hour)))
	w.s.kickAfterTunnel()
	if !lastKick(w).Equal(second) {
		t.Error("kicked during a rate limit")
	}
	// The event hook kicks only for the tunnel coming up (in the background).
	useTLSLog(t, connReset(wizHost, w.s.now())...)
	w.s.onMonitorEvent(monitor.Event{Kind: monitor.EventTunnelUp})
	deadline := time.Now().Add(5 * time.Second)
	kicked := func() bool {
		k := lastKick(w)
		return !k.Equal(second) && strings.Contains(w.caddyJSON(), fmt.Sprintf(`"hg-kick-%d"`, k.Unix()))
	}
	for !kicked() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !kicked() {
		t.Error("tunnel.up didn't kick")
	}
	// quietStore hands kept events on.
	var got []monitor.Event
	q := quietStore{HistoryStore: monitor.NewHistoryStore(monitor.StoreOptions{}), done: func() bool { return true }, on: func(e monitor.Event) { got = append(got, e) }}
	q.AddEvent(monitor.Event{At: w.s.now(), Kind: monitor.EventTunnelUp})
	if len(got) != 1 {
		t.Errorf("quietStore passed on %v", got)
	}
}

// The hostname page: Caddy's reason on the certificate hop, and "Try again
// now", which kicks, then waits a minute, and is off during a rate limit.
func TestHostnamePageCertRetry(t *testing.T) {
	w := setUpHarness(t)
	useTLSLog(t, connReset(wizHost, w.s.now())...)
	w.pathUp()
	page := func() string { return w.get("/hostname?name="+wizHost, w.token).Body.String() }
	html := page()
	cause := "Let&#39;s Encrypt couldn&#39;t reach " + wizHost + " through the edge (connection reset). Caddy will try again at 12:02 UTC."
	if strings.Count(html, cause) < 2 || !strings.Contains(html, `<button class="btn2" type="submit">Try again now</button>`) {
		t.Fatalf("no cause or button:\n%s", html)
	}
	wantRedirect(t, w.post("/hostname/cert/retry", url.Values{"hostname": {wizHost}}), "/hostname?name="+wizHost+"&msg=retry")
	if !strings.Contains(w.caddyJSON(), `"@id": "hg-kick-`) {
		t.Error("no kick in caddy.json")
	}
	html = page()
	if !strings.Contains(html, "Give it a minute.") || !strings.Contains(html, `type="button" disabled>Try again now`) {
		t.Errorf("the button doesn't wait:\n%s", html)
	}
	r := w.post("/hostname/cert/retry", url.Values{"hostname": {wizHost}})
	wantStatus(t, r, http.StatusConflict)
	w.advance(2 * time.Minute)
	until := w.s.now().Add(150 * time.Minute)
	useTLSLog(t, rateLimited(wizHost, w.s.now(), until))
	html = page()
	limited := "Let&#39;s Encrypt is refusing new tries for " + wizHost + " until 14:32 UTC (too many failed attempts)."
	if !strings.Contains(html, limited) || !strings.Contains(html, `type="button" disabled>Try again now`) {
		t.Errorf("no rate limit:\n%s", html)
	}
	before := lastKick(w)
	r = w.post("/hostname/cert/retry", url.Values{"hostname": {wizHost}})
	wantStatus(t, r, http.StatusConflict)
	if !strings.Contains(r.Body.String(), "until 14:32 UTC") || !lastKick(w).Equal(before) {
		t.Errorf("kicked during the rate limit:\n%s", r.Body)
	}
	// Once the certificate is obtained, no button and no cause.
	useTLSLog(t, rateLimited(wizHost, w.s.now(), until),
		`{"level":"info","ts":`+fmt.Sprint(w.s.now().Unix()+1)+`,"logger":"tls.obtain","msg":"certificate obtained successfully","identifier":"`+wizHost+`","issuer":"x"}`)
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: w.s.now(), Up: true, CertExpiry: w.s.now().Add(80 * 24 * time.Hour), DNS: monitor.DNSEdge})
	html = page()
	if strings.Contains(html, "Try again now") || strings.Contains(html, "refusing") {
		t.Errorf("a cause after success:\n%s", html)
	}
	// An unknown hostname is refused.
	wantStatus(t, w.post("/hostname/cert/retry", url.Values{"hostname": {"nope.example.com"}}), http.StatusNotFound)
}

// The Dashboard's status line and the endpoint check name Caddy's reason.
func TestDashboardAndChecksNameCaddysReason(t *testing.T) {
	w := setUpHarness(t)
	useTLSLog(t, connReset(wizHost, w.s.now())...)
	w.pathUp()
	cfg, _ := w.s.dashConfig()
	d := w.s.dashStatus(cfg, "")
	if !strings.Contains(d.Sub, "Let's Encrypt couldn't reach "+wizHost+" through the edge (connection reset).") {
		t.Errorf("status line %q / %q", d.Title, d.Sub)
	}
	var got []project.Finding
	on := withCertCause(cfg, w.s.now, func(f project.Finding) { got = append(got, f) })
	on(project.Finding{Hop: project.HopGateway, Hostname: wizHost, Status: project.StatusFail, Hints: []string{"x"}})
	on(project.Finding{Hop: project.HopEdge, Hostname: wizHost, Status: project.StatusFail, Hints: []string{"y"}})
	if len(got) != 2 || len(got[0].Hints) != 3 || !strings.HasPrefix(got[0].Hints[0], "Let's Encrypt couldn't reach") ||
		!strings.Contains(got[0].Hints[1], "urn:ietf:params:acme:error:connection") || len(got[1].Hints) != 1 {
		t.Errorf("findings %+v", got)
	}
}

// A restore drops the hold before it renders.
func TestRestoreRendersNoHold(t *testing.T) {
	w := newGeneratedHarness(t)
	p := w.s.ops.project()
	if err := p.DropCaddyHold(); err != nil || p.CaddyHeld() {
		t.Fatalf("DropCaddyHold: %v", err)
	}
	cfg, _ := readConfig(w.s.dir)
	st, _ := p.LoadState()
	plan, err := p.Prepare(t.Context(), cfg, st)
	if err != nil || strings.Contains(string(plan.Files[render.HomeCaddyJSON].Content), "disable_certificates") {
		t.Errorf("Prepare after the drop: %v", err)
	}
}

// The sampler's samples end the hold too, with no wizard page open; only
// before setup is done does the store pass them on.
func TestSamplesReleaseTheHold(t *testing.T) {
	w := newGeneratedHarness(t)
	w.s.holdSampled() // nothing seen yet
	time.Sleep(20 * time.Millisecond)
	if !w.s.ops.project().CaddyHeld() {
		t.Fatal("released with nothing seen")
	}
	w.pathUp()
	w.s.holdSampled()
	deadline := time.Now().Add(5 * time.Second)
	for strings.Contains(w.caddyJSON(), holdText) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
		w.s.holdSampled()
	}
	if w.s.ops.project().CaddyHeld() || strings.Contains(w.caddyJSON(), holdText) {
		t.Error("still held with the path up")
	}
	n := 0
	done := false
	q := quietStore{HistoryStore: monitor.NewHistoryStore(monitor.StoreOptions{}), done: func() bool { return done }, sampled: func() { n++ }}
	q.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: w.s.now()})
	q.AddGateway(monitor.GatewaySample{At: w.s.now()})
	done = true
	q.AddGateway(monitor.GatewaySample{At: w.s.now()})
	if n != 2 {
		t.Errorf("sampled told %d times, want 2", n)
	}
}
