package main

// Ticket UX3: the wizard first.

import (
	"errors"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

func TestClaimAndSignInLandInTheWizard(t *testing.T) {
	h := newHarness(t)
	w := h.request("POST", "/claim", "", url.Values{"code": {h.code}, "password": {testPassword}, "confirm": {testPassword}})
	wantRedirect(t, w, "/setup")
	token := sessionCookie(w).Value
	wantRedirect(t, h.get("/login", token), "/setup")
	wantRedirect(t, h.get("/claim", token), "/setup")
	wantRedirect(t, h.request("POST", "/login", "", url.Values{"password": {testPassword}}), "/setup")

	// The wizard's run marker keeps it there after hearthgate.yml exists.
	markSetUp(t, h.s)
	if err := writeFileAtomic(h.s.state, fileWizardRun, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, h.request("POST", "/login", "", url.Values{"password": {testPassword}}), "/setup")
	if err := h.s.state.Remove(fileWizardRun); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, h.request("POST", "/login", "", url.Values{"password": {testPassword}}), "/")
	wantRedirect(t, h.get("/login", token), "/")
}

func TestPagesWaitForSetup(t *testing.T) {
	h := newHarness(t)
	token := h.claim()
	csrf := h.csrf(token)
	blocked := []string{"/", "/edge", "/hostnames", "/agents", "/activity", "/settings", "/config", "/changes", "/review", "/hostnames/new"}
	allowed := []string{"/setup/vps", "/setup/restore", "/password", "/settings/backup", "/settings/support", "/ops"}
	check := func(when string, done bool) {
		t.Helper()
		for _, p := range blocked {
			w := h.get(p, token)
			if redirected := w.Code == http.StatusSeeOther && w.Header().Get("Location") == "/setup"; redirected == done {
				t.Errorf("%s: GET %s: %d %q", when, p, w.Code, w.Header().Get("Location"))
			}
		}
		// A POST goes the same way, once its token and origin pass.
		w := h.request("POST", "/hostnames/add", token, url.Values{csrfField: {csrf}, "hostname": {"a.example.com"}, "target": {"app:80"}})
		if redirected := w.Code == http.StatusSeeOther && w.Header().Get("Location") == "/setup"; redirected == done {
			t.Errorf("%s: POST /hostnames/add: %d %q", when, w.Code, w.Header().Get("Location"))
		}
		wantStatus(t, h.request("POST", "/hostnames/add", token, url.Values{csrfField: {"wrong"}}), http.StatusForbidden)
	}
	check("before setup", false)
	for _, p := range allowed {
		if w := h.get(p, token); w.Code != http.StatusOK {
			t.Errorf("before setup: GET %s: %d %q", p, w.Code, w.Header().Get("Location"))
		}
	}

	// hearthgate.yml with the wizard still open: still the wizard.
	markSetUp(t, h.s)
	if err := writeFileAtomic(h.s.state, fileWizardRun, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("wizard open", false)
	if err := h.s.state.Remove(fileWizardRun); err != nil {
		t.Fatal(err)
	}
	check("after setup", true)
	wantRedirect(t, h.request("POST", "/logout", token, url.Values{csrfField: {csrf}}), "/login")
}

func TestNoMonitoringBeforeSetup(t *testing.T) {
	// Before Generate: the sampler sees no configuration, which it
	// neither samples nor logs (fs.ErrNotExist).
	w := newWizHarness(t)
	if _, err := w.s.monitorConfig(); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("draft: %v", err)
	}
	now := w.s.now()
	w.store.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelNoInterface})
	if v := w.s.tunnelView(""); v != nil {
		t.Errorf("tunnel notices before setup: %+v", v.Msgs)
	}
	if m := w.s.dashMap(nil); m.Caption != "Not set up yet" || m.Broken != nil || m.Tunnel.State == monitor.MapBad {
		t.Errorf("map before setup: %q, broken %+v, tunnel %v", m.Caption, m.Broken, m.Tunnel.State)
	}
	if d := w.s.dashStatus(nil, ""); d.Title != "Not set up yet" || d.State != monitor.MapUnknown || !d.Setup {
		t.Errorf("status before setup: %+v", d)
	}
	q := quietStore{HistoryStore: monitor.NewHistoryStore(monitor.StoreOptions{}), done: w.s.setupDone}
	q.AddEvent(monitor.Event{At: now, Kind: monitor.EventTunnelDown})
	if got := q.Events(time.Time{}, now.Add(time.Hour)); len(got) != 0 {
		t.Errorf("events kept before setup: %+v", got)
	}

	// The install step watches the edge through the sampler.
	w = newGeneratedHarness(t)
	if w.s.setupDone() {
		t.Fatal("set up while the wizard is open")
	}
	if cfg, err := w.s.monitorConfig(); err != nil || cfg == nil {
		t.Fatalf("install step: %v", err)
	}
	before := len(w.control.Kicks())
	wantRedirect(t, w.post("/setup/finish", url.Values{}), "/")
	if !w.s.setupDone() {
		t.Fatal("not set up once the wizard closed")
	}
	kicks := w.control.Kicks()[before:]
	for _, src := range []monitor.Source{monitor.SourceProbe, monitor.SourceGateway, monitor.SourceEdge} {
		if !slices.Contains(kicks, src) {
			t.Errorf("closing the wizard didn't kick %s: %v", src, kicks)
		}
	}
	q = quietStore{HistoryStore: monitor.NewHistoryStore(monitor.StoreOptions{}), done: w.s.setupDone}
	q.AddEvent(monitor.Event{At: now, Kind: monitor.EventTunnelDown})
	if got := q.Events(time.Time{}, now.Add(time.Hour)); len(got) != 1 {
		t.Errorf("events after setup: %+v", got)
	}
}

func TestNoMonitoringWhileGenerateIsOwed(t *testing.T) {
	// hearthgate.yml saved, the wizard open, but nothing generated yet.
	h := newHarness(t)
	markSetUp(t, h.s)
	if err := writeFileAtomic(h.s.state, fileWizardRun, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.s.monitorConfig(); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("generate owed: %v", err)
	}
}
