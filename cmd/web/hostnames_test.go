package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
)

// p3 returns an adopted harness (the file is the UI's) for the P3 pages.
func p3(t *testing.T) *configHarness {
	t.Helper()
	c := newConfigHarness(t, configTestDoc)
	c.adopt()
	return c
}

// send posts a form made from kv pairs with the current config hash.
func (c *configHarness) send(path string, kv ...string) *httptest.ResponseRecorder {
	c.t.Helper()
	v := url.Values{configHashField: {c.hash()}}
	for i := 0; i+1 < len(kv); i += 2 {
		v.Set(kv[i], kv[i+1])
	}
	return c.post(path, v)
}

func (c *configHarness) body(path string) string {
	c.t.Helper()
	w := c.get(path, c.token)
	if w.Code != http.StatusOK {
		c.t.Fatalf("%s: %d\n%s", path, w.Code, w.Body)
	}
	return w.Body.String()
}

func (c *configHarness) cfg() *config.Config { return parseOK(c.t, c.readConfig()) }

func (c *configHarness) editTitles() []string {
	var out []string
	for _, e := range (configPending{c.s}).Edits() {
		out = append(out, e.Title)
	}
	return out
}

func wantContains(t *testing.T, what, body string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(body, p) {
			t.Errorf("%s lacks %q\n%s", what, p, body)
		}
	}
}

type formCase struct {
	path string
	kv   []string
	want string
}

func TestHostnamesListLinksToTheHostnamePage(t *testing.T) {
	c := p3(t)
	body := c.body("/hostnames")
	wantContains(t, "/hostnames", body, `href="/hostname?name=photos.example.net"`, "immich-server:2283",
		`href="/hostnames/edit?name=photos.example.net"`, `action="/hostnames/remove"`, `aria-current="page">Hostnames`)
}

func TestHostnameAddEditRemoveQueueInTheTray(t *testing.T) {
	c := p3(t)
	wantRedirect(t, c.send("/hostnames/add", "hostname", "Docs.Example.net", "target", "wiki:8080"), "/hostnames?msg=added")
	if got := c.cfg().Publish; len(got) != 2 || got[0].Hostname != "docs.example.net" || got[0].Target.String() != "wiki:8080" {
		t.Fatalf("publish = %+v", got)
	}
	wantRedirect(t, c.send("/hostnames/edit", "hostname", "docs.example.net", "new-hostname", "wiki.example.net", "target", "wiki:9090"), "/hostnames?msg=saved")
	if got := c.cfg().Publish; got[1].Hostname != "wiki.example.net" || got[1].Target.String() != "wiki:9090" {
		t.Fatalf("publish = %+v", got)
	}
	wantRedirect(t, c.send("/hostnames/remove", "hostname", "wiki.example.net"), "/hostnames?msg=removed")
	if got := c.cfg().Publish; len(got) != 1 {
		t.Fatalf("publish = %+v", got)
	}
	want := []string{"Publish docs.example.net", "Change docs.example.net", "Stop publishing wiki.example.net"}
	if got := c.editTitles()[1:]; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("tray edits = %q, want %q", got, want)
	}
	wantContains(t, "/hostnames?msg=added", c.body("/hostnames?msg=added"), "Added.")
}

func TestHostnameFormsShowTheProblems(t *testing.T) {
	c := p3(t)
	before := c.readConfig()
	for _, tc := range []formCase{
		{"/hostnames/add", []string{"hostname", "not a host", "target", "a:1"}, "not a valid hostname"},
		{"/hostnames/add", []string{"hostname", "ok.example.net", "target", "nocolon"}, "ok.example.net"},
		{"/hostnames/add", []string{"hostname", "photos.example.net", "target", "a:1"}, "already published"},
		{"/hostnames/edit", []string{"hostname", "gone.example.net", "target", "a:1"}, "published any more"},
		{"/hostnames/remove", []string{"hostname", "photos.example.net"}, "at least one"},
		{"/hostnames/add", []string{"hostname", "<script>x</script>.net", "target", "a:1"}, "&lt;script&gt;"},
	} {
		w := c.send(tc.path, tc.kv...)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s %v: %d, want 422 with %q\n%s", tc.path, tc.kv, w.Code, tc.want, w.Body)
		}
		if strings.Contains(w.Body.String(), "<script>x") {
			t.Errorf("%s: unescaped hostname", tc.path)
		}
	}
	if c.readConfig() != before {
		t.Error("a refused save changed the file")
	}
}

func TestHostnameRemoveBackIsValidated(t *testing.T) {
	for back, want := range map[string]string{
		"/":                      "/",
		"/hostnames":             "/hostnames",
		"https://evil.example/x": "/hostnames?msg=removed",
		"//evil.example":         "/hostnames?msg=removed",
		"/hostname?name=a":       "/hostnames?msg=removed",
		"/nothing-here":          "/hostnames?msg=removed",
		"":                       "/hostnames?msg=removed",
	} {
		c := p3(t)
		c.send("/hostnames/add", "hostname", "b.example.net", "target", "b:1")
		wantRedirect(t, c.send("/hostnames/remove", "hostname", "b.example.net", "back", back), want)
	}
}

func TestHostnameStaleHashIsRefused(t *testing.T) {
	c := p3(t)
	w := c.post("/hostnames/add", url.Values{configHashField: {"0000"}, "hostname": {"x.example.net"}, "target": {"x:1"}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "changed since this page was shown") {
		t.Fatalf("%d\n%s", w.Code, w.Body)
	}
	if strings.Contains(c.readConfig(), "x.example.net") {
		t.Error("saved over a stale form")
	}
}

func TestHostnamesOutsideEditRefusesAndHidesForms(t *testing.T) {
	c := newConfigHarness(t, configTestDoc) // not adopted: changed outside
	body := c.body("/hostnames")
	wantContains(t, "/hostnames", body, "changed outside Hearthgate")
	if strings.Contains(body, "Add a hostname") || strings.Contains(body, "/hostnames/remove") {
		t.Error("forms shown for a file the UI doesn't own")
	}
	if w := c.send("/hostnames/add", "hostname", "x.example.net", "target", "x:1"); w.Code != http.StatusConflict {
		t.Fatalf("%d", w.Code)
	}
}

func TestHostnameEditPageAndMissing(t *testing.T) {
	c := p3(t)
	wantContains(t, "edit", c.body("/hostnames/edit?name=photos.example.net"), `value="immich-server:2283"`, `name="hostname" value="photos.example.net"`)
	wantContains(t, "new", c.body("/hostnames/new"), `action="/hostnames/add"`, `name="config-hash"`)
	if w := c.get("/hostnames/edit?name=nope.example.net", c.token); w.Code != http.StatusNotFound {
		t.Errorf("edit of a missing hostname: %d", w.Code)
	}
}

func TestAgentsAddEditRemove(t *testing.T) {
	c := p3(t)
	wantContains(t, "/agents", c.body("/agents"), "beszel", "beszel-agent:45876", `aria-current="page">Agents`)
	wantRedirect(t, c.send("/agents/add", "name", "node", "target", "node-agent:9100", "listen", "9101"), "/agents?msg=added")
	var got []string
	for _, a := range c.cfg().Agents {
		got = append(got, a.Name+" "+a.Target.String()+" "+strconv.Itoa(a.Listen))
	}
	if strings.Join(got, "|") != "beszel beszel-agent:45876 45876|node node-agent:9100 9101" {
		t.Fatalf("agents = %q", got)
	}
	wantRedirect(t, c.send("/agents/edit", "name", "node", "new-name", "node2", "target", "node-agent:9100"), "/agents?msg=saved")
	wantRedirect(t, c.send("/agents/remove", "name", "node2", "back", "/agents"), "/agents")
	if a := c.cfg().Agents; len(a) != 1 || a[0].Name != "beszel" {
		t.Fatalf("agents = %+v", a)
	}
	// The field name the coordinator fixed works too.
	wantRedirect(t, c.send("/agents/add", "hostname", "x", "target", "x:1"), "/agents?msg=added")
	wantRedirect(t, c.send("/agents/remove", "hostname", "x"), "/agents?msg=removed")
	want := []string{"Add the agent node", "Change the agent node", "Remove the agent node2", "Add the agent x", "Remove the agent x"}
	if got := c.editTitles()[1:]; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("tray edits = %q", got)
	}
}

func TestAgentFormsShowTheProblems(t *testing.T) {
	c := p3(t)
	for _, tc := range []formCase{
		{"/agents/add", []string{"name", "beszel", "target", "a:1"}, "already an agent"},
		{"/agents/add", []string{"name", "z", "target", "a:1", "listen", "banana"}, "port number"},
		{"/agents/add", []string{"name", "z", "target", "nocolon"}, "agents"},
		{"/agents/edit", []string{"name", "gone", "target", "a:1"}, "an agent any more"},
	} {
		w := c.send(tc.path, tc.kv...)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s %v: %d, want 422 with %q\n%s", tc.path, tc.kv, w.Code, tc.want, w.Body)
		}
	}
	wantContains(t, "edit", c.body("/agents/edit?name=beszel"), `value="beszel-agent:45876"`)
}

func TestSettingsHoldsCertificatesSubnetsAndAccount(t *testing.T) {
	c := p3(t)
	wantContains(t, "/settings", c.body("/settings"), `aria-current="page">Settings`, "Let&#39;s Encrypt staging", "Needs:", "Trade-off:",
		`name="email"`, `name="tunnel"`, `name="dmz"`, `name="mgmt"`, `name="agents"`, `href="/password"`,
		`href="/settings/monitoring"`, "Other sessions")
	wantRedirect(t, c.send("/settings/tls", "ca", config.CAInternal, "email", "me@example.net"), "/settings?msg=saved")
	if cfg := c.cfg(); cfg.TLSCA != config.CAInternal || cfg.TLSEmail != "me@example.net" {
		t.Errorf("tls = %q %q", cfg.TLSCA, cfg.TLSEmail)
	}
	wantContains(t, "settings after save", c.body("/settings"), `value="me@example.net"`, `value="internal" checked`)
	w := c.send("/settings/tls", "ca", "bogus", "email", "not an email")
	wantContains(t, "bad tls", w.Body.String(), "tls.ca", "not a valid email")
	if w.Code != http.StatusUnprocessableEntity {
		t.Errorf("bad tls: %d", w.Code)
	}
	wantRedirect(t, c.send("/settings/subnets", "tunnel", "10.99.0.0/30", "dmz", "", "mgmt", "", "agents", ""), "/settings?msg=saved")
	if got := c.cfg().TunnelSubnet.String(); got != "10.99.0.0/30" {
		t.Errorf("tunnel = %s", got)
	}
	w = c.send("/settings/subnets", "tunnel", "nonsense")
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "tunnel.subnet") {
		t.Errorf("bad subnet: %d\n%s", w.Code, w.Body)
	}
	wantContains(t, "titles", strings.Join(c.editTitles(), "|"), "Change the certificate settings", "Change the subnets")
}

func TestSettingsEndsOtherSessions(t *testing.T) {
	c := p3(t)
	other := c.signIn(testPassword)
	wantContains(t, "/settings", c.body("/settings"), "1 signed in elsewhere", "Sign out the other sessions")
	wantRedirect(t, c.post("/settings/sessions", url.Values{}), "/settings?msg=sessions")
	if w := c.get("/settings", other); w.Code != http.StatusSeeOther {
		t.Errorf("the other session still works: %d", w.Code)
	}
	if w := c.get("/settings", c.token); w.Code != http.StatusOK {
		t.Errorf("this session ended: %d", w.Code)
	}
}

func TestHostnameRenameCarriesTheTLSOnlyChoice(t *testing.T) {
	c := p3(t)
	ctl := &fake.Control{Store: &fake.Store{}}
	c.s.control = ctl
	if err := ctl.Update(func(s *monitor.Settings) error {
		s.HandshakeOnly = []string{"photos.example.net", "other.example.net"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, c.send("/hostnames/edit", "hostname", "photos.example.net", "new-hostname", "Pics.Example.net", "target", "immich-server:2283"), "/hostnames?msg=saved")
	got := ctl.Settings().HandshakeOnly
	if strings.Join(got, "|") != "other.example.net|pics.example.net" {
		t.Errorf("HandshakeOnly = %q", got)
	}
}
