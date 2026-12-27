// Which hostnames are locked to home, on the Dashboard, the Hostnames list,
// the certificates page and in the wizard.

package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

// lockDNS answers CAA lookups by hostname; the tests change it as they go.
type lockDNS struct {
	mu    sync.Mutex
	hosts map[string]project.CAAFound
	fail  bool
}

func (l *lockDNS) set(host string, values ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hosts[host] = caaOn(host, values...)
}

func (l *lockDNS) lookup(host string) (project.CAAFound, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		return project.CAAFound{}, errors.New("SERVFAIL")
	}
	return l.hosts[host], nil
}

func wantNone(t *testing.T, what, body string, bad ...string) {
	t.Helper()
	for _, b := range bad {
		if strings.Contains(body, b) {
			t.Errorf("%s: has %q", what, b)
		}
	}
}

func TestLocksOnPages(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
	withCA(t, d.s, config.CALetsEncrypt)
	cfg, err := readConfig(d.s.dir)
	if err != nil {
		t.Fatal(err)
	}
	names := publishedNames(cfg)
	if len(names) < 2 {
		t.Fatalf("the harness publishes %v", names)
	}
	dns := &lockDNS{hosts: map[string]project.CAAFound{}}
	n := useCAA(t, dns.lookup)
	useACMELog(t, accountLine(testAccount, "", d.s.now()))
	right := project.CAAValue(testAccount)
	later := func(by time.Duration) { // past the session's end, too
		d.advance(by)
		d.token = d.signIn(testPassword)
		d.csrfToken = d.csrf(d.token)
	}
	const line, warning = "locked to home: whoever controls the VPS", "allow home’s account"

	// No page asks DNS, and nothing is said before the first answers.
	wantNone(t, "before", d.page("/"), line, warning)
	wantAll(t, "before", d.page("/hostnames"), "Not known yet")
	if n.Load() != 0 {
		t.Errorf("the pages asked DNS %d times", n.Load())
	}

	d.s.refreshLocks()
	if int(n.Load()) != len(names) {
		t.Errorf("%d lookups for %d hostnames", n.Load(), len(names))
	}
	wantAll(t, "missing", d.page("/"), line, `href="/hostnames"`, `action="/hostnames/lock/dismiss"`)
	wantAll(t, "missing", d.page("/hostnames"), "Not locked", `href="/hostname?name=`+names[0]+`#caa-t"`)
	// The open list follows, without a reload.
	list, _ := hostnamesLiveView().Region("hostnames-list")
	html, err := list.Render(context.Background(), d.s, view.Input{CSRF: d.csrfToken})
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, "the live list", string(html), "Not locked", `action="/hostnames/remove"`, `value="`+d.csrfToken+`"`)

	// Dismissing needs the token, hides the line, and holds for these names.
	if c := d.request("POST", "/hostnames/lock/dismiss", d.token, url.Values{}).Code; c != http.StatusForbidden {
		t.Errorf("without a CSRF token: %d", c)
	}
	wantRedirect(t, d.request("POST", "/hostnames/lock/dismiss", d.token, url.Values{"csrf": {d.csrfToken}, "range": {"7d"}}), "/?range=7d")
	wantNone(t, "dismissed", d.page("/"), line)
	if err := d.s.state.WriteFile(lockFile, []byte(`["`+names[0]+`"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "another hostname", d.page("/"), line)
	if err := d.s.state.WriteFile(lockFile, []byte(`{`), 0o600); err != nil {
		t.Fatal(err)
	}
	wantAll(t, "a damaged file", d.page("/"), line)

	// A record that blocks home is a warning, dismissed or not; it is asked
	// for again after caaFresh, the others after caaEvery.
	for _, h := range names {
		dns.set(h, right)
	}
	dns.set(names[0], right+"1")
	d.s.refreshLocks()
	if int(n.Load()) != len(names) {
		t.Errorf("asked again at once: %d lookups", n.Load())
	}
	later(caaEvery)
	useACMELog(t, accountLine(testAccount, "", d.s.now()))
	d.s.refreshLocks()
	d.request("POST", "/hostnames/lock/dismiss", d.token, url.Values{"csrf": {d.csrfToken}})
	body := d.page("/")
	wantAll(t, "blocked", body, warning, "/hostname?name="+names[0]+"#caa-t")
	wantNone(t, "blocked", body, line)
	wantAll(t, "blocked", d.page("/hostnames"), "Locked to home", "renewal will be refused")
	dns.set(names[0], right)
	before := n.Load()
	later(caaFresh)
	d.s.refreshLocks()
	if n.Load() != before+1 {
		t.Errorf("%d lookups after caaFresh, want one", n.Load()-before)
	}
	wantNone(t, "all locked", d.page("/"), line, warning)

	// "Check DNS again" asks at once, for every hostname or for one; a second
	// press within seconds takes the same answers.
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", d.csrfToken)
		return d.request("POST", path, d.token, v)
	}
	dns.set(names[0]) // the record was removed
	later(time.Minute)
	before = n.Load()
	wantRedirect(t, post("/hostnames/lock/check", url.Values{"back": {"dashboard"}, "range": {"7d"}}), "/?range=7d")
	if int(n.Load()-before) != len(names) {
		t.Errorf("%d lookups for a check of %d hostnames", n.Load()-before, len(names))
	}
	wantRedirect(t, post("/hostnames/lock/check", url.Values{}), "/hostnames?msg=checked")
	wantRedirect(t, post("/hostnames/lock/check", url.Values{"hostname": {names[0]}}), "/hostname?name="+names[0]+"#caa-t")
	if int(n.Load()-before) != len(names) {
		t.Errorf("a second press asked again")
	}
	if c := post("/hostnames/lock/check", url.Values{"hostname": {"other.example.net"}}).Code; c != http.StatusNotFound {
		t.Errorf("a hostname that isn't published: %d", c)
	}
	if c := d.request("POST", "/hostnames/lock/check", d.token, url.Values{}).Code; c != http.StatusForbidden {
		t.Errorf("a check without a CSRF token: %d", c)
	}

	// An open hostname is asked for again when DNS may have a new answer, and
	// the pages say how long that can take. A provider's own records show.
	dns.hosts[names[0]] = project.CAAFound{Keep: 20 * time.Minute}
	later(caaOpen)
	useACMELog(t, accountLine(testAccount, "", d.s.now()))
	d.s.refreshLocks()
	d.s.state.Remove(lockFile)
	wantAll(t, "open again", d.page("/"), line, "Check DNS again", "for up to 20 minutes more", `name="back" value="dashboard"`)
	wantAll(t, "open again", d.page("/hostnames"), "for up to 20 minutes more", "Check DNS again")
	dns.set(names[0], right, "letsencrypt.org", "pki.goog")
	before = n.Load()
	later(20*time.Minute - time.Second)
	if d.s.refreshLocks(); n.Load() != before {
		t.Error("asked before DNS may have a new answer")
	}
	later(time.Second)
	if d.s.refreshLocks(); n.Load() != before+1 {
		t.Error("not asked once DNS may have a new answer")
	}
	wantAll(t, "a provider's records", d.page("/"), "allows others too")
	wantAll(t, "a provider's records", d.page("/hostnames"), "Not locked: the record allows others too")
	wantAll(t, "a provider's records", d.page("/hostname?name="+names[0]), "Universal SSL", `name="hostname" value="`+names[0]+`"`, "Check DNS again")
	dns.set(names[0], right)
	later(caaRetry)
	wantAll(t, "the record shows", d.page("/hostname?name="+names[0]), "only home’s Let’s Encrypt account")
	wantNone(t, "the record shows", d.page("/"), line)

	// A failing DNS keeps the last answer for caaKept, and is asked again
	// after caaFresh, not at every sample.
	dns.fail = true
	later(caaEvery)
	d.s.refreshLocks()
	before = n.Load()
	later(caaRetry)
	d.s.refreshLocks()
	if n.Load() != before {
		t.Errorf("a failed lookup is repeated within a minute")
	}
	wantAll(t, "DNS fails", d.page("/hostnames"), "Locked to home")
	later(caaKept)
	wantNone(t, "DNS fails for a day", d.page("/hostnames"), `class="t-ok"`)

	// Nothing on the Dashboard or the list for the other authorities.
	dns.fail = false
	before = n.Load()
	for ca, want := range map[string]string{config.CALetsEncryptStaging: "It needs the real Let’s Encrypt account", config.CAInternal: ""} {
		withCA(t, d.s, ca)
		d.s.refreshLocks()
		wantNone(t, ca, d.page("/")+d.page("/hostnames"), line, warning, "Not known yet", "Not locked")
		if body := d.page("/settings/certificates"); strings.Contains(body, "Lock certificates to home") != (want != "") || !strings.Contains(body, want) {
			t.Errorf("%s: the certificates page", ca)
		}
	}
	if n.Load() != before {
		t.Error("asked DNS without need")
	}
	withCA(t, d.s, config.CALetsEncrypt)
	wantAll(t, "certificates", d.page("/settings/certificates"), "Lock certificates to home", "See which hostnames are locked")
}

// The dismissals stay out of backups.
func TestLockFileNotInBackups(t *testing.T) {
	for _, f := range backupFiles {
		if f.Name == lockFile {
			t.Error("in backups")
		}
	}
}

// A sample refreshes the answers in the background.
func TestSampleRefreshesLocks(t *testing.T) {
	w, _ := setupStuckInBackground(t, project.CAAFound{})
	w.s.certSampled()
	account := project.ACMEAccount{URI: testAccount}
	for end := time.Now().Add(5 * time.Second); w.s.hostLock(wizHost, account) == ""; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no answer")
		}
	}
	if _, err := os.Stat(filepath.Join(w.s.dir, lockFile)); err == nil {
		t.Error("written without a dismissal")
	}
}
