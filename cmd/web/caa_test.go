// "Who can get its certificate" on the hostname page, the pasted account
// address, and retries stuck at Let's Encrypt's practice service.

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
)

// No test asks real DNS for CAA records.
func init() {
	caaLookup = func(context.Context, string) (project.CAAFound, error) { return project.CAAFound{}, nil }
}

const testAccount = "https://acme-v02.api.letsencrypt.org/acme/acct/1234567890"

// useCAA answers every CAA lookup with f and counts them.
func useCAA(t *testing.T, f func(host string) (project.CAAFound, error)) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	old := caaLookup
	caaLookup = func(_ context.Context, host string) (project.CAAFound, error) { n.Add(1); return f(host) }
	t.Cleanup(func() { caaLookup = old })
	return &n
}

func caaOn(name string, values ...string) project.CAAFound {
	f := project.CAAFound{Name: name}
	for _, v := range values {
		f.Records = append(f.Records, project.CAARecord{Tag: "issue", Value: v})
	}
	return f
}

// useACMELog points Caddy's ACME log at a file of the test's.
func useACMELog(t *testing.T, lines ...string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "acme.log")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := caddyACMELog.Swap(&project.TLSLog{Path: path})
	t.Cleanup(func() { caddyACMELog.Store(old) })
}

func accountLine(uri, email string, at time.Time) string {
	contact := ""
	if email != "" {
		contact = `"mailto:` + email + `"`
	}
	return fmt.Sprintf(`{"level":"info","ts":%d,"logger":"http","msg":"using ACME account","account_id":"%s","account_contact":[%s]}`, at.Unix(), uri, contact)
}

// stuck is a retry refused over CAA by the practice service.
func stuck(host string, at time.Time) []string {
	return []string{
		fmt.Sprintf(`{"level":"error","ts":%d,"logger":"tls.obtain","msg":"could not get certificate from issuer","identifier":"%s","issuer":"x","error":"HTTP 403 urn:ietf:params:acme:error:caa - CAA record for %s prevents issuance"}`, at.Unix(), host, host),
		fmt.Sprintf(`{"level":"error","ts":%d,"logger":"tls.obtain","msg":"will retry","error":"[%s] Obtain: x (ca=%s)","attempt":2,"retrying_in":120}`, at.Unix(), host, render.LetsEncryptStagingDir),
	}
}

func TestCAAView(t *testing.T) {
	const host = "app.example.com"
	home := project.ACMEAccount{URI: testAccount, Source: project.ACMEFromLog, Previous: testAccount + "9"}
	right := project.CAAValue(testAccount)
	record := `app.example.com. CAA 0 issue "letsencrypt.org; accounturi=` + testAccount + `"`
	view := func(a project.ACMEAccount, f project.CAAFound) hostCAA { return caaView(host, "", a, f, true, nil) }
	alias := func(f project.CAAFound, to string) project.CAAFound {
		f.HostAlias = to
		if f.Name == host {
			f.Alias = to
		}
		return f
	}
	for name, c := range map[string]struct {
		got       hostCAA
		state     project.CAAState
		warn      bool
		record    string
		has, puts string
	}{
		"right":           {view(home, caaOn(host, right)), project.CAARight, false, "", "only home’s Let’s Encrypt account", ""},
		"right at parent": {view(home, caaOn("example.com", right)), project.CAARight, false, "", "only home’s", ""},
		"missing":         {view(home, project.CAAFound{}), project.CAAMissing, false, record, "Optional: ", "Add this record"},
		"loose":           {view(home, caaOn(host, "letsencrypt.org")), project.CAALoose, false, record, "and others too", "only “issue” record on app.example.com"},
		"other account":   {view(home, caaOn(host, right+"1")), project.CAAOtherAccount, true, record, "names another Let’s Encrypt account, so home’s next", ""},
		"old account":     {view(home, caaOn(host, right+"9")), project.CAAOtherAccount, true, record, "names the Let’s Encrypt account home had before, so home’s next", ""},
		"other authority": {view(home, caaOn("example.com", "digicert.com")), project.CAAOtherAuthority, true, record, "The CAA record on example.com doesn’t allow", "Give app.example.com its own"},
		"unusable":        {view(home, caaOn(host, "letsencrypt.org; x")), project.CAAUnusable, true, record, "can’t use the CAA record", ""},
		"alias": {view(home, alias(project.CAAFound{}, "vps.example.net")), project.CAAMissing, false,
			strings.Replace(record, host, "example.com", 1), "Optional", "covers every name below example.com"},
		"record at the alias's target": {view(home, alias(caaOn(host, "digicert.com"), "vps.example.net")), project.CAAOtherAuthority, true,
			strings.Replace(record, host, "vps.example.net", 1), "on vps.example.net", "is a CNAME for vps.example.net"},
		"unknown account":              {view(project.ACMEAccount{}, caaOn(host, right)), project.CAAAccountUnknown, false, "", "can’t be said yet", ""},
		"unknown account, none":        {view(project.ACMEAccount{}, project.CAAFound{}), project.CAAMissing, false, "", "Optional", ""},
		"unknown account, other CA":    {view(project.ACMEAccount{}, caaOn(host, "digicert.com")), project.CAAOtherAuthority, true, "", "doesn’t allow", ""},
		"lookup failed":                {caaView(host, "", home, project.CAAFound{}, true, errors.New("example.com: SERVFAIL")), "", false, "", "couldn’t be looked up (example.com: SERVFAIL)", ""},
		"lookup not ready":             {caaView(host, "", home, project.CAAFound{}, false, nil), "", false, "", "Reload the page", ""},
		"a two-label name is an alias": {caaView("example.com", "", home, project.CAAFound{HostAlias: "x.example.net"}, true, nil), project.CAAMissing, false, strings.Replace(record, "app.", "", 1), "", "with an A record first"},
	} {
		g := c.got
		if g.State != c.state || g.Warn != c.warn || g.Record != c.record || !strings.Contains(g.Text, c.has) || !strings.Contains(g.Put, c.puts) {
			t.Errorf("%s: %+v", name, g)
		}
		if g.Paste != strings.HasPrefix(name, "unknown") {
			t.Errorf("%s: paste = %v", name, g.Paste)
		}
	}
	// Another contact email than the account's opens a new account.
	for email, want := range map[string]bool{"": false, "a@example.com": false, "A@example.com": false, "b@example.com": true} {
		home.Contact = "a@example.com"
		if g := caaView(host, email, home, project.CAAFound{}, true, nil); strings.Contains(g.Account, "opens a new account") != want {
			t.Errorf("email %q: %q", email, g.Account)
		}
	}
}

func withCA(t *testing.T, s *server, ca string) {
	t.Helper()
	doc := dashTestConfig + "tls:\n  ca: " + ca + "\n"
	if err := os.WriteFile(filepath.Join(s.dir, project.SettingsFile), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.state.WriteFile(lastWriteName, []byte(hashOf([]byte(doc))), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestHostnamePageCAA(t *testing.T) {
	const host = "photos.example.com"
	const heading = "Who can get its certificate"
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
	n := useCAA(t, func(string) (project.CAAFound, error) {
		return caaOn(host, `evil.example"><script>alert(1)</script>`), nil
	})
	page := func() string { return d.page("/hostname?name=" + host) }

	withCA(t, d.s, config.CAInternal)
	if strings.Contains(page(), heading) {
		t.Error("shown for self-signed certificates")
	}
	withCA(t, d.s, config.CALetsEncryptStaging)
	if body := page(); !strings.Contains(body, heading) || !strings.Contains(body, "needs the real Let’s Encrypt account") || strings.Contains(body, "caa-account") {
		t.Error("practice certificates don't say the record needs the real account")
	}
	if n.Load() != 0 {
		t.Errorf("asked DNS %d times without need", n.Load())
	}

	// Unknown account, hostile record: a warning, escaped, and the field.
	withCA(t, d.s, config.CALetsEncrypt)
	body := page()
	wantAll(t, "unknown", body, heading, `class="note warn"`, "doesn’t allow Let’s Encrypt", "&lt;script&gt;", `action="/hostname/caa/account"`, "docker compose exec caddy")
	if strings.Contains(body, "<script>alert") {
		t.Error("a DNS record isn't escaped")
	}

	// Pasting: CSRF, the grammar, a published name.
	post := func(form url.Values) int {
		return d.request("POST", "/hostname/caa/account", d.token, form).Code
	}
	if c := post(url.Values{"hostname": {host}, "account": {testAccount}}); c != http.StatusForbidden {
		t.Errorf("without a CSRF token: %d", c)
	}
	for _, bad := range []string{"", "https://evil.example/acme/acct/1", testAccount + `"`, "https://acme-staging-v02.api.letsencrypt.org/acme/acct/1"} {
		if c := post(url.Values{"csrf": {d.csrfToken}, "hostname": {host}, "account": {bad}}); c != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, c)
		}
	}
	if c := post(url.Values{"csrf": {d.csrfToken}, "hostname": {"nope.example.com"}, "account": {testAccount}}); c != http.StatusNotFound {
		t.Errorf("an unpublished name: %d", c)
	}
	if d.s.acmeAccount().Known() {
		t.Fatal("a refused address was saved")
	}
	wantRedirect(t, d.request("POST", "/hostname/caa/account", d.token, url.Values{"csrf": {d.csrfToken}, "hostname": {host}, "account": {" " + testAccount + "\n"}}),
		"/hostname?name="+host+"&msg=account")
	wantAll(t, "pasted", page(), "The account address was pasted", `photos.example.com. CAA 0 issue &#34;letsencrypt.org; accounturi=`+testAccount+`&#34;`)

	// Caddy's log wins, is remembered once it has rolled away, and ends pasting.
	other := testAccount + "1"
	useACMELog(t, accountLine(other, "", d.s.now()))
	body = page()
	if !strings.Contains(body, "accounturi="+other+"&#34;") || strings.Contains(body, "caa-account") {
		t.Error("the logged address isn't used")
	}
	useACMELog(t)
	if a := d.s.acmeAccount(); a.URI != other || a.Previous != testAccount {
		t.Errorf("after the log rolled: %+v", a)
	}
	if c := post(url.Values{"csrf": {d.csrfToken}, "hostname": {host}, "account": {testAccount}}); c != http.StatusConflict {
		t.Errorf("pasting over the log: %d", c)
	}

	// One lookup served them all; a failed one is asked again after a minute.
	if n.Load() != 1 {
		t.Errorf("%d lookups", n.Load())
	}
	// The certificates page says what another contact email does.
	wantAll(t, "certificates", d.page("/settings/certificates"), "makes a new Let’s Encrypt account")
	// Neither a backup nor the support bundle holds the account.
	for _, f := range backupFiles {
		if f.Name == project.ACMEAccountsFile {
			t.Error("the account is in backups")
		}
	}
	for _, f := range supportData {
		if f.Name == project.ACMEAccountsFile {
			t.Error("the account is in the support bundle")
		}
	}
	wantAll(t, "backup", d.page("/settings/backup"), "a new machine gets a new account")
}

// A slow DNS server holds the page up for caaPageWait at most, and the
// lookup's answer serves the next page.
func TestCAALookupDoesntHoldThePage(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
	release := make(chan struct{})
	n := useCAA(t, func(host string) (project.CAAFound, error) {
		<-release
		return project.CAAFound{}, errors.New("SERVFAIL")
	})
	look := func(wait time.Duration) (bool, error) {
		_, ready, err := d.s.lookupCAA(context.Background(), "photos.example.com", caaFresh, wait)
		return ready, err
	}
	if ready, _ := look(time.Millisecond); ready {
		t.Fatal("ready before DNS answered")
	}
	close(release)
	if ready, err := look(5 * time.Second); !ready || err == nil || n.Load() != 1 {
		t.Fatalf("ready %v, %v after %d lookups", ready, err, n.Load())
	}
	d.advance(caaRetry)
	if look(5 * time.Second); n.Load() != 2 {
		t.Errorf("%d lookups: a failure is kept for more than a minute", n.Load())
	}
}

// Retries stuck at the practice service get Caddy asked again, only while DNS
// shows the right record, within the automatic gap and the rate-limit guard.
func TestStuckAtPracticeKicks(t *testing.T) {
	right := caaOn(wizHost, project.CAAValue(testAccount))
	setup := func(t *testing.T, found project.CAAFound, lines ...string) (*wizHarness, *atomic.Int32) {
		w := setUpHarness(t)
		if cfg, err := readConfig(w.s.dir); err != nil || cfg.TLS.CA != config.CALetsEncrypt {
			t.Fatalf("%v, %v", cfg, err)
		}
		if len(lines) == 0 {
			lines = stuck(wizHost, w.s.now())
		}
		useTLSLog(t, lines...)
		useACMELog(t, accountLine(testAccount, "", w.s.now()))
		return w, useCAA(t, func(string) (project.CAAFound, error) { return found, nil })
	}
	t.Run("right", func(t *testing.T) {
		w, _ := setup(t, right)
		var at []int
		for m := range 120 {
			before := lastKick(w)
			w.s.checkCertAccount()
			if !lastKick(w).Equal(before) {
				at = append(at, m)
			}
			w.advance(time.Minute)
		}
		if !slices.Equal(at, []int{0, 10, 30, 70}) {
			t.Errorf("kicks at minutes %v", at)
		}
	})
	for name, found := range map[string]project.CAAFound{
		"other account": caaOn(wizHost, project.CAAValue(testAccount+"1")),
		"missing":       {},
		"loose":         caaOn(wizHost, "letsencrypt.org"),
	} {
		t.Run(name, func(t *testing.T) {
			w, n := setup(t, found)
			w.s.checkCertAccount()
			if !lastKick(w).IsZero() || n.Load() != 1 {
				t.Errorf("kicked: %v, %d lookups", lastKick(w), n.Load())
			}
		})
	}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for name, lines := range map[string][]string{
		"refused by the real one": stuck(wizHost, now)[:1],
		"another failure":         connReset(wizHost, now),
		"rate limited":            append(stuck(wizHost, now), rateLimited("photos.example.com", now, now.Add(time.Hour)), rateLimited(wizHost, now, now.Add(time.Hour))),
		"obtained":                append(stuck(wizHost, now), certObtained(wizHost, now.Add(time.Second))),
	} {
		t.Run(name, func(t *testing.T) {
			w, n := setup(t, right, lines...)
			w.s.checkCertAccount()
			if !lastKick(w).IsZero() || n.Load() != 0 {
				t.Errorf("kicked: %v, %d lookups", lastKick(w), n.Load())
			}
		})
	}
	// While caddy.json waits for Apply the kick can't be written: it isn't
	// tried at every sample.
	t.Run("pending", func(t *testing.T) {
		w, _ := setup(t, right)
		path := filepath.Join(w.s.out, "caddy", "caddy.json")
		if err := os.WriteFile(path, []byte("{}\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		w.s.checkCertAccount()
		first := lastKick(w)
		w.advance(time.Minute)
		w.s.checkCertAccount()
		if w.caddyJSON() != "{}\n" || !lastKick(w).Equal(first) {
			t.Errorf("tried again: %v then %v", first, lastKick(w))
		}
	})
	// The sampler's store asks for it, only once setup is done.
	t.Run("sampler", func(t *testing.T) {
		setup, before, after := false, 0, 0
		q := quietStore{HistoryStore: monitor.NewHistoryStore(monitor.StoreOptions{}), done: func() bool { return setup },
			sampled: func() { before++ }, after: func() { after++ }}
		q.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now})
		setup = true
		q.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now})
		if before != 1 || after != 1 {
			t.Errorf("before %d, after %d", before, after)
		}
		w, _ := setupStuckInBackground(t, right)
		w.s.certSampled()
		w.s.certSampled() // within caaCheckGap: skipped
		for end := time.Now().Add(5 * time.Second); lastKick(w).IsZero() && time.Now().Before(end); {
			time.Sleep(5 * time.Millisecond)
		}
		if lastKick(w).IsZero() {
			t.Error("a sample didn't free the retries")
		}
	})
}

func setupStuckInBackground(t *testing.T, found project.CAAFound) (*wizHarness, *atomic.Int32) {
	w := setUpHarness(t)
	useTLSLog(t, stuck(wizHost, w.s.now())...)
	useACMELog(t, accountLine(testAccount, "", w.s.now()))
	return w, useCAA(t, func(string) (project.CAAFound, error) { return found, nil })
}
