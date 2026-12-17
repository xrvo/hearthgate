package main

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// certsHarness is a set-up, adopted project whose Apply steps are fakes that
// record which checks ran.
func certsHarness(t *testing.T) (*configHarness, func() []string) {
	t.Helper()
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "linuxserver/wireguard:9.9.99999999")
	t.Setenv("HEARTHGATE_NGINX_IMAGE", "nginx:9.98-alpine")
	c := newConfigHarness(t, configTestDoc)
	setUpRendered(t, c.s, configTestDoc)
	c.writeConfig(configTestDoc)
	c.adopt()
	var mu sync.Mutex
	var calls []string
	record := func(name string) func(context.Context, *config.Settings, *remote.Client, project.Progress) {
		return func(_ context.Context, cfg *config.Settings, _ *remote.Client, _ project.Progress) {
			mu.Lock()
			calls = append(calls, name+" "+cfg.TLS.CA)
			mu.Unlock()
		}
	}
	c.s.ops.apply = applySteps{
		waitHome:      func(context.Context, *opsState, time.Time, project.Progress) {},
		checks:        record("checks"),
		checksAfterCA: record("waiting"),
		// caddy.json is held while Caddy drops the old certificates.
		dropCerts: func(_ context.Context, cfg *config.Settings, _ project.Progress) {
			data, err := project.Volumes{Data: c.s.dir, Out: c.s.out}.ReadHome(render.HomeCaddyJSON)
			held := "held"
			if err != nil || !strings.Contains(string(data), `"disable_certificates": true`) {
				held = "not held"
			}
			mu.Lock()
			calls = append(calls, "drop "+cfg.TLS.CA+" "+held)
			mu.Unlock()
		},
	}
	return c, func() []string {
		c.s.ops.wg.Wait()
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(calls)
	}
}

func applyPending(t *testing.T, c *configHarness) {
	t.Helper()
	pd, err := c.s.ops.compute()
	if err != nil {
		t.Fatalf("compute: %v", err)
	}
	wantRedirect(t, c.post("/apply", url.Values{"hash": {pd.hash}}), "/")
	c.s.ops.wg.Wait()
}

func TestSettingsShowsTheCertificatesInUse(t *testing.T) {
	c, _ := certsHarness(t)
	body := c.body("/settings")
	wantContains(t, "/settings", body, "Certificates from", "<strong>Let’s Encrypt</strong>",
		"Real certificates that every browser trusts.", `<a class="btn2" href="/settings/certificates">Change…</a>`)
	for _, not := range []string{`name="ca"`, `name="email"`, "/settings/tls", "Save the email"} {
		if strings.Contains(body, not) {
			t.Errorf("/settings still has %s", not)
		}
	}
	wantStatus(t, c.send("/settings/tls", "email", "me@example.net"), http.StatusNotFound)
}

func TestSettingsCertificatesPage(t *testing.T) {
	c, _ := certsHarness(t)
	body := c.body("/settings/certificates")
	wantContains(t, "certificates page", body,
		`<input type="radio" name="ca" value="letsencrypt" data-current checked>`,
		`<span class="cur">· in use now</span>`,
		`value="letsencrypt-staging">`,
		`value="internal">`,
		"its limits are far higher, so a mistake can’t lock you out.",
		"Works without any DNS, for trying Hearthgate on your own network.",
		`data-ca-warn hidden>`, // Let's Encrypt is in use: nothing to warn of
		`<div class="wnote">`,  // valid HTML around <details>
		"5 failed tries", "Failed tries: 5 per hostname an hour, one more allowed every 12 minutes.",
		"New certificates: 5 a week for the same set of hostnames.", "docker compose down -v", "letsencrypt.org/docs/rate-limits",
		`<div data-ca-email>`, `name="email"`, `data-current-email=""`,
		`data-switch>Add to the changes</button>`, `<a class="btn2" href="/settings">Cancel</a>`,
		`name="config-hash"`, `name="csrf"`, `data-ca-form`)
	if strings.Contains(body, `<span class="wnote">`) {
		t.Error("certificates page still wraps <details> in <span class=\"wnote\">")
	}
}

func TestSettingsCertificatesSavesToPendingAndApplies(t *testing.T) {
	c, calls := certsHarness(t)
	before := c.readConfig()

	// CSRF and the config hash, as every edit.
	wantStatus(t, c.post("/settings/certificates", url.Values{"ca": {"internal"}}), http.StatusConflict)
	wantStatus(t, c.post("/settings/certificates", url.Values{configHashField: {strings.Repeat("0", 64)}, "ca": {"internal"}}), http.StatusConflict)
	wantStatus(t, c.send("/settings/certificates", "ca", "bogus"), http.StatusUnprocessableEntity)
	wantStatus(t, c.send("/settings/certificates", "ca", "letsencrypt", "email", "not-an-email"), http.StatusUnprocessableEntity)
	if c.readConfig() != before || len(calls()) != 0 {
		t.Fatal("a refused save wrote or applied")
	}
	// Nothing changed (same CA, same email): redirect cleanly without adding an edit.
	wantRedirect(t, c.send("/settings/certificates", "ca", "letsencrypt", "email", ""), "/settings")
	if c.readConfig() != before || len(calls()) != 0 || len((configPending{c.s}).Edits()) != 0 {
		t.Fatal("an unchanged save did something")
	}

	// Practice + contact email: saved as one pending edit, no operation started.
	wantRedirect(t, c.send("/settings/certificates", "ca", "letsencrypt-staging", "email", "ops@example.net"), "/settings?msg=saved")
	if len(calls()) != 0 || c.s.ops.cur != nil {
		t.Fatalf("save started an operation: calls=%q cur=%+v", calls(), c.s.ops.cur)
	}
	if cfg := c.cfg(); cfg.TLS.CA != config.CALetsEncryptStaging || cfg.TLS.Email != "ops@example.net" {
		t.Errorf("tls = %q %q", cfg.TLS.CA, cfg.TLS.Email)
	}
	if titles := c.editTitles(); !slices.Equal(titles, []string{"Switch the certificates to Let’s Encrypt (practice)"}) {
		t.Errorf("edit titles = %q", titles)
	}
	wantContains(t, "after save", c.body("/settings?msg=saved"),
		"Saved. Apply it from the changes in the top bar.",
		"<strong>Let’s Encrypt (practice)</strong>",
		"ops@example.net")

	// Apply holds caddy.json while Caddy drops the old certificates, then waits for the new ones.
	applyPending(t, c)
	if got := calls(); !slices.Equal(got, []string{"drop letsencrypt-staging held", "waiting letsencrypt-staging"}) {
		t.Errorf("checks = %q", got)
	}
	caddy, err := project.Volumes{Data: c.s.dir, Out: c.s.out}.ReadHome(render.HomeCaddyJSON)
	if err != nil || !strings.Contains(string(caddy), render.LetsEncryptStagingDir) || strings.Contains(string(caddy), "disable_certificates") {
		t.Errorf("caddy.json (%v):\n%s", err, caddy)
	}
	if edits := (configPending{c.s}).Edits(); len(edits) != 0 {
		t.Errorf("still pending: %+v", edits)
	}
	if run := c.s.ops.cur; run == nil || run.Kind != "apply" || !run.OK {
		t.Errorf("run = %+v", run)
	} else if len(run.Steps) < 2 || run.Steps[0].Key != stepDrop || run.Steps[0].Title != dropText || run.Steps[1].Key != project.StepWrite {
		t.Errorf("steps = %+v", run.Steps) // Caddy drops the old certificate before the write
	}

	// With practice in use, the warning shows until another option is chosen, and email is pre-filled.
	body := c.body("/settings/certificates")
	if strings.Contains(body, "data-ca-warn hidden") ||
		!strings.Contains(body, `value="letsencrypt-staging" data-current checked>`) ||
		!strings.Contains(body, `value="ops@example.net" data-current-email="ops@example.net"`) {
		t.Errorf("certificates page with practice in use:\n%s", body)
	}

	// Email-only change: saved with the email title, Apply does not trigger a CA switch.
	wantRedirect(t, c.send("/settings/certificates", "ca", "letsencrypt-staging", "email", "me@example.net"), "/settings?msg=saved")
	if titles := c.editTitles(); !slices.Equal(titles, []string{"Change the certificate contact email"}) {
		t.Errorf("email-only edit titles = %q", titles)
	}
	pd, err := c.s.ops.compute()
	if err != nil || len(pd.changes) == 0 || c.s.ops.caChanges(pd) {
		t.Fatalf("after the email: %v, %d changes, caChanges=%v", err, len(pd.changes), c.s.ops.caChanges(pd))
	}
	applyPending(t, c)
	if got := calls(); !slices.Equal(got[2:], []string{"checks letsencrypt-staging"}) {
		t.Errorf("checks after email-only apply = %q", got[2:])
	}

	// Self-signed hides the contact email field on /settings/certificates and /settings,
	// and ignores any hidden email field value.
	wantRedirect(t, c.send("/settings/certificates", "ca", "internal", "email", "not-an-email"), "/settings?msg=saved")
	if cfg := c.cfg(); cfg.TLS.CA != config.CAInternal || cfg.TLS.Email != "me@example.net" {
		t.Errorf("after internal: tls = %q %q", cfg.TLS.CA, cfg.TLS.Email)
	}
	wantContains(t, "internal certs page", c.body("/settings/certificates"), `<div data-ca-email hidden>`)
	if strings.Contains(c.body("/settings"), "me@example.net") {
		t.Error("/settings showed contact email while Self-signed is in use")
	}
	// Unchanged internal is a no-op redirect.
	wantRedirect(t, c.send("/settings/certificates", "ca", "internal"), "/settings")

	// Back to Let's Encrypt: Apply waits again.
	wantRedirect(t, c.send("/settings/certificates", "ca", "letsencrypt", "email", "me@example.net"), "/settings?msg=saved")
	applyPending(t, c)
	if got := calls(); !slices.Equal(got[3:], []string{"drop letsencrypt held", "waiting letsencrypt"}) {
		t.Errorf("checks = %q", got[3:])
	}
}

// When the final write fails after the hold, caddy.json is put back
// as it was, so Caddy doesn't stay without certificates.
func TestSettingsCertificatesSwitchPutsCaddyBackOnFailure(t *testing.T) {
	c, _ := certsHarness(t)
	vol := project.Volumes{Data: c.s.dir, Out: c.s.out}
	before, err := vol.ReadHome(render.HomeCaddyJSON)
	if err != nil {
		t.Fatal(err)
	}
	held := false
	c.s.ops.apply.dropCerts = func(context.Context, *config.Settings, project.Progress) {
		data, _ := vol.ReadHome(render.HomeCaddyJSON)
		held = strings.Contains(string(data), `"disable_certificates": true`)
		// The keys change under Apply: ApplyPlan refuses to write.
		p := c.s.ops.project()
		st, err := p.LoadState()
		if err != nil {
			t.Error(err)
			return
		}
		st.Version++
		if err := p.SaveState(st); err != nil {
			t.Error(err)
		}
	}
	wantRedirect(t, c.send("/settings/certificates", "ca", "letsencrypt-staging"), "/settings?msg=saved")
	applyPending(t, c)
	after, _ := vol.ReadHome(render.HomeCaddyJSON)
	if !held || string(after) != string(before) {
		t.Errorf("held %v; caddy.json after the failure:\n%s", held, after)
	}
	if run := c.s.ops.cur; run == nil || run.OK {
		t.Errorf("run = %+v", run)
	}
}

func TestSettingsCertificatesSaveAllowedWhileAnotherOperationRuns(t *testing.T) {
	c, calls := certsHarness(t)
	c.s.ops.mu.Lock()
	c.s.ops.busy = true
	c.s.ops.mu.Unlock()
	wantRedirect(t, c.send("/settings/certificates", "ca", "internal"), "/settings?msg=saved")
	if cfg := c.cfg(); cfg.TLS.CA != config.CAInternal {
		t.Errorf("tls.ca = %q", cfg.TLS.CA)
	}
	if len(calls()) != 0 {
		t.Error("saving certificates started an operation")
	}
}

func TestCaddyIssuer(t *testing.T) {
	caddyFor := func(ca, email string) []byte {
		t.Helper()
		files, err := render.RenderCaddy(render.Input{Settings: &config.Settings{TLS: config.TLSSettings{CA: ca, Email: email}}})
		if err != nil {
			t.Fatal(err)
		}
		return files[render.HomeCaddyJSON].Content
	}
	le, _ := caddyIssuer(caddyFor(config.CALetsEncrypt, ""))
	leMail, _ := caddyIssuer(caddyFor(config.CALetsEncrypt, "me@example.net"))
	staging, _ := caddyIssuer(caddyFor(config.CALetsEncryptStaging, ""))
	internal, _ := caddyIssuer(caddyFor(config.CAInternal, ""))
	if le != leMail || le == staging || le == internal || staging == internal || le == "" {
		t.Errorf("issuers: %q %q %q %q", le, leMail, staging, internal)
	}
	if _, ok := caddyIssuer([]byte("not json")); ok {
		t.Error("not json read as an issuer")
	}
}

// After a change of CA the checks run the same steps; an edge that can't be
// reached isn't waited for (project's tests cover the wait itself).
func TestRunChecksAfterCADoesntWaitForTheEdge(t *testing.T) {
	e := newEdgeHarness(t, false)
	fakeLookup(t, "127.0.0.1")
	cfg := checksConfig(t, e)
	var l stepEvents
	start := time.Now()
	runChecksAfterCA(context.Background(), cfg, nil, l.progress())
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the checks took %v", took)
	}
	if got := l.steps(); !slices.Equal(got, []string{"dns", "endpoints"}) {
		t.Errorf("steps %q", got)
	}
	if got := l.findings(); got["endpoints"] != 1 {
		t.Errorf("findings by step %v", got)
	}
}

// The hostname page folds Go's words for a TLS failure under More.
func TestSplitExact(t *testing.T) {
	cfg := &config.Settings{Edge: config.EdgeSettings{Address: "198.51.100.7"}, TLS: config.TLSSettings{CA: config.CALetsEncrypt}}
	f := project.TLSFailure(cfg, "photos.example.net", "198.51.100.7:443", x509.UnknownAuthorityError{})
	hints, more := splitExact(f.Hints)
	if len(hints) != len(f.Hints)-1 || more != "The exact error: x509: certificate signed by unknown authority." {
		t.Errorf("hints %q, more %q", hints, more)
	}
	if hints, more := splitExact([]string{"a", "b"}); len(hints) != 2 || more != "" {
		t.Errorf("without one: %q %q", hints, more)
	}
}
