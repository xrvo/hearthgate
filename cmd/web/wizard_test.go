package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// The setup wizard.

const (
	wizAddr = "203.0.113.5"
	wizHost = "photos.example.com"
)

// wizHarness is a signed-in harness over an empty project: no config, no
// keys. DNS answers come from dns, the store is fake and records nothing the
// test doesn't add, and the edge operations are fakes that record calls.
type wizHarness struct {
	*harness
	token, csrfToken string
	store            *fake.Store
	control          *fake.Control

	mu    sync.Mutex
	calls []string
	dns   map[string][]string // hostname → answers; a missing name doesn't resolve
	// preflight, when set, makes the connection test's findings.
	preflight func(c *remote.Client) []project.Finding
	hostKey   string // the VPS's host key as a known_hosts line; "" fails the first contact
}

func newWizHarness(t *testing.T) *wizHarness {
	t.Helper()
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "linuxserver/wireguard:9.9.99999999")
	t.Setenv("HEARTHGATE_NGINX_IMAGE", "nginx:9.98-alpine")
	h := newHarness(t)
	w := &wizHarness{harness: h, store: &fake.Store{}, control: &fake.Control{}, dns: map[string][]string{wizHost: {wizAddr}}}
	h.s.store, h.s.control = w.store, w.control
	h.s.views.Register(wizardLiveView())
	wz := h.s.wizard()
	wz.lookup = func(_ context.Context, name string) ([]string, error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		if a, ok := w.dns[name]; ok {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
	wz.kickEvery = 5 * time.Millisecond
	h.s.edge().steps = edgeSteps{
		compose: func(context.Context, *remote.Client, *config.Settings, project.Progress, string) error { return nil },
		send: func(ctx context.Context, c *remote.Client, cfg *config.Settings, files render.Files, _ project.EdgeOwner, step string, p project.Progress) (*project.EdgeSend, error) {
			w.call("push " + c.Target)
			return &project.EdgeSend{Install: true, Sent: files.Paths(), Actions: []render.Action{render.ActionEdgeUp}, Copied: true}, nil
		},
		waitTunnel: func(context.Context, *remote.Client, *config.Settings, time.Duration, project.Progress) error {
			w.call("wait-tunnel")
			return nil
		},
		logs: func(context.Context, *remote.Client, *config.Settings, string, int, project.Progress) error {
			return nil
		},
		query: func(context.Context, *remote.Client, *config.Settings, []string) (*project.EdgeState, error) {
			return nil, errors.New("unused")
		},
		preflight: func(ctx context.Context, c *remote.Client, cfg *config.Settings, on func(project.Finding)) []project.Finding {
			w.call("preflight " + c.Target)
			var fs []project.Finding
			if w.preflight != nil {
				fs = w.preflight(c)
			}
			for _, f := range fs {
				on(f)
			}
			return fs
		},
		probeHome: func(context.Context, *remote.Client, *config.Settings, func(project.Finding)) []project.Finding {
			return nil
		},
		capture: func(ctx context.Context, c *remote.Client) (*remote.HostKey, error) {
			w.call("capture " + c.Target)
			if w.hostKey == "" {
				return nil, errors.New("ssh me@vps port 22: connection refused")
			}
			return fakeCapture(c, w.hostKey)
		},
		public: func(context.Context, *config.Settings, project.Progress) { w.call("public") },
	}
	w.token = h.claim()
	w.csrfToken = h.csrf(w.token)
	return w
}

func (w *wizHarness) call(c string) {
	w.mu.Lock()
	w.calls = append(w.calls, c)
	w.mu.Unlock()
}

func (w *wizHarness) callList() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.calls)
}

func (w *wizHarness) post(path string, form url.Values) *httptest.ResponseRecorder {
	w.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set(csrfField, w.csrfToken)
	return w.request("POST", path, w.token, form)
}

// page is the wizard page at /setup+query, following the wizard's own
// redirects (/setup to a step, a locked step to the one to go on with).
func (w *wizHarness) page(query string) string {
	w.t.Helper()
	r := w.get("/setup"+query, w.token)
	for range 3 {
		loc := r.Header().Get("Location")
		if r.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "/setup/") {
			break
		}
		r = w.get(loc, w.token)
	}
	if r.Code != http.StatusOK {
		w.t.Fatalf("/setup%s: %d %q\n%s", query, r.Code, r.Header().Get("Location"), r.Body)
	}
	for _, p := range inlineProblems(r.Body.String()) {
		w.t.Errorf("/setup%s: %s", query, p)
	}
	return r.Body.String()
}

// save posts a step's form with go=next and returns the response.
func (w *wizHarness) save(step string, form url.Values) *httptest.ResponseRecorder {
	w.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("step", step)
	if form.Get("go") == "" {
		form.Set("go", "next")
	}
	return w.post("/setup/save", form)
}

// fillTo answers the first steps up to (not including) stop, with the
// harness's address and hostname.
func (w *wizHarness) fillTo(stop string) {
	w.t.Helper()
	steps := []struct {
		key  string
		form url.Values
		next string
	}{
		{"vps", url.Values{"addr": {wizAddr}, "wg-port": {"51820"}}, "hostname"},
		{"hostname", url.Values{"host": {wizHost}, "target": {"immich-server:2283"}}, "certificates"},
	}
	for _, st := range steps {
		if st.key == stop {
			return
		}
		wantRedirect(w.t, w.save(st.key, st.form), "/setup/"+st.next)
	}
}

func (w *wizHarness) configPath() string {
	return filepath.Join(w.s.dir, "hearthgate.yml")
}

func (w *wizHarness) readConfigFile() string {
	w.t.Helper()
	b, err := os.ReadFile(w.configPath())
	if err != nil {
		w.t.Fatal(err)
	}
	return string(b)
}

// generate posts Generate from the certificates step and waits for the operation.
func (w *wizHarness) generate() *opRun {
	w.t.Helper()
	w.s.wizard().mu.Lock()
	ca, email := w.s.wizard().d.CA, w.s.wizard().d.Email
	w.s.wizard().mu.Unlock()
	wantRedirect(w.t, w.post("/setup/generate", url.Values{"step": {"certificates"}, "ca": {ca}, "email": {email}}), "/setup/install")
	return w.lastOp()
}

func (w *wizHarness) lastOp() *opRun {
	w.t.Helper()
	w.s.ops.wg.Wait()
	w.s.ops.mu.Lock()
	defer w.s.ops.mu.Unlock()
	if w.s.ops.cur == nil {
		w.t.Fatal("no operation ran")
	}
	r := *w.s.ops.cur
	r.Lines = slices.Clone(r.Lines)
	return &r
}

// ---------------------------------------------------------------------------

func TestSetupNeededWhileThereIsNoConfig(t *testing.T) {
	w := newWizHarness(t)
	if !w.s.setupNeeded() {
		t.Fatal("setupNeeded is false with no config")
	}
	w.fillTo("")
	w.generate()
	if w.s.setupNeeded() {
		t.Fatal("setupNeeded is true once the config exists")
	}
	// Not true for a top-level file ctl hasn't moved yet, either.
	w2 := newWizHarness(t)
	if err := os.WriteFile(filepath.Join(w2.s.dir, "hearthgate.yml"), []byte("edge:\n  address: 198.51.100.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if w2.s.setupNeeded() {
		t.Error("setupNeeded is true with a top-level hearthgate.yml")
	}
}

func TestWizardRefusesOnceAConfigExists(t *testing.T) {
	w := newWizHarness(t)
	if err := os.MkdirAll(filepath.Dir(w.configPath()), 0o755); err != nil {
		t.Fatal(err)
	}
	doc := "edge:\n  address: 198.51.100.7\npublish:\n  a.example.com: app:80\n"
	if err := os.WriteFile(w.configPath(), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, w.get("/setup", w.token), "/")
	wantRedirect(t, w.get("/setup/hostname", w.token), "/")
	for _, p := range []string{"/setup/save", "/setup/generate", "/setup/finish", "/setup/options", "/setup/watch",
		"/setup/ssh/key", "/setup/ssh/test", "/setup/ssh/trust", "/setup/ssh/cancel", "/setup/ssh/deploy"} {
		wantRedirect(t, w.post(p, url.Values{"step": {"vps"}, "addr": {"203.0.113.9"}}), "/")
	}
	if got := w.readConfigFile(); got != doc {
		t.Errorf("the config was changed:\n%s", got)
	}
	if w.s.wizard().d.Addr != "" {
		t.Error("a refused POST changed the draft")
	}
}

func TestWizardNeedsASession(t *testing.T) {
	w := newWizHarness(t)
	for _, p := range []string{"/setup", "/setup/save", "/setup/generate", "/setup/finish", "/setup/ssh/deploy"} {
		method := "GET"
		if p != "/setup" {
			method = "POST"
		}
		r := w.request(method, p, "", url.Values{})
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/login" {
			t.Errorf("%s %s without a session: %d to %q", method, p, r.Code, r.Header().Get("Location"))
		}
	}
	// And a POST without its CSRF token is refused.
	r := w.request("POST", "/setup/save", w.token, url.Values{"step": {"vps"}})
	wantStatus(t, r, http.StatusForbidden)
}

func TestWizardStepsValidateByField(t *testing.T) {
	w := newWizHarness(t)

	// Step 1.
	r := w.save("vps", url.Values{"addr": {""}, "wg-port": {"51820"}})
	wantStatus(t, r, http.StatusUnprocessableEntity)
	if !strings.Contains(r.Body.String(), "Enter the VPS") {
		t.Errorf("no message for the missing address:\n%s", r.Body)
	}
	r = w.save("vps", url.Values{"addr": {"not an address!"}, "wg-port": {"51820"}})
	wantStatus(t, r, http.StatusUnprocessableEntity)
	if !strings.Contains(r.Body.String(), "“not an address!” isn’t an IP address or a hostname. Enter the VPS’s public IP address") {
		t.Errorf("config.ParseSettings's message is lost:\n%s", r.Body)
	}
	if strings.Contains(r.Body.String(), "edge.address") { // the internal key stays out of sight
		t.Errorf("the message names edge.address:\n%s", r.Body)
	}
	r = w.save("vps", url.Values{"addr": {"vps\x01.example.com"}, "wg-port": {"51820"}})
	wantStatus(t, r, http.StatusUnprocessableEntity)
	if !strings.Contains(r.Body.String(), "The VPS address can’t contain") && !strings.Contains(r.Body.String(), "The VPS address can&#39;t contain") {
		t.Errorf("a control character's message:\n%s", r.Body)
	}
	r = w.save("vps", url.Values{"addr": {wizAddr}, "wg-port": {"0"}})
	wantStatus(t, r, http.StatusUnprocessableEntity)
	if n := strings.Count(r.Body.String(), "has to be a number from 1 to 65535"); n != 1 {
		t.Errorf("%d port messages, want 1:\n%s", n, r.Body)
	}
	if !strings.Contains(r.Body.String(), "<details open>") {
		t.Error("Advanced stays closed over its own problem")
	}
	// 443 and 80 are fixed; the step asks for neither.
	if body := w.page("/vps"); strings.Contains(body, "https-port") || !strings.Contains(body, "443/tcp, 80/tcp") || !strings.Contains(body, `placeholder="203.0.113.7 or vps.example.net"`) {
		t.Errorf("the VPS step still asks for the web ports:\n%s", body)
	}
	if !w.s.setupNeeded() {
		t.Error("a step wrote hearthgate.yml")
	}
	wantRedirect(t, w.save("vps", url.Values{"addr": {wizAddr}, "wg-port": {"51820"}}), "/setup/hostname")

	// Step 2 can't be skipped to certificates (or old review), and its own checks name the field.
	wantRedirect(t, w.get("/setup/review", w.token), "/setup/certificates")
	wantRedirect(t, w.get("/setup/certificates", w.token), "/setup/hostname")
	r = w.save("hostname", url.Values{"host": {""}, "target": {""}})
	wantStatus(t, r, http.StatusUnprocessableEntity)
	for _, want := range []string{"Enter the public hostname", "Enter the home container and port"} {
		if !strings.Contains(r.Body.String(), want) {
			t.Errorf("no %q:\n%s", want, r.Body)
		}
	}
	r = w.save("hostname", url.Values{"host": {"Bad_Host"}, "target": {"app:80"}})
	wantStatus(t, r, http.StatusUnprocessableEntity)
	if !strings.Contains(r.Body.String(), "is not a valid hostname") {
		t.Errorf("a bad hostname is accepted:\n%s", r.Body)
	}
	r = w.save("hostname", url.Values{"host": {wizHost}, "target": {"noport"}})
	wantStatus(t, r, http.StatusUnprocessableEntity)
	if !strings.Contains(r.Body.String(), "must look like container:port") {
		t.Errorf("a bad target is accepted:\n%s", r.Body)
	}
	wantRedirect(t, w.save("hostname", url.Values{"host": {"Photos.Example.com"}, "target": {"immich-server:2283"}}), "/setup/certificates")

	// Step 3: invalid email is refused on both save and generate.
	r = w.post("/setup/generate", url.Values{"step": {"certificates"}, "ca": {"letsencrypt"}, "email": {"not an email"}})
	wantStatus(t, r, http.StatusUnprocessableEntity)
	if !strings.Contains(r.Body.String(), "is not a valid email address") || !strings.Contains(r.Body.String(), "<details open>") {
		t.Errorf("a bad email is accepted, or hidden:\n%s", r.Body)
	}
	if !w.s.setupNeeded() {
		t.Error("an invalid Generate wrote hearthgate.yml")
	}
	wantRedirect(t, w.save("certificates", url.Values{"ca": {"letsencrypt"}, "email": {"me@example.com"}}), "/setup/certificates")
}

func TestWizardHostileAnswersWriteNothing(t *testing.T) {
	for _, v := range hostileValues {
		w := newWizHarness(t)
		w.save("vps", url.Values{"addr": {v}, "wg-port": {"51820"}})
		w.save("vps", url.Values{"addr": {wizAddr}, "wg-port": {"51820"}})
		w.save("hostname", url.Values{"host": {v}, "target": {v}})
		r := w.post("/setup/generate", url.Values{"step": {"certificates"}, "ca": {"letsencrypt"}})
		if r.Code == http.StatusSeeOther {
			t.Errorf("%q: Generate went ahead", v)
		}
		if !w.s.setupNeeded() {
			t.Errorf("%q: a config was written", v)
		}
		if strings.Contains(r.Body.String(), "<script>alert") {
			t.Errorf("%q: an answer reached the page unescaped", v)
		}
	}
}

func TestWizardDNSDrivesTheCertificateRecommendation(t *testing.T) {
	cases := []struct {
		name    string
		answers []string // nil: the name doesn't resolve
		kind    string
		want    string // the preselected authority
		note    []string
	}{
		{"at the VPS", []string{wizAddr}, dnsOK, "letsencrypt", []string{"points at your VPS"}},
		{"elsewhere", []string{"198.51.100.24"}, dnsElsewhere, "internal", []string{"points somewhere else", "198.51.100.24", "Change its A record to " + wizAddr}},
		{"half and half", []string{wizAddr, "198.51.100.24"}, dnsElsewhere, "internal", []string{"points somewhere else"}},
		{"behind a proxy", []string{"104.21.5.6", "172.67.1.2"}, dnsProxied, "internal", []string{"behind a CDN proxy", "DNS only"}},
		{"no record", nil, dnsMissing, "internal", []string{"No DNS record for " + wizHost + " yet"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWizHarness(t)
			w.dns = map[string][]string{}
			if c.answers != nil {
				w.dns[wizHost] = c.answers
			}
			w.fillTo("certificates")
			res := w.s.wizard().d.DNS
			if res == nil || res.Kind != c.kind {
				t.Fatalf("DNS result %+v, want %s", res, c.kind)
			}
			html := w.page("/certificates")
			selected := regexp.MustCompile(`name="ca" value="([a-z-]+)" checked`).FindStringSubmatch(html)
			if selected == nil || selected[1] != c.want {
				t.Errorf("preselected %v, want %s", selected, c.want)
			}
			if c.want == "internal" {
				if !strings.Contains(html, "recommended until DNS is ready") || !strings.Contains(html, "start with self-signed certificates") {
					t.Errorf("no recommendation for self-signed:\n%s", html)
				}
			} else if !strings.Contains(html, "· recommended") || strings.Contains(html, "until DNS is ready") {
				t.Errorf("no recommendation for Let’s Encrypt:\n%s", html)
			}
			hostPage := w.page("/hostname")
			for _, want := range c.note {
				if !strings.Contains(hostPage, want) {
					t.Errorf("hostname step: no %q", want)
				}
			}
			// Asking again is offered only while DNS isn't right.
			if got := strings.Contains(hostPage, `value="check">Check again</button>`); got != (c.kind != dnsOK) {
				t.Errorf("hostname step offers to check again: %v", got)
			}
			if !strings.Contains(html, "A DNS record prevents it") {
				t.Error("nothing about certificates for the VPS")
			}
			// Each option says what it needs and its trade-off.
			if n := strings.Count(html, "Trade-off:"); n != 3 {
				t.Errorf("%d trade-offs, want 3", n)
			}
			// They sit under More, out of the options themselves.
			if i, j := strings.Index(html, `<details class="more">`), strings.Index(html, "Trade-off:"); i < 0 || j < i {
				t.Error("the trade-offs are not under More")
			}
		})
	}
}

func TestWizardKeepsTheUsersCertificateChoice(t *testing.T) {
	w := newWizHarness(t)
	w.dns = map[string][]string{} // no DNS: the recommendation is self-signed
	w.fillTo("certificates")
	// The user picks Let's Encrypt anyway.
	wantRedirect(t, w.save("certificates", url.Values{"ca": {"letsencrypt"}}), "/setup/certificates")
	if !w.s.wizard().d.CATouched {
		t.Fatal("the pick wasn't kept")
	}
	// DNS is fixed and checked again: the pick stands.
	w.dns[wizHost] = []string{wizAddr}
	wantRedirect(t, w.save("hostname", url.Values{"host": {wizHost}, "target": {"immich-server:2283"}, "go": {"check"}}), "/setup/hostname")
	if got := w.s.wizard().d.CA; got != "letsencrypt" {
		t.Errorf("CA %q", got)
	}
	// Staging stays staging; and an unknown value changes nothing.
	wantRedirect(t, w.save("certificates", url.Values{"ca": {"letsencrypt-staging"}}), "/setup/certificates")
	wantRedirect(t, w.save("certificates", url.Values{"ca": {"evil"}}), "/setup/certificates")
	if got := w.s.wizard().d.CA; got != "letsencrypt-staging" {
		t.Errorf("CA %q", got)
	}
}

func TestWizardCertificatesAndGenerate(t *testing.T) {
	w := newWizHarness(t)
	w.fillTo("")
	w.s.wizard().d.Email = ""
	certs := w.page("/certificates")
	for _, want := range []string{
		`action="/setup/generate"`,
		`<button class="btn" type="submit">Continue</button>`, "makes the tunnel’s keys",
		`<details class="more"><summary>See hearthgate.yml</summary>`,
		"address: " + wizAddr,
		wizHost + ": immich-server:2283",
		"Managed by the Hearthgate web UI",
	} {
		if !strings.Contains(certs, want) {
			t.Errorf("certificates: no %q\n%s", want, certs)
		}
	}
	// One list of steps, the SSH path's until another is chosen; no Review step.
	if n := strings.Count(certs, `<span class="sr">Step `); n != 6 {
		t.Errorf("stepper has %d steps, want 6", n)
	}
	if strings.Contains(certs, ">Review<") {
		t.Errorf("stepper still mentions Review:\n%s", certs)
	}

	// Nothing is written until Generate.
	if _, err := os.Stat(w.configPath()); !os.IsNotExist(err) {
		t.Fatalf("hearthgate.yml exists before Generate: %v", err)
	}
	run := w.generate()
	if !run.OK {
		t.Fatalf("Generate failed: %s %v", run.Title, run.Lines)
	}
	cfg := parseOK(t, w.readConfigFile())
	if cfg.Edge.Address != wizAddr || cfg.Edge.SSH != nil || cfg.TLS.CA != "letsencrypt" ||
		len(cfg.Publish) != 1 || cfg.Publish[0].Hostname != wizHost || cfg.Publish[0].Target.String() != "immich-server:2283" {
		t.Errorf("config %+v", cfg)
	}
	if !strings.HasPrefix(w.readConfigFile(), "# Managed by the Hearthgate web UI") {
		t.Error("the file isn't the UI's canonical form")
	}
	// The file is the UI's: the config editor sees it as managed, and nothing is pending.
	if f, err := w.s.configEdit().load(); err != nil || !f.Managed() {
		t.Errorf("load: %v %v", f, err)
	}
	if edits := (configPending{w.s}).Edits(); len(edits) != 0 {
		t.Errorf("the wizard's own save is pending: %v", edits)
	}
	// Both key pairs, the resolved address, home's files in their volumes
	// and the edge files kept.
	for _, p := range []string{filepath.Join(w.s.dir, "state.json"), filepath.Join(w.s.dir, "vps-ip.json"),
		filepath.Join(w.s.state.Name(), fileEdgeApplied), filepath.Join(w.s.out, "wireguard", "wg0.conf"),
		filepath.Join(w.s.out, "wireguard", "home-noflush.rules"), filepath.Join(w.s.out, "caddy", "caddy.json")} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if files, err := w.s.readEdgeFiles(); err != nil || len(files) != 4 || w.s.lastEdgeHash() == "" {
		t.Errorf("edge files: %v %v", files.Paths(), err)
	}
	// Home's WireGuard picks up wg0.conf by itself: nothing to run at home.
	if len(run.Result.Next) != 0 || run.Result.NextWhy != "" {
		t.Errorf("result: %+v", run.Result)
	}
	if p := w.page("/install"); !strings.Contains(run.Result.More, "Home’s WireGuard and Caddy pick up their files by themselves") || strings.Contains(p, "restart wireguard") {
		t.Errorf("the install step should say home's WireGuard needs no restart:\n%s", p)
	}
	// There is no .env, and nothing advises about one.
	if _, err := os.Stat(filepath.Join(w.s.dir, ".env")); !os.IsNotExist(err) {
		t.Errorf(".env: %v", err)
	}
	if strings.Contains(strings.Join(run.Result.Next, " "), ".env") || strings.Contains(run.Result.Text, ".env") {
		t.Errorf("advice about .env after generating: %+v", run.Result)
	}
	if st, err := w.s.ops.project().LoadState(); err != nil || st == nil {
		t.Errorf("state: %v", err)
	}
	// The sampler is asked to look.
	if k := w.control.Kicks(); !slices.Contains(k, monitor.SourceProbe) || !slices.Contains(k, monitor.SourceGateway) {
		t.Errorf("kicks %v", k)
	}
	// The wizard is still open, at the install step, for this run.
	if !w.s.wizardMarked() {
		t.Error("no marker")
	}
	p := w.page("")
	if !strings.Contains(p, "Let Hearthgate sign in to your VPS") {
		t.Errorf("not at the install step:\n%s", p)
	}
	// After Generate, stepper links back to VPS, Hostname, and Certificates,
	// and Connect has a Back link to Certificates.
	for _, want := range []string{`href="/setup/vps"`, `href="/setup/hostname"`, `href="/setup/certificates"`, `<a class="tlink" href="/setup/certificates">Back</a>`} {
		if !strings.Contains(p, want) {
			t.Errorf("install step lacks %q:\n%s", want, p)
		}
	}
}

// After Generate, the user can step back to VPS/Hostname/Certificates
// (seeded from hearthgate.yml even after a restart), edit values, and
// "Generate again" while keeping the existing tunnel keys.
func TestWizardBackAfterGenerateKeepsKeys(t *testing.T) {
	w := newWizHarness(t)
	w.fillTo("")
	if run := w.generate(); !run.OK {
		t.Fatalf("Generate failed: %s", run.Title)
	}
	keysBefore, err := os.ReadFile(filepath.Join(w.s.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a restart: in-memory draft is empty.
	w.s.wizard().mu.Lock()
	w.s.wizard().d = newWizDraft()
	w.s.wizard().mu.Unlock()

	// Opening Certificates directly (as Back from Connect/Download does) seeds
	// from hearthgate.yml and says what Continue does.
	certs := w.page("/certificates")
	for _, want := range []string{"writes home’s files again with these answers and keeps the tunnel’s keys", `name="config-hash"`, "address: " + wizAddr, wizHost + ": immich-server:2283"} {
		if !strings.Contains(certs, want) {
			t.Errorf("certificates after Generate lacks %q:\n%s", want, certs)
		}
	}
	// Stepping back to VPS shows the saved address and allows editing.
	vps := w.page("/vps")
	if !strings.Contains(vps, `value="`+wizAddr+`"`) {
		t.Errorf("VPS wasn't seeded from hearthgate.yml:\n%s", vps)
	}
	wantRedirect(t, w.save("vps", url.Values{"addr": {"203.0.113.9"}, "wg-port": {"51821"}}), "/setup/hostname")
	w.dns["app2.example.com"] = []string{"203.0.113.9"}
	wantRedirect(t, w.save("hostname", url.Values{"host": {"app2.example.com"}, "target": {"jellyfin:8096"}}), "/setup/certificates")

	// Stale config-hash on Generate again returns 409 and keeps the wizard marker.
	f, err := w.s.configEdit().load()
	if err != nil {
		t.Fatal(err)
	}
	stale := w.post("/setup/generate", url.Values{"step": {"certificates"}, "ca": {"internal"}, configHashField: {strings.Repeat("0", 64)}})
	wantStatus(t, stale, http.StatusConflict)
	if !w.s.wizardMarked() {
		t.Fatal("stale Generate again dropped fileWizardRun")
	}

	// Generate again updates hearthgate.yml and keeps existing keys.
	wantRedirect(t, w.post("/setup/generate", url.Values{"step": {"certificates"}, "ca": {"internal"}, "email": {""}, configHashField: {f.Hash}}), "/setup/install")
	if run := w.lastOp(); !run.OK {
		t.Fatalf("Generate again failed: %s %v", run.Title, run.Lines)
	}
	cfg := parseOK(t, w.readConfigFile())
	if cfg.Edge.Address != "203.0.113.9" || cfg.Edge.WireGuardPort != 51821 || cfg.TLS.CA != config.CAInternal ||
		len(cfg.Publish) != 1 || cfg.Publish[0].Hostname != "app2.example.com" || cfg.Publish[0].Target.String() != "jellyfin:8096" {
		t.Errorf("re-generated config %+v", cfg)
	}
	keysAfter, _ := os.ReadFile(filepath.Join(w.s.dir, "state.json"))
	if string(keysAfter) != string(keysBefore) {
		t.Error("Generate again replaced the tunnel keys")
	}
	if !w.s.wizardMarked() {
		t.Error("fileWizardRun lost after Generate again")
	}
	if edits := (configPending{w.s}).Edits(); len(edits) != 0 {
		t.Errorf("Generate again left pending edits: %v", edits)
	}
}

// Traffic stats were removed: the certificates preview
// has no toggle, and the file the wizard writes has no monitoring section.
func TestWizardWritesNoTraffic(t *testing.T) {
	w := newWizHarness(t)
	w.fillTo("")
	if p := w.page("/certificates"); strings.Contains(p, "raffic") || strings.Contains(p, "monitoring:") {
		t.Errorf("the certificates step still offers traffic statistics:\n%s", p)
	}
	w.generate()
	if strings.Contains(w.readConfigFile(), "monitoring") {
		t.Errorf("the file mentions monitoring:\n%s", w.readConfigFile())
	}
}

func TestWizardGenerateAgainAfterAFailure(t *testing.T) {
	w := newWizHarness(t)
	w.fillTo("")
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "")
	run := w.generate()
	if run.OK {
		t.Fatal("Generate succeeded without the images")
	}
	// The config is saved, the keys are not, and the page offers to retry.
	if _, err := os.Stat(filepath.Join(w.s.dir, "state.json")); !os.IsNotExist(err) {
		t.Errorf("state.json after a failure: %v", err)
	}
	p := w.page("")
	if !strings.Contains(p, "Setting up home didn’t finish.") || !strings.Contains(p, "Try again</button>") || !strings.Contains(p, `href="/setup/vps">Change your answers</a>`) {
		t.Errorf("no retry:\n%s", p)
	}
	// POST /setup/finish is refused while Generate hasn't produced keys/files
	// (phaseGenerate), so the wizard cannot be permanently closed mid-failure.
	wantRedirect(t, w.post("/setup/finish", nil), "/setup")
	if !w.s.wizardMarked() {
		t.Fatal("POST /setup/finish closed the wizard during phaseGenerate")
	}
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "linuxserver/wireguard:9.9.99999999")
	wantRedirect(t, w.post("/setup/generate", url.Values{}), "/setup/install")
	if run := w.lastOp(); !run.OK {
		t.Fatalf("retry failed: %s", run.Title)
	}
	if p := w.page(""); !strings.Contains(p, "Let Hearthgate sign in to your VPS") {
		t.Errorf("not at the install step:\n%s", p)
	}
}

func TestWizardGenerateKeepsExistingKeys(t *testing.T) {
	w := newWizHarness(t)
	w.fillTo("")
	w.generate()
	first, err := os.ReadFile(filepath.Join(w.s.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Edge files lost: Generate again renders them from the same keys.
	if err := w.s.state.Remove(fileEdgeApplied); err != nil {
		t.Fatal(err)
	}
	if p := w.page(""); !strings.Contains(p, "Setting up home didn’t finish.") {
		t.Fatalf("a missing edge file isn't noticed:\n%s", p)
	}
	wantRedirect(t, w.post("/setup/generate", nil), "/setup/install")
	if run := w.lastOp(); !run.OK {
		t.Fatalf("retry failed: %s", run.Title)
	}
	again, _ := os.ReadFile(filepath.Join(w.s.dir, "state.json"))
	if string(again) != string(first) {
		t.Error("Generate replaced the tunnel keys")
	}
}

func TestWizardFinishClosesTheWizard(t *testing.T) {
	w := newWizHarness(t)
	w.fillTo("")
	w.generate()
	wantRedirect(t, w.post("/setup/finish", nil), "/")
	if w.s.wizardMarked() {
		t.Error("the marker stays")
	}
	wantRedirect(t, w.get("/setup", w.token), "/")
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/")
	// A restart doesn't reopen it, and a second run isn't possible.
	if ph, _ := w.s.wizardPhase(); ph != phaseNone {
		t.Errorf("phase %v", ph)
	}
}

// No map anywhere in the wizard; Back is a quiet text link.
func TestWizardHasNoMap(t *testing.T) {
	w := newWizHarness(t)
	for _, step := range []string{"vps", "hostname", "certificates"} {
		html := w.page("/" + step)
		if strings.Contains(html, "setup-map") || strings.Contains(html, "The path, right now") {
			t.Errorf("%s: a map", step)
		}
		if step != "vps" && !strings.Contains(html, `name="go" value="back">Back</button>`) {
			t.Errorf("%s: Back isn't a text link", step)
		}
		w.fillTo(map[string]string{"vps": "hostname", "hostname": "certificates", "certificates": ""}[step])
	}
}

func TestWizardPagesRenderCleanly(t *testing.T) {
	w := newWizHarness(t)
	for _, step := range []string{"vps", "hostname", "certificates"} {
		w.page("/" + step)
		w.fillTo(map[string]string{"vps": "hostname", "hostname": "certificates", "certificates": ""}[step])
	}
	w.generate()
	for _, how := range []string{"", "/install?how=ssh", "/install?how=manual", "/install/connect", "/install/download", "/install/run", "/install/golive"} {
		w.page(how)
	}
}

func TestWizardLiveViewIsRegistered(t *testing.T) {
	v, ok := views.Lookup("setup")
	if !ok {
		t.Fatal("no setup view")
	}
	for _, id := range []string{"setup-status", "setup-ssh", "setup-verify", "setup-run", "setup-out", "setup-watch"} {
		if _, ok := v.Region(id); !ok {
			t.Errorf("no region %s", id)
		}
	}
	var _ = view.TopicProgress
}

// The wizard's own colour pairs, beyond the ones theme_test.go checks: text
// on the selected option's wash, and the checklist's status words.
func TestWizardColourPairs(t *testing.T) {
	data, err := embedded.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := strings.ReplaceAll(string(data), "\r\n", "\n")
	light := themeBlock(t, css, ":root,\n:root[data-theme=\"light\"]")
	dark := themeBlock(t, css, ":root[data-theme=\"dark\"]")
	pairs := []struct{ fg, bg, over string }{
		{"ink", "accent-wash", "panel"}, {"ink2", "accent-wash", "panel"}, {"muted", "accent-wash", "panel"}, {"good-ink", "accent-wash", "panel"},
		{"accent-ink", "bg", ""}, {"ink2", "bg", ""}, {"ink", "bg", ""},
		{"muted", "panel", ""}, {"bad-ink", "panel", ""}, {"warn-ink", "panel", ""}, {"good-ink", "panel", ""},
		{"muted", "sunk", ""},
	}
	for name, tokens := range map[string]themeTokens{"light": light, "dark": dark} {
		for _, p := range pairs {
			bg := parseColour(t, tokens[p.bg])
			if p.over != "" {
				bg = bg.over(parseColour(t, tokens[p.over]))
			}
			fg := parseColour(t, tokens[p.fg])
			if fg.a != 1 {
				fg = fg.over(bg)
			}
			if c := contrast(fg, bg); c < 4.5 {
				t.Errorf("%s: --%s on --%s %s is %.2f:1", name, p.fg, p.bg, p.over, c)
			}
		}
	}
}

// TestWizardRunMarkerSymlinkRefusedAndReplaced verifies that a symlinked
// wizard-run is not treated as marked by wizardMarked and is atomically
// replaced (never followed) when setupGenerate writes it.
func TestWizardRunMarkerSymlinkRefusedAndReplaced(t *testing.T) {
	w := newWizHarness(t)
	outside := filepath.Join(t.TempDir(), "outside-marker")
	if err := os.WriteFile(outside, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(w.s.state.Name(), fileWizardRun)); err != nil {
		t.Fatal(err)
	}
	if w.s.wizardMarked() {
		t.Fatal("symlinked wizard-run treated as marked")
	}
	w.fillTo("")
	w.generate()
	info, err := w.s.state.Lstat(fileWizardRun)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("wizard-run after generate: info=%v err=%v, want regular 0600", info, err)
	}
	if got, err := os.ReadFile(outside); err != nil || string(got) != "keep\n" {
		t.Errorf("outside target modified through wizard-run symlink: %q, err=%v", got, err)
	}
}

// Each step is a page of its own; /setup sends the browser to the step to go
// on with, and an old ?step= link to that step's page.
func TestWizardStepPages(t *testing.T) {
	w := newWizHarness(t)
	wantRedirect(t, w.get("/setup", w.token), "/setup/vps")
	wantRedirect(t, w.get("/setup?step=hostname", w.token), "/setup/hostname")
	wantRedirect(t, w.get("/setup?step=install&how=ssh", w.token), "/setup/install?how=ssh")
	wantRedirect(t, w.get("/setup?step=nope", w.token), "/setup")
	// A step whose earlier answers are missing goes back to them, and the
	// install step waits for Generate.
	wantRedirect(t, w.get("/setup/hostname", w.token), "/setup/vps")
	wantRedirect(t, w.get("/setup/install", w.token), "/setup")

	vps := w.page("/vps")
	if !strings.Contains(vps, `action="/setup/save"`) || !strings.Contains(vps, `name="addr"`) {
		t.Errorf("/setup/vps isn't the VPS step:\n%s", vps)
	}
	// Saving a step goes to the next step's page, and /setup returns to it.
	wantRedirect(t, w.save("vps", url.Values{"addr": {wizAddr}, "wg-port": {"51820"}}), "/setup/hostname")
	wantRedirect(t, w.get("/setup", w.token), "/setup/hostname")
	host := w.page("/hostname")
	for _, want := range []string{`href="/setup/vps"`, `placeholder="photos.example.net"`, `placeholder="immich:2283"`} {
		if !strings.Contains(host, want) {
			t.Errorf("/setup/hostname lacks %s", want)
		}
	}
	// The compose example follows the container as it is typed, and nothing
	// speaks of DNS before there is a hostname to look up.
	if !strings.Contains(host, `  <span data-follow="target" data-cut=":" data-empty="your-app">your-app</span>:`) || strings.Contains(host, `value="check"`) {
		t.Errorf("the hostname step before any answer:\n%s", host)
	}
	// A step with an error shows it on the same step.
	r := w.save("hostname", url.Values{"host": {""}, "target": {""}})
	wantStatus(t, r, http.StatusUnprocessableEntity)
	if !strings.Contains(r.Body.String(), `name="host"`) {
		t.Errorf("the error isn't shown on the hostname step:\n%s", r.Body)
	}
	w.fillTo("")
	wantRedirect(t, w.get("/setup", w.token), "/setup/certificates")
	for _, st := range []string{"vps", "hostname", "certificates"} {
		w.page("/" + st)
	}
	wantRedirect(t, w.get("/setup/review", w.token), "/setup/certificates")
	wantRedirect(t, w.get("/setup?step=review", w.token), "/setup/certificates")

	// After Generate /setup goes to Install, and the draft steps stay open for back.
	w.generate()
	wantRedirect(t, w.get("/setup", w.token), "/setup/install")
	wantStatus(t, w.get("/setup/vps", w.token), http.StatusOK)
	wantRedirect(t, w.get("/setup?step=review", w.token), "/setup/certificates")
	if p := w.page("/install?how=manual"); !strings.Contains(p, `href="/setup/install/connect"`) {
		t.Errorf("the install step doesn't link its SSH path:\n%s", p)
	}
}

// The authorising command and the test target mark the user, the host and
// the port for app.js, on the wizard and on the Edge page, with the server's
// values in them.
func TestSSHCommandFollowsTheFields(t *testing.T) {
	w := newGeneratedHarness(t)
	p := w.page("/install?how=ssh")
	for _, want := range []string{
		`id="su"`, `id="ssh-host"`, `id="ssh-port"`,
		`<span data-follow="su" data-empty="&lt;user&gt;">ubuntu</span>@<span data-follow="ssh-host" data-empty="` + wizAddr + `">` + wizAddr + `</span>`,
		`<span data-follow="ssh-port" data-port="-p # " data-empty=""></span>`,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("the wizard lacks %s:\n%s", want, p)
		}
	}

	e := newEdgeHarness(t, false)
	wantRedirect(t, e.post("/edge/ssh/setup", nil), "/edge?setup=1")
	body := e.page("?setup=1&user=admin&host=ssh.example.net&port=2222")
	for _, want := range []string{
		`<span data-follow="sp" data-port="-p # " data-empty="">-p 2222 </span>`,
		`<span data-follow="su" data-empty="&lt;user&gt;">admin</span>@<span data-follow="sh" data-empty="198.51.100.7">ssh.example.net</span>`,
		`<span data-follow="sp" data-port=" on port #" data-empty=""> on port 2222</span>`,
		`name="user" value="admin" data-follow="su"`, `name="host" value="ssh.example.net" data-follow="sh"`, `name="port" value="2222" data-follow="sp"`,
		`data-needs="su"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the Edge page lacks %s:\n%s", want, body)
		}
	}
	// Before a user is given, the command names <user>.
	if body := e.page("?setup=1"); !strings.Contains(body, `data-empty="&lt;user&gt;">&lt;user&gt;</span>`) {
		t.Errorf("no <user> before a user is given:\n%s", body)
	}
}
