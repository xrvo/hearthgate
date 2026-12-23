package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

const configTestDoc = `# written by hand
edge:
  address: 198.51.100.7   # the VPS
publish:
  photos.example.net: immich-server:2283
agents:
  beszel:
    target: beszel-agent:45876
    port: 45876
`

// configHarness is a signed-in harness with a project directory holding
// hearthgate.yml when doc isn't "".
type configHarness struct {
	*harness
	token, csrfToken string
}

func newConfigHarness(t *testing.T, doc string) *configHarness {
	t.Helper()
	h := newHarness(t)
	c := &configHarness{harness: h}
	if doc != "" {
		c.writeConfig(doc)
	}
	c.token = h.claim()
	c.csrfToken = h.csrf(c.token)
	return c
}

func (c *configHarness) path() string { return filepath.Join(c.s.dir, "hearthgate.yml") }

// writeConfig writes hearthgate.yml in place, as an editor that keeps the
// file would.
func (c *configHarness) writeConfig(doc string) {
	c.t.Helper()
	if err := os.WriteFile(c.path(), []byte(doc), 0o644); err != nil {
		c.t.Fatal(err)
	}
}

func (c *configHarness) readConfig() string {
	c.t.Helper()
	b, err := os.ReadFile(c.path())
	if err != nil {
		c.t.Fatal(err)
	}
	return string(b)
}

// adopt makes the file the UI's, as a user would from /config, and follows the redirect.
func (c *configHarness) adopt() {
	c.t.Helper()
	wantRedirect(c.t, c.post("/config/adopt", url.Values{configHashField: {c.hash()}}), "/config?msg=adopted")
	c.page()
}

var configHashInput = regexp.MustCompile(`name="config-hash" value="([0-9a-f]*)"`)

// hash returns the current config-hash for hearthgate.yml.
func (c *configHarness) hash() string {
	c.t.Helper()
	f, err := c.s.configEdit().load()
	if err != nil {
		c.t.Fatalf("load config: %v", err)
	}
	return f.Hash
}

func (c *configHarness) page() string {
	c.t.Helper()
	w := c.get("/config", c.token)
	if w.Code != http.StatusOK {
		c.t.Fatalf("/config: %d\n%s", w.Code, w.Body)
	}
	return w.Body.String()
}

func (c *configHarness) post(path string, form url.Values) *httptest.ResponseRecorder {
	form.Set(csrfField, c.csrfToken)
	return c.request("POST", path, c.token, form)
}

func parseOK(t *testing.T, doc string) *config.Settings {
	t.Helper()
	cfg, err := config.ParseSettings([]byte(doc))
	if err != nil {
		t.Fatalf("%v\n%s", err, doc)
	}
	return cfg
}

// Hostile values: whatever is typed stays the value it was typed as. It
// never adds a key or changes the document's shape.
var hostileValues = []string{
	"x\nedge:\n  ssh: evil@198.51.100.9", "a: b", "a #b", "# c", "'", `"`, `\`, "- a", "[a]", "{a: b}",
	"&anchor", "*alias", "!!binary aGk=", "!tag x", "---", "...", "| x", "> x", "@x", "`x`", "%YAML 1.1",
	"yes", "no", "null", "~", "0x10", "1e3", "0777", " lead", "trail ", "\tx", "x\r\nevil: 1",
	" evil: 1", "\u0085x", "\x00", "<script>alert(1)</script>", "{{.CSRF}}", strings.Repeat("A", 2000),
}

func TestConfigEncodeKeepsHostileValuesInPlace(t *testing.T) {
	for _, v := range hostileValues {
		d := configDoc{
			EdgeAddress: v,
			SSH:         &docSSH{Host: v, User: v, Dir: v},
			TLSEmail:    v, TLSCA: v,
			Publish: []docHost{{Hostname: v, Target: v}},
			Agents:  []docAgent{{Name: v, Target: v, Port: 45800}},
		}
		out, err := encodeDoc(d)
		if err != nil {
			t.Errorf("%q: %v", v, err)
			continue
		}
		var m map[string]any
		if err := yaml.Unmarshal(out, &m); err != nil {
			t.Errorf("%q: %v\n%s", v, err, out)
			continue
		}
		want := map[string]any{
			"edge":    map[string]any{"address": v, "ssh": map[string]any{"host": v, "user": v, "dir": v}},
			"publish": map[string]any{v: v},
			"agents":  map[string]any{v: map[string]any{"target": v, "port": 45800}},
			"tls":     map[string]any{"ca": v, "email": v},
		}
		if !reflect.DeepEqual(m, want) {
			t.Errorf("%q came back as %#v\n%s", v, m, out)
		}
		if !strings.HasPrefix(string(out), configHeader) {
			t.Errorf("%q: no header:\n%s", v, out)
		}
		// And config.ParseSettings refuses every one of them in every place.
		if _, _, fe, err := checkDoc(d); err != nil || len(fe) == 0 {
			t.Errorf("%q: checkDoc accepted it: %v", v, err)
		}
	}
	// Invalid UTF-8 never reaches the encoder.
	_, _, fe, err := checkDoc(configDoc{EdgeAddress: "1.2.3.4", TLSEmail: "a\xffb@example.com"})
	if err != nil || !fe.Has("tls.email") {
		t.Errorf("invalid UTF-8: %v %v", fe, err)
	}
}

func TestConfigCanonicalDropsDefaults(t *testing.T) {
	cfg := parseOK(t, `edge:
  address: 198.51.100.7
  wireguard_port: 51820
  ssh:
    port: 22
    user: ubuntu
    dir: hearthgate
publish:
  B.example.net: b:80
  a.example.net: a:80
agents:
  long: {target: l:80, port: 45800}
  same: {target: x:9200, port: 45801}
tls:
  ca: letsencrypt
`)
	out, back, fe, err := checkDoc(docOf(cfg))
	if err != nil || fe != nil {
		t.Fatal(fe, err)
	}
	want := configHeader + `edge:
  address: 198.51.100.7
  ssh:
    user: ubuntu
publish:
  a.example.net: a:80
  b.example.net: b:80
agents:
  long:
    target: l:80
    port: 45800
  same:
    target: x:9200
    port: 45801
`
	if string(out) != want {
		t.Errorf("got\n%s\nwant\n%s", out, want)
	}
	if !reflect.DeepEqual(back, cfg) {
		t.Errorf("the canonical file parses differently")
	}
}

func TestConfigParseErrorsByField(t *testing.T) {
	d := configDoc{
		EdgeAddress: "not an address", WireGuardPort: 70000,
		SSH:      &docSSH{Host: "bad host", Port: 70000, User: "a;b", Dir: "../etc"},
		TLSEmail: "nope", TLSCA: "acme",
		Publish: []docHost{{"good.example.net", "app"}, {"bad_host", "app:80"}, {"Dup.example.net", "a:1"}, {"dup.example.net", "a:1"}},
		Agents:  []docAgent{{Name: "Bad", Target: "x:1", Port: 45800}, {Name: "web", Target: "x:80", Port: 80}},
	}
	_, _, fe, err := checkDoc(d)
	if err != nil {
		t.Fatal(err)
	}
	// Duplicates are found before parsing.
	if !fe.Has("publish.dup.example.net") {
		t.Fatalf("duplicate: %v", fe)
	}
	d.Publish = d.Publish[:2]
	_, _, fe, _ = checkDoc(d)
	for _, key := range []string{"edge.address", "edge.wireguard_port", "edge.ssh.host", "edge.ssh.port", "edge.ssh.user", "edge.ssh.dir",
		"tls.email", "tls.ca", "publish.good.example.net", "publish.bad_host", "agents.Bad", "agents.web"} {
		if !fe.Has(key) {
			t.Errorf("no problem for %s in %v", key, fe)
		}
	}
	if rest := fe.Except(configKeys...); len(rest) != 4 {
		// The four entry problems are keyed by entry.
		t.Errorf("unclaimed: %q", rest)
	}
}

func TestConfigSaveReplacesAtomicallyAndRejectsStaleHash(t *testing.T) {
	c := newConfigHarness(t, configTestDoc)
	c.adopt()
	before, err := os.Stat(c.path())
	if err != nil {
		t.Fatal(err)
	}
	hash := c.hash()

	wantRedirect(t, c.post("/settings/certificates", url.Values{configHashField: {hash}, "ca": {"letsencrypt"}, "email": {"me@example.net"}}), "/settings?msg=saved")
	doc := c.readConfig()
	if !strings.HasPrefix(doc, configHeader) || !strings.Contains(doc, "tls:\n  email: me@example.net\n") {
		t.Errorf("saved:\n%s", doc)
	}
	after, err := os.Stat(c.path())
	if err != nil {
		t.Fatal(err)
	}
	// A new file renamed over the old one, so a reader never sees part
	// of one, at project.DataFileMode.
	if os.SameFile(before, after) || after.Mode().Perm() != project.DataFileMode {
		t.Errorf("not replaced atomically at %v: %v %v", project.DataFileMode, before.Mode(), after.Mode())
	}
	if body := c.page(); strings.Contains(body, "changed outside") || !strings.Contains(body, "Change the certificate contact email") {
		t.Errorf("after the save:\n%s", body)
	}

	// The form from before the save is stale now.
	w := c.post("/settings/certificates", url.Values{configHashField: {hash}, "ca": {"letsencrypt"}, "email": {"other@example.net"}})
	wantStatus(t, w, http.StatusConflict)
	if !strings.Contains(w.Body.String(), "changed since this page was shown") {
		t.Errorf("stale save:\n%s", w.Body)
	}
	if c.readConfig() != doc {
		t.Errorf("a stale save wrote:\n%s", c.readConfig())
	}
	// So is a form without a hash.
	wantStatus(t, c.post("/settings/certificates", url.Values{"ca": {"letsencrypt"}}), http.StatusConflict)

	// Problems come back by field, and nothing is written.
	w = c.post("/settings/certificates", url.Values{configHashField: {c.hash()}, "ca": {"letsencrypt"}, "email": {"not-an-email"}})
	wantStatus(t, w, http.StatusUnprocessableEntity)
	if !strings.Contains(w.Body.String(), `tls.email &#34;not-an-email&#34; is not a valid email address`) ||
		!strings.Contains(w.Body.String(), `value="not-an-email"`) {
		t.Errorf("invalid save:\n%s", w.Body)
	}
	if c.readConfig() != doc {
		t.Errorf("an invalid save wrote:\n%s", c.readConfig())
	}
}

// A file the UI wrote that this version refuses: every page still answers,
// /config says what is wrong with it, and a backup can be restored.
func TestConfigWrittenByTheUIButRefused(t *testing.T) {
	c := newConfigHarness(t, configTestDoc)
	c.adopt()
	for doc, want := range map[string]string{
		c.readConfig() + "---\ntls: {}\n":                                                  "a second YAML document starts here",
		"edge:\n  address: vps.example.com\npublish:\n  a.example.com: ip6-localhost:80\n": "targets a reserved name",
	} {
		c.writeConfig(doc)
		if err := c.s.configEdit().record([]byte(doc)); err != nil {
			t.Fatal(err)
		}
		body := c.page()
		if strings.Contains(body, `id="config-outside"`) || !strings.Contains(body, `id="unusable"`) || !strings.Contains(body, want) {
			t.Errorf("/config doesn't say %q:\n%s", want, body)
		}
		for _, path := range []string{"/", "/hostnames", "/agents", "/edge", "/changes", "/settings", "/settings/certificates", "/setup/restore"} {
			wantStatus(t, c.get(path, c.token), http.StatusOK)
		}
	}
}

func TestConfigChangedOutsideAndAdopt(t *testing.T) {
	c := newConfigHarness(t, configTestDoc)

	// Never written by the UI: changed outside.
	body := c.page()
	hash := c.hash()
	if !strings.Contains(body, `id="config-outside"`) || !strings.Contains(body, "Adopt this file") || strings.Contains(body, `action="/config/tls"`) {
		t.Fatalf("before adopting:\n%s", body)
	}
	if m := configHashInput.FindStringSubmatch(body); m == nil || m[1] != hash {
		t.Fatalf("adopt form config-hash = %v, want %s", m, hash)
	}
	// POST /config/tls and POST /settings/tls are removed (Certificates lives on /settings/certificates).
	wantStatus(t, c.post("/config/tls", url.Values{configHashField: {hash}, "ca": {"internal"}}), http.StatusNotFound)
	wantStatus(t, c.post("/settings/tls", url.Values{configHashField: {hash}, "ca": {"internal"}}), http.StatusNotFound)
	wantStatus(t, c.post("/settings/certificates", url.Values{configHashField: {hash}, "ca": {"internal"}}), http.StatusConflict)
	if c.readConfig() != configTestDoc {
		t.Fatal("saved over a file changed outside")
	}
	wantStatus(t, c.post("/config/adopt", url.Values{configHashField: {strings.Repeat("0", 64)}}), http.StatusConflict)

	c.adopt()
	doc := c.readConfig()
	if !strings.HasPrefix(doc, configHeader) || strings.Contains(doc, "# the VPS") {
		t.Errorf("adopted:\n%s", doc)
	}
	if !reflect.DeepEqual(parseOK(t, doc), parseOK(t, configTestDoc)) {
		t.Error("adopting changed a setting")
	}
	if body := c.page(); strings.Contains(body, `id="config-outside"`) || strings.Contains(body, `action="/config/tls"`) || strings.Contains(body, "Certificates") {
		t.Errorf("after adopting:\n%s", body)
	}
	wantStatus(t, c.post("/config/tls", url.Values{configHashField: {c.hash()}, "ca": {"internal"}}), http.StatusNotFound)

	// Edited by hand again, by an editor that keeps the link (in place).
	c.writeConfig(doc + "tls:\n  email: hand@example.net\n")
	if body := c.page(); !strings.Contains(body, `id="config-outside"`) || !strings.Contains(body, "email: hand@example.net") {
		t.Errorf("after a hand edit:\n%s", body)
	}
	c.adopt()
	if cfg := parseOK(t, c.readConfig()); cfg.TLS.Email != "hand@example.net" {
		t.Errorf("adopted %q", cfg.TLS.Email)
	}

	// A hand edit that isn't valid can't be adopted, and says why.
	bad := "edge:\n  address: 198.51.100.7\n  colour: blue\npublish:\n  a.example.net: a:80\n"
	c.writeConfig(bad)
	body = c.page()
	if !strings.Contains(body, "can't be adopted") || !strings.Contains(body, "colour") || strings.Contains(body, `action="/config/adopt"`) {
		t.Errorf("invalid hand edit:\n%s", body)
	}
	wantStatus(t, c.post("/config/adopt", url.Values{configHashField: {hashOf([]byte(bad))}}), http.StatusUnprocessableEntity)
	if c.readConfig() != bad {
		t.Error("adopting an invalid file wrote it")
	}
}

// There is no top-level link any more. A link planted at
// hearthgate.yml is neither read nor written through.
func TestConfigLinkIsNotFollowed(t *testing.T) {
	c := newConfigHarness(t, "")
	target := filepath.Join(t.TempDir(), "elsewhere.yml")
	if err := os.WriteFile(target, []byte(configTestDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, c.path()); err != nil {
		t.Fatal(err)
	}
	if _, err := (configPending{c.s}).Config(); err == nil {
		t.Error("read hearthgate.yml through a link")
	}
	if err := c.s.configEdit().write([]byte("edge: {}\n"), false); err == nil {
		t.Error("wrote hearthgate.yml through a link")
	}
	if data, _ := os.ReadFile(target); string(data) != configTestDoc {
		t.Errorf("the link's target changed: %q", data)
	}
}

// Plan A Verification: hostile config values can't escape the HTML.
func TestConfigHostileValuesRenderInert(t *testing.T) {
	evil := `<script>alert(1)</script>`
	doc := "# </pre>" + evil + "\nedge:\n  address: 198.51.100.7\npublish:\n  \"<img src=x onerror=alert(2)>.example.net\": app:80\n"
	c := newConfigHarness(t, doc)
	body := c.page()
	for _, raw := range []string{evil, "<img src=x", "</pre><script"} {
		if strings.Contains(body, raw) {
			t.Errorf("%q unescaped:\n%s", raw, body)
		}
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") || !strings.Contains(body, "&lt;img src=x onerror=alert(2)&gt;.example.net") {
		t.Errorf("not shown escaped:\n%s", body)
	}

	c.writeConfig(configTestDoc)
	c.adopt()
	w := c.post("/settings/certificates", url.Values{configHashField: {c.hash()}, "ca": {evil}, "email": {`"><svg onload=alert(3)>@x.example`}})
	wantStatus(t, w, http.StatusUnprocessableEntity)
	// The layout's theme toggle draws its icons with <svg>, so look for the injected one.
	if b := w.Body.String(); strings.Contains(b, evil) || strings.Contains(b, "<svg onload") {
		t.Errorf("form errors unescaped:\n%s", b)
	}
}

func TestConfigEditsUndoDiscardAndApplied(t *testing.T) {
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "linuxserver/wireguard:9.9.99999999")
	t.Setenv("HEARTHGATE_NGINX_IMAGE", "nginx:9.98-alpine")
	c := newConfigHarness(t, configTestDoc)
	// Set up, so Review can work out what is pending.
	setUpRendered(t, c.s, configTestDoc)
	c.writeConfig(configTestDoc)
	c.adopt()
	e := c.s.configEdit()
	pend := configPending{c.s}
	adopted := c.readConfig()

	save := func(title, email string) {
		t.Helper()
		f := readConfigForm(postForm(url.Values{configHashField: {c.hash()}}))
		if err := e.save(f, title, func(d *configDoc) error { d.TLSEmail = email; return nil }); err != nil {
			t.Fatal(err, f.Errs)
		}
	}
	save("Set the email to one", "one@example.net")
	afterOne := c.readConfig()
	save("Set the email to two", "two@example.net")
	// The adoption changed no generated file, so the tray already counted
	// it as applied.
	edits := pend.Edits()
	titles := []string{}
	for _, ed := range edits {
		titles = append(titles, ed.Title)
	}
	if !slices.Equal(titles, []string{"Set the email to one", "Set the email to two"}) {
		t.Fatalf("edits: %q", titles)
	}
	last := edits[len(edits)-1]
	if !last.Undo || last.Hash != c.hash() {
		t.Fatalf("last edit: %+v", last)
	}
	if body := c.get("/changes", c.token).Body.String(); !strings.Contains(body, `action="/config/undo"`) {
		t.Errorf("changes has no undo:\n%s", body)
	}

	// Undo needs the current hash.
	wantStatus(t, c.post("/config/undo", url.Values{configHashField: {hashOf([]byte(afterOne))}}), http.StatusConflict)
	wantRedirect(t, c.post("/config/undo", url.Values{configHashField: {last.Hash}, "back": {"/changes"}}), "/changes")
	if c.readConfig() != afterOne {
		t.Errorf("after undo:\n%s", c.readConfig())
	}
	save("Set the email to three", "three@example.net")
	wantRedirect(t, c.post("/config/discard", url.Values{configHashField: {c.hash()}}), "/config?msg=discarded")
	if c.readConfig() != adopted {
		t.Errorf("after discard:\n%s", c.readConfig())
	}
	if n := len(pend.Edits()); n != 0 {
		t.Errorf("after discard: %d edits", n)
	}

	// Applying the file as it is clears them; applying an older one keeps
	// the later edits.
	save("Set the email to four", "four@example.net")
	four := parseOK(t, c.readConfig())
	save("Set the email to five", "five@example.net")
	pend.Applied(four)
	if got := pend.Edits(); len(got) != 1 || got[0].Title != "Set the email to five" {
		t.Errorf("after applying four: %+v", got)
	}
	pend.Applied(parseOK(t, c.readConfig()))
	if got := pend.Edits(); got != nil {
		t.Errorf("after applying all: %+v", got)
	}

	// The Edge page's SSH switch keeps the file the UI's, and can't be undone.
	save("Set the email to six", "six@example.net")
	if err := c.s.setEdgeSSH(&config.SSHSettings{User: "ubuntu"}); err != nil {
		t.Fatal(err)
	}
	if f, _ := e.load(); !f.Managed() || f.Cfg.SSHTarget() != "ubuntu@198.51.100.7" {
		t.Errorf("after setEdgeSSH: %v", f.Status)
	}
	if got := pend.Edits(); len(got) != 1 || got[0].Undo {
		t.Errorf("after setEdgeSSH: %+v", got)
	}
	wantStatus(t, c.post("/config/undo", url.Values{configHashField: {c.hash()}}), http.StatusConflict)

	// Discard doesn't undo the SSH switch by restoring the file before it.
	wantStatus(t, c.post("/config/discard", url.Values{configHashField: {c.hash()}}), http.StatusConflict)
	if f, _ := e.load(); f.Cfg.SSHTarget() != "ubuntu@198.51.100.7" {
		t.Errorf("after discard: ssh = %q", f.Cfg.SSHTarget())
	}

	// A form can't set edge.ssh.
	f := readConfigForm(postForm(url.Values{configHashField: {c.hash()}}))
	if err := e.save(f, "x", func(d *configDoc) error { d.SSH = &docSSH{User: "root"}; return nil }); !errors.Is(err, errConfigSSH) {
		t.Errorf("setting edge.ssh: %v", err)
	}
}

func TestConfigSaveCreatesMissingFile(t *testing.T) {
	c := newConfigHarness(t, "")
	// Without a hearthgate.yml, the page sends the browser to the wizard.
	wantRedirect(t, c.get("/config", c.token), "/setup")
	if _, err := (configPending{c.s}).Config(); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Config: %v", err)
	}
	e := c.s.configEdit()
	f := readConfigForm(postForm(url.Values{}))
	err := e.save(f, "Set up Hearthgate", func(d *configDoc) error {
		d.EdgeAddress, d.SSH = "198.51.100.7", &docSSH{User: "ubuntu"}
		d.Publish = []docHost{{"photos.example.net", "immich-server:2283"}}
		return nil
	})
	if err != nil {
		t.Fatal(err, f.Errs)
	}
	cfg := parseOK(t, c.readConfig())
	if cfg.SSHTarget() != "ubuntu@198.51.100.7" || len(cfg.Publish) != 1 {
		t.Errorf("created %+v", cfg)
	}
	if fl, _ := e.load(); !fl.Managed() {
		t.Error("the new file isn't the UI's")
	}
	// A second create is stale.
	if err := e.save(readConfigForm(postForm(url.Values{})), "again", func(*configDoc) error { return nil }); !errors.Is(err, errConfigStale) {
		t.Errorf("second create: %v", err)
	}
}

func TestConfigFormPort(t *testing.T) {
	f := readConfigForm(postForm(url.Values{"a": {""}, "b": {" 2222 "}, "c": {"x"}, "d": {"70000"}}))
	if f.Port("a", "edge.ssh.port") != 0 || f.Port("b", "edge.ssh.port") != 2222 {
		t.Error("ports")
	}
	f.Port("c", "edge.ssh.port")
	f.Port("d", "edge.wireguard_port")
	if !f.Errs.Has("edge.ssh.port") || !f.Errs.Has("edge.wireguard_port") || len(f.Errs) != 2 {
		t.Errorf("errs: %v", f.Errs)
	}
}

func postForm(form url.Values) *http.Request {
	r, _ := http.NewRequest("POST", "https://"+testHost+"/", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

// The subnets are fixed. A file with networks: can't be
// adopted and the page says why; the editor never writes or shows them.
func TestConfigRefusesNetworks(t *testing.T) {
	c := newConfigHarness(t, configTestDoc)
	c.adopt()
	bad := c.readConfig() + "networks:\n  dmz: 10.99.1.0/24\n"
	c.writeConfig(bad)
	body := c.page()
	if !strings.Contains(body, "the subnets are fixed") || strings.Contains(body, `action="/config/adopt"`) {
		t.Errorf("a file with networks:\n%s", body)
	}
	wantStatus(t, c.post("/config/adopt", url.Values{configHashField: {hashOf([]byte(bad))}}), http.StatusUnprocessableEntity)
	out, _, _, _ := checkDoc(docOf(parseOK(t, configTestDoc)))
	for _, key := range []string{"networks", "tunnel", "subnet"} {
		if strings.Contains(string(out), key) {
			t.Errorf("the editor writes %s:\n%s", key, out)
		}
	}
}

// TestConfigLastWriteSymlinkRefusedAndReplaced verifies that a symlinked
// last-write.sha256 is not followed on read (leaving hearthgate.yml as
// outside-managed) and is atomically replaced on write without touching the
// symlink target.
func TestConfigLastWriteSymlinkRefusedAndReplaced(t *testing.T) {
	c := newConfigHarness(t, configTestDoc)
	e := c.s.configEdit()

	outside := filepath.Join(t.TempDir(), "outside-hash")
	initialHash := hashOf([]byte(configTestDoc)) + "\n"
	if err := os.WriteFile(outside, []byte(initialHash), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(c.s.state.Name(), lastWriteName)
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Fatal(err)
	}

	// Read must not follow the symlink: file remains outside-managed.
	f, err := e.load()
	if err != nil {
		t.Fatal(err)
	}
	if !f.Outside() {
		t.Fatalf("status = %v, want configOutside when %s is a symlink", f.Status, lastWriteName)
	}

	// Adopt writes last-write.sha256 atomically: replaces the symlink and leaves outside untouched.
	c.adopt()
	info, err := c.s.state.Lstat(lastWriteName)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("%s after adopt: info=%v err=%v, want regular file", lastWriteName, info, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("%s perm = %o, want 0600", lastWriteName, info.Mode().Perm())
	}
	gotOutside, err := os.ReadFile(outside)
	if err != nil || string(gotOutside) != initialHash {
		t.Errorf("outside target modified through symlink: %q, err=%v", gotOutside, err)
	}
	if f2, err := e.load(); err != nil || !f2.Managed() {
		t.Errorf("after adopt: status=%v err=%v, want configManaged", f2, err)
	}
}

// Once home's half of an Apply is in effect, the edits that only change what
// home serves stop being pending, and undoing the rest doesn't undo them.
func TestConfigHomeAppliedHidesHomeOnlyEdits(t *testing.T) {
	c := newConfigHarness(t, configTestDoc)
	c.adopt()
	e, pend := c.s.configEdit(), configPending{c.s}
	pend.Applied(parseOK(t, c.readConfig()))
	save := func(title string, edit func(d *configDoc)) {
		t.Helper()
		f := readConfigForm(postForm(url.Values{configHashField: {c.hash()}}))
		if err := e.save(f, title, func(d *configDoc) error { edit(d); return nil }); err != nil {
			t.Fatal(err, f.Errs)
		}
	}
	titles := func() []string {
		var out []string
		for _, ed := range pend.Edits() {
			out = append(out, ed.Title)
		}
		return out
	}
	publish := func(name string) func(*configDoc) {
		return func(d *configDoc) { d.Publish = append(d.Publish, docHost{name, "app:80"}) }
	}
	save("one", publish("one.example.net"))
	afterOne := c.readConfig()
	save("agent", func(d *configDoc) { d.Agents = append(d.Agents, docAgent{"extra", "extra:9100", 45850}) })
	applied := parseOK(t, c.readConfig())
	save("later", publish("later.example.net"))

	pend.HomeApplied(applied)
	if got := titles(); !slices.Equal(got, []string{"agent", "later"}) {
		t.Fatalf("pending: %q", got)
	}
	if err := e.discard(c.hash()); err != nil {
		t.Fatal(err)
	}
	if c.readConfig() != afterOne {
		t.Errorf("Undo all went past what is in effect:\n%s", c.readConfig())
	}
	if got := titles(); got != nil {
		t.Errorf("after Undo all: %q", got)
	}

	// The port is home's half of the tunnel: it waits with the edge.
	save("port", func(d *configDoc) { d.WireGuardPort = 51999 })
	save("two", publish("two.example.net"))
	pend.HomeApplied(parseOK(t, c.readConfig()))
	if got := titles(); !slices.Equal(got, []string{"port"}) || pend.Edits()[0].Undo {
		t.Errorf("pending: %+v", pend.Edits())
	}
}
