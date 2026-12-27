// caddy.json tests. testdata/caddy.json is the golden file; check it
// with Caddy itself (see the comment on TestCaddyGolden).

package render

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
)

var updateCaddyGolden = flag.Bool("update-caddy", false, "rewrite testdata/caddy.json")

const caddySample = `edge:
  address: vps.example.com
publish:
  Docs.example.com: paperless:8000
  photos.example.com: immich-server:2283
tls:
  email: you@example.com
`

func caddySettings(t *testing.T, yaml string) *config.Settings {
	t.Helper()
	s, err := config.ParseSettings([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func caddyRender(t *testing.T, s *config.Settings) (string, map[string]any) {
	t.Helper()
	files, err := RenderCaddy(Input{Settings: s, CaddyTLSLog: true}) // as with the caddy-logs volume
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 {
		t.Fatalf("%d files, want caddy.json alone", len(files))
	}
	f, ok := files[HomeCaddyJSON]
	if !ok || f.Mode != HomeFileMode {
		t.Fatalf("caddy.json missing or mode %v", f.Mode)
	}
	var v map[string]any
	if err := json.Unmarshal(f.Content, &v); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	return string(f.Content), v
}

// TestCaddyGolden pins caddy.json for a typical config, and with requests
// counted. After a change, run
// with -update-caddy and check the file with Caddy's own parser:
//
//	docker run --rm -v "$PWD/internal/render/testdata:/x:ro" caddy:2.11-alpine \
//	  caddy validate --config /x/caddy.json # and caddy-requests.json
func TestCaddyGolden(t *testing.T) {
	s := caddySettings(t, caddySample)
	got, _ := caddyRender(t, s)
	caddyGolden(t, "caddy.json", got)
	if again, _ := caddyRender(t, s); again != got {
		t.Error("render is not deterministic")
	}
	files, err := RenderCaddy(Input{Settings: s, CaddyTLSLog: true, CaddyRequests: true})
	if err != nil {
		t.Fatal(err)
	}
	caddyGolden(t, "caddy-requests.json", string(files[HomeCaddyJSON].Content))
}

func caddyGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *updateCaddyGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("caddy.json differs from %s:\n%s", path, got)
	}
}

// Each of today's Caddyfile features has its JSON form; the access log,
// disable_redirects and disable_http_challenge are gone.
func TestCaddyFeatures(t *testing.T) {
	got, v := caddyRender(t, caddySettings(t, caddySample))
	wantAll(t, "caddy.json", got,
		`"admin": {`+"\n"+`    "disabled": true`,
		`"listen": [`+"\n"+`            ":443"`,
		`"listen": [`+"\n"+`            ":80"`,
		`"host": [`+"\n"+`                    "docs.example.com"`, // lowercased by the settings
		`"dial": "paperless:8000"`, `"dial": "immich-server:2283"`,
		`"module": "acme"`, `"email": "you@example.com"`)
	for _, bad := range []string{"access", "disable_redirects", "automatic_https", "@id", "http-01", "challenges", "Docs", "\"ca\"", "internal", "{env", "{file"} {
		if strings.Contains(got, bad) {
			t.Errorf("caddy.json holds %q", bad)
		}
	}
	if !strings.HasSuffix(got, "}\n") {
		t.Error("caddy.json doesn't end with a newline")
	}

	// Both listeners take the PROXY header from home WireGuard's dmz address
	// only, reject everyone else, and only srv0 ends TLS and has routes.
	servers := v["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)
	if len(servers) != 2 {
		t.Fatalf("%d servers, want srv0 and srv1", len(servers))
	}
	for name, wantWrappers := range map[string][]string{"srv0": {"proxy_protocol", "tls"}, "srv1": {"proxy_protocol"}} {
		srv := servers[name].(map[string]any)
		ws := srv["listener_wrappers"].([]any)
		if len(ws) != len(wantWrappers) {
			t.Fatalf("%s: %d wrappers, want %v", name, len(ws), wantWrappers)
		}
		for i, w := range ws {
			if got := w.(map[string]any)["wrapper"]; got != wantWrappers[i] {
				t.Errorf("%s wrapper %d = %v, want %s", name, i, got, wantWrappers[i])
			}
		}
		pp := ws[0].(map[string]any)
		allow := pp["allow"].([]any)
		if len(allow) != 1 || allow[0] != config.DMZHomeIP+"/32" || pp["fallback_policy"] != "REJECT" || pp["timeout"] != float64(5e9) {
			t.Errorf("%s PROXY wrapper = %v, want allow [%s/32], REJECT, 5 s", name, pp, config.DMZHomeIP)
		}
		if _, has := srv["logs"]; has {
			t.Errorf("%s has an access log", name)
		}
		if _, has := srv["routes"]; has != (name == "srv0") {
			t.Errorf("%s routes present = %v", name, has)
		}
		if srv["read_header_timeout"] != float64(caddyReadHeaderTimeout) {
			t.Errorf("%s read_header_timeout = %v, want %v", name, srv["read_header_timeout"], float64(caddyReadHeaderTimeout))
		}
		if srv["idle_timeout"] != float64(caddyIdleTimeout) {
			t.Errorf("%s idle_timeout = %v, want %v", name, srv["idle_timeout"], float64(caddyIdleTimeout))
		}
	}

	issuer := func(yaml string) map[string]any {
		_, v := caddyRender(t, caddySettings(t, yaml))
		pols := v["apps"].(map[string]any)["tls"].(map[string]any)["automation"].(map[string]any)["policies"].([]any)
		if len(pols) != 1 {
			t.Fatalf("%d policies, want 1", len(pols))
		}
		p := pols[0].(map[string]any)
		if _, has := p["subjects"]; has {
			t.Error("the policy must cover every site")
		}
		is := p["issuers"].([]any)
		if len(is) != 1 {
			t.Fatalf("%d issuers, want 1", len(is))
		}
		return is[0].(map[string]any)
	}
	base := "edge: {address: 203.0.113.7}\npublish: {a.example.com: app:80}\n"
	for _, c := range []struct {
		yaml string
		want map[string]any
	}{
		{base, map[string]any{"module": "acme"}},
		{base + "tls: {email: me@example.org}\n", map[string]any{"module": "acme", "email": "me@example.org"}},
		{base + "tls: {ca: letsencrypt-staging}\n", map[string]any{"module": "acme", "ca": LetsEncryptStagingDir}},
		{base + "tls: {ca: internal, email: me@example.org}\n", map[string]any{"module": "internal"}},
	} {
		got := issuer(c.yaml)
		if len(got) != len(c.want) {
			t.Errorf("%q: issuer %v, want %v", c.yaml, got, c.want)
			continue
		}
		for k, w := range c.want {
			if got[k] != w {
				t.Errorf("%q: issuer %v, want %v", c.yaml, got, c.want)
			}
		}
	}

	// Nothing published yet: the servers stay, srv0 without routes.
	empty, ev := caddyRender(t, caddySettings(t, "edge: {address: 203.0.113.7}\n"))
	if strings.Contains(empty, "routes") || len(ev["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)) != 2 {
		t.Errorf("empty publish:\n%s", empty)
	}
}

// Values that bypass ParseSettings are refused before anything renders.
func TestCaddyRefusesHostile(t *testing.T) {
	ok := func() *config.Settings { return caddySettings(t, caddySample) }
	host := func(h string) *config.Settings {
		s := ok()
		s.Publish[0].Hostname = h
		return s
	}
	target := func(h string, port int) *config.Settings {
		s := ok()
		s.Publish[0].Target = config.Target{Host: h, Port: port}
		return s
	}
	tooMany := ok()
	for i := 0; len(tooMany.Publish) <= config.MaxPublish; i++ {
		tooMany.Publish = append(tooMany.Publish, config.Published{
			Hostname: "h" + strings.Repeat("x", i%50) + string(rune('a'+i%26)) + ".example.com", Target: config.Target{Host: "a", Port: 1}})
	}
	dup := ok()
	dup.Publish[1].Hostname = dup.Publish[0].Hostname
	for name, s := range map[string]*config.Settings{
		"nil settings":       nil,
		"upper case":         host("Docs.example.com"),
		"wildcard":           host("*.example.com"),
		"quote":              host(`a".example.com`),
		"newline":            host("a.example.com\nb.example.com"),
		"placeholder host":   host("{env.HOME}.example.com"),
		"no dot":             host("localhost"),
		"empty host":         host(""),
		"long label":         host(strings.Repeat("a", 64) + ".example.com"),
		"long name":          host(strings.Repeat("abcdefgh.", 28) + "com"),
		"duplicate":          dup,
		"too many":           tooMany,
		"placeholder target": target("{env.SECRET}", 80),
		"file placeholder":   target("{file./data/password}", 80),
		"slash target":       target("a/b", 80),
		"colon target":       target("a:1", 80),
		"space target":       target("a b", 80),
		"dash target":        target("-a", 80),
		"IPv4 target":        target("169.254.169.254", 80),
		"loopback target":    target("127.0.0.1", 8484),
		"FQDN target":        target("metadata.google.internal", 80),
		"decimal IP target":  target("2130706433", 80),
		"hex IP target":      target("0x7f000001", 80),
		"localhost target":   target("localhost", 80),
		"caddy target":       target("caddy", 443),
		"wireguard target":   target("wireguard", 51820),
		"nginx target":       target("nginx", 443),
		"hearthgate target":  target("hearthgate", 8484),
		"compose target":     target("hearthgate-caddy-1", 443),
		"empty target":       target("", 80),
		"long target":        target(strings.Repeat("a", 64), 80),
		"port 0":             target("a", 0),
		"port 65536":         target("a", 65536),
		"unknown ca":         func() *config.Settings { s := ok(); s.TLS.CA = "https://evil.example/dir"; return s }(),
		"empty ca":           func() *config.Settings { s := ok(); s.TLS.CA = ""; return s }(),
		"email newline":      func() *config.Settings { s := ok(); s.TLS.Email = "a@b.co\n\"x"; return s }(),
		"email brace":        func() *config.Settings { s := ok(); s.TLS.Email = "{env.X}@b.co"; return s }(),
		"email long": func() *config.Settings {
			s := ok()
			s.TLS.Email = strings.Repeat("a", 250) + "@b.co"
			return s
		}(),
	} {
		files, err := RenderCaddy(Input{Settings: s})
		if err == nil || files != nil {
			t.Errorf("%s: rendered (err %v)", name, err)
		}
	}
	if len(tooMany.Publish) != config.MaxPublish+1 {
		t.Fatalf("too many: %d entries", len(tooMany.Publish))
	}
	// The limits themselves still render.
	edge := ok()
	edge.Publish[0].Hostname = strings.Repeat("a", 63) + ".example.com"
	edge.Publish[0].Target = config.Target{Host: strings.Repeat("b", 63), Port: 65535}
	if _, err := RenderCaddy(Input{Settings: edge}); err != nil {
		t.Errorf("limits refused: %v", err)
	}
}

// The first-start file is JSON Caddy starts from with nothing served.
func TestCaddyFirstStart(t *testing.T) {
	var v map[string]any
	if err := json.Unmarshal([]byte(CaddyFirstStart), &v); err != nil || len(v) != 0 {
		t.Fatalf("CaddyFirstStart %q: %v %v", CaddyFirstStart, v, err)
	}
	if !bytes.HasSuffix([]byte(CaddyFirstStart), []byte("\n")) {
		t.Error("no trailing newline")
	}
}

// The hold, the kick and the TLS log.
func TestCaddyHoldKickAndTLSLog(t *testing.T) {
	s := caddySettings(t, caddySample)
	render := func(in Input) (string, map[string]any) {
		t.Helper()
		in.Settings = s
		files, err := RenderCaddy(in)
		if err != nil {
			t.Fatal(err)
		}
		var v map[string]any
		if err := json.Unmarshal(files[HomeCaddyJSON].Content, &v); err != nil {
			t.Fatal(err)
		}
		return string(files[HomeCaddyJSON].Content), v
	}
	srv0 := func(v map[string]any) map[string]any {
		return v["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["srv0"].(map[string]any)
	}
	policy := func(v map[string]any) map[string]any {
		return v["apps"].(map[string]any)["tls"].(map[string]any)["automation"].(map[string]any)["policies"].([]any)[0].(map[string]any)
	}

	// Hold off: no automatic_https, no @id.
	plain, v := render(Input{})
	if _, has := srv0(v)["automatic_https"]; has {
		t.Error("automatic_https without the hold")
	}
	if _, has := policy(v)["@id"]; has {
		t.Error("@id without a kick")
	}
	// Hold on: srv0 alone gets disable_certificates, and nothing else changes.
	held, hv := render(Input{CaddyHold: true})
	ah, ok := srv0(hv)["automatic_https"].(map[string]any)
	if !ok || len(ah) != 1 || ah["disable_certificates"] != true {
		t.Errorf("held srv0 automatic_https = %v", srv0(hv)["automatic_https"])
	}
	srv1 := hv["apps"].(map[string]any)["http"].(map[string]any)["servers"].(map[string]any)["srv1"].(map[string]any)
	if _, has := srv1["automatic_https"]; has {
		t.Error("srv1 holds too")
	}
	if strings.Replace(held, `"automatic_https": {`+"\n"+`            "disable_certificates": true`+"\n"+`          },`+"\n"+`          `, "", 1) != plain {
		t.Errorf("the hold changes more than srv0's automatic_https:\n%s", held)
	}
	// Kick: the policy's @id.
	_, kv := render(Input{CaddyKick: "hg-kick-1797162699"})
	if policy(kv)["@id"] != "hg-kick-1797162699" {
		t.Errorf("@id = %v", policy(kv)["@id"])
	}
	for _, bad := range []string{"hg-kick-", "hg-kick-1234567890123", "hg-kick-12a", "kick-1", "hg-kick-1\n", "hg-kick-1\"}", " hg-kick-1", "{env.X}"} {
		if _, err := RenderCaddy(Input{Settings: s, CaddyKick: bad}); err == nil {
			t.Errorf("kick %q rendered", bad)
		}
	}
	// The logging block: none without the caddy-logs volume (Caddy would
	// refuse the whole config without /logs), else the constant.
	if _, has := v["logging"]; has || strings.Contains(plain, "logging") {
		t.Error("a logging block without CaddyTLSLog")
	}
	_, v = render(Input{CaddyTLSLog: true})
	lg, _ := json.Marshal(v["logging"])
	writer := func(name string) string {
		return `"level":"INFO","writer":{"filename":"/logs/` + name + `","mode":"0644","output":"file","roll_compression":"none","roll_keep":3,"roll_size_mb":1}`
	}
	want := `{"logs":{"acme":{"encoder":{"format":"json"},"exclude":["http.log","http.stdlib","http.auto_https","http.acme_client","http.handlers","tls.issuance.acme.acme_client"],"include":["http","tls.issuance.acme"],` + writer("acme.log") +
		`},"tls":{"encoder":{"format":"json"},"include":["tls.obtain","tls.renew"],` + writer("tls.log") + `}}}`
	if string(lg) != want {
		t.Errorf("logging = %s\nwant %s", lg, want)
	}
	// Caddy refuses a log with both lists when an include has no exclude under it.
	acme := tlsLogging().Logs["acme"]
	for _, inc := range acme.Include {
		if !slices.ContainsFunc(acme.Exclude, func(ex string) bool { return strings.HasPrefix(ex, inc+".") }) {
			t.Errorf("no exclude under %q", inc)
		}
	}
	for _, in := range []Input{{CaddyHold: true, CaddyTLSLog: true}, {CaddyKick: "hg-kick-5", CaddyTLSLog: true}} {
		_, x := render(in)
		if lx, _ := json.Marshal(x["logging"]); string(lx) != want {
			t.Errorf("%+v: logging = %s", in, lx)
		}
	}
}

// The request log: only the published hostnames, nothing that says who asked
// or for what, and nothing of it in the default log, which Docker keeps.
func TestCaddyRequestLog(t *testing.T) {
	s := caddySettings(t, caddySample)
	if _, err := RenderCaddy(Input{Settings: s, CaddyRequests: true}); err == nil {
		t.Error("rendered without the volume")
	}
	files, err := RenderCaddy(Input{Settings: s, CaddyTLSLog: true, CaddyRequests: true})
	if err != nil {
		t.Fatal(err)
	}
	var c caddyConfig
	if err := json.Unmarshal(files[HomeCaddyJSON].Content, &c); err != nil {
		t.Fatal(err)
	}
	l := c.Logging.Logs[CaddyRequestLogger]
	if l.Encoder == nil || l.Encoder.Format != "filter" || l.Encoder.Wrap.Format != "json" {
		t.Fatalf("encoder = %+v", l.Encoder)
	}
	for _, f := range []string{"request>remote_ip", "request>client_ip", "request>remote_port", "request>uri", "request>headers", "request>transfer_encoding", "request>tls", "resp_headers", "user_id"} {
		if l.Encoder.Fields[f].Filter != "delete" {
			t.Errorf("%s is logged", f)
		}
	}
	if d := c.Logging.Logs["default"]; !slices.Equal(d.Exclude, []string{"http.log.access"}) || d.Writer != nil {
		t.Errorf("default log = %+v", d)
	}
	if len(c.Logging.Logs) != 4 || l.Writer.Filename == CaddyTLSLogFile || l.Writer.RollSizeMB*(l.Writer.RollKeep+1) > 20 {
		t.Errorf("logs = %+v", c.Logging.Logs)
	}
	if got := CaddyLoggedHosts(files[HomeCaddyJSON].Content); !slices.Equal(got, []string{"docs.example.com", "photos.example.com"}) {
		t.Errorf("logged hosts = %q", got)
	}
	off, _ := caddyRender(t, s)
	if got := CaddyLoggedHosts([]byte(off)); got != nil {
		t.Errorf("logged hosts without the log = %q", got)
	}
	srv0, srv1 := c.Apps.HTTP.Servers["srv0"], c.Apps.HTTP.Servers["srv1"]
	if srv1.Logs != nil || !srv0.Logs.SkipUnmappedHosts || len(srv0.Logs.LoggerNames) != 2 || !slices.Equal(srv0.Logs.LoggerNames["docs.example.com"], l.loggers()) {
		t.Errorf("srv0 logs %+v, srv1 %+v", srv0.Logs, srv1.Logs)
	}
	if r := srv0.Routes[0]; r.Terminal || !r.Handle[0].LogSkip || r.Match[0].Header["User-Agent"][0] != CaddySkipAgent || len(srv0.Routes) != 5 {
		t.Errorf("first route = %+v", r)
	}

	// Scanners' pages are marked, and served as before.
	for i, mark := range []string{CaddyScan, CaddyMaybeScan} {
		r := srv0.Routes[i+1]
		if h := r.Handle[0]; r.Terminal || len(r.Handle) != 1 || h.Handler != "log_append" || h.Key != CaddyScanKey || h.Value != mark || len(r.Match[0].Path) == 0 {
			t.Errorf("scan route = %+v", r)
		}
		for _, p := range r.Match[0].Path {
			if strings.Contains(p, ".well-known") || p[0] != '/' || len(p) < 4 {
				t.Errorf("page %q", p)
			}
		}
	}

	// Nothing published, nothing to log.
	s.Publish = nil
	files, err = RenderCaddy(Input{Settings: s, CaddyTLSLog: true, CaddyRequests: true})
	if err != nil || bytes.Contains(files[HomeCaddyJSON].Content, []byte("requests")) {
		t.Errorf("without hostnames: %v\n%s", err, files[HomeCaddyJSON].Content)
	}
}

// loggers are the names under http.log.access that l takes.
func (l caddyLog) loggers() []string {
	var out []string
	for _, inc := range l.Include {
		out = append(out, strings.TrimPrefix(inc, "http.log.access."))
	}
	return out
}
