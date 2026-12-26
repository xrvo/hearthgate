package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/keys"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

func writeTestFile(t *testing.T, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newTestState(t *testing.T) *state.State {
	t.Helper()
	st, err := state.New()
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func wgConf(t *testing.T, own, peer *state.State) string {
	t.Helper()
	pub, err := keys.Public(peer.EdgePrivate)
	if err != nil {
		t.Fatal(err)
	}
	return "[Interface]\nPrivateKey = " + own.HomePrivate + "\nAddress = 10.210.0.2/30\n\n[Peer]\nPublicKey = " + pub +
		"\nPresharedKey=" + own.Preshared + "\nprivatekey\t=\t" + own.EdgePrivate + "\n"
}

// supportFixture fills a harness's project, web-data and /out with secrets
// in every place they could be and returns them, with a public key that must
// survive.
func supportFixture(t *testing.T, c *configHarness, st *fake.Store) (secrets []string, public string) {
	t.Helper()
	gen := filepath.Join(c.s.dir, "generated")
	data := c.s.state.Name()
	planB, s3 := newTestState(t), newTestState(t)
	for _, k := range []*state.State{planB, s3} {
		secrets = append(secrets, k.HomePrivate, k.EdgePrivate, k.Preshared)
	}
	public, _ = keys.Public(s3.EdgePrivate)

	b, _ := planB.Encode()
	writeTestFile(t, filepath.Join(c.s.dir, "state.json"), string(b)) // flat in the data directory
	writeTestFile(t, filepath.Join(gen, "state.json.bak"), string(b))
	b, _ = s3.Encode()
	writeTestFile(t, filepath.Join(data, "state.json"), string(b))

	// Rendered files, home's and the kept edge ones, and a stray copy
	// of the keys.
	edge := render.Files{render.EdgeNginxConf: {Content: []byte("return \"" + render.EdgeAnswer(strings.Repeat("a", 64)) + "\";\n")}}
	for _, k := range []string{render.EdgeCompose, render.EdgeRules} {
		edge[k] = render.File{Content: []byte("# " + k + "\n")}
	}
	edge[render.EdgeWireGuardConf] = render.File{Content: []byte(wgConf(t, planB, planB))}
	if err := c.s.saveEdgeApplied(edge); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	old := supportOutDirs
	supportOutDirs = []supportDir{{"files/home/wireguard/", filepath.Join(out, "wireguard")}, {"files/home/caddy/", filepath.Join(out, "caddy")}}
	t.Cleanup(func() { supportOutDirs = old })
	writeTestFile(t, filepath.Join(out, "wireguard", "wg0.conf"), wgConf(t, s3, s3))
	writeTestFile(t, filepath.Join(out, "caddy", "caddy.json"), "{}\n")
	writeTestFile(t, filepath.Join(out, "caddy", "notes.txt"), "keys "+s3.HomePrivate+","+s3.Preshared+" "+string(b))

	// The SSH key and the UI's TLS key, as PEM.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	tlsKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	raw := make([]byte, 300)
	rand.Read(raw)
	sshKey := string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: raw}))
	writeTestFile(t, filepath.Join(data, "tls.key"), tlsKey)
	writeTestFile(t, filepath.Join(data, "id_ed25519"), sshKey)
	secrets = append(secrets, hex.EncodeToString(priv.Seed()), base64.StdEncoding.EncodeToString(raw[:48]))
	for _, p := range []string{tlsKey, sshKey} {
		for _, line := range strings.Split(p, "\n") {
			if len(line) > 20 && !strings.HasPrefix(line, "-----") {
				secrets = append(secrets, line)
			}
		}
	}
	pw, err := os.ReadFile(filepath.Join(data, "password"))
	if err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, strings.TrimSpace(string(pw)))
	parts := strings.Split(strings.TrimSpace(string(pw)), "$")
	secrets = append(secrets, parts[len(parts)-1], parts[len(parts)-2])

	// Data files that may hold copies: edge-onedge.json as JSON-escaped text.
	onedge, _ := json.Marshal(map[string]string{"wireguard/wg0.conf": wgConf(t, s3, s3)})
	writeTestFile(t, filepath.Join(data, "edge-onedge.json"), string(onedge))
	writeTestFile(t, filepath.Join(data, "update-check.json"), `{"enabled":true}`)

	// Activity and samples carrying keys in free text.
	now := c.s.now()
	st.AddEvent(monitor.Event{At: now.Add(-time.Hour), Kind: monitor.EventApplied, Message: "pasted " + s3.EdgePrivate + "\n" + sshKey + " " + string(pw)})
	st.AddEvent(monitor.Event{At: now.Add(-2 * time.Hour), Kind: monitor.EventTunnelDown})
	st.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelUp}) // the sample is the 45899 probe now
	st.AddEdge(monitor.EdgeSample{At: now, Installed: true})

	for _, k := range []*state.State{planB, s3} {
		for _, key := range []string{k.HomePrivate, k.EdgePrivate, k.Preshared} {
			raw, _ := base64.StdEncoding.DecodeString(key)
			secrets = append(secrets, hex.EncodeToString(raw), base64.URLEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw))
		}
	}
	return secrets, public
}

// untar returns the archive's files by path under its top directory.
func untar(t *testing.T, b []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		top, rest, _ := strings.Cut(h.Name, "/")
		if !strings.HasPrefix(top, "hearthgate-support-") {
			t.Errorf("entry outside the top directory: %q", h.Name)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if h.Mode != 0o644 {
			t.Errorf("%s: mode %o", h.Name, h.Mode)
		}
		data, _ := io.ReadAll(tr)
		out[rest] = string(data)
	}
}

func TestSupportBundleHoldsNoKeyMaterial(t *testing.T) {
	c, st, _ := p6(t)
	secrets, public := supportFixture(t, c, st)
	secrets = append(secrets, c.token)

	w := c.get("/settings/support/bundle", c.token)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/gzip" ||
		!strings.Contains(w.Header().Get("Content-Disposition"), `filename="hearthgate-support-20260301-120000.tar.gz"`) {
		t.Fatalf("download: %d %v", w.Code, w.Header())
	}
	files := untar(t, w.Body.Bytes())

	var all strings.Builder
	for p, content := range files {
		all.WriteString(p + "\n" + content + "\n")
	}
	for _, s := range secrets {
		if s != "" && strings.Contains(all.String(), s) {
			t.Errorf("the bundle holds secret %q", s)
		}
	}
	if strings.Contains(all.String(), "PRIVATE KEY") {
		t.Errorf("the bundle holds a PEM private key")
	}

	for _, p := range []string{"README.txt", "version.txt", "settings/hearthgate.yml", "status.json", "activity.json",
		"files/edge/wireguard/wg0.conf", "files/edge/nginx/nginx.conf", "files/home/wireguard/wg0.conf", "files/home/caddy/caddy.json",
		"files/home/caddy/notes.txt", "data/update-check.json", "data/edge-onedge.json"} {
		if _, ok := files[p]; !ok {
			t.Errorf("no %s in the bundle; it holds %v", p, keysOf(files))
		}
	}
	for _, p := range []string{"state.json", "id_ed25519", "password", "tls.key"} {
		if files["data/"+p] != supportMarker+"\n" {
			t.Errorf("data/%s = %q, want the marker", p, files["data/"+p])
		}
	}
	for p := range files {
		if strings.Contains(p, "state.json.bak") || strings.HasPrefix(p, "files/") && strings.HasSuffix(p, "state.json") {
			t.Errorf("a secret file was copied: %s", p)
		}
	}
	conf := files["files/home/wireguard/wg0.conf"]
	if !strings.Contains(conf, "PrivateKey = "+supportMarker+"\n") || !strings.Contains(conf, "PresharedKey="+supportMarker+"\n") ||
		!strings.Contains(conf, "PublicKey = "+public+"\n") {
		t.Errorf("wg0.conf not scrubbed as expected, or its public key went too:\n%s", conf)
	}
	if !strings.Contains(files["version.txt"], "Hearthgate dev\n") || !strings.Contains(files["settings/hearthgate.yml"], "edge:") {
		t.Errorf("version or settings:\n%s\n%s", files["version.txt"], files["settings/hearthgate.yml"])
	}
	if !strings.Contains(files["activity.json"], "pasted "+supportMarker) || !strings.Contains(files["activity.json"], `"`+string(monitor.EventTunnelDown)+`"`) {
		t.Errorf("activity:\n%s", files["activity.json"])
	}
	if !strings.Contains(files["status.json"], `"edge_poll"`) || !strings.Contains(files["status.json"], `"tunnel"`) {
		t.Errorf("status:\n%s", files["status.json"])
	}
	for p := range files {
		if p != "README.txt" && !strings.Contains(files["README.txt"], p) {
			t.Errorf("README doesn't list %s", p)
		}
	}

	// Setup-code invalidates HTTP sessions when present, so check its
	// redaction directly through supportEntries.
	codeHash := hashCode("ABCDEFGHJKLMNPQR")
	writeTestFile(t, filepath.Join(c.s.state.Name(), fileSetupCode), codeHash)
	var sawSetupMarker bool
	for _, e := range c.s.supportEntries(httptest.NewRequest("GET", "/settings/support/bundle", nil)) {
		if e.Path == "data/setup-code" && string(e.Content) == supportMarker+"\n" {
			sawSetupMarker = true
		}
		if strings.Contains(string(e.Content), codeHash) {
			t.Errorf("%s leaks setup-code hash", e.Path)
		}
	}
	if !sawSetupMarker {
		t.Error("data/setup-code not redacted in supportEntries")
	}
}

func keysOf(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestSupportPageListsTheContentsBeforeDownload(t *testing.T) {
	c, st, _ := p6(t)
	supportFixture(t, c, st)
	wantContains(t, "/settings", c.body("/settings"), `href="/settings/support"`)
	body := c.body("/settings/support")
	wantContains(t, "/settings/support", body, "version.txt", "settings/hearthgate.yml", "files/home/wireguard/wg0.conf",
		"status.json", "activity.json", "data/state.json", "Left out", "sessions", `href="/settings/support/bundle" download`)

	// The page lists exactly what the download holds.
	files := untar(t, c.get("/settings/support/bundle", c.token).Body.Bytes())
	for p := range files {
		if p != "README.txt" && !strings.Contains(body, ">"+p+"<") {
			t.Errorf("the page doesn't list %s", p)
		}
	}
}

func TestSupportBundleNeedsASession(t *testing.T) {
	c, _, _ := p6(t)
	for _, p := range []string{"/settings/support", "/settings/support/bundle"} {
		if w := c.get(p, ""); w.Code == 200 {
			t.Errorf("%s served without a session", p)
		}
	}
}

// Cover 76-col & truncated PEM blocks, JSON-escaped/URL/HTML/
// unpadded variants & base64-encoded edge-onedge.json Files, and
// multi-root scanning, symlink refusal, corrupt state.json fallback, sess.csrf
// and edge-applied.json in isSupportSecret.
func TestSupportRedactionHardening(t *testing.T) {
	c, st, _ := p6(t)
	data := c.s.state.Name()

	// 1. Two distinct state.json files across s.state and s.dir (no shadowing),
	//    plus a corrupt state.json fallback test below.
	rootA := newTestState(t)
	rootB := newTestState(t)
	bA, _ := rootA.Encode()
	bB, _ := rootB.Encode()
	writeTestFile(t, filepath.Join(data, "state.json"), string(bA))
	writeTestFile(t, filepath.Join(c.s.dir, "state.json"), string(bB))

	// 2. 76-col custom P-256 tls.key (ECDSA PKCS#8 wraps with a short tail line).
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	b64Full := base64.StdEncoding.EncodeToString(ecDER)
	var pem76 strings.Builder
	pem76.WriteString("-----BEGIN PRIVATE KEY-----\n")
	for i := 0; i < len(b64Full); i += 76 {
		pem76.WriteString(b64Full[i:min(i+76, len(b64Full))] + "\n")
	}
	pem76.WriteString("-----END PRIVATE KEY-----\n")
	writeTestFile(t, filepath.Join(data, fileTLSKey), pem76.String())

	// 3. Real edgeOnEdgeRecord (map[string][]byte -> base64 in JSON) holding
	//    an unhashed wg0.conf with a rotated key not in state.json.
	rotated := newTestState(t)
	rawOnEdge, err := json.Marshal(edgeOnEdgeRecord{
		Files: map[string][]byte{
			"wireguard/wg0.conf": []byte(wgConf(t, rotated, rotated)),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(data, fileEdgeOnEdge), string(rawOnEdge))

	// 4. Symlinked data file pointing at filePassword must be skipped.
	if err := os.Symlink(filePassword, filepath.Join(data, updateFile)); err != nil {
		t.Fatal(err)
	}

	// 5. Activity log carrying every tricky leak vector:
	//    - 76-col headerless body line from tls.key
	//    - truncated PEM block (cut off mid-key with 6-char tail, no END)
	//    - JSON-escaped rotated state.json field & \t-separated WireGuard key
	//    - URL-escaped, HTML &#43;-escaped, unpadded base64, and secondary-root key
	//    - the active session's CSRF token
	csrfTok := c.csrf(c.token)
	keyWithPlus := rootA.HomePrivate
	truncTail := "AbCd=="
	truncPEM := "-----BEGIN PRIVATE KEY-----\n" + b64Full[:64] + "\n" + truncTail
	leakMsg := strings.Join([]string{
		"pem76=" + b64Full[:76],
		"pem76tail=" + b64Full[len(b64Full)-12:],
		"trunc=" + truncPEM,
		`json_state={"home_private_key": "` + rotated.HomePrivate + `"}`,
		"wg_tab=PrivateKey\t=\t" + rotated.EdgePrivate,
		"url=" + url.QueryEscape(keyWithPlus),
		"html=" + strings.ReplaceAll(keyWithPlus, "+", "&#43;"),
		"unpadded=" + strings.TrimRight(rootB.EdgePrivate, "="),
		"csrf=" + csrfTok,
	}, "\n")
	st.AddEvent(monitor.Event{At: c.s.now().Add(-time.Minute), Kind: monitor.EventApplied, Message: leakMsg})

	w := c.get("/settings/support/bundle", c.token)
	if w.Code != 200 {
		t.Fatalf("download: %d", w.Code)
	}
	files := untar(t, w.Body.Bytes())

	// Symlinked update-check.json must not appear in the bundle.
	if _, ok := files["data/"+updateFile]; ok {
		t.Errorf("symlinked data/%s was copied into bundle", updateFile)
	}

	// Decoded edge-onedge.json Files must have zero rotated private/preshared keys.
	var gotOnEdge edgeOnEdgeRecord
	if err := json.Unmarshal([]byte(files["data/"+fileEdgeOnEdge]), &gotOnEdge); err != nil {
		t.Fatalf("unmarshal scrubbed edge-onedge.json: %v", err)
	}
	wgDecoded := string(gotOnEdge.Files["wireguard/wg0.conf"])
	for _, secret := range []string{rotated.HomePrivate, rotated.EdgePrivate, rotated.Preshared} {
		if strings.Contains(wgDecoded, secret) {
			t.Errorf("decoded edge-onedge.json leaked %q", secret)
		}
	}

	// Check every file in the bundle for any leaked secret.
	var all strings.Builder
	for p, content := range files {
		all.WriteString(p + "\n" + content + "\n")
	}
	allStr := all.String()
	for name, secret := range map[string]string{
		"pem76 first line":    b64Full[:76],
		"pem76 tail 12 chars": b64Full[len(b64Full)-12:],
		"truncated PEM tail":  truncTail,
		"rotated home key":    rotated.HomePrivate,
		"rotated edge key":    rotated.EdgePrivate,
		"URL-escaped key":     url.QueryEscape(keyWithPlus),
		"unpadded rootB key":  strings.TrimRight(rootB.EdgePrivate, "="),
		"rootB home key":      rootB.HomePrivate,
		"session CSRF token":  csrfTok,
	} {
		if strings.Contains(allStr, secret) {
			t.Errorf("bundle leaked %s (%q)", name, secret)
		}
	}
	if strings.Contains(allStr, "BEGIN PRIVATE KEY") {
		t.Error("bundle leaked truncated PEM header")
	}

	// 6. Corrupt state.json fallback extraction & isSupportSecret(edge-applied.json).
	if !isSupportSecret(fileEdgeApplied) || !isSupportSecret(fileEdgeApplied+".bak") {
		t.Error("isSupportSecret must reject edge-applied.json and backups")
	}
	corruptKey := newTestState(t).HomePrivate
	corruptJSON := `{"version":1,"home_private_key":"` + corruptKey + `","broken":`
	writeTestFile(t, filepath.Join(data, "state.json"), corruptJSON)
	roots := c.s.supportRoots()
	defer func() {
		for _, rt := range roots {
			if rt != c.s.state {
				rt.Close()
			}
		}
	}()
	stored, _ := c.s.readPassword()
	device := newDevice(stored, c.s.now())
	r := httptest.NewRequest("GET", "/settings/support/bundle", nil)
	r.AddCookie(&http.Cookie{Name: deviceCookieName, Value: device})
	needles := c.s.supportNeedles(roots, r)
	if got := string(scrubSupport([]byte("leaked "+device), needles)); strings.Contains(got, device) {
		t.Errorf("the device cookie was not redacted: %q", got)
	}
	scrubbed := string(scrubSupport([]byte("leaked "+corruptKey), needles))
	if strings.Contains(scrubbed, corruptKey) {
		t.Errorf("corrupt state.json fallback missed key: %q", scrubbed)
	}
}

// Before setup is done, Support bundle highlights its own setup-nav item
// and links back to /setup; after setup it uses Settings.
func TestSupportNavAndBackLink(t *testing.T) {
	h := newHarness(t)
	tok := h.claim()
	pre := h.get("/settings/support", tok)
	wantStatus(t, pre, 200)
	body := pre.Body.String()
	wantAll(t, "pre-setup support", body,
		`<a href="/settings/support" aria-current="page">Support bundle</a>`,
		`<a href="/setup">Set up</a> / Support bundle`,
	)
	if strings.Contains(body, `<a href="/settings">Settings</a>`) {
		t.Error("pre-setup support still links Back to Settings")
	}

	markSetUp(t, h.s)
	post := h.get("/settings/support", tok)
	wantStatus(t, post, 200)
	body = post.Body.String()
	wantAll(t, "post-setup support", body,
		`<a href="/settings" aria-current="page">Settings</a>`,
		`<a href="/settings">Settings</a> / Support bundle`,
	)
	if strings.Contains(body, `<a href="/setup">Set up</a>`) {
		t.Error("post-setup support still links Back to Set up")
	}
}
