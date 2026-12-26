package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/xrvo/hearthgate/internal/backup"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

const (
	backupYAML = "edge:\n  address: 198.51.100.7\npublish:\n  photos.example.net: immich-server:2283\n"
	backupPass = "correct horse battery staple"
	knownLine  = "[198.51.100.7]:22 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
)

// backupHarness is a signed-in server whose log is kept, with an /out for
// restores and the edge images set.
type backupHarness struct {
	*configHarness
	logged *bytes.Buffer
	out    string
}

func newBackupHarness(t *testing.T) *backupHarness {
	t.Helper()
	old := backup.Iterations
	backup.Iterations = 1000
	t.Cleanup(func() { backup.Iterations = old })
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "lscr.io/linuxserver/wireguard:1.0.20250521")
	t.Setenv("HEARTHGATE_NGINX_IMAGE", "nginx:1.27-alpine")
	b := &backupHarness{configHarness: newConfigHarness(t, ""), logged: &bytes.Buffer{}, out: t.TempDir()}
	b.s.log = log.New(b.logged, "", 0)
	for _, d := range []string{"wireguard", "caddy"} {
		if err := os.Mkdir(filepath.Join(b.out, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	oldOut := backupOut
	backupOut = b.out
	t.Cleanup(func() { backupOut = oldOut })
	return b
}

// setUp gives the server settings, keys, an SSH key and a pinned host key.
func (b *backupHarness) setUp() {
	b.t.Helper()
	writeTestFile(b.t, filepath.Join(b.s.dir, project.SettingsFile), backupYAML)
	st, _ := newTestState(b.t).Encode()
	writeTestFile(b.t, filepath.Join(b.s.dir, project.StateFile), string(st))
	if _, err := b.s.ensureDeployKey(); err != nil {
		b.t.Fatal(err)
	}
	writeTestFile(b.t, filepath.Join(b.s.state.Name(), project.KnownHostsFile), knownLine)
}

// snapshot is every file under the data directory, web-data and /out.
func (b *backupHarness) snapshot() map[string]string {
	b.t.Helper()
	files := map[string]string{}
	for _, dir := range []string{b.s.dir, b.s.state.Name(), b.out} {
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				data, _ := os.ReadFile(p)
				files[p] = string(data)
			}
			return nil
		})
	}
	return files
}

func (b *backupHarness) download(pass, confirm string) *httptest.ResponseRecorder {
	return b.post("/settings/backup", url.Values{"passphrase": {pass}, "confirm": {confirm}})
}

// upload posts file to the restore form, which opens and holds it.
func (b *backupHarness) upload(file []byte, pass string) *httptest.ResponseRecorder {
	return b.uploadAs(b.csrfToken, "https://"+testHost, file, pass)
}

// uploadAs is upload with the given CSRF token and Origin.
func (b *backupHarness) uploadAs(csrf, origin string, file []byte, pass string) *httptest.ResponseRecorder {
	b.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("csrf", csrf)
	mw.WriteField("passphrase", pass)
	fw, _ := mw.CreateFormFile("backup", "home.hgbackup")
	fw.Write(file)
	mw.Close()
	r := httptest.NewRequest("POST", "https://"+testHost+"/setup/restore", &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.Header.Set("Origin", origin)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: b.token})
	w := httptest.NewRecorder()
	b.s.ServeHTTP(w, r)
	return w
}

// open uploads file and returns the fields of the page that asks.
func (b *backupHarness) open(file []byte) url.Values {
	b.t.Helper()
	wantRedirect(b.t, b.upload(file, backupPass), "/setup/restore/confirm")
	w := b.get("/setup/restore/confirm", b.token)
	wantStatus(b.t, w, http.StatusOK)
	return confirmFields(b.t, w)
}

var confirmField = regexp.MustCompile(`name="(held|current)" value="([^"]+)"`)

func confirmFields(t *testing.T, w *httptest.ResponseRecorder) url.Values {
	t.Helper()
	form := url.Values{}
	for _, m := range confirmField.FindAllStringSubmatch(w.Body.String(), -1) {
		form.Set(m[1], m[2])
	}
	if len(form) != 2 {
		t.Fatalf("the page asks nothing: %v\n%s", form, w.Body)
	}
	return form
}

// restore uploads file and confirms it.
func (b *backupHarness) restore(file []byte) *httptest.ResponseRecorder {
	b.t.Helper()
	return b.post("/setup/restore/confirm", b.open(file))
}

func (b *backupHarness) holding() bool {
	rh := b.s.restoreHold()
	rh.mu.Lock()
	defer rh.mu.Unlock()
	return rh.cur != nil
}

func (b *backupHarness) noPassphraseLogged() {
	b.t.Helper()
	if strings.Contains(b.logged.String(), "horse") {
		b.t.Errorf("the passphrase reached the log:\n%s", b.logged)
	}
}

// makeBackup downloads a backup of a set-up server.
func makeBackup(t *testing.T) (file []byte, from *backupHarness) {
	t.Helper()
	b := newBackupHarness(t)
	b.setUp()
	w := b.download(backupPass, backupPass)
	if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") ||
		w.Header().Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("download: %d %v\n%s", w.Code, w.Header(), w.Body)
	}
	b.noPassphraseLogged()
	return w.Body.Bytes(), b
}

func TestBackupDownload(t *testing.T) {
	file, b := makeBackup(t)
	c, err := backup.Open(file, backupPass)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{project.SettingsFile, project.StateFile, project.SSHKeyFile, project.KnownHostsFile} {
		if len(c.Files[name]) == 0 {
			t.Errorf("the backup has no %s", name)
		}
	}
	if string(c.Files[project.SettingsFile]) != backupYAML {
		t.Errorf("settings: %q", c.Files[project.SettingsFile])
	}

	// The page, and what the form refuses.
	if w := b.get("/settings/backup", b.token); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `action="/settings/backup"`) {
		t.Fatalf("page: %d\n%s", w.Code, w.Body)
	}
	for _, tc := range []struct{ pass, confirm, want string }{
		{"short", "short", "at least 12"},
		{backupPass, backupPass + "!", "differ"},
	} {
		w := b.download(tc.pass, tc.confirm)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), tc.want) || strings.Contains(w.Body.String(), "horse") {
			t.Errorf("%q/%q: %d\n%s", tc.pass, tc.confirm, w.Code, w.Body)
		}
	}
	// Signed in and CSRF.
	if w := b.request("POST", "/settings/backup", b.token, url.Values{"passphrase": {backupPass}, "confirm": {backupPass}}); w.Code != http.StatusForbidden {
		t.Errorf("without CSRF: %d", w.Code)
	}
	if w := b.request("POST", "/settings/backup", "", url.Values{"passphrase": {backupPass}, "confirm": {backupPass}}); w.Code == http.StatusOK {
		t.Errorf("signed out: %d", w.Code)
	}
	b.noPassphraseLogged()
}

func TestBackupNeedsASetup(t *testing.T) {
	b := newBackupHarness(t)
	w := b.download(backupPass, backupPass)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "finish the setup first") {
		t.Fatalf("%d\n%s", w.Code, w.Body)
	}
}

func TestRestoreOnAFreshInstall(t *testing.T) {
	file, from := makeBackup(t)
	b := newBackupHarness(t)
	if w := b.get("/setup/vps", b.token); !strings.Contains(w.Body.String(), `href="/setup/restore"`) {
		t.Errorf("the wizard's first step doesn't offer a restore\n%s", w.Body)
	}
	if w := b.get("/setup/restore", b.token); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `name="held"`) ||
		!strings.Contains(w.Body.String(), `enctype="multipart/form-data"`) {
		t.Fatalf("page: %d\n%s", w.Code, w.Body)
	}

	future := bytes.Clone(file)
	future[len(backup.Magic)] = backup.Version + 1
	flipped := bytes.Clone(file)
	flipped[len(flipped)/2] ^= 0x10
	before := b.snapshot()
	seen := map[string]bool{}
	for _, tc := range []struct {
		name string
		file []byte
		pass string
		code int
		want string
	}{
		{"wrong passphrase", file, "not the right passphrase", 422, "not the one this backup was made with"},
		{"truncated", file[:len(file)-10], backupPass, 422, "cut short"},
		{"flipped byte", flipped, backupPass, 422, "damaged"},
		{"future version", future, backupPass, 422, "newer Hearthgate"},
		{"oversized", make([]byte, backup.MaxSize+1), backupPass, 413, "larger than a backup"},
	} {
		w := b.upload(tc.file, tc.pass)
		body := w.Body.String()
		if w.Code != tc.code || !strings.Contains(body, tc.want) || !strings.Contains(body, "Nothing was written") {
			t.Errorf("%s: %d\n%s", tc.name, w.Code, body)
		}
		if seen[tc.want] {
			t.Errorf("%s: the same message as another failure", tc.name)
		}
		seen[tc.want] = true
		if after := b.snapshot(); !equalFiles(before, after) {
			t.Errorf("%s wrote something", tc.name)
		}
	}

	w := b.restore(file)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Restored") {
		t.Fatalf("restore: %d\n%s", w.Code, w.Body)
	}
	// The data files are the backup's; the home files were rendered.
	for _, f := range backupFiles {
		src, dst := filepath.Join(from.s.dir, f.Name), filepath.Join(b.s.dir, f.Name)
		if f.Web {
			src, dst = filepath.Join(from.s.state.Name(), f.Name), filepath.Join(b.s.state.Name(), f.Name)
		}
		want, _ := os.ReadFile(src)
		got, err := os.ReadFile(dst)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %v %q, want %q", f.Name, err, got, want)
		}
	}
	pubFrom, _ := os.ReadFile(filepath.Join(from.s.state.Name(), project.SSHPublicKeyFile))
	pub, _ := os.ReadFile(filepath.Join(b.s.state.Name(), project.SSHPublicKeyFile))
	if !bytes.Equal(pub, pubFrom) {
		t.Errorf("public key %q, want %q", pub, pubFrom)
	}
	conf, err := os.ReadFile(filepath.Join(b.out, filepath.FromSlash(strings.TrimPrefix(render.HomeWireGuardConf, render.HomePrefix))))
	st, _ := b.s.ops.project().LoadState()
	if err != nil || st == nil || !strings.Contains(string(conf), st.HomePrivate) {
		t.Errorf("home wg0.conf not rendered from the restored keys: %v", err)
	}
	if f, _ := b.s.configEdit().load(); f == nil || !f.Managed() {
		t.Error("the restored settings aren't the UI's own write")
	}
	if body := w.Body.String(); !strings.Contains(body, "pick them up by themselves") || strings.Contains(body, "restart wireguard") {
		t.Errorf("the restore should say home picks up its files by itself\n%s", w.Body)
	}
	b.noPassphraseLogged()
}

// Opening a backup writes nothing and shows its date and hostnames and what it
// replaces; only the confirmation writes, once.
func TestRestoreAsksBeforeItWrites(t *testing.T) {
	file, from := makeBackup(t)
	b := newBackupHarness(t)
	b.setUp()
	writeTestFile(t, filepath.Join(b.s.dir, project.SettingsFile), "edge:\n  address: 203.0.113.9\npublish:\n  wiki.example.org: wiki:80\n")
	b.advance(49 * time.Hour)
	b.token = b.signIn(testPassword) // the old session has expired
	b.csrfToken = b.csrf(b.token)
	before := b.snapshot()

	form := b.open(file)
	body := b.get("/setup/restore/confirm", b.token).Body.String()
	wantAll(t, "the page that asks", body,
		"1 Mar 2026, 12:00 UTC (2 days ago)", "198.51.100.7", "photos.example.net", // the backup's
		"203.0.113.9", "wiki.example.org", // here now
		"Replaced by different keys", "Replaced by the backup’s. The VPS has to accept that key.", "The same as the one here now.",
		"Nothing is written until you restore", "Replace and restore", `action="/setup/restore/cancel"`)
	st, _ := from.s.ops.project().LoadState()
	key, _ := os.ReadFile(filepath.Join(from.s.state.Name(), fileDeployKey))
	for _, secret := range []string{st.HomePrivate, st.EdgePrivate, st.Preshared, strings.Split(string(key), "\n")[1], "PRIVATE KEY", "horse"} {
		if strings.Contains(body, secret) {
			t.Errorf("the page shows a secret: %.12s…", secret)
		}
	}
	if !equalFiles(before, b.snapshot()) {
		t.Fatal("opening a backup wrote something")
	}

	// The confirmation needs the CSRF token.
	wantStatus(t, b.request("POST", "/setup/restore/confirm", b.token, form), http.StatusForbidden)
	if !equalFiles(before, b.snapshot()) {
		t.Fatal("an unconfirmed restore wrote something")
	}
	wantStatus(t, b.post("/setup/restore/confirm", form), http.StatusOK)
	if got := b.readConfig(); got != backupYAML {
		t.Errorf("settings %q", got)
	}
	if b.holding() {
		t.Error("the backup is still held after its restore")
	}
	after := b.snapshot()
	wantStatus(t, b.post("/setup/restore/confirm", form), http.StatusGone)
	wantStatus(t, b.get("/setup/restore/confirm", b.token), http.StatusGone)
	if !equalFiles(after, b.snapshot()) {
		t.Error("a second confirmation wrote something")
	}
	b.noPassphraseLogged()
	if strings.Contains(b.logged.String(), st.HomePrivate) || strings.Contains(b.logged.String(), "PRIVATE KEY") {
		t.Error("a key reached the log")
	}
}

// Confirming counts only for the backup and the files here the page described.
func TestRestoreConfirmNamesWhatWasShown(t *testing.T) {
	file, _ := makeBackup(t)
	st, _ := newTestState(t).Encode()
	other, err := backup.Seal(backup.Contents{Created: time.Date(2025, 1, 2, 3, 4, 0, 0, time.UTC), Files: map[string][]byte{
		project.SettingsFile: []byte("edge:\n  address: 198.51.100.8\npublish:\n  old.example.net: app:80\n"), project.StateFile: st,
	}}, backupPass)
	if err != nil {
		t.Fatal(err)
	}
	b := newBackupHarness(t)
	b.setUp()
	refused := func(name string, form url.Values, want ...string) url.Values {
		t.Helper()
		before := b.snapshot()
		w := b.post("/setup/restore/confirm", form)
		wantStatus(t, w, http.StatusConflict)
		wantAll(t, name, w.Body.String(), append(want, "Nothing was written.")...)
		if !equalFiles(before, b.snapshot()) {
			t.Fatalf("%s: wrote something", name)
		}
		return confirmFields(t, w)
	}

	first := b.open(file)
	b.open(other)
	second := refused("a second upload", first, "Another backup was opened", "old.example.net", "2 Jan 2025, 03:04 UTC")

	for _, change := range []struct{ path, content, want string }{
		{filepath.Join(b.s.dir, project.SettingsFile), "edge:\n  address: 203.0.113.44\n", "203.0.113.44"},
		{filepath.Join(b.s.dir, project.StateFile), "not keys", "Replaced by different keys"},
		{filepath.Join(b.s.state.Name(), fileKnownHosts), "", "Removed: the backup has none."},
		{filepath.Join(b.s.dir, project.SettingsFile), "a second document\n---\nx\n", "Replaced by the backup’s."},
	} {
		writeTestFile(t, change.path, change.content)
		second = refused("changed "+filepath.Base(change.path), second, "changed after this page was shown", change.want)
	}
	second.Del("current")
	second = refused("no fingerprint", second, "changed after this page was shown")
	wantStatus(t, b.post("/setup/restore/confirm", second), http.StatusOK)
	if got := b.readConfig(); !strings.Contains(got, "old.example.net") {
		t.Errorf("settings %q", got)
	}
}

// The opened backup is forgotten on Cancel, after restoreKeep, and when its
// session ends, however it ends; another session never gets it.
func TestOpenedBackupIsForgotten(t *testing.T) {
	file, _ := makeBackup(t)
	for name, end := range map[string]func(b *backupHarness){
		"cancel": func(b *backupHarness) {
			wantRedirect(t, b.post("/setup/restore/cancel", url.Values{}), "/setup/restore")
		},
		"time": func(b *backupHarness) {
			b.advance(restoreKeep - time.Second)
			wantStatus(t, b.get("/setup/restore/confirm", b.token), http.StatusOK)
			b.advance(time.Second)
			wantStatus(t, b.get("/setup/restore/confirm", b.token), http.StatusGone)
		},
		"sign-out": func(b *backupHarness) { b.post("/logout", url.Values{}) },
		"password change": func(b *backupHarness) {
			const next = "another long password"
			w := b.post("/password", url.Values{"current": {testPassword}, "password": {next}, "confirm": {next}})
			c := sessionCookie(w)
			if c == nil {
				t.Fatalf("password: %d\n%s", w.Code, w.Body)
			}
			wantStatus(t, b.get("/setup/restore/confirm", c.Value), http.StatusGone)
		},
		"idle session": func(b *backupHarness) {
			b.advance(sessionIdle)
			b.s.endAll(b.s.sessions.sweep())
		},
	} {
		b := newBackupHarness(t)
		form := b.open(file)
		before := b.snapshot()
		if !b.holding() {
			t.Fatalf("%s: nothing held", name)
		}
		end(b)
		if b.holding() {
			t.Errorf("%s: the backup is still held", name)
		}
		if w := b.post("/setup/restore/confirm", form); w.Code == http.StatusOK {
			t.Errorf("%s: restored a forgotten backup", name)
		}
		if after := b.snapshot(); after[filepath.Join(b.s.dir, project.SettingsFile)] != before[filepath.Join(b.s.dir, project.SettingsFile)] {
			t.Errorf("%s: wrote settings", name)
		}
	}

	// Another session: it can't see or confirm the backup, and one it opens
	// takes the only place.
	b := newBackupHarness(t)
	form := b.open(file)
	mine, mineCSRF := b.token, b.csrfToken
	b.token = b.signIn(testPassword)
	b.csrfToken = b.csrf(b.token)
	wantStatus(t, b.get("/setup/restore/confirm", b.token), http.StatusGone)
	wantStatus(t, b.post("/setup/restore/confirm", form), http.StatusGone)
	b.post("/setup/restore/cancel", url.Values{})
	wantStatus(t, b.get("/setup/restore/confirm", mine), http.StatusOK)
	b.open(file)
	b.token, b.csrfToken = mine, mineCSRF
	wantStatus(t, b.post("/setup/restore/confirm", form), http.StatusGone)

	// A session that is already gone holds nothing.
	b.s.holdBackup("gone", &restored{})
	if b.holding() {
		t.Error("held a backup for a session that has ended")
	}
}

func TestConfirmListsAreCapped(t *testing.T) {
	c := &config.Settings{}
	for i := range restoreHostsShown + 7 {
		c.Publish = append(c.Publish, config.Published{Hostname: fmt.Sprintf("h%d.example.net", i)})
	}
	if sum := summarize(c); len(sum.Hosts) != restoreHostsShown || sum.More != 7 {
		t.Errorf("%d hostnames and %d more", len(sum.Hosts), sum.More)
	}
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	for made, want := range map[time.Time]string{
		now.Add(-3 * time.Hour):  "1 Mar 2026, 09:00 UTC (3 h ago)",
		now.Add(-24 * time.Hour): "28 Feb 2026, 12:00 UTC (1 day ago)",
		now.Add(time.Hour):       "1 Mar 2026, 13:00 UTC (later than the clock here)",
		now.AddDate(0, 0, -400):  "25 Jan 2025, 12:00 UTC (400 days ago)",
	} {
		if got := madeText(made, now); got != want {
			t.Errorf("madeText = %q, want %q", got, want)
		}
	}
}

// A body over the server's cap gets the size message, not the CSRF
// refusal; another site's upload is still refused first, and a small one
// without the token is refused. None writes anything.
func TestRestoreUploadIsCapped(t *testing.T) {
	b := newBackupHarness(t)
	big := make([]byte, maxBodyBytes+1)
	origin := "https://" + testHost
	for _, tc := range []struct {
		name, csrf, origin string
		file               []byte
		code               int
		want               string
	}{
		{"over the cap", b.csrfToken, origin, big, 413, "larger than Hearthgate takes"},
		{"over the cap, no token", "", origin, big, 413, "Nothing was changed"},
		{"over the cap, another site", b.csrfToken, "https://evil.example", big, 403, "didn&#39;t come from this page"},
		{"small, wrong token", "not-the-token", origin, []byte("x"), 403, "didn&#39;t come from this page"},
		{"small, another site", b.csrfToken, "https://evil.example", []byte("x"), 403, "didn&#39;t come from this page"},
	} {
		w := b.uploadAs(tc.csrf, tc.origin, tc.file, backupPass)
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s: %d\n%s", tc.name, w.Code, w.Body)
		}
		if _, err := os.Stat(filepath.Join(b.s.dir, project.SettingsFile)); err == nil {
			t.Fatalf("%s: wrote settings", tc.name)
		}
	}
}

func equalFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// The stored hearthgate.yml is the pages' document, with edge.ssh as
// user@host and an agent's listen port; a backup of it passes the restore
// check and carries over to the settings.
func TestCheckRestoreReadsTheStoredDocument(t *testing.T) {
	file, _ := makeBackup(t)
	c, err := backup.Open(file, backupPass)
	if err != nil {
		t.Fatal(err)
	}
	c.Files[project.SettingsFile] = []byte("edge:\n  address: 198.51.100.7\n  ssh:\n    user: hearthgate\npublish:\n  photos.example.net: immich-server:2283\n" +
		"agents:\n  beszel:\n    target: beszel-agent:45876\n    port: 45801\n")
	rs, err := checkRestore(c)
	if err != nil {
		t.Fatal(err)
	}
	if s := rs.parsed; s.Edge.SSH == nil || s.Edge.SSH.User != "hearthgate" || len(s.Agents) != 1 || s.Agents[0].Port != 45801 {
		t.Errorf("parsed: %+v", s)
	}
}

// Restoring a backup that omits SSH key or known_hosts removes
// pre-existing id_ed25519, id_ed25519.pub, known_hosts, edge marks and any
// cached SSH test (on both fresh installs and existing ones).
func TestRestoreClearsOmittedSSHAndStaleState(t *testing.T) {
	st, err := newTestState(t).Encode()
	if err != nil {
		t.Fatal(err)
	}
	noSSHBackup, err := backup.Seal(backup.Contents{
		Created: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
		Hearth:  "dev",
		Files: map[string][]byte{
			project.SettingsFile: []byte(backupYAML),
			project.StateFile:    st,
		},
	}, backupPass)
	if err != nil {
		t.Fatal(err)
	}

	// Replace over an existing install that has SSH key, known_hosts, edge
	// marks and a passed sshTest.
	b := newBackupHarness(t)
	b.setUp()
	writeTestFile(t, filepath.Join(b.s.state.Name(), fileEdgeCopied), `{"files":{}}`)
	writeTestFile(t, filepath.Join(b.s.state.Name(), fileEdgeOnEdge), `{"files":{}}`)
	b.s.edge().setTest(&sshTest{ID: 1, Target: "u@198.51.100.7", Port: 22, Done: true, Passed: true})

	if w := b.restore(noSSHBackup); w.Code != http.StatusOK {
		t.Fatalf("restore: %d\n%s", w.Code, w.Body)
	}
	for _, gone := range []string{fileDeployKey, fileDeployPublic, fileKnownHosts, fileEdgeCopied, fileEdgeOnEdge} {
		if _, err := b.s.state.Lstat(gone); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s survived restore without it: %v", gone, err)
		}
	}
	if b.s.edge().getTest() != nil {
		t.Error("pre-restore sshTest survived restore")
	}

	// Fresh install already has id_ed25519 from newServer; restoring a backup
	// without it removes the fresh install's key too.
	fresh := newBackupHarness(t)
	if _, err := fresh.s.state.Lstat(fileDeployKey); err != nil {
		t.Fatalf("expected newServer deploy key: %v", err)
	}
	if w := fresh.restore(noSSHBackup); w.Code != http.StatusOK {
		t.Fatalf("fresh restore: %d\n%s", w.Code, w.Body)
	}
	for _, gone := range []string{fileDeployKey, fileDeployPublic} {
		if _, err := fresh.s.state.Lstat(gone); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("fresh %s survived restore: %v", gone, err)
		}
	}
}

// beginExclusive blocks both opsState.start (Apply/SSH ops) and
// a concurrent restore so neither can interleave or overwrite with a stale
// plan.
func TestRestoreExclusiveBlocksConcurrentApplyAndRestore(t *testing.T) {
	file, _ := makeBackup(t)
	b := newBackupHarness(t)
	release, err := b.s.ops.beginExclusive(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !b.s.ops.running() {
		t.Error("ops.running() = false during beginExclusive")
	}
	if _, err := b.s.ops.start(opSpec{Kind: "apply", Title: "Apply"}); !errors.Is(err, errBusy) {
		t.Errorf("ops.start during restore: %v, want errBusy", err)
	}
	w := b.restore(file)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Another operation is running") {
		t.Errorf("concurrent restore: %d\n%s", w.Code, w.Body)
	}
	release()
	if b.s.ops.running() {
		t.Error("ops.running() still true after release")
	}
	if w := b.restore(file); w.Code != http.StatusOK {
		t.Errorf("restore after release: %d\n%s", w.Code, w.Body)
	}
}

// checkRestore rejects unknown files, missing required files, non-ed25519
// SSH keys and invalid known_hosts lines.
func TestCheckRestoreRejectsInvalidContents(t *testing.T) {
	st, _ := newTestState(t).Encode()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaBlock, err := ssh.MarshalPrivateKey(rsaKey, "")
	if err != nil {
		t.Fatal(err)
	}
	base := func() *backup.Contents {
		return &backup.Contents{
			Files: map[string][]byte{
				project.SettingsFile: []byte(backupYAML),
				project.StateFile:    st,
			},
		}
	}
	cases := map[string]func(*backup.Contents){
		"missing state":   func(c *backup.Contents) { delete(c.Files, project.StateFile) },
		"unknown file":    func(c *backup.Contents) { c.Files["password"] = []byte("x") },
		"rsa ssh key":     func(c *backup.Contents) { c.Files[project.SSHKeyFile] = pem.EncodeToMemory(rsaBlock) },
		"bad known_hosts": func(c *backup.Contents) { c.Files[project.KnownHostsFile] = []byte("not a host key\n") },
	}
	for name, mutate := range cases {
		c := base()
		mutate(c)
		if _, err := checkRestore(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A restore whose Prepare fails leaves an active wizard's caddy-hold
// intact; a succeeding restore renders caddy.json without the hold and drops
// caddy-hold only after Prepare/ApplyPlan succeed.
func TestRestorePreservesCaddyHoldOnPrepareFailure(t *testing.T) {
	st, err := newTestState(t).Encode()
	if err != nil {
		t.Fatal(err)
	}
	dnsBackup, err := backup.Seal(backup.Contents{
		Created: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
		Hearth:  "dev",
		Files: map[string][]byte{
			project.SettingsFile: []byte("edge:\n  address: vps.example.net\npublish:\n  photos.example.net: immich-server:2283\n"),
			project.StateFile:    st,
		},
	}, backupPass)
	if err != nil {
		t.Fatal(err)
	}

	b := newBackupHarness(t)
	writeTestFile(t, filepath.Join(b.s.state.Name(), fileWizardRun), "1\n")
	if err := b.s.ops.project().HoldCaddy(); err != nil {
		t.Fatal(err)
	}

	failDNS := true
	b.s.wizard().lookup = func(context.Context, string) ([]string, error) {
		if failDNS {
			return nil, errors.New("dns down")
		}
		return []string{"198.51.100.7"}, nil
	}
	w := b.restore(dnsBackup)
	if w.Code != http.StatusConflict {
		t.Fatalf("failed Prepare: status %d, want 409\n%s", w.Code, w.Body)
	}
	if _, err := os.Lstat(filepath.Join(b.s.dir, project.CaddyHoldFile)); err != nil {
		t.Fatalf("caddy-hold was removed before Prepare succeeded: %v", err)
	}
	if !b.s.ops.project().CaddyHeld() {
		t.Fatal("CaddyHeld() = false after failed Prepare")
	}
	if _, err := b.s.state.Lstat(fileWizardRun); err != nil {
		t.Fatalf("wizard-run was removed before Prepare succeeded: %v", err)
	}

	// Once Prepare succeeds, caddy.json is rendered without the hold and both
	// caddy-hold and wizard-run are gone.
	failDNS = false
	b.s.ops.dropResolveCache()
	if w := b.restore(dnsBackup); w.Code != http.StatusOK {
		t.Fatalf("succeeding restore: %d\n%s", w.Code, w.Body)
	}
	if _, err := os.Lstat(filepath.Join(b.s.dir, project.CaddyHoldFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("caddy-hold survived restore: %v", err)
	}
	if _, err := b.s.state.Lstat(fileWizardRun); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("wizard-run survived restore: %v", err)
	}
	caddyData, err := os.ReadFile(filepath.Join(b.out, filepath.FromSlash(strings.TrimPrefix(render.HomeCaddyJSON, render.HomePrefix))))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(caddyData, []byte(`"disable_certificates": true`)) {
		t.Errorf("restored caddy.json still holds certificates back")
	}
}

// Restore clears caddy-kick (and renders caddy.json without the old kick
// @id), the kick state, the wizard, cached edge status/logs, and stops/clears any
// active Follow run.
func TestRestoreClearsCaddyKickWizardEdgeAndFollow(t *testing.T) {
	file, _ := makeBackup(t)
	b := newBackupHarness(t)
	b.setUp()

	// Seed every pre-restore piece of state.
	writeTestFile(t, filepath.Join(b.s.dir, project.CaddyKickFile), "1797162699\n")
	k := b.s.kicks()
	k.mu.Lock()
	k.lastAuto = b.s.now()
	k.mu.Unlock()
	b.s.wizard().d.Addr = "203.0.113.99"
	b.s.edge().setStatus(&edgeStatus{At: b.s.now(), Running: map[string]bool{"nginx": true}})
	b.s.edge().mu.Lock()
	b.s.edge().logs = &edgeLogs{Service: "nginx", Lines: []string{"old line"}}
	b.s.edge().mu.Unlock()

	// Start an active follow loop (with a blocked/fast fake logs step).
	fastFollow(t)
	b.s.edge().steps.logs = func(ctx context.Context, _ *remote.Client, _ *config.Settings, _ string, _ int, p project.Progress) error {
		p.Emit(project.Event{Kind: project.EventLog, Edge: true, Text: "pre-restore log"})
		return nil
	}
	if !b.s.follow().start(b.s, "nginx", idOf(b.token)) {
		t.Fatal("follow().start returned false")
	}

	if w := b.restore(file); w.Code != http.StatusOK {
		t.Fatalf("restore: %d\n%s", w.Code, w.Body)
	}
	// Follow goroutine must stop promptly and its kept lines be cleared.
	done := make(chan struct{})
	go func() {
		b.s.follow().wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("followLoop did not stop on restore")
	}
	if v := b.s.follow().view(b.s, ""); v.Active || len(v.Lines) != 0 {
		t.Errorf("follow state survived restore: %+v", v)
	}
	if _, err := os.Lstat(filepath.Join(b.s.dir, project.CaddyKickFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("caddy-kick survived restore: %v", err)
	}
	caddyData, err := os.ReadFile(filepath.Join(b.out, filepath.FromSlash(strings.TrimPrefix(render.HomeCaddyJSON, render.HomePrefix))))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(caddyData, []byte(render.CaddyKickPrefix)) {
		t.Errorf("restored caddy.json still carries pre-restore kick @id")
	}
	b.s.parts.mu.Lock()
	kicks, wz := b.s.parts.kicks, b.s.parts.wizard
	b.s.parts.mu.Unlock()
	if kicks != nil {
		t.Error("kick state survived restore")
	}
	if wz != nil {
		t.Error("wizard survived restore")
	}
	es := b.s.edge()
	es.mu.Lock()
	hasStatus, hasLogs, hasTest := es.status != nil, es.logs != nil, es.test != nil
	es.mu.Unlock()
	if hasStatus || hasLogs || hasTest {
		t.Errorf("edge state survived restore: status=%v logs=%v test=%v", hasStatus, hasLogs, hasTest)
	}
}

// Before setup is done, Backup highlights its own setup-nav item and links
// back to /setup instead of /settings; after setup it uses Settings.
func TestBackupNavAndBackLink(t *testing.T) {
	b := newBackupHarness(t)
	pre := b.get("/settings/backup", b.token)
	wantStatus(t, pre, http.StatusOK)
	body := pre.Body.String()
	wantAll(t, "pre-setup backup", body,
		`<a href="/settings/backup" aria-current="page">Backup</a>`,
		`<a href="/setup">Set up</a> / Backup`,
	)
	if strings.Contains(body, `<a href="/settings">Settings</a>`) {
		t.Error("pre-setup backup still links Back to Settings")
	}

	b.setUp()
	post := b.get("/settings/backup", b.token)
	wantStatus(t, post, http.StatusOK)
	body = post.Body.String()
	wantAll(t, "post-setup backup", body,
		`<a href="/settings" aria-current="page">Settings</a>`,
		`<a href="/settings">Settings</a> / Backup`,
	)
	if strings.Contains(body, `<a href="/setup">Set up</a>`) {
		t.Error("post-setup backup still links Back to Set up")
	}
}
