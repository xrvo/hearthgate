package main

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/remote/remotetest"
)

var trustTokenRE = regexp.MustCompile(`name="test" value="([^"]+)"`)

// trustToken is the test token in the "It matches: trust it" form of body.
func trustToken(t *testing.T, body string) string {
	t.Helper()
	m := trustTokenRE.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("the page has no trust form with a test token:\n%s", body)
	}
	return m[1]
}

// fakeCapture is the connection test's first contact with a VPS whose host
// key is the known_hosts line line: that key, pinned when c's known_hosts
// pins it for c's address, as remote.CaptureHostKey reports it.
func fakeCapture(c *remote.Client, line string) (*remote.HostKey, error) {
	_, _, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
	if err != nil {
		return nil, err
	}
	_, host, _ := strings.Cut(c.Target, "@")
	hk := remote.DescribeHostKey(host, c.Port, key)
	known, _ := os.ReadFile(c.KnownHosts)
	for _, k := range remote.PinnedKeys(known, host, c.Port) {
		if bytes.Equal(k.Marshal(), key.Marshal()) {
			hk.Pinned = true
		}
	}
	return hk, nil
}

// fpOf is a known_hosts line's key as the page shows it.
func fpOf(t *testing.T, line string) string {
	t.Helper()
	_, _, key, _, _, err := ssh.ParseKnownHosts([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return "ED25519 " + ssh.FingerprintSHA256(key)
}

// knownHosts is Hearthgate's known_hosts, in its data folder.
func (e *edgeHarness) knownHosts() string {
	e.t.Helper()
	data, err := e.s.readKnownHosts()
	if err != nil {
		e.t.Fatal(err)
	}
	return string(data)
}

const edgeTestHostKey2 = "198.51.100.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1"

// edgeTestHostKey3 is a third key for the VPS: pinned before a test, it
// makes the key the test sees a changed one.
const edgeTestHostKey3 = "198.51.100.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFpZWFdWVVRTUlFQT05NTEtKSUhHRkVEQ0JBOTg3NjU0"

// pin makes known_hosts the one line line.
func (e *edgeHarness) pin(line string) {
	e.t.Helper()
	if err := writeFileAtomic(e.s.state, fileKnownHosts, []byte(line+"\n"), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

// Hearthgate's key is made when the server starts, in its data folder, as
// OpenSSH writes one (ssh.MarshalPrivateKey), and the page shows its
// authorized_keys line.
func TestSSHKeyMadeAtFirstStart(t *testing.T) {
	e := newEdgeHarness(t, false)
	fi, err := e.s.state.Stat(fileDeployKey)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key: %v %v", fi, err)
	}
	f, _ := e.s.state.Open(fileDeployKey)
	data, _ := io.ReadAll(f)
	f.Close()
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil || !bytes.HasPrefix(data, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")) {
		t.Fatalf("not an OpenSSH private key: %v", err)
	}
	k, err := e.s.readDeployKey()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " " + deployKeyComment
	if k.Line != want || k.Fingerprint != "ED25519 "+ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Errorf("public half %q %q, want %q", k.Line, k.Fingerprint, want)
	}
	if again, err := e.s.ensureDeployKey(); err != nil || again != k {
		t.Errorf("a second call made a new key: %v", err)
	}
	if body := e.page("?setup=1&user=ubuntu"); !strings.Contains(body, htmlText(k.Line)) || !strings.Contains(body, "authorized_keys") {
		t.Errorf("the setup doesn't show the authorized_keys line:\n%s", body)
	}
}

// The whole test through the real client, against an SSH server in the test
// standing in for the VPS: on first contact the test pins the host key in
// known_hosts in the data folder, then signs in with Hearthgate's key and
// runs the preflight, in the same run, with no step to trust the key.
func TestSSHTestThroughTheRealClient(t *testing.T) {
	e := newEdgeHarness(t, false)
	k, err := e.s.readDeployKey()
	if err != nil {
		t.Fatal(err)
	}
	authorized, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Line))
	if err != nil {
		t.Fatal(err)
	}
	srv := remotetest.New(t, func(cmd string, _ io.Reader, stdout, _ io.Writer) int {
		if strings.Contains(cmd, "echo ::docker") {
			io.WriteString(stdout, "::docker\n27.0.1\n::compose\n2.29.1\n::listen\ntcp 0.0.0.0:22\n")
		}
		return 0
	}, remotetest.Options{RSA: true, Authorized: authorized})
	old := remote.DialContext
	remote.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "198.51.100.7:22" {
			t.Errorf("dialled %s", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port)))
	}
	t.Cleanup(func() {
		remote.DialContext = old
		(&remote.Client{Target: edgeTestTarget, Port: 22}).Disconnect()
	})
	real := defaultEdgeSteps()
	e.s.edge().steps.capture, e.s.edge().steps.preflight = real.capture, real.preflight

	if r := e.postOp("/edge/ssh/test", url.Values{"user": {"ubuntu"}}); !r.OK {
		t.Fatalf("first contact: %+v %v", r.Result, r.Lines)
	}
	if got, want := e.knownHosts(), remote.HostKeyLine("198.51.100.7", 22, srv.HostKey)+"\n"; got != want {
		t.Errorf("known_hosts %q, want %q (ED25519 first)", got, want)
	}
	body := e.page("")
	fp := "ED25519 " + ssh.FingerprintSHA256(srv.HostKey)
	if !strings.Contains(body, "Pinned the VPS’s host key <span class=\"mono wrap\">"+htmlText(fp)) || trustTokenRE.MatchString(body) {
		t.Errorf("the pinned key isn't shown as information, or a trust step is:\n%s", body)
	}
	if srv.Logins() != 1 {
		t.Errorf("%d logins", srv.Logins())
	}
	if cmds := srv.Commands(); len(cmds) != 1 || !strings.Contains(cmds[0], "echo ::docker") {
		t.Errorf("ran %q", cmds)
	}
	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?msg=ssh-on")
}

// Every client the web UI makes is strict, and reads the key and known_hosts
// from the data folder.
func TestWebClientsAreStrict(t *testing.T) {
	e := newEdgeHarness(t, true)
	cfg, err := readConfig(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	check := func(what string, c *remote.Client) {
		t.Helper()
		if c.KnownHosts != e.s.knownHostsPath() || c.KeyDir != e.s.state.Name() {
			t.Errorf("%s: known_hosts %q, keys %q", what, c.KnownHosts, c.KeyDir)
		}
	}
	check("operations", e.s.client(cfg))
	// The apply path and the edge poller take theirs from this project.
	check("project", e.s.ops.project().Client(cfg, e.s.ops.keys(), nil))
	var got []*remote.Client
	var mu sync.Mutex
	e.s.edge().steps.compose = func(ctx context.Context, c *remote.Client, cfg *config.Settings, p project.Progress, action string) error {
		mu.Lock()
		got = append(got, c)
		mu.Unlock()
		return nil
	}
	e.postOp("/edge/restart", nil)
	mu.Lock()
	defer mu.Unlock()
	if len(got) == 0 {
		t.Fatal("no operation ran")
	}
	for _, c := range got {
		check("an operation", c)
	}
}

// A test that stops early, by a panic here, still finishes, as not passed.
func TestSSHTestFinishesWhenItStopsEarly(t *testing.T) {
	e := newEdgeHarness(t, false)
	e.capture = func(*remote.Client) (*remote.HostKey, error) { panic("boom") }
	r := e.postOp("/edge/ssh/test", url.Values{"user": {"ubuntu"}})
	if r.OK {
		t.Error("a test that panicked ended OK")
	}
	test := e.s.edge().getTest()
	if test == nil || !test.Done || test.Passed || test.Err == "" {
		t.Fatalf("test: %+v", test)
	}
	if body := e.page(""); strings.Contains(body, "Testing the connection to") || !strings.Contains(body, "didn’t pass") {
		t.Errorf("the page still says the test runs:\n%s", body)
	}
}

// newKeyTest runs a test against a VPS presenting key.
func (e *edgeHarness) newKeyTest(key string) {
	e.t.Helper()
	e.hostKey = key
	if r := e.postOp("/edge/ssh/test", url.Values{"user": {"ubuntu"}}); !r.OK {
		e.t.Fatalf("test: %+v", r.Result)
	}
}

// "It matches" on a page whose key was replaced by a later test trusts
// nothing.
func TestSSHTrustNeedsTheTestThatWasShown(t *testing.T) {
	e := newEdgeHarness(t, false)
	e.pin(edgeTestHostKey3)
	e.newKeyTest(edgeTestHostKey)
	old := trustToken(t, e.page(""))
	e.newKeyTest(edgeTestHostKey2)
	fresh := trustToken(t, e.page(""))
	if old == fresh {
		t.Fatal("two tests of different keys share a token")
	}

	wantRedirect(t, e.post("/edge/ssh/trust", url.Values{"test": {old}}), "/edge?setup=1&msg=stale-test")
	wantRedirect(t, e.post("/edge/ssh/trust", nil), "/edge?setup=1&msg=stale-test")
	if got := e.knownHosts(); got != edgeTestHostKey3+"\n" {
		t.Fatalf("a stale click trusted %q", got)
	}
	if body := e.page("?setup=1&msg=stale-test"); !strings.Contains(body, "nothing was trusted") {
		t.Errorf("no message:\n%s", body)
	}
	wantRedirect(t, e.post("/edge/ssh/trust", url.Values{"test": {fresh}}), "/edge?setup=1&msg=trusted")
	if got := e.knownHosts(); got != edgeTestHostKey2+"\n" {
		t.Errorf("known_hosts: %q", got)
	}
	// A second click on the same form is harmless.
	wantRedirect(t, e.post("/edge/ssh/trust", url.Values{"test": {fresh}}), "/edge?setup=1&msg=trusted")
	if got := e.knownHosts(); got != edgeTestHostKey2+"\n" {
		t.Errorf("known_hosts after a second click: %q", got)
	}
}

// A VPS whose key differs from the pinned one is not signed in to: the new
// key is shown beside the old for the user to compare, and trusting it
// replaces the old line, keeping other hosts' lines.
func TestSSHChangedHostKeyAsksAgain(t *testing.T) {
	e := newEdgeHarness(t, false)
	other := "[vps.example]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
	if err := writeFileAtomic(e.s.state, fileKnownHosts, []byte(other+edgeTestHostKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.newKeyTest(edgeTestHostKey2)
	for _, c := range e.callList() {
		if strings.HasPrefix(c, "preflight") {
			t.Fatal("signed in to a host with a changed key")
		}
	}
	body := e.page("")
	if !strings.Contains(body, "A different host key") || !strings.Contains(body, htmlText(fpOf(t, edgeTestHostKey))) ||
		!strings.Contains(body, htmlText(fpOf(t, edgeTestHostKey2))) {
		t.Fatalf("the change isn't shown:\n%s", body)
	}
	wantRedirect(t, e.post("/edge/ssh/trust", url.Values{"test": {trustToken(t, body)}}), "/edge?setup=1&msg=trusted")
	if got := e.knownHosts(); got != other+edgeTestHostKey2+"\n" {
		t.Errorf("known_hosts: %q", got)
	}
}

// Cancelling a test that is still running is not undone when it finishes.
func TestSSHCancelSticksWhileTheTestRuns(t *testing.T) {
	e := newEdgeHarness(t, false)
	started, release := make(chan struct{}), make(chan struct{})
	e.capture = func(c *remote.Client) (*remote.HostKey, error) {
		close(started)
		<-release
		return fakeCapture(c, edgeTestHostKey)
	}
	if w := e.post("/edge/ssh/test", url.Values{"user": {"ubuntu"}}); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the test never started")
	}
	if tt := e.s.edge().getTest(); tt == nil || tt.Done {
		t.Fatalf("test: %+v", tt)
	}
	wantRedirect(t, e.post("/edge/ssh/cancel", nil), "/edge")
	close(release)
	e.s.ops.wg.Wait()
	if tt := e.s.edge().getTest(); tt != nil {
		t.Errorf("the finished test came back after Cancel: %+v", tt)
	}
	// A cancelled first contact pins nothing.
	if got := e.knownHosts(); got != "" {
		t.Errorf("a cancelled test pinned %q", got)
	}
	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?setup=1&msg=test-first")
}

// Key rotation was removed (plan C decision 12): the route is gone, the keys
// stay, and the Edge page offers nothing of it.
func TestNoKeyRotation(t *testing.T) {
	e := newEdgeHarness(t, false)
	before := e.savedState()
	if w := e.post("/edge/rotate", url.Values{"confirm": {"rotate"}}); w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /edge/rotate: %d\n%s", w.Code, w.Body)
	}
	if after := e.savedState(); *after != *before {
		t.Error("the keys changed")
	}
	if body := e.page(""); strings.Contains(body, "/edge/rotate") || strings.Contains(body, "Rotat") {
		t.Error("the Edge page still offers key rotation")
	}
}

// SR1: pinHostKey strips only the matching host from a comma-separated line,
// preserving co-listed hosts, comments and @marker lines.
func TestPinHostKeyPreservesColistedHostsAndComments(t *testing.T) {
	e := newEdgeHarness(t, false)
	_, _, key, _, _, err := ssh.ParseKnownHosts([]byte(edgeTestHostKey2))
	if err != nil {
		t.Fatal(err)
	}
	_, keyPart, _ := strings.Cut(edgeTestHostKey, " ")
	initial := "# header comment\n" +
		"@revoked 203.0.113.9 " + keyPart + "\n" +
		"other.example,198.51.100.7 " + keyPart + "\n" +
		"[198.51.100.7]:22 " + keyPart + "\n"
	if err := writeFileAtomic(e.s.state, fileKnownHosts, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.s.pinHostKey("198.51.100.7", 22, key); err != nil {
		t.Fatal(err)
	}
	got := e.knownHosts()
	for _, want := range []string{
		"# header comment\n",
		"@revoked 203.0.113.9 " + keyPart + "\n",
		"other.example " + keyPart + "\n",
		edgeTestHostKey2 + "\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("known_hosts missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "other.example,198.51.100.7") || strings.Contains(got, "[198.51.100.7]:22") {
		t.Errorf("old host entry survived:\n%s", got)
	}
}

// SR1: invalid or out-of-range port query parameters never reach AuthCmd.
func TestSetupViewIgnoresInvalidPortQuery(t *testing.T) {
	e := newEdgeHarness(t, false)
	for _, bad := range []string{"-1", "0", "65536", "999999", "abc"} {
		body := e.page("?setup=1&user=ubuntu&port=" + bad)
		if strings.Contains(body, "-p "+bad) {
			t.Errorf("port=%s reached AuthCmd:\n%s", bad, body)
		}
	}
}

// SR1: concurrent trustTest and cancel never pin a cancelled test's
// changed key.
func TestTrustTestSerializedWithCancel(t *testing.T) {
	e := newEdgeHarness(t, false)
	for range 20 {
		e.pin(edgeTestHostKey3)
		e.newKeyTest(edgeTestHostKey)
		tok := e.s.edge().getTest().Token()
		start := make(chan struct{})
		var wg sync.WaitGroup
		var trustErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			trustErr = e.s.trustTest(tok)
		}()
		go func() {
			defer wg.Done()
			<-start
			e.s.edge().setTest(nil)
		}()
		close(start)
		wg.Wait()
		kh := e.knownHosts()
		if trustErr != nil && kh != edgeTestHostKey3+"\n" {
			t.Fatalf("trustTest failed (%v) yet wrote known_hosts %q", trustErr, kh)
		}
		if trustErr == nil && kh != edgeTestHostKey+"\n" {
			t.Fatalf("trustTest succeeded yet known_hosts = %q", kh)
		}
	}
}

// SC4: ensureDeployKey verifies id_ed25519 is a regular file before accepting
// an existing id_ed25519.pub.
func TestEnsureDeployKeyRequiresRegularPrivateKey(t *testing.T) {
	e := newEdgeHarness(t, false)
	if _, err := e.s.ensureDeployKey(); err != nil {
		t.Fatalf("initial ensureDeployKey: %v", err)
	}
	// Removing the private key while .pub stays must return an error.
	if err := e.s.state.Remove(fileDeployKey); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ensureDeployKey(); err == nil || !strings.Contains(err.Error(), fileDeployKey) {
		t.Fatalf("ensureDeployKey without private key = %v, want error naming %s", err, fileDeployKey)
	}
	// A non-regular id_ed25519 (directory) must also be rejected.
	if err := e.s.state.Mkdir(fileDeployKey, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ensureDeployKey(); err == nil || !strings.Contains(err.Error(), fileDeployKey) {
		t.Fatalf("ensureDeployKey with directory private key = %v, want error", err)
	}
}

// SC4: sshOn refuses a cached test whose implicit host (Host == "") no longer
// matches edge.address, while still accepting a test with an explicit Host.
func TestSSHOnRejectsStaleEdgeAddress(t *testing.T) {
	e := newEdgeHarness(t, false)
	e.preflight = func(*remote.Client) []project.Finding {
		return []project.Finding{{Status: project.StatusOK, Message: "ok"}}
	}
	if r := e.postOp("/edge/ssh/test", url.Values{"user": {"ubuntu"}}); !r.OK {
		t.Fatalf("test: %+v", r.Result)
	}
	// Change edge.address in hearthgate.yml after the test passed.
	doc := strings.Replace(edgeTestConfig, "198.51.100.7", "203.0.113.9", 1)
	writeTestFile(t, e.dir+"/"+project.SettingsFile, doc)

	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?setup=1&msg=test-first")
	if cfg, err := readConfig(e.dir); err != nil || cfg.Edge.SSH != nil {
		t.Fatalf("sshOn enabled SSH after edge.address changed: err=%v ssh=%+v", err, cfg.Edge.SSH)
	}

	// An explicit Host override is unaffected by edge.address changes.
	if r := e.postOp("/edge/ssh/test", url.Values{"user": {"ubuntu"}, "host": {"198.51.100.7"}}); !r.OK {
		t.Fatalf("explicit host test: %+v", r.Result)
	}
	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?msg=ssh-on")
	if cfg, err := readConfig(e.dir); err != nil || cfg.Edge.SSH == nil || cfg.Edge.SSH.Host != "198.51.100.7" {
		t.Fatalf("explicit host sshOn: err=%v ssh=%+v", err, cfg.Edge.SSH)
	}
}
