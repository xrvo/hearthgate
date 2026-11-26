package main

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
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

// fakeSSHOnPath puts an ssh on PATH that appends hostKey to the known_hosts
// file it is told to use, then prints "ok".
func fakeSSHOnPath(t *testing.T, hostKey string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir := t.TempDir()
	script := "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in UserKnownHostsFile=*) kh=\"${a#UserKnownHostsFile=}\";; esac; done\n" +
		"echo '" + hostKey + "' >> \"$kh\"\necho ok\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

const edgeTestHostKey2 = "198.51.100.7 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1"

// The real ssh path: ssh succeeds, the temporary known_hosts gains the VPS's
// key, and the client has no Stderr of its own. This used to panic, so the
// test never finished and "It matches: trust it" never appeared.
func TestSSHTestSeesANewHostKeyThroughTheRealClient(t *testing.T) {
	e := newEdgeHarness(t, false)
	fakeSSHOnPath(t, edgeTestHostKey)
	var policies []remote.HostKeyPolicy
	e.s.edge().steps.preflight = func(ctx context.Context, c *remote.Client, cfg *config.Config, on func(project.Finding)) []project.Finding {
		policies = append(policies, c.EffectiveHostKeys())
		f := project.Finding{Status: project.StatusOK, Message: "ssh works"}
		if _, err := c.Run(ctx, "true", nil); err != nil {
			f = project.Finding{Status: project.StatusFail, Message: err.Error()}
		}
		on(f)
		return []project.Finding{f}
	}
	e.post("/edge/ssh/setup", nil)
	r := e.postOp("/edge/ssh/test", url.Values{"user": {"ubuntu"}})
	if !r.OK {
		t.Fatalf("test: %+v %v", r.Result, r.Lines)
	}
	test := e.s.edge().getTest()
	if test == nil || !test.Done || !test.Passed || len(test.NewKeys) != 1 || test.Err != "" {
		t.Fatalf("test: %+v", test)
	}
	if len(policies) != 1 || policies[0] != remote.HostKeysAcceptNew {
		t.Errorf("the test's host key policy: %v", policies)
	}
	if e.readFile("generated/known_hosts") != "" {
		t.Error("the host key was saved before it was confirmed")
	}
	if body := e.page(""); !strings.Contains(body, "It matches: trust it") {
		t.Errorf("no way to trust the key:\n%s", body)
	}
}

// Every client the web UI makes but the connection test's is strict.
func TestWebClientsRefuseUnknownHosts(t *testing.T) {
	if remote.DefaultHostKeys != remote.HostKeysStrict {
		t.Fatalf("the web UI's default host key policy is %v", remote.DefaultHostKeys)
	}
	e := newEdgeHarness(t, true)
	cfg, err := readConfig(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	c := e.s.client(cfg)
	defer c.Close()
	if c.EffectiveHostKeys() != remote.HostKeysStrict {
		t.Error("the operations' client accepts new host keys")
	}
	// The apply path and the edge poller take theirs from this project.
	pc := e.s.ops.project().Client(cfg, e.s.ops.keys(), nil)
	defer pc.Close()
	if pc.EffectiveHostKeys() != remote.HostKeysStrict {
		t.Error("the project's client accepts new host keys")
	}
	var got []remote.HostKeyPolicy
	var mu sync.Mutex
	e.s.edge().steps.compose = func(ctx context.Context, c *remote.Client, cfg *config.Config, p project.Progress, action string) error {
		mu.Lock()
		got = append(got, c.EffectiveHostKeys())
		mu.Unlock()
		return nil
	}
	e.postOp("/edge/restart", nil)
	mu.Lock()
	defer mu.Unlock()
	if len(got) == 0 {
		t.Fatal("no operation ran")
	}
	for _, p := range got {
		if p != remote.HostKeysStrict {
			t.Errorf("an operation's client has policy %v", p)
		}
	}
}

// A test that stops early, by a panic here, still finishes, as not passed.
func TestSSHTestFinishesWhenItStopsEarly(t *testing.T) {
	e := newEdgeHarness(t, false)
	e.s.edge().steps.preflight = func(context.Context, *remote.Client, *config.Config, func(project.Finding)) []project.Finding {
		panic("boom")
	}
	e.post("/edge/ssh/setup", nil)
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

func (e *edgeHarness) newKeyTest(key string) {
	e.t.Helper()
	e.preflight = func(c *remote.Client) []project.Finding {
		f, _ := os.OpenFile(c.KnownHosts, os.O_APPEND|os.O_WRONLY, 0o600)
		f.WriteString(key + "\n")
		f.Close()
		return []project.Finding{{Status: project.StatusOK, Message: "ssh works"}}
	}
	if r := e.postOp("/edge/ssh/test", url.Values{"user": {"ubuntu"}}); !r.OK {
		e.t.Fatalf("test: %+v", r.Result)
	}
}

// "It matches" on a page whose keys were replaced by a later test trusts
// nothing.
func TestSSHTrustNeedsTheTestThatWasShown(t *testing.T) {
	e := newEdgeHarness(t, false)
	e.post("/edge/ssh/setup", nil)
	e.newKeyTest(edgeTestHostKey)
	old := trustToken(t, e.page(""))
	e.newKeyTest(edgeTestHostKey2)
	fresh := trustToken(t, e.page(""))
	if old == fresh {
		t.Fatal("two tests of different keys share a token")
	}

	wantRedirect(t, e.post("/edge/ssh/trust", url.Values{"test": {old}}), "/edge?setup=1&msg=stale-test")
	wantRedirect(t, e.post("/edge/ssh/trust", nil), "/edge?setup=1&msg=stale-test")
	if got := e.readFile("generated/known_hosts"); got != "" {
		t.Fatalf("a stale click trusted %q", got)
	}
	if body := e.page("?setup=1&msg=stale-test"); !strings.Contains(body, "nothing was trusted") {
		t.Errorf("no message:\n%s", body)
	}
	wantRedirect(t, e.post("/edge/ssh/trust", url.Values{"test": {fresh}}), "/edge?setup=1&msg=trusted")
	if got := e.readFile("generated/known_hosts"); got != edgeTestHostKey2+"\n" {
		t.Errorf("known_hosts: %q", got)
	}
	// A second click on the same form is harmless.
	wantRedirect(t, e.post("/edge/ssh/trust", url.Values{"test": {fresh}}), "/edge?setup=1&msg=trusted")
}

// Cancelling a test that is still running is not undone when it finishes.
func TestSSHCancelSticksWhileTheTestRuns(t *testing.T) {
	e := newEdgeHarness(t, false)
	e.post("/edge/ssh/setup", nil)
	started, release := make(chan struct{}), make(chan struct{})
	e.preflight = func(c *remote.Client) []project.Finding {
		close(started)
		<-release
		f, _ := os.OpenFile(c.KnownHosts, os.O_APPEND|os.O_WRONLY, 0o600)
		f.WriteString(edgeTestHostKey + "\n")
		f.Close()
		return []project.Finding{{Status: project.StatusOK, Message: "ssh works"}}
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
	wantRedirect(t, e.post("/edge/ssh/on", nil), "/edge?setup=1&msg=test-first")
}

// Rotating writes every generated file, so it waits for changes the user has
// not reviewed.
func TestRotateRefusedWhileChangesArePending(t *testing.T) {
	e := newEdgeHarness(t, false)
	cfgPath := filepath.Join(e.dir, "generated", "hearthgate.yml")
	orig, _ := os.ReadFile(cfgPath)
	edited := strings.Replace(string(orig), "  photos.example.net: immich-server:2283\n", "  photos.example.net: immich-server:2283\n  notes.example.net: notes:8080\n", 1)
	if edited == string(orig) {
		t.Fatal("test config not edited")
	}
	os.WriteFile(cfgPath, []byte(edited), 0o644)
	before := e.savedState()

	w := e.post("/edge/rotate", url.Values{"confirm": {"rotate"}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "Review and apply") {
		t.Fatalf("rotate: %d\n%s", w.Code, w.Body)
	}
	if after := e.savedState(); *after != *before {
		t.Error("the keys were rotated")
	}
	if got := e.readFile("generated/edge/proxy/nginx.conf"); strings.Contains(got, "notes.example.net") {
		t.Error("the unreviewed edit was written")
	}

	// With the edit gone, rotating works.
	os.WriteFile(cfgPath, orig, 0o644)
	if r := e.postOp("/edge/rotate", url.Values{"confirm": {"rotate"}}); !r.OK {
		t.Fatalf("rotate: %+v", r.Result)
	}
}
