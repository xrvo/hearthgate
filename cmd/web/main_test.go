package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
)

// syncBuffer is an io.Writer the server and the test may use at once.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testOptions(t *testing.T) (options, *syncBuffer, *syncBuffer) {
	t.Helper()
	out, errw := &syncBuffer{}, &syncBuffer{}
	dir := t.TempDir()
	state := filepath.Join(dir, "web-data")
	if err := os.Mkdir(state, 0o755); err != nil {
		t.Fatal(err)
	}
	// The /out volumes, as the image makes them.
	outDir := t.TempDir()
	for _, d := range []string{"wireguard", "caddy"} {
		if err := os.Mkdir(filepath.Join(outDir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	return options{
		dir: dir, state: state, addr: "127.0.0.1:0",
		vol: project.Volumes{Data: state, Out: outDir},
		out: out, errw: errw,
		newUI: func(Startup) (UI, error) { return &fakeUI{closed: make(chan struct{})}, nil },
	}, out, errw
}

// The guard for half-done upgrades: an old compose file whose ctl service has
// no entrypoint runs `web apply`, which must not start the UI.
func TestUnknownArgumentsExitWithHint(t *testing.T) {
	for _, args := range [][]string{
		{"apply"}, {"init"}, {"init", "-dir", "/work"}, {"edge", "push"},
		{"reset-password", "now"}, {"health", "now"}, {"--help"}, {""},
	} {
		o, out, errw := testOptions(t)
		o.newUI = func(Startup) (UI, error) {
			t.Errorf("%q: went on to start", args)
			return nil, errors.New("no")
		}
		if code := run(context.Background(), args, o); code != 2 {
			t.Errorf("%q: exit code %d, want 2", args, code)
		}
		if !strings.Contains(errw.String(), usage) {
			t.Errorf("%q: stderr %q lacks the hint", args, errw.String())
		}
		if out.String() != "" {
			t.Errorf("%q: printed %q to stdout", args, out.String())
		}
	}
}

var codeLine = regexp.MustCompile(`(?m)^Setup code: ([0-9A-Z]{4}(?:-[0-9A-Z]{4}){3})$`)
var fpLine = regexp.MustCompile(`(?m)^Certificate SHA-256 fingerprint: ([0-9A-F:]{95})$`)

func TestResetPassword(t *testing.T) {
	o, out, errw := testOptions(t)
	pw := filepath.Join(o.state, filePassword)
	if err := os.WriteFile(pw, []byte("hash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run(context.Background(), []string{"reset-password"}, o); code != 0 {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	if _, err := os.Lstat(pw); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("password still there: %v", err)
	}
	m := codeLine.FindStringSubmatch(out.String())
	if m == nil {
		t.Fatalf("no setup code in %q", out.String())
	}
	root, err := os.OpenRoot(o.state)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	c := &SetupCode{state: root, log: io.Discard}
	if !c.Open() {
		t.Fatal("the claim is closed after reset-password")
	}
	if err := c.Use(m[1], func() error { return nil }); err != nil {
		t.Errorf("the printed code doesn't claim: %v", err)
	}
}

type fakeUI struct {
	got    Startup
	closed chan struct{}
}

func (f *fakeUI) ServeHTTP(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "fake ui") }
func (f *fakeUI) Close() error                                     { close(f.closed); return nil }

// serve prints the fingerprint of the certificate it serves and a code that claims, serves
// the handler, and stops cleanly on cancel.
func TestServe(t *testing.T) {
	o, out, errw := testOptions(t)
	var order []string
	ui := &fakeUI{closed: make(chan struct{})}
	o.newUI = func(s Startup) (UI, error) {
		order = append(order, "ui")
		ui.got = s
		return ui, nil
	}
	addr := make(chan net.Addr, 1)
	o.ready = func(a net.Addr) { addr <- a }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, o) }()

	var a net.Addr
	select {
	case a = <-addr:
	case code := <-done:
		t.Fatalf("exit %d before listening: %s", code, errw.String())
	case <-time.After(30 * time.Second):
		t.Fatal("not listening after 30s")
	}
	if strings.Join(order, ",") != "ui" {
		t.Errorf("order %v", order)
	}
	fp := fpLine.FindStringSubmatch(out.String())
	code := codeLine.FindStringSubmatch(out.String())
	if fp == nil || code == nil {
		t.Fatalf("no fingerprint or code in %q", out.String())
	}
	if ui.got.Dir != o.dir || ui.got.State == nil || ui.got.Code == nil || ui.got.Context == nil {
		t.Errorf("Startup %+v", ui.got)
	}
	if !ui.got.Code.Open() {
		t.Error("claim closed on a first start")
	}

	var seen string
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true, // checked by fingerprint below, as a user would
		VerifyConnection: func(cs tls.ConnectionState) error {
			seen = certFingerprint(cs.PeerCertificates[0])
			return nil
		},
	}}}
	resp, err := client.Get("https://" + a.String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "fake ui" {
		t.Errorf("body %q", body)
	}
	if seen != fp[1] {
		t.Errorf("served certificate %s, printed %s", seen, fp[1])
	}

	cancel()
	select {
	case c := <-done:
		if c != 0 {
			t.Errorf("exit %d: %s", c, errw.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("still serving 30s after cancel")
	}
	select {
	case <-ui.closed:
	default:
		t.Error("UI not closed")
	}
	if ui.got.Context.Err() == nil {
		t.Error("Startup.Context still live after shutdown")
	}
}

// A second start with a password set prints no code and keeps the
// certificate, so the fingerprint the user checked stays the same.
func TestServeAgainKeepsCertificateAndClaim(t *testing.T) {
	o, out, _ := testOptions(t)
	first := startAndStop(t, o, out)
	if err := os.WriteFile(filepath.Join(o.state, filePassword), []byte("hash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(o.state, fileSetupCode)); err != nil {
		t.Fatal(err)
	}
	o2, out2, _ := testOptions(t)
	o2.dir, o2.state = o.dir, o.state
	second := startAndStop(t, o2, out2)
	if codeLine.MatchString(second) {
		t.Errorf("printed a setup code with a password set:\n%s", second)
	}
	if strings.Contains(second, "Made a new") {
		t.Errorf("made a new certificate:\n%s", second)
	}
	if a, b := fpLine.FindStringSubmatch(first), fpLine.FindStringSubmatch(second); a == nil || b == nil || a[1] != b[1] {
		t.Errorf("fingerprint changed: %v then %v", a, b)
	}
	if !strings.Contains(second, "hearthgate reset-password") {
		t.Errorf("no recovery hint:\n%s", second)
	}
}

func startAndStop(t *testing.T, o options, out *syncBuffer) string {
	t.Helper()
	addr := make(chan net.Addr, 1)
	o.ready = func(a net.Addr) { addr <- a }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, o) }()
	select {
	case <-addr:
	case c := <-done:
		t.Fatalf("exit %d", c)
	}
	cancel()
	if c := <-done; c != 0 {
		t.Fatalf("exit %d", c)
	}
	return out.String()
}

func TestErrorLogDropsHandshakeNoise(t *testing.T) {
	var b bytes.Buffer
	l := newErrorLog(&b)
	l.Print("http: TLS handshake error from 10.0.0.2:5000: remote error: tls: unknown certificate")
	l.Print("http: panic serving 10.0.0.2:5000: boom")
	if strings.Contains(b.String(), "handshake") || !strings.Contains(b.String(), "panic serving") {
		t.Errorf("log %q", b.String())
	}
}

// The HTTP server's limits, TLS 1.2 minimum, and
// HTTP/2 left on.
func TestNewHTTPServerSettings(t *testing.T) {
	srv := newHTTPServer(http.NotFoundHandler(), tls.Certificate{}, io.Discard)
	if srv.ReadHeaderTimeout != 10*time.Second || srv.ReadTimeout != 30*time.Second ||
		srv.WriteTimeout != 60*time.Second || srv.IdleTimeout != 120*time.Second || srv.MaxHeaderBytes != 64<<10 {
		t.Errorf("timeouts %v %v %v %v, header bytes %d", srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout, srv.MaxHeaderBytes)
	}
	if srv.TLSConfig == nil || srv.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("TLS config %+v", srv.TLSConfig)
	}
	if srv.TLSNextProto != nil {
		t.Error("TLSNextProto is set, which turns HTTP/2 off")
	}
	for _, p := range srv.TLSConfig.NextProtos {
		if p == "http/1.1" && len(srv.TLSConfig.NextProtos) == 1 {
			t.Error("NextProtos offers only http/1.1")
		}
	}
}

// Health passes once caddy.json is there and the UI answers, and never
// waits for the wizard; each half missing fails it with one line.
func TestHealth(t *testing.T) {
	o, _, _ := testOptions(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	check := func(why string, want int) {
		t.Helper()
		errw := &syncBuffer{}
		o.errw = errw
		if code := run(context.Background(), []string{"health"}, o); code != want {
			t.Errorf("%s: exit %d, want %d (%s)", why, code, want, errw.String())
		}
		if lines := strings.Count(errw.String(), "\n"); (want == 0) != (lines == 0) || lines > 1 {
			t.Errorf("%s: stderr %q", why, errw.String())
		}
	}
	o.addr = ln.Addr().String()
	check("no caddy.json", 1)
	if _, err := o.vol.FirstStart(); err != nil {
		t.Fatal(err)
	}
	check("caddy.json and the UI answering", 0)
	o.addr = "127.0.0.1:1"
	check("nothing listening", 1)
	caddy := filepath.Join(o.vol.Out, "caddy", "caddy.json")
	os.Remove(caddy)
	if err := os.Mkdir(caddy, 0o750); err != nil {
		t.Fatal(err)
	}
	o.addr = ln.Addr().String()
	check("caddy.json a directory", 1)

	for listen, want := range map[string]string{":8484": "127.0.0.1:8484", "0.0.0.0:8484": "127.0.0.1:8484", "[::]:8484": "127.0.0.1:8484", "127.0.0.1:9": "127.0.0.1:9"} {
		if got := healthAddr(listen); got != want {
			t.Errorf("healthAddr(%q) = %q, want %q", listen, got, want)
		}
	}
}

// The first start writes {} as caddy.json (0640) so Caddy can start, and
// no start rewrites a file: start twice over saved files, nothing changes.
func TestFirstStartWritesCaddyOnceAndNeverRewrites(t *testing.T) {
	o, out, _ := testOptions(t)
	startAndStop(t, o, out)
	caddy := filepath.Join(o.vol.Out, "caddy", "caddy.json")
	data, err := os.ReadFile(caddy)
	if err != nil || string(data) != render.CaddyFirstStart {
		t.Fatalf("caddy.json after the first start: %q, %v", data, err)
	}
	if info, _ := os.Stat(caddy); info.Mode().Perm() != render.HomeFileMode {
		t.Errorf("caddy.json mode %v", info.Mode().Perm())
	}
	if !strings.Contains(out.String(), "empty caddy.json") {
		t.Errorf("first start didn't say it wrote caddy.json:\n%s", out.String())
	}

	// What Apply would have written from saved settings, then two starts.
	saved := map[string]string{
		filepath.Join(o.vol.Out, "caddy", "caddy.json"):     `{"apps":{}}` + "\n",
		filepath.Join(o.vol.Out, "wireguard", "wg0.conf"):   "[Interface]\n",
		filepath.Join(o.vol.Out, "wireguard", "home.rules"): "*filter\nCOMMIT\n",
		filepath.Join(o.state, project.SettingsFile):        "edge:\n  address: 203.0.113.7\n",
	}
	for path, content := range saved {
		if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	before := snapshotTree(t, o.vol.Out)
	for i := range 2 {
		o2, out2, _ := testOptions(t)
		o2.dir, o2.state, o2.vol = o.dir, o.state, o.vol
		if got := startAndStop(t, o2, out2); strings.Contains(got, "empty caddy.json") {
			t.Errorf("start %d wrote caddy.json again", i+2)
		}
		if after := snapshotTree(t, o.vol.Out); after != before {
			t.Errorf("start %d changed /out:\nbefore %s\nafter  %s", i+2, before, after)
		}
		for path, content := range saved {
			if data, _ := os.ReadFile(path); string(data) != content {
				t.Errorf("start %d changed %s: %q", i+2, path, data)
			}
		}
	}
}

// A start removes unfinished temporary files before it builds the UI;
// reset-password and health, which run beside a server, leave them. A sweep
// that fails is logged and the start goes on.
func TestOnlyAStartSweepsTemporaryFiles(t *testing.T) {
	o, out, errw := testOptions(t)
	const rnd = ".tmp-0123456789abcdef"
	left := []string{
		filepath.Join(o.state, "."+project.StateFile+rnd),
		filepath.Join(o.state, monitor.SettingsName+rnd),
		filepath.Join(o.state, metricsDir, "."+monitor.SnapshotName+rnd),
		filepath.Join(o.vol.Out, "wireguard", ".wg0.conf"+rnd),
		filepath.Join(o.vol.Out, "caddy", ".caddy.json"+rnd),
	}
	if err := os.Mkdir(filepath.Join(o.state, metricsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range left {
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	there := func() (n int) {
		for _, path := range left {
			if _, err := os.Lstat(path); err == nil {
				n++
			}
		}
		return n
	}
	run(context.Background(), []string{"health"}, o)
	if c := run(context.Background(), []string{"reset-password"}, o); c != 0 {
		t.Fatalf("reset-password: exit %d: %s", c, errw)
	}
	if n := there(); n != len(left) {
		t.Fatalf("health or reset-password removed files: %d of %d left", n, len(left))
	}

	build, atBuild := o.newUI, -1
	o.newUI = func(st Startup) (UI, error) { atBuild = there(); return build(st) }
	if got := startAndStop(t, o, out); !strings.Contains(got, "unfinished temporary files from an earlier run: 5.") {
		t.Errorf("the start didn't say it removed the files:\n%s", got)
	}
	if atBuild != 0 {
		t.Errorf("%d temporary files left when the UI was built", atBuild)
	}

	// The lock file can't be opened: logged, and the UI still starts.
	lock := filepath.Join(o.state, ".lock")
	if err := errors.Join(os.Remove(lock), os.Mkdir(lock, 0o700), os.WriteFile(left[0], nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	o.newUI = build
	startAndStop(t, o, out)
	if there() != 1 || !strings.Contains(errw.String(), "unfinished temporary files") {
		t.Errorf("without the lock: %d files left, log %q", there(), errw)
	}
}

// snapshotTree lists every file under dir with its content, mode and
// modification time.
func snapshotTree(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, _ := os.ReadFile(path)
		fmt.Fprintf(&b, "%s %v %d %q; ", path, info.Mode(), info.ModTime().UnixNano(), data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}
