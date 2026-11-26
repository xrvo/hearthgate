package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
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
	return options{
		dir: dir, state: state, addr: "127.0.0.1:0",
		out: out, errw: errw,
		owner: func(string, string, io.Writer) error { return nil },
	}, out, errw
}

// The guard for half-done upgrades: an old compose file whose ctl service has
// no entrypoint runs `web apply`, which must not start the UI.
func TestUnknownArgumentsExitWithHint(t *testing.T) {
	for _, args := range [][]string{
		{"apply"}, {"init"}, {"init", "-dir", "/work"}, {"edge", "push"},
		{"reset-password", "now"}, {"--help"}, {""},
	} {
		o, out, errw := testOptions(t)
		o.owner = func(string, string, io.Writer) error {
			t.Errorf("%q: became the owner, so it went on to start", args)
			return nil
		}
		if code := run(context.Background(), args, o); code == 0 {
			t.Errorf("%q: exit code 0, want non-zero", args)
		}
		if !strings.Contains(errw.String(), guardHint) {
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
	owned := false
	o.owner = func(dir, state string, _ io.Writer) error {
		if dir != o.dir || state != o.state {
			t.Errorf("owner(%q, %q)", dir, state)
		}
		owned = true
		return nil
	}
	pw := filepath.Join(o.state, filePassword)
	if err := os.WriteFile(pw, []byte("hash\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run(context.Background(), []string{"reset-password"}, o); code != 0 {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	if !owned {
		t.Error("reset-password didn't become the project owner first")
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

func TestResetPasswordFailsWhenOwnerFails(t *testing.T) {
	o, _, errw := testOptions(t)
	o.owner = func(string, string, io.Writer) error { return errors.New("no owner") }
	if code := run(context.Background(), []string{"reset-password"}, o); code == 0 {
		t.Fatal("exit 0")
	}
	if !strings.Contains(errw.String(), "no owner") {
		t.Errorf("stderr %q", errw.String())
	}
	if _, err := os.Lstat(filepath.Join(o.state, fileSetupCode)); err == nil {
		t.Error("wrote a setup code without becoming the owner")
	}
}

type fakeUI struct {
	got    Startup
	closed chan struct{}
}

func (f *fakeUI) ServeHTTP(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "fake ui") }
func (f *fakeUI) Close() error                                     { close(f.closed); return nil }

// serve becomes the owner before touching web-data, then prints the
// fingerprint of the certificate it serves and a code that claims, serves
// the handler, and stops cleanly on cancel.
func TestServe(t *testing.T) {
	o, out, errw := testOptions(t)
	var order []string
	o.owner = func(string, string, io.Writer) error {
		if entries, _ := os.ReadDir(o.state); len(entries) != 0 {
			t.Errorf("web-data written before becoming the owner: %v", entries)
		}
		order = append(order, "owner")
		return nil
	}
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
	if strings.Join(order, ",") != "owner,ui" {
		t.Errorf("order %v", order)
	}
	fp := fpLine.FindStringSubmatch(out.String())
	code := codeLine.FindStringSubmatch(out.String())
	if fp == nil || code == nil {
		t.Fatalf("no fingerprint or code in %q", out.String())
	}
	if ui.got.Fingerprint != fp[1] || ui.got.Dir != o.dir || ui.got.State == nil || ui.got.Code == nil || ui.got.Context == nil {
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
	if !strings.Contains(second, "web reset-password") {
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

func TestServeWithoutUIServesNotice(t *testing.T) {
	o, _, _ := testOptions(t)
	o.newUI = nil
	addr := make(chan net.Addr, 1)
	o.ready = func(a net.Addr) { addr <- a }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, o) }()
	a := <-addr
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	resp, err := client.Get("https://" + a.String() + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status %d", resp.StatusCode)
	}
	cancel()
	<-done
}

func TestServeStopsWhenOwnerFails(t *testing.T) {
	o, _, errw := testOptions(t)
	o.owner = func(string, string, io.Writer) error { return errors.New("project belongs to root") }
	o.newUI = func(Startup) (UI, error) {
		t.Error("built the UI")
		return nil, errors.New("no")
	}
	if c := run(context.Background(), nil, o); c == 0 {
		t.Fatal("exit 0")
	}
	if !strings.Contains(errw.String(), "project belongs to root") {
		t.Errorf("stderr %q", errw.String())
	}
	if entries, _ := os.ReadDir(o.state); len(entries) != 0 {
		t.Errorf("wrote web-data: %v", entries)
	}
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

// Plan B step 2 (spike S5): the HTTP server's limits, TLS 1.2 minimum, and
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
