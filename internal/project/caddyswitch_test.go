package project

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
)

// The held caddy.json is the final one with certificates held back,
// and undo puts back the file that was in place unless it changed since.
func TestHoldCaddyCerts(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	ctx := context.Background()
	if _, err := p.Setup(ctx, s, nil); err != nil {
		t.Fatal(err)
	}
	read := func() []byte {
		data, err := os.ReadFile(homePath(p, render.HomeCaddyJSON))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	before := read()
	s2, err := config.ParseSettings([]byte(applyTestYAML + "tls:\n  ca: letsencrypt-staging\n"))
	if err != nil {
		t.Fatal(err)
	}
	undo, err := p.HoldCaddyCerts(ctx, s2)
	if err != nil {
		t.Fatal(err)
	}
	held := read()
	if !bytes.Contains(held, []byte(`"disable_certificates": true`)) || !bytes.Contains(held, []byte(render.LetsEncryptStagingDir)) {
		t.Errorf("held caddy.json:\n%s", held)
	}
	if err := undo(); err != nil || !bytes.Equal(read(), before) {
		t.Errorf("undo: %v\n%s", err, read())
	}

	// Once the final file is written, undo leaves it.
	undo, _ = p.HoldCaddyCerts(ctx, s2)
	st, _ := p.LoadState()
	if _, err := p.ApplyPlan(mustPrepare(t, p, s2, st), nil, false, nil); err != nil {
		t.Fatal(err)
	}
	final := read()
	if bytes.Contains(final, []byte("disable_certificates")) || !bytes.Contains(final, []byte(render.LetsEncryptStagingDir)) {
		t.Errorf("final caddy.json:\n%s", final)
	}
	if err := undo(); err != nil || !bytes.Equal(read(), final) {
		t.Errorf("undo after the final write: %v\n%s", err, read())
	}
	if _, err := p.HoldCaddyCerts(ctx, nil); err == nil {
		t.Error("held with no settings")
	}
}

// fakeDrop replaces WaitCertsDropped's clock and dial: each dial advances
// the clock by 100 ms; answer gives (served, known) per try and hostname.
func fakeDrop(t *testing.T, answer func(try int, hostname string) (bool, bool)) (tries *int, waited *[]time.Duration) {
	t.Helper()
	clock := time.Unix(1797191556, 0)
	tries, waited = new(int), new([]time.Duration)
	oNow, oAfter, oServed := waitNow, waitAfter, certServed
	t.Cleanup(func() { waitNow, waitAfter, certServed = oNow, oAfter, oServed })
	waitNow = func() time.Time { return clock }
	waitAfter = func(d time.Duration) <-chan time.Time {
		*waited = append(*waited, d)
		clock = clock.Add(d)
		ch := make(chan time.Time, 1)
		ch <- clock
		return ch
	}
	certServed = func(_ context.Context, _ *config.Settings, hostname string) (bool, bool) {
		*tries++
		clock = clock.Add(100 * time.Millisecond)
		return answer(*tries, hostname)
	}
	return tries, waited
}

func TestWaitCertsDropped(t *testing.T) {
	cfg := parse(t, "edge: {address: 198.51.100.7}\npublish: {a.example.net: app:80, b.example.net: app:80}\n")
	ctx := context.Background()
	var logs []string
	say := func(s string) { logs = append(logs, s) }

	// Served for two rounds, then gone for both names.
	tries, waited := fakeDrop(t, func(try int, _ string) (bool, bool) { return try <= 4, true })
	if !WaitCertsDropped(ctx, cfg, DropWait, DropBlind, DropEvery, say) || *tries != 6 || len(*waited) != 2 || len(logs) != 0 {
		t.Errorf("dropped: tries %d, waited %v, logs %q", *tries, *waited, logs)
	}

	// Still served after the wait: carries on, says so.
	tries, _ = fakeDrop(t, func(int, string) (bool, bool) { return true, true })
	if WaitCertsDropped(ctx, cfg, DropWait, DropBlind, DropEvery, say) || *tries < 20 || len(logs) != 1 || !strings.Contains(logs[0], "still presents") {
		t.Errorf("served: tries %d, logs %q", *tries, logs)
	}

	// One name can't be seen: waits blind, from the call.
	logs = nil
	_, waited = fakeDrop(t, func(_ int, h string) (bool, bool) { return false, h == "a.example.net" })
	if WaitCertsDropped(ctx, cfg, DropWait, DropBlind, DropEvery, say) || len(logs) != 1 || !strings.Contains(logs[0], "after 5 s") {
		t.Errorf("blind: logs %q", logs)
	}
	var sum time.Duration
	for _, d := range *waited {
		sum += d
	}
	if sum > DropBlind {
		t.Errorf("blind wait %v", sum)
	}

	// The edge comes back during the blind wait and Caddy has dropped them.
	tries, _ = fakeDrop(t, func(try int, _ string) (bool, bool) { return false, try > 2 })
	if !WaitCertsDropped(ctx, cfg, DropWait, DropBlind, DropEvery, nil) {
		t.Errorf("seen after the edge came back: %d tries", *tries)
	}

	// A cancelled context stops it at once.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	tries, _ = fakeDrop(t, func(int, string) (bool, bool) { return true, true })
	if WaitCertsDropped(cctx, cfg, DropWait, DropBlind, DropEvery, nil) || *tries != 2 {
		t.Errorf("cancelled: %d tries", *tries)
	}
}

// CertServed through real listeners: a certificate, a TLS alert (Caddy with
// none for the name), and answers that can't tell.
func TestCertServed(t *testing.T) {
	orig := tlsEndpointCheck
	tlsEndpointCheck = func(netip.Addr) bool { return true }
	t.Cleanup(func() { tlsEndpointCheck = orig })
	ctx := context.Background()

	ln := listen(t)
	cert := certIssuedBy(t, "Pebble Intermediate CA 4dbd39")
	serve(ln, func(c net.Conn) { tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake() })
	if served, known := CertServed(ctx, edgeAt(t, ln), host); !served || !known {
		t.Errorf("a certificate: %v %v", served, known)
	}

	ln = listen(t)
	none := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, errors.New("no certificate") }}
	serve(ln, func(c net.Conn) { tls.Server(c, none).Handshake() })
	if served, known := CertServed(ctx, edgeAt(t, ln), host); served || !known {
		t.Errorf("an alert: %v %v", served, known)
	}

	ln = listen(t)
	serve(ln, func(net.Conn) {}) // the edge with the tunnel down
	if served, known := CertServed(ctx, edgeAt(t, ln), host); served || known {
		t.Errorf("no TLS answer: %v %v", served, known)
	}
	ln = listen(t)
	cfg := edgeAt(t, ln)
	ln.Close()
	if served, known := CertServed(ctx, cfg, host); served || known {
		t.Errorf("refused: %v %v", served, known)
	}
}
