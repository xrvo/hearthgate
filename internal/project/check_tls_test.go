package project

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

const host = "photos.example.net"

var now = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

// certFor makes a self-signed certificate for name that expires at notAfter.
func certFor(t *testing.T, name string, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test CA"},
		DNSNames:     []string{name},
		NotBefore:    notAfter.Add(-90 * 24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func TestCertificateFinding(t *testing.T) {
	trusted := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": app:80}\n")
	staging := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": app:80}\ntls: {ca: letsencrypt-staging}\n")
	addr := EdgeHTTPS(trusted)
	leaf := func(name string, left time.Duration) []*x509.Certificate {
		return []*x509.Certificate{certFor(t, name, now.Add(left)).Leaf}
	}
	day := 24 * time.Hour
	for _, c := range []struct {
		name   string
		cfg    *config.Config
		certs  []*x509.Certificate
		status Status
		want   string
		hints  int
	}{
		{"trusted", trusted, leaf(host, 61*day+time.Hour), StatusOK, host + ": trusted certificate, expires in 61 days", 0},
		{"not verified", staging, leaf(host, 3*day), StatusOK, host + `: certificate from "Test CA" (letsencrypt-staging CA, chain not verified), expires in 3 days`, 0},
		{"not renewed", trusted, leaf(host, 14*day-time.Minute), StatusFail, host + ": certificate expires in 13 days and has not been renewed", 2},
		{"renewal window not reached", trusted, leaf(host, 14*day), StatusOK, host + ": trusted certificate, expires in 14 days", 0},
		{"expired", staging, leaf(host, -time.Hour), StatusFail, host + ": certificate expired on 2026-11-24", 2},
		{"different name", trusted, leaf("other.example.net", 60*day), StatusFail, host + ": certificate is for a different name", 2},
		{"none", trusted, nil, StatusFail, host + ": no certificate presented", 0},
	} {
		f := CertificateFinding(c.cfg, host, addr, c.certs, now)
		if f.Hop != HopCertificate || f.Hostname != host || f.Status != c.status || !strings.HasPrefix(f.Message, c.want) || len(f.Hints) != c.hints {
			t.Errorf("%s: %+v", c.name, f)
		}
	}
}

func TestTLSFailure(t *testing.T) {
	cfg := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": app:80}\n")
	for _, c := range []struct {
		name string
		err  error
		hop  Hop
		want []string
	}{
		{"dial refused", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}, HopEdge,
			[]string{"cannot connect to the edge at 198.51.100.7:443: connection refused", "from the Edge page", "open 443/tcp", "edge.address (198.51.100.7)"}},
		{"no TLS answer", io.EOF, HopGateway,
			[]string{"accepted the connection, but no TLS answer came back from home", "docker compose up -d", "DNS for " + host + " must point at 198.51.100.7", "docker compose logs caddy"}},
		{"untrusted", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, HopCertificate,
			[]string{"is not valid", "letsencrypt-staging or internal", "docker compose logs caddy"}},
		{"expired", x509.CertificateInvalidError{Reason: x509.Expired}, HopCertificate, []string{"is not valid"}},
		{"wrong host", x509.HostnameError{Certificate: &x509.Certificate{}, Host: host}, HopCertificate, []string{"is not valid"}},
	} {
		f := TLSFailure(cfg, host, EdgeHTTPS(cfg), c.err)
		text := f.Message + "\n" + strings.Join(f.Hints, "\n")
		if f.Hop != c.hop || f.Status != StatusFail || f.Hostname != host {
			t.Errorf("%s: %+v", c.name, f)
		}
		for _, w := range c.want {
			if !strings.Contains(text, w) {
				t.Errorf("%s lacks %q:\n%s", c.name, w, text)
			}
		}
	}
}

// edgeAt is a configuration whose edge is ln, with tls.ca internal so the
// test certificate is not verified against the system's roots.
func edgeAt(t *testing.T, ln net.Listener) *config.Config {
	cfg := parse(t, "edge: {address: 127.0.0.1}\npublish: {"+host+": app:80}\ntls: {ca: internal}\n")
	cfg.HTTPSPort = ln.Addr().(*net.TCPAddr).Port
	return cfg
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// serve accepts connections on ln and hands each to handle until ln closes.
func serve(ln net.Listener, handle func(net.Conn)) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
}

// TestCheckTLS dials real listeners for each hop CheckTLS can stop at.
func TestCheckTLS(t *testing.T) {
	ctx := context.Background()

	// Nothing listening: the edge's port refuses.
	ln := listen(t)
	cfg := edgeAt(t, ln)
	ln.Close()
	if f := CheckTLS(ctx, cfg, host); f.Hop != HopEdge || f.Status != StatusFail {
		t.Errorf("refused: %+v", f)
	}

	// Accepted, then closed with no TLS answer: home is not answering.
	ln = listen(t)
	serve(ln, func(c net.Conn) {})
	if f := CheckTLS(ctx, edgeAt(t, ln), host); f.Hop != HopGateway || f.Status != StatusFail {
		t.Errorf("no TLS answer: %+v", f)
	}

	// A gateway answering with a certificate for the hostname.
	ln = listen(t)
	cert := certFor(t, host, time.Now().Add(30*24*time.Hour+time.Hour))
	serve(ln, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		tc.Handshake()
	})
	cfg = edgeAt(t, ln)
	f := CheckTLS(ctx, cfg, host)
	want := host + `: certificate from "Test CA" (internal CA, chain not verified), expires in 30 days`
	if f.Hop != HopCertificate || f.Status != StatusOK || f.Message != want {
		t.Errorf("valid: %+v", f)
	}
	if got := CheckEndpoints(ctx, cfg, nil); len(got) != 1 || got[0].Message != want {
		t.Errorf("CheckEndpoints = %+v", got)
	}
	if EdgeHTTPS(cfg) != "127.0.0.1:"+strconv.Itoa(cfg.HTTPSPort) {
		t.Errorf("EdgeHTTPS = %s", EdgeHTTPS(cfg))
	}

	// The same gateway, checked as the production CA: the chain fails.
	cfg.TLSCA = config.CALetsEncrypt
	if f := CheckTLS(ctx, cfg, host); f.Hop != HopCertificate || f.Status != StatusFail || !strings.Contains(f.Message, "is not valid") {
		t.Errorf("untrusted chain: %+v", f)
	}
}

func TestAppFailure(t *testing.T) {
	cfg := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": photos:2342}\n")
	addr := EdgeHTTPS(cfg)
	for _, c := range []struct {
		status int
		err    error
		want   string
	}{
		{502, nil, "cannot reach the app (502)"},
		{504, nil, "did not answer it in time (504)"},
		{0, io.ErrUnexpectedEOF, "no HTTP answer came back: unexpected EOF"},
	} {
		f := AppFailure(cfg, host, addr, c.status, c.err)
		text := f.Message + "\n" + strings.Join(f.Hints, "\n")
		if f.Hop != HopApp || f.Status != StatusFail || f.Hostname != host {
			t.Errorf("%d: %+v", c.status, f)
		}
		for _, w := range []string{c.want, host + ": the gateway", "198.51.100.7:443", "photos (port 2342) is running", "docker compose logs caddy"} {
			if !strings.Contains(text, w) {
				t.Errorf("%d lacks %q:\n%s", c.status, w, text)
			}
		}
	}
}
