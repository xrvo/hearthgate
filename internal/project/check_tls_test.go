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
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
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
		cfg    *config.Settings
		certs  []*x509.Certificate
		status Status
		want   string
		hints  int
	}{
		{"trusted", trusted, leaf(host, 61*day+time.Hour), StatusOK, host + ": trusted certificate, expires in 61 days", 0},
		{"not verified", staging, leaf(host, 3*day), StatusOK, host + `: certificate from "Test CA" (letsencrypt-staging CA, chain not verified), expires in 3 days`, 0},
		{"not renewed", trusted, leaf(host, 15*day-time.Minute), StatusFail, host + ": certificate expires in 14 days and has not been renewed", 2},
		{"renewal window not reached", trusted, leaf(host, 15*day), StatusOK, host + ": trusted certificate, expires in 15 days", 0},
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
			[]string{"accepted the connection, but no TLS answer came back from home (the connection was closed)", "docker compose up -d", "DNS for " + host + " must point at 198.51.100.7", "docker compose logs caddy", "the exact error: EOF"}},
		{"refused by home", tls.AlertError(80), HopGateway,
			[]string{host + ": home refused the secure connection through 198.51.100.7:443; it may have no certificate for it yet", "the exact error: tls: internal error"}},
		{"untrusted", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, HopCertificate,
			[]string{host + ": the certificate comes from an authority browsers don't trust\n", "Let's Encrypt (practice) or self-signed", "docker compose logs caddy",
				"the exact error: tls: failed to verify certificate: x509: certificate signed by unknown authority"}},
		{"untrusted, issuer named", &tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{issuedBy(t, "Caddy Local Authority - ECC Intermediate")}, Err: x509.UnknownAuthorityError{}}, HopCertificate,
			[]string{`browsers don't trust ("Caddy Local Authority - ECC Intermediate")`}},
		{"practice certificate", &tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{issuedBy(t, "(STAGING) Pretend Pear X1")}, Err: x509.UnknownAuthorityError{}}, HopCertificate,
			[]string{host + " still has the practice certificate; the real one hasn't arrived yet\n", "usually comes within a minute", "docker compose logs caddy", "the exact error: "}},
		{"expired", x509.CertificateInvalidError{Reason: x509.Expired, Detail: "current time 2026-11-24T12:00:00Z is after 2026-11-24T11:00:00Z"}, HopCertificate,
			[]string{host + ": the certificate has expired\n", "renews certificates on its own", "the exact error: x509: certificate has expired or is not yet valid: current time"}},
		{"expired, dated", x509.CertificateInvalidError{Cert: &x509.Certificate{NotAfter: now}, Reason: x509.Expired, Detail: "current time 2026-11-25T12:00:00Z is after 2026-11-24T12:00:00Z"}, HopCertificate,
			[]string{host + ": the certificate expired on 2026-11-24\n"}},
		{"not yet valid", x509.CertificateInvalidError{Cert: &x509.Certificate{NotBefore: now}, Reason: x509.Expired, Detail: "current time 2026-11-23T12:00:00Z is before 2026-11-24T12:00:00Z"}, HopCertificate,
			[]string{host + ": the certificate isn't valid until 2026-11-24\n", "clock"}},
		{"wrong host", x509.HostnameError{Certificate: &x509.Certificate{}, Host: host}, HopCertificate,
			[]string{host + ": the certificate is for a different name\n", "the exact error: certificate is not valid for " + host}},
	} {
		f := TLSFailure(cfg, host, EdgeHTTPS(cfg), c.err)
		text := f.Message + "\n" + strings.Join(f.Hints, "\n")
		if strings.Contains(f.Message, "x509") || strings.Contains(f.Message, "tls:") {
			t.Errorf("%s: Go's words in the message: %s", c.name, f.Message)
		}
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
func edgeAt(t *testing.T, ln net.Listener) *config.Settings {
	t.Helper()
	cfg := parse(t, "edge: {address: 127.0.0.1}\npublish: {"+host+": app:80}\ntls: {ca: internal}\n")
	orig := edgeHTTPSPort
	edgeHTTPSPort = ln.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { edgeHTTPSPort = orig })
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
	orig := tlsEndpointCheck
	tlsEndpointCheck = func(netip.Addr) bool { return true }
	t.Cleanup(func() { tlsEndpointCheck = orig })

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
	if EdgeHTTPS(cfg) != "127.0.0.1:"+strconv.Itoa(edgeHTTPSPort) {
		t.Errorf("EdgeHTTPS = %s", EdgeHTTPS(cfg))
	}

	// The same gateway, checked as the production CA: the chain fails.
	cfg.TLS.CA = config.CALetsEncrypt
	if f := CheckTLS(ctx, cfg, host); f.Hop != HopCertificate || f.Status != StatusFail || f.Message != host+`: the certificate comes from an authority browsers don't trust ("Test CA")` {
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

// TestCertificateFindingAndTLSFailureBoundPeerText verifies SEC-28: a hostile
// peer certificate with a huge SAN list or huge/control-char Issuer CN never
// leaks unbounded or raw control-character text into Finding.Message.
func TestCertificateFindingAndTLSFailureBoundPeerText(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Go's x509.HostnameError.Error() lists every SAN when len(DNSNames) < 100;
	// 80 long DNS names produce a >6 KiB stdlib error string.
	sans := make([]string, 0, 80)
	for i := range 80 {
		sans = append(sans, fmt.Sprintf("san-%03d.%s.example.net", i, strings.Repeat("a", 60)))
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "\x1b[31mEvil\r\nCA\t" + strings.Repeat("X", 6000)},
		DNSNames:     sans,
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(60 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	hugeSANLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	// Sanity-check that stdlib x509.HostnameError itself would exceed 5 KiB.
	if rawErr := hugeSANLeaf.VerifyHostname(host); rawErr == nil || len(rawErr.Error()) < 5000 {
		t.Fatalf("expected huge stdlib HostnameError, got len=%d", len(rawErr.Error()))
	}

	trusted := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": app:80}\n")
	staging := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": app:80}\ntls: {ca: letsencrypt-staging}\n")
	addr := EdgeHTTPS(trusted)

	f := CertificateFinding(trusted, host, addr, []*x509.Certificate{hugeSANLeaf}, now)
	if f.Status != StatusFail || f.Hop != HopCertificate {
		t.Fatalf("CertificateFinding huge SAN: %+v", f)
	}
	if !strings.HasPrefix(f.Message, host+": certificate is for a different name") ||
		!strings.Contains(f.Message, "certificate is not valid for "+host) {
		t.Errorf("unexpected message: %q", f.Message)
	}
	if len(f.Message) > 512 || strings.Contains(f.Message, "san-000") {
		t.Errorf("unbounded SAN text leaked into message (len=%d): %q", len(f.Message), f.Message)
	}

	// Same huge SAN cert via TLSFailure (both bare and wrapped HostnameError).
	for _, errIn := range []error{
		x509.HostnameError{Certificate: hugeSANLeaf, Host: host},
		&tls.CertificateVerificationError{
			UnverifiedCertificates: []*x509.Certificate{hugeSANLeaf},
			Err:                    x509.HostnameError{Certificate: hugeSANLeaf, Host: host},
		},
	} {
		tf := TLSFailure(trusted, host, addr, errIn)
		if tf.Hop != HopCertificate || tf.Status != StatusFail {
			t.Fatalf("TLSFailure huge SAN: %+v", tf)
		}
		exact := tf.Hints[len(tf.Hints)-1]
		if tf.Message != host+": the certificate is for a different name" || exact != ExactErrorHint+"certificate is not valid for "+host {
			t.Errorf("TLSFailure message = %q, exact = %q", tf.Message, exact)
		}
		if text := tf.Message + strings.Join(tf.Hints, ""); len(text) > 2048 || strings.Contains(text, "san-000") {
			t.Errorf("TLSFailure leaked SAN text (len=%d): %q", len(text), text)
		}
	}

	// Valid hostname with huge control-char-laden Issuer.CommonName.
	tmpl.DNSNames = []string{host}
	der2, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	hugeIssuerLeaf, err := x509.ParseCertificate(der2)
	if err != nil {
		t.Fatal(err)
	}
	fi := CertificateFinding(staging, host, addr, []*x509.Certificate{hugeIssuerLeaf}, now)
	if fi.Status != StatusOK || fi.Hop != HopCertificate {
		t.Fatalf("CertificateFinding huge issuer: %+v", fi)
	}
	if len(fi.Message) > 512 {
		t.Errorf("huge issuer CN not bounded (len=%d): %q", len(fi.Message), fi.Message)
	}
	if strings.ContainsAny(fi.Message, "\x1b\r\n\t\x00\x7f") {
		t.Errorf("control characters survived in message: %q", fi.Message)
	}

	// Huge error string with control characters in TLSFailure and AppFailure.
	hugeErr := errors.New("\x1b[2J\r\n" + strings.Repeat("Z", 6000))
	for _, gf := range []Finding{
		TLSFailure(trusted, host, addr, &net.OpError{Op: "dial", Net: "tcp", Err: hugeErr}),
		TLSFailure(trusted, host, addr, x509.CertificateInvalidError{Reason: x509.IncompatibleUsage, Detail: hugeErr.Error()}),
		TLSFailure(trusted, host, addr, hugeErr),
		AppFailure(trusted, host, addr, 0, hugeErr),
	} {
		for _, text := range append([]string{gf.Message}, gf.Hints...) { // UX13: Go's text is a hint now
			if len(text) > 512 {
				t.Errorf("error text not bounded (len=%d): %q", len(text), text)
			}
			if strings.ContainsAny(text, "\x1b\r\n\t\x00\x7f") {
				t.Errorf("control characters survived in error text: %q", text)
			}
		}
	}
}

// TestCheckTLSRefusesBlockedEndpointIPs verifies SEC-33: the default CheckTLS
// dialer enforces config.ValidEndpointIP before connecting, blocking loopback,
// link-local and Hearthgate internal subnets while still allowing e2e IPs.
func TestCheckTLSRefusesBlockedEndpointIPs(t *testing.T) {
	var accepted atomic.Int32
	ln := listen(t)
	serve(ln, func(net.Conn) { accepted.Add(1) })
	port := ln.Addr().(*net.TCPAddr).Port

	origPort := edgeHTTPSPort
	edgeHTTPSPort = port
	t.Cleanup(func() { edgeHTTPSPort = origPort })

	for _, addr := range []string{"127.0.0.1", "169.254.169.254", "10.210.1.3"} {
		cfg := parse(t, "edge: {address: "+addr+"}\npublish: {"+host+": app:80}\ntls: {ca: internal}\n")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		f := CheckTLS(ctx, cfg, host)
		cancel()
		if f.Hop != HopEdge || f.Status != StatusFail || !strings.Contains(f.Message, "not allowed") {
			t.Errorf("%s: got %+v, want HopEdge not allowed", addr, f)
		}
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("loopback listener accepted %d connections, want 0", n)
	}
	for _, allowed := range []string{"10.210.2.60", "10.210.2.61", "172.17.0.1"} {
		if !config.ValidEndpointIP(netip.MustParseAddr(allowed)) {
			t.Errorf("e2e endpoint IP %s unexpectedly rejected by ValidEndpointIP", allowed)
		}
	}
}
