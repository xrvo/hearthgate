package project

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

// certIssuedBy makes a certificate for host whose issuer (and subject) is
// cn, valid for 60 days from now.
func certIssuedBy(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(60 * 24 * time.Hour),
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

func issuedBy(t *testing.T, cn string) *x509.Certificate { return certIssuedBy(t, cn).Leaf }

func TestIsStagingLeaf(t *testing.T) {
	if !IsStagingLeaf(issuedBy(t, "(STAGING) Pretend Pear X1")) || !IsStagingLeaf(issuedBy(t, "(STAGING) Ersatz Edamame E1")) {
		t.Error("a staging issuer isn't recognised")
	}
	if IsStagingLeaf(issuedBy(t, "R11")) || IsStagingLeaf(nil) {
		t.Error("a production issuer, or none, is taken for staging")
	}
}

// TestCheckTLSPracticeCertificate: a gateway still serving a staging
// certificate while tls.ca is Let's Encrypt, through a real handshake.
func TestCheckTLSPracticeCertificate(t *testing.T) {
	orig := tlsEndpointCheck
	tlsEndpointCheck = func(netip.Addr) bool { return true }
	t.Cleanup(func() { tlsEndpointCheck = orig })

	ln := listen(t)
	cert := certIssuedBy(t, "(STAGING) Pretend Pear X1")
	serve(ln, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		tc.Handshake()
	})
	cfg := edgeAt(t, ln)
	cfg.TLS.CA = config.CALetsEncrypt
	f := CheckTLS(context.Background(), cfg, host)
	if f.Hop != HopCertificate || f.Status != StatusFail || f.Message != host+" still has the practice certificate; the real one hasn't arrived yet" {
		t.Errorf("practice certificate: %+v", f)
	}
	// With staging chosen, the same certificate is what's expected.
	cfg.TLS.CA = config.CALetsEncryptStaging
	if f := CheckTLS(context.Background(), cfg, host); f.Status != StatusOK {
		t.Errorf("staging chosen: %+v", f)
	}
}

func TestDNSHintNamesTheVPS(t *testing.T) {
	for _, c := range []struct{ address, want string }{
		{"198.51.100.7", "DNS for " + host + " must point at 198.51.100.7"},
		{"vps.example.net", "DNS for " + host + " must point at the VPS (vps.example.net's IP address)"},
		{host, "DNS for " + host + " must point at the VPS's IP address"},
	} {
		cfg := parse(t, "edge: {address: "+c.address+"}\npublish: {"+host+": app:80}\n")
		f := TLSFailure(cfg, host, EdgeHTTPS(cfg), io.EOF)
		text := strings.Join(f.Hints, "\n")
		if !strings.Contains(text, c.want) || strings.Contains(text, "points at "+host) || strings.Contains(text, "point at "+host) {
			t.Errorf("edge.address %s:\n%s", c.address, text)
		}
		f = TLSFailure(cfg, host, EdgeHTTPS(cfg), x509.UnknownAuthorityError{})
		if text := strings.Join(f.Hints, "\n"); strings.Contains(text, "points at "+host) {
			t.Errorf("edge.address %s, certificate:\n%s", c.address, text)
		}
	}
}

// fakeWait replaces WaitEndpoints's clock and check: each check advances the
// clock by a second, each wait by what was asked; results come from answer.
func fakeWait(t *testing.T, answer func(try int) Finding) (tries *int, waited *[]time.Duration) {
	t.Helper()
	clock := now
	tries, waited = new(int), new([]time.Duration)
	oNow, oAfter, oCheck := waitNow, waitAfter, checkTLS
	t.Cleanup(func() { waitNow, waitAfter, checkTLS = oNow, oAfter, oCheck })
	waitNow = func() time.Time { return clock }
	waitAfter = func(d time.Duration) <-chan time.Time {
		*waited = append(*waited, d)
		clock = clock.Add(d)
		ch := make(chan time.Time, 1)
		ch <- clock
		return ch
	}
	checkTLS = func(_ context.Context, _ *config.Settings, hostname string) Finding {
		*tries++
		clock = clock.Add(time.Second)
		f := answer(*tries)
		f.Hostname = hostname
		return f
	}
	return tries, waited
}

var practice = Finding{Hop: HopCertificate, Status: StatusFail, Message: host + " still has the practice certificate; the real one hasn't arrived yet", Hints: []string{"h"}}

func TestWaitEndpointsPassesOnceTheCertificateArrives(t *testing.T) {
	tries, waited := fakeWait(t, func(try int) Finding {
		if try < 3 {
			return practice
		}
		return Finding{Hop: HopCertificate, Status: StatusOK, Message: "trusted"}
	})
	cfg := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": app:80}\n")
	var logs []string
	var seen []Finding
	got := WaitEndpoints(context.Background(), cfg, 3*time.Minute, 10*time.Second, func(s string) { logs = append(logs, s) }, func(f Finding) { seen = append(seen, f) })
	if len(got) != 1 || got[0].Status != StatusOK || len(seen) != 1 || *tries != 3 {
		t.Errorf("findings %+v, seen %d, tries %d", got, len(seen), *tries)
	}
	if len(*waited) != 2 || (*waited)[0] != 10*time.Second {
		t.Errorf("waited %v", *waited)
	}
	if len(logs) != 1 || logs[0] != "Waiting for Let's Encrypt to issue "+host+"'s certificate" {
		t.Errorf("logs %q", logs)
	}
}

func TestWaitEndpointsFailsAfterTheWait(t *testing.T) {
	tries, waited := fakeWait(t, func(int) Finding { return practice })
	cfg := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": app:80, b.example.net: app:80}\n")
	got := WaitEndpoints(context.Background(), cfg, 3*time.Minute, 10*time.Second, nil, nil)
	if len(got) != 2 || got[0].Status != StatusFail || got[0].Message != practice.Message {
		t.Fatalf("findings %+v", got)
	}
	if got[0].Hints[0] != "Hearthgate waited 3 min for it after the change" || got[0].Hints[1] != "h" {
		t.Errorf("hints %q", got[0].Hints)
	}
	var total time.Duration
	for _, d := range *waited {
		total += d
	}
	// The wait is shared: the second hostname gets one more look, no more.
	if total > 3*time.Minute || *tries > 20 || len(got[1].Hints) != 1 {
		t.Errorf("waited %v over %d tries; second: %+v", total, *tries, got[1])
	}
}

func TestWaitEndpointsDoesntWaitForTheEdge(t *testing.T) {
	tries, _ := fakeWait(t, func(int) Finding { return Finding{Hop: HopEdge, Status: StatusFail, Message: "refused"} })
	cfg := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": app:80}\ntls: {ca: letsencrypt-staging}\n")
	var logs []string
	got := WaitEndpoints(context.Background(), cfg, 3*time.Minute, 10*time.Second, func(s string) { logs = append(logs, s) }, nil)
	if *tries != 1 || len(logs) != 0 || got[0].Hop != HopEdge {
		t.Errorf("tries %d, logs %q, %+v", *tries, logs, got)
	}
}

func TestWaitEndpointsStopsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	tries, _ := fakeWait(t, func(try int) Finding {
		cancel()
		return Finding{Hop: HopGateway, Status: StatusFail, Message: "no answer"}
	})
	cfg := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": app:80}\n")
	if got := WaitEndpoints(ctx, cfg, 3*time.Minute, 10*time.Second, nil, nil); *tries != 1 || got[0].Status != StatusFail {
		t.Errorf("tries %d, %+v", *tries, got)
	}
}

func TestCertWaitText(t *testing.T) {
	for ca, want := range map[string]string{
		config.CALetsEncrypt:        "Waiting for Let's Encrypt to issue " + host + "'s certificate",
		config.CALetsEncryptStaging: "Waiting for Let's Encrypt (practice) to issue " + host + "'s certificate",
		config.CAInternal:           "Waiting for Caddy to make " + host + "'s certificate",
	} {
		if got := CertWaitText(&config.Settings{TLS: config.TLSSettings{CA: ca}}, host); got != want {
			t.Errorf("%s: %q", ca, got)
		}
	}
}
