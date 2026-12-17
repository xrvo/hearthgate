package project

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"
)

// TestCertificateFindingNotYetValid: a certificate whose NotBefore is after
// now fails, also where the chain is not verified (where the handshake would
// not have caught it).
func TestCertificateFindingNotYetValid(t *testing.T) {
	trusted := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": app:80}\n")
	staging := parse(t, "edge: {address: 198.51.100.7}\npublish: {"+host+": app:80}\ntls: {ca: letsencrypt-staging}\n")
	addr := EdgeHTTPS(trusted)
	// certFor starts validity 90 days before notAfter: 100 days on, it is
	// not valid for another 10.
	future := []*x509.Certificate{certFor(t, host, now.Add(100*24*time.Hour)).Leaf}
	for name, f := range map[string]Finding{
		"trusted":      CertificateFinding(trusted, host, addr, future, now),
		"not verified": CertificateFinding(staging, host, addr, future, now),
	} {
		if f.Status != StatusFail || !strings.HasPrefix(f.Message, host+": certificate is not valid until ") || len(f.Hints) != 2 {
			t.Errorf("%s: %+v", name, f)
		}
	}
	// Valid from exactly now is valid.
	f := CertificateFinding(staging, host, addr, []*x509.Certificate{certFor(t, host, now.Add(90*24*time.Hour)).Leaf}, now)
	if f.Status != StatusOK {
		t.Errorf("valid from now: %+v", f)
	}
}
