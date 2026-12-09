package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"strings"
	"time"
)

// The UI's own certificate: self-signed ECDSA P-256, made on first start in
// Hearthgate's data volume (/data). The user may put their own tls.crt (with
// its chain) and tls.key there instead; Hearthgate never replaces or rewrites those.
const (
	fileTLSCert      = "tls.crt"
	fileTLSKey       = "tls.key"
	maxCertFileBytes = 256 << 10
)

// What marks a certificate as one web made, so it may be replaced when it
// runs out. A user's own certificate is never touched.
const (
	certCommonName = "Hearthgate web UI"
	certUnit       = "made by hearthgate web"
	// Apple's platforms refuse TLS server certificates valid for longer.
	certLifetime = 825 * 24 * time.Hour
	certRenew    = 30 * 24 * time.Hour
)

// loadOrCreateCert loads the certificate in state, or makes one when there is
// none, or when the one web made expires within 30 days. made reports a new
// certificate, which has a new fingerprint.
func loadOrCreateCert(state *os.Root, now time.Time) (cert tls.Certificate, made bool, err error) {
	crtInfo, crtErr := state.Lstat(fileTLSCert)
	keyInfo, keyErr := state.Lstat(fileTLSKey)
	switch {
	case errors.Is(crtErr, fs.ErrNotExist) && errors.Is(keyErr, fs.ErrNotExist):
		cert, err = createCert(state, now)
		return cert, err == nil, err
	case crtErr != nil && !errors.Is(crtErr, fs.ErrNotExist):
		return cert, false, crtErr
	case keyErr != nil && !errors.Is(keyErr, fs.ErrNotExist):
		return cert, false, keyErr
	case crtErr == nil && !crtInfo.Mode().IsRegular():
		return cert, false, fmt.Errorf("%s in Hearthgate's data volume is not a regular file", fileTLSCert)
	case keyErr == nil && !keyInfo.Mode().IsRegular():
		return cert, false, fmt.Errorf("%s in Hearthgate's data volume is not a regular file", fileTLSKey)
	case crtErr != nil || keyErr != nil:
		have, missing := fileTLSCert, fileTLSKey
		if crtErr != nil {
			have, missing = missing, have
		}
		return cert, false, fmt.Errorf("Hearthgate's data volume holds %s but no %s. Add the matching %s, or remove %s to have a new self-signed certificate made", have, missing, missing, have)
	}
	cert, err = loadCert(state)
	if err != nil {
		return cert, false, err
	}
	if madeByWeb(cert.Leaf) && now.Add(certRenew).After(cert.Leaf.NotAfter) {
		cert, err = createCert(state, now)
		return cert, err == nil, err
	}
	return cert, false, nil
}

func loadCert(state *os.Root) (tls.Certificate, error) {
	crt, err := readRegularLimit(state, fileTLSCert, maxCertFileBytes)
	if err != nil {
		return tls.Certificate{}, err
	}
	key, err := readRegularLimit(state, fileTLSKey, maxCertFileBytes)
	if err != nil {
		return tls.Certificate{}, err
	}
	cert, err := tls.X509KeyPair(crt, key)
	if err != nil {
		return cert, fmt.Errorf("the web UI's certificate (%s and %s in Hearthgate's data volume): %w. Fix them, or remove both to have a new self-signed certificate made", fileTLSCert, fileTLSKey, err)
	}
	return cert, nil // Leaf is set by X509KeyPair
}

func madeByWeb(leaf *x509.Certificate) bool {
	return leaf.Subject.CommonName == certCommonName &&
		len(leaf.Subject.OrganizationalUnit) == 1 && leaf.Subject.OrganizationalUnit[0] == certUnit &&
		leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
}

func createCert(state *os.Root, now time.Time) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: certCommonName, OrganizationalUnit: []string{certUnit}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(certLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		// A leaf, not a CA: Firefox refuses a CA certificate used as a
		// server's.
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	// If the process stops between the two, the next start explains which
	// file is missing or doesn't match.
	if err := writeFileAtomic(state, fileTLSKey, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, fmt.Errorf("saving the web UI's key: %w", err)
	}
	if err := writeFileAtomic(state, fileTLSCert, crtPEM, 0o644); err != nil {
		return tls.Certificate{}, fmt.Errorf("saving the web UI's certificate: %w", err)
	}
	return tls.X509KeyPair(crtPEM, keyPEM)
}

// certFingerprint is the SHA-256 of the certificate, as browsers show it.
func certFingerprint(leaf *x509.Certificate) string {
	sum := sha256.Sum256(leaf.Raw)
	hexes := make([]string, len(sum))
	for i, b := range sum {
		hexes[i] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(hexes, ":")
}

// publicKeyPin is the certificate's public key in the form curl's
// --pinnedpubkey takes.
func publicKeyPin(leaf *x509.Certificate) string {
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
}
