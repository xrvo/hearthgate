package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

func TestCertMadeOnceThenLoaded(t *testing.T) {
	state := testState(t)
	cert, made, err := loadOrCreateCert(state, t0)
	if err != nil || !made {
		t.Fatalf("first: made %v, %v", made, err)
	}
	leaf := cert.Leaf
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || leaf.PublicKey.(*ecdsa.PublicKey).Curve != elliptic.P256() {
		t.Errorf("key %T, want ECDSA P-256", leaf.PublicKey)
	}
	if leaf.IsCA || !madeByWeb(leaf) {
		t.Errorf("IsCA %v, madeByWeb %v", leaf.IsCA, madeByWeb(leaf))
	}
	if d := leaf.NotAfter.Sub(t0); d > 825*24*time.Hour {
		t.Errorf("valid for %v, more than 825 days", d)
	}
	info, err := state.Lstat(fileTLSKey)
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		t.Errorf("key file: %v, %v", info, err)
	}

	again, made, err := loadOrCreateCert(state, t0.Add(400*24*time.Hour))
	if err != nil || made {
		t.Fatalf("second: made %v, %v", made, err)
	}
	if certFingerprint(again.Leaf) != certFingerprint(leaf) {
		t.Error("fingerprint changed on reload")
	}
}

func TestCertRenewedNearExpiry(t *testing.T) {
	state := testState(t)
	cert, _, err := loadOrCreateCert(state, t0)
	if err != nil {
		t.Fatal(err)
	}
	late := cert.Leaf.NotAfter.Add(-29 * 24 * time.Hour)
	renewed, made, err := loadOrCreateCert(state, late)
	if err != nil || !made {
		t.Fatalf("near expiry: made %v, %v", made, err)
	}
	if certFingerprint(renewed.Leaf) == certFingerprint(cert.Leaf) {
		t.Error("same certificate after renewal")
	}
	if !renewed.Leaf.NotAfter.After(late.Add(800 * 24 * time.Hour)) {
		t.Errorf("renewed certificate ends %v", renewed.Leaf.NotAfter)
	}
}

// The user's own certificate is never replaced, even when it runs out.
func TestUserCertNeverReplaced(t *testing.T) {
	state := testState(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "home.example"},
		NotBefore:    t0.Add(-1000 * time.Hour),
		NotAfter:     t0.Add(24 * time.Hour),
		DNSNames:     []string{"home.example"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	crt := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	if err := state.WriteFile(fileTLSCert, crt, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := state.WriteFile(fileTLSKey, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	cert, made, err := loadOrCreateCert(state, t0)
	if err != nil || made {
		t.Fatalf("made %v, %v", made, err)
	}
	if cert.Leaf.Subject.CommonName != "home.example" {
		t.Errorf("loaded %v", cert.Leaf.Subject)
	}
	if got, _ := state.ReadFile(fileTLSCert); string(got) != string(crt) {
		t.Error("tls.crt rewritten")
	}
}

// A certificate that only claims to be web's (same names, signed by another
// key) is the user's: madeByWeb checks the self-signature.
func TestMadeByWebNeedsSelfSignature(t *testing.T) {
	signer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	name := pkix.Name{CommonName: certCommonName, OrganizationalUnit: []string{certUnit}}
	parent := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotBefore: t0, NotAfter: t0.Add(time.Hour)}
	child := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: name, NotBefore: t0, NotAfter: t0.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, child, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if madeByWeb(leaf) {
		t.Error("a certificate signed by another key counts as web's")
	}
}

func TestCertHalfPresentExplains(t *testing.T) {
	for _, have := range []string{fileTLSCert, fileTLSKey} {
		state := testState(t)
		if err := state.WriteFile(have, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, made, err := loadOrCreateCert(state, t0)
		if err == nil || made {
			t.Fatalf("only %s: made %v, %v", have, made, err)
		}
		if !strings.Contains(err.Error(), "holds "+have) {
			t.Errorf("only %s: %v", have, err)
		}
		if got, _ := state.ReadFile(have); string(got) != "x" {
			t.Errorf("only %s: rewritten", have)
		}
	}
}

func TestCertMismatchedPairExplains(t *testing.T) {
	a, b := testState(t), testState(t)
	if _, _, err := loadOrCreateCert(a, t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadOrCreateCert(b, t0); err != nil {
		t.Fatal(err)
	}
	key, _ := b.ReadFile(fileTLSKey)
	if err := a.WriteFile(fileTLSKey, key, 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := loadOrCreateCert(a, t0)
	if err == nil || !strings.Contains(err.Error(), "remove both") {
		t.Errorf("mismatched pair: %v", err)
	}
}

func TestFingerprintAndPinFormat(t *testing.T) {
	cert, _, err := loadOrCreateCert(testState(t), t0)
	if err != nil {
		t.Fatal(err)
	}
	if fp := certFingerprint(cert.Leaf); !fpLine.MatchString("Certificate SHA-256 fingerprint: " + fp) {
		t.Errorf("fingerprint %q", fp)
	}
	if pin := publicKeyPin(cert.Leaf); !strings.HasPrefix(pin, "sha256//") || len(pin) != len("sha256//")+44 {
		t.Errorf("pin %q", pin)
	}
}

// TestCertRefusesSymlinksAndOversized verifies SEC-34: symlinked or directory
// tls.crt/tls.key and files exceeding maxCertFileBytes are refused cleanly.
func TestCertRefusesSymlinksAndOversized(t *testing.T) {
	// Generate a valid cert+key pair in a separate directory.
	src := testState(t)
	if _, _, err := loadOrCreateCert(src, t0); err != nil {
		t.Fatal(err)
	}
	srcCrt := filepath.Join(src.Name(), fileTLSCert)
	srcKey := filepath.Join(src.Name(), fileTLSKey)
	crtBytes, err := src.ReadFile(fileTLSCert)
	if err != nil {
		t.Fatal(err)
	}
	keyBytes, err := src.ReadFile(fileTLSKey)
	if err != nil {
		t.Fatal(err)
	}

	// Symlinked tls.crt with regular tls.key.
	s1 := testState(t)
	if err := os.Symlink(srcCrt, filepath.Join(s1.Name(), fileTLSCert)); err != nil {
		t.Fatal(err)
	}
	if err := s1.WriteFile(fileTLSKey, keyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, made, err := loadOrCreateCert(s1, t0); err == nil || made || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("symlinked tls.crt: made=%v err=%v, want not a regular file", made, err)
	}
	if _, err := loadCert(s1); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("loadCert symlinked tls.crt: err=%v, want not a regular file", err)
	}

	// Symlinked tls.key with regular tls.crt.
	s2 := testState(t)
	if err := s2.WriteFile(fileTLSCert, crtBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(srcKey, filepath.Join(s2.Name(), fileTLSKey)); err != nil {
		t.Fatal(err)
	}
	if _, made, err := loadOrCreateCert(s2, t0); err == nil || made || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("symlinked tls.key: made=%v err=%v, want not a regular file", made, err)
	}
	if _, err := loadCert(s2); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("loadCert symlinked tls.key: err=%v, want not a regular file", err)
	}

	// Directory at tls.crt.
	s3 := testState(t)
	if err := s3.Mkdir(fileTLSCert, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, made, err := loadOrCreateCert(s3, t0); err == nil || made || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("directory tls.crt: made=%v err=%v, want not a regular file", made, err)
	}

	// Oversized tls.crt (> maxCertFileBytes) is refused rather than truncated.
	s4 := testState(t)
	bigCrt := append(append([]byte(nil), crtBytes...), []byte(strings.Repeat("\n", maxCertFileBytes))...)
	if err := s4.WriteFile(fileTLSCert, bigCrt, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s4.WriteFile(fileTLSKey, keyBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, made, err := loadOrCreateCert(s4, t0); err == nil || made || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized tls.crt: made=%v err=%v, want larger than", made, err)
	}
}
