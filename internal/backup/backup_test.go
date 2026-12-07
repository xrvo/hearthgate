package backup

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func init() { Iterations = minIterations }

const pass = "a long passphrase, twice"

func sample() Contents {
	return Contents{
		Created: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		Hearth:  "v0.9.0",
		Files: map[string][]byte{
			"hearthgate.yml": []byte("edge:\n  address: 198.51.100.7\n"),
			"state.json":     []byte(`{"version":1}`),
		},
	}
}

func mustSeal(t *testing.T) []byte {
	t.Helper()
	b, err := Seal(sample(), pass)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRoundTrip(t *testing.T) {
	b := mustSeal(t)
	if !bytes.HasPrefix(b, []byte(Magic)) || b[len(Magic)] != Version {
		t.Fatalf("header %q", b[:9])
	}
	if bytes.Contains(b, []byte("198.51.100.7")) {
		t.Fatal("the settings are in the clear")
	}
	c, err := Open(b, pass)
	if err != nil {
		t.Fatal(err)
	}
	want := sample()
	if !c.Created.Equal(want.Created) || c.Hearth != want.Hearth || len(c.Files) != len(want.Files) {
		t.Fatalf("got %+v", c)
	}
	for k, v := range want.Files {
		if !bytes.Equal(c.Files[k], v) {
			t.Errorf("%s: %q, want %q", k, c.Files[k], v)
		}
	}
	// Two seals of the same contents differ (salt and nonce).
	if bytes.Equal(b, mustSeal(t)) {
		t.Error("two backups are byte-identical")
	}
}

// Every failure has its own error.
func TestOpenFailures(t *testing.T) {
	good := mustSeal(t)
	flip := func(i int) []byte {
		b := bytes.Clone(good)
		b[i] ^= 0x01
		return b
	}
	future := bytes.Clone(good)
	future[len(Magic)] = Version + 1

	cases := []struct {
		name string
		data []byte
		pass string
		want error
	}{
		{"wrong passphrase", good, "not the passphrase", ErrWrongPassphrase},
		{"no passphrase", good, "", ErrNoPassphrase},
		{"truncated body", good[:len(good)-1], pass, ErrTruncated},
		{"truncated header", good[:headerLen-3], pass, ErrTruncated},
		{"truncated magic", good[:4], pass, ErrTruncated},
		{"magic only", good[:len(Magic)], pass, ErrTruncated},
		{"flipped ciphertext byte", flip(headerLen + 5), pass, ErrDamaged},
		{"flipped salt byte", flip(len(Magic) + 6), pass, ErrDamaged},
		{"flipped sum byte", flip(len(good) - 1), pass, ErrDamaged},
		{"trailing bytes", append(bytes.Clone(good), 0), pass, ErrDamaged},
		{"future version", future, pass, ErrNewerVersion},
		{"oversized", make([]byte, MaxSize+1), pass, ErrTooLarge},
		{"not a backup", []byte("PK\x03\x04 a zip"), pass, ErrNotBackup},
		{"empty", nil, pass, ErrNotBackup},
	}
	all := []error{ErrWrongPassphrase, ErrNoPassphrase, ErrTruncated, ErrDamaged, ErrNewerVersion, ErrTooLarge, ErrNotBackup}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Open(tc.data, tc.pass)
			if c != nil || !errors.Is(err, tc.want) {
				t.Fatalf("got %v, %v; want %v", c, err, tc.want)
			}
			for _, other := range all {
				if other != tc.want && errors.Is(err, other) {
					t.Errorf("%v is also %v", err, other)
				}
			}
		})
	}
}

func TestSealRefuses(t *testing.T) {
	if _, err := Seal(sample(), ""); !errors.Is(err, ErrNoPassphrase) {
		t.Errorf("empty passphrase: %v", err)
	}
	big := sample()
	big.Files["big"] = make([]byte, MaxSize)
	if _, err := Seal(big, pass); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too large: %v", err)
	}
}

// The passphrase appears in no error text.
func TestErrorsDontEchoThePassphrase(t *testing.T) {
	good := mustSeal(t)
	for _, d := range [][]byte{good, good[:20], nil} {
		if _, err := Open(d, "secret-xyzzy-passphrase"); err != nil && bytes.Contains([]byte(err.Error()), []byte("xyzzy")) {
			t.Errorf("error %q holds the passphrase", err)
		}
	}
}

// SR2: format v2 uses single-block PBKDF2 + HKDF-SHA256 while Open stays
// backward-compatible with legacy format v1 backups.
func TestV1BackupBackwardCompatible(t *testing.T) {
	c := sample()
	plain, err := json.Marshal(payload{Format: formatName, Created: c.Created.UTC(), Hearth: c.Hearth, Files: c.Files})
	if err != nil {
		t.Fatal(err)
	}
	var salt [saltLen]byte
	var nonce [nonceLen]byte
	rand.Read(salt[:])
	rand.Read(nonce[:])
	enc1, chk1, err := keys(1, pass, salt[:], Iterations)
	if err != nil {
		t.Fatal(err)
	}
	enc2, chk2, err := keys(2, pass, salt[:], Iterations)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(enc1, enc2) || bytes.Equal(chk1, chk2) || bytes.Equal(enc2, chk2) {
		t.Fatal("v1/v2 or enc/check keys collided")
	}
	aead, err := newAEAD(enc1)
	if err != nil {
		t.Fatal(err)
	}
	var h []byte
	h = append(h, Magic...)
	h = append(h, 1) // version 1
	h = binary.BigEndian.AppendUint32(h, uint32(Iterations))
	h = append(h, salt[:]...)
	h = append(h, nonce[:]...)
	h = append(h, checkSum(chk1, h)...)
	h = binary.BigEndian.AppendUint32(h, uint32(len(plain)+aead.Overhead()))
	hs := sha256.Sum256(h)
	h = append(h, hs[:]...)
	out := aead.Seal(h, nonce[:], plain, h[:headerLen])
	sum := sha256.Sum256(out)
	v1 := append(out, sum[:]...)

	got, err := Open(v1, pass)
	if err != nil {
		t.Fatalf("Open(v1): %v", err)
	}
	if !bytes.Equal(got.Files["hearthgate.yml"], c.Files["hearthgate.yml"]) {
		t.Errorf("v1 files = %v", got.Files)
	}
	if _, err := Open(v1, "wrong passphrase"); !errors.Is(err, ErrWrongPassphrase) {
		t.Errorf("v1 wrong passphrase: %v", err)
	}
}

// SR2: crafted uint32 length/iteration bounds (including 0xFFFFFFFF that
// wrapped to -1 on 32-bit platforms) and malformed decrypted JSON payloads
// return ErrDamaged cleanly without panicking.
func TestOpenRejectsBoundsAndMalformedPayloads(t *testing.T) {
	// Helper that builds a syntactically checksummed header with custom
	// version, iter, length and trailing bytes.
	buildRaw := func(ver byte, iter, n uint32, body []byte) []byte {
		var salt [saltLen]byte
		var nonce [nonceLen]byte
		var h []byte
		h = append(h, Magic...)
		h = append(h, ver)
		h = binary.BigEndian.AppendUint32(h, iter)
		h = append(h, salt[:]...)
		h = append(h, nonce[:]...)
		h = append(h, make([]byte, sumLen)...)
		h = binary.BigEndian.AppendUint32(h, n)
		hs := sha256.Sum256(h)
		h = append(h, hs[:]...)
		out := append(h, body...)
		sum := sha256.Sum256(out)
		return append(out, sum[:]...)
	}
	for name, data := range map[string][]byte{
		"version 0":          buildRaw(0, minIterations, 32, make([]byte, 32)),
		"length 0xFFFFFFFF":  buildRaw(Version, minIterations, 0xffffffff, make([]byte, 31)),
		"length 0":           buildRaw(Version, minIterations, 0, nil),
		"length < gcmTagLen": buildRaw(Version, minIterations, gcmTagLen-1, make([]byte, gcmTagLen-1)),
		"iter 0":             buildRaw(Version, 0, 32, make([]byte, 32)),
		"iter below min":     buildRaw(Version, minIterations-1, 32, make([]byte, 32)),
		"iter above max":     buildRaw(Version, maxIterations+1, 32, make([]byte, 32)),
		"iter 0xFFFFFFFF":    buildRaw(Version, 0xffffffff, 32, make([]byte, 32)),
	} {
		if _, err := Open(data, pass); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: got %v, want ErrDamaged", name, err)
		}
	}

	// Malformed decrypted JSON payloads must all fail with ErrDamaged.
	sealRaw := func(plain []byte) []byte {
		var salt [saltLen]byte
		var nonce [nonceLen]byte
		rand.Read(salt[:])
		rand.Read(nonce[:])
		enc, chk, _ := keys(Version, pass, salt[:], minIterations)
		aead, _ := newAEAD(enc)
		var h []byte
		h = append(h, Magic...)
		h = append(h, Version)
		h = binary.BigEndian.AppendUint32(h, uint32(minIterations))
		h = append(h, salt[:]...)
		h = append(h, nonce[:]...)
		h = append(h, checkSum(chk, h)...)
		h = binary.BigEndian.AppendUint32(h, uint32(len(plain)+aead.Overhead()))
		hs := sha256.Sum256(h)
		h = append(h, hs[:]...)
		out := aead.Seal(h, nonce[:], plain, h[:headerLen])
		sum := sha256.Sum256(out)
		return append(out, sum[:]...)
	}
	for name, plain := range map[string]string{
		"unknown field":  `{"format":"hearthgate-backup","extra":1,"files":{}}`,
		"trailing token": `{"format":"hearthgate-backup","files":{}}{}`,
		"wrong format":   `{"format":"other","files":{}}`,
	} {
		if _, err := Open(sealRaw([]byte(plain)), pass); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: got %v, want ErrDamaged", name, err)
		}
	}
}
