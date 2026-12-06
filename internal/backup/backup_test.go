package backup

import (
	"bytes"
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
