package backup

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"testing"
)

func buildFuzzRaw(ver byte, iter, n uint32, body []byte) []byte {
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

func buildFuzzV1(f *testing.F) []byte {
	f.Helper()
	c := sample()
	plain, err := json.Marshal(payload{Format: formatName, Created: c.Created.UTC(), Hearth: c.Hearth, Files: c.Files})
	if err != nil {
		f.Fatal(err)
	}
	var salt [saltLen]byte
	var nonce [nonceLen]byte
	if _, err := rand.Read(salt[:]); err != nil {
		f.Fatal(err)
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		f.Fatal(err)
	}
	enc, chk, err := keys(1, pass, salt[:], minIterations)
	if err != nil {
		f.Fatal(err)
	}
	aead, err := newAEAD(enc)
	if err != nil {
		f.Fatal(err)
	}
	var h []byte
	h = append(h, Magic...)
	h = append(h, 1)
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

func FuzzBackupOpen(f *testing.F) {
	v2, err := Seal(sample(), pass)
	if err != nil {
		f.Fatal(err)
	}
	v1 := buildFuzzV1(f)

	f.Add(v2, pass)
	f.Add(v2, "wrong passphrase")
	f.Add(v2, "")
	f.Add(v1, pass)
	f.Add(v1, "wrong passphrase")
	f.Add(buildFuzzRaw(Version, minIterations, 0xffffffff, make([]byte, 31)), pass)
	f.Add(buildFuzzRaw(Version, 0xffffffff, 32, make([]byte, 32)), pass)
	f.Add(buildFuzzRaw(0, minIterations, 32, make([]byte, 32)), pass)
	f.Add(buildFuzzRaw(Version+1, minIterations, 32, make([]byte, 32)), pass)
	f.Add(buildFuzzRaw(Version, minIterations, gcmTagLen-1, make([]byte, gcmTagLen-1)), pass)
	f.Add(v2[:headerLen-1], pass)
	f.Add(v2[:len(Magic)], pass)
	f.Add(v2[:4], pass)
	f.Add(v2[:len(v2)-1], pass)
	f.Add([]byte{}, pass)
	f.Add([]byte("not a backup file"), pass)

	f.Fuzz(func(t *testing.T, data []byte, passphrase string) {
		c, err := Open(data, passphrase)
		if err != nil {
			if c != nil {
				t.Fatalf("Open returned non-nil Contents with error %v", err)
			}
			return
		}
		if c == nil {
			t.Fatal("Open returned nil Contents with nil error")
		}
		if c.Files == nil {
			t.Fatal("Open returned nil Files map")
		}
		if passphrase == "" {
			t.Fatal("Open succeeded with empty passphrase")
		}
		if len(data) > MaxSize || len(data) < headerLen+gcmTagLen+sumLen {
			t.Fatalf("Open succeeded on out-of-range input length %d", len(data))
		}
	})
}
