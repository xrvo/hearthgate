// Package backup seals Hearthgate's settings and keys into one file
// protected by a passphrase, and opens it again (plan C step 5, CX2). It uses
// the standard library only: PBKDF2-SHA256 stretches the passphrase, AES-256-GCM
// encrypts.
//
// A backup file is, in order:
//
//	magic       8 bytes  "HGBACKUP"
//	version     1 byte   Version
//	iterations  4 bytes  PBKDF2 rounds, big-endian
//	salt       16 bytes
//	nonce      12 bytes
//	check      32 bytes  HMAC-SHA256 of the bytes above, keyed with the
//	                     passphrase's check key: tells a wrong passphrase
//	                     from a damaged file
//	length      4 bytes  the ciphertext's length, big-endian
//	header sum 32 bytes  SHA-256 of the bytes above
//	ciphertext           AES-256-GCM of the JSON Contents, the header (all
//	                     of the above) as additional data
//	sum        32 bytes  SHA-256 of everything before it
//
// PBKDF2 derives 64 bytes: the AES key, then the check key. The two
// unkeyed sums let Open say a file is damaged (or cut short) without the
// passphrase, so each failure has its own error. Open checks everything
// before it returns, and the caller writes only what it returned.
package backup

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const (
	// Magic starts every backup file.
	Magic = "HGBACKUP"
	// Version is the format this package writes and the newest it reads.
	Version = 1
	// MaxSize caps a backup file. Settings and keys are a few KB.
	MaxSize = 256 << 10
	// FileExt is the extension of a backup's file name.
	FileExt = ".hgbackup"

	// minIterations and maxIterations bound the rounds a file may ask for.
	minIterations = 1000
	maxIterations = 10_000_000

	saltLen   = 16
	nonceLen  = 12
	sumLen    = sha256.Size
	headerLen = len(Magic) + 1 + 4 + saltLen + nonceLen + sumLen + 4 + sumLen

	formatName = "hearthgate-backup"
)

// Iterations is the PBKDF2 cost of a new backup (OWASP's figure for
// PBKDF2-SHA256). The file records its own, so tests may lower this.
var Iterations = 600_000

// The ways Open fails. Each is a distinct error; the text is for the user.
var (
	ErrTooLarge        = fmt.Errorf("the file is larger than a backup can be (%d KB at most)", MaxSize>>10)
	ErrNotBackup       = errors.New("the file is not a Hearthgate backup")
	ErrTruncated       = errors.New("the backup is cut short: download it again")
	ErrNewerVersion    = errors.New("the backup was made by a newer Hearthgate: update this one first")
	ErrDamaged         = errors.New("the backup is damaged: some of its bytes changed since it was made")
	ErrWrongPassphrase = errors.New("the passphrase is not the one this backup was made with")
	ErrNoPassphrase    = errors.New("a backup needs a passphrase")
)

// Contents is what a backup holds: files of the data directory by name.
type Contents struct {
	Created time.Time         // when it was made (UTC)
	Hearth  string            // the Hearthgate version that made it
	Files   map[string][]byte // file name → content
}

// payload is Contents as JSON inside the ciphertext.
type payload struct {
	Format  string            `json:"format"`
	Created time.Time         `json:"created"`
	Hearth  string            `json:"hearthgate"`
	Files   map[string][]byte `json:"files"`
}

// keys derives the AES key and the check key from passphrase.
func keys(passphrase string, salt []byte, iter int) (enc, check []byte, err error) {
	k, err := pbkdf2.Key(sha256.New, passphrase, salt, iter, 64)
	if err != nil {
		return nil, nil, err
	}
	return k[:32], k[32:], nil
}

func checkSum(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// Seal encrypts c with passphrase into a backup file.
func Seal(c Contents, passphrase string) ([]byte, error) {
	if passphrase == "" {
		return nil, ErrNoPassphrase
	}
	plain, err := json.Marshal(payload{Format: formatName, Created: c.Created.UTC(), Hearth: c.Hearth, Files: c.Files})
	if err != nil {
		return nil, err
	}
	var salt [saltLen]byte
	var nonce [nonceLen]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	enc, check, err := keys(passphrase, salt[:], Iterations)
	if err != nil {
		return nil, err
	}
	aead, err := newAEAD(enc)
	if err != nil {
		return nil, err
	}
	size := headerLen + len(plain) + aead.Overhead() + sumLen
	if size > MaxSize {
		return nil, ErrTooLarge
	}
	h := make([]byte, 0, size)
	h = append(h, Magic...)
	h = append(h, Version)
	h = binary.BigEndian.AppendUint32(h, uint32(Iterations))
	h = append(h, salt[:]...)
	h = append(h, nonce[:]...)
	h = append(h, checkSum(check, h)...)
	h = binary.BigEndian.AppendUint32(h, uint32(len(plain)+aead.Overhead()))
	hs := sha256.Sum256(h)
	h = append(h, hs[:]...)
	out := aead.Seal(h, nonce[:], plain, h[:headerLen])
	sum := sha256.Sum256(out)
	return append(out, sum[:]...), nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Open checks and decrypts a backup file. It fails with ErrTooLarge,
// ErrNotBackup, ErrTruncated, ErrNewerVersion, ErrDamaged,
// ErrWrongPassphrase or ErrNoPassphrase (test with errors.Is).
func Open(data []byte, passphrase string) (*Contents, error) {
	if len(data) > MaxSize {
		return nil, ErrTooLarge
	}
	if len(data) < len(Magic) {
		if len(data) > 0 && bytes.HasPrefix([]byte(Magic), data) {
			return nil, ErrTruncated
		}
		return nil, ErrNotBackup
	}
	if string(data[:len(Magic)]) != Magic {
		return nil, ErrNotBackup
	}
	if len(data) == len(Magic) {
		return nil, ErrTruncated
	}
	switch v := data[len(Magic)]; {
	case v > Version:
		return nil, fmt.Errorf("%w (it is format %d; this one reads up to %d)", ErrNewerVersion, v, Version)
	case v != Version:
		return nil, ErrDamaged
	}
	if len(data) < headerLen {
		return nil, ErrTruncated
	}
	h := data[:headerLen]
	if hs := sha256.Sum256(h[:headerLen-sumLen]); !bytes.Equal(hs[:], h[headerLen-sumLen:]) {
		return nil, ErrDamaged
	}
	off := len(Magic) + 1
	iter := int(binary.BigEndian.Uint32(h[off:]))
	off += 4
	salt := h[off : off+saltLen]
	off += saltLen
	nonce := h[off : off+nonceLen]
	off += nonceLen
	check := h[off : off+sumLen]
	checked := h[:off]
	off += sumLen
	n := int(binary.BigEndian.Uint32(h[off:]))
	if n > MaxSize {
		return nil, ErrDamaged
	}
	want := headerLen + n + sumLen
	switch {
	case len(data) > want:
		return nil, ErrDamaged
	case len(data) < want:
		return nil, ErrTruncated
	}
	if s := sha256.Sum256(data[:want-sumLen]); !bytes.Equal(s[:], data[want-sumLen:]) {
		return nil, ErrDamaged
	}
	if iter < minIterations || iter > maxIterations {
		return nil, ErrDamaged
	}
	if passphrase == "" {
		return nil, ErrNoPassphrase
	}
	enc, ck, err := keys(passphrase, salt, iter)
	if err != nil {
		return nil, err
	}
	if !hmac.Equal(checkSum(ck, checked), check) {
		return nil, ErrWrongPassphrase
	}
	aead, err := newAEAD(enc)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, data[headerLen:want-sumLen], h)
	if err != nil {
		return nil, ErrDamaged
	}
	var p payload
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil || dec.More() || p.Format != formatName {
		return nil, ErrDamaged
	}
	if p.Files == nil {
		p.Files = map[string][]byte{}
	}
	return &Contents{Created: p.Created, Hearth: p.Hearth, Files: p.Files}, nil
}
