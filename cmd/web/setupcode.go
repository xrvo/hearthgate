package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
)

// The setup code opens the claim (plan A decision 4): whoever enters it
// chooses the password. It is printed to the log (docker compose logs
// hearthgate), so only someone who can read the logs on the home server can
// claim the UI.
//
// The claim is open exactly while web-data holds fileSetupCode. The file
// holds the code's SHA-256, never the code. A code works once: the first
// right guess removes the file, so a second claim finds it closed. While
// nobody has chosen a password, each start makes a new code (the old one
// can't be printed again). `docker compose exec hearthgate hearthgate
// reset-password` makes a new code and removes
// the password, which reopens the claim; that runs in a separate process
// (docker compose exec), so the server reads the file on every check rather
// than keeping the code in memory.
const (
	fileSetupCode = "setup-code"
	// filePassword holds the password hash (W2, auth.go). reset-password
	// removes it.
	filePassword = "password"
)

var (
	// ErrSetupCodeWrong: the code doesn't match. W2 applies its backoff.
	ErrSetupCodeWrong = errors.New("that setup code is not right")
	// ErrClaimClosed: there is no setup code, because the UI has been
	// claimed.
	ErrClaimClosed = errors.New("the web UI already has a password")
)

// Crockford's base32: no I, L, O or U, so a code read off a terminal is hard
// to mistype. 16 characters carry 80 random bits.
const (
	codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	codeLen      = 16
)

// SetupCode is the claim's code in web-data. Safe for concurrent use.
type SetupCode struct {
	mu    sync.Mutex
	state *os.Root
	log   io.Writer // where a code made after a failed claim is printed
}

// Open reports whether the claim is open: a setup code exists. W2 serves
// /claim only while it is, and refuses sign-in (a reset removed the password).
func (c *SetupCode) Open() bool {
	_, err := c.state.Lstat(fileSetupCode)
	return err == nil
}

// Use claims the UI with code. When code is right, it is used up first, and
// then set runs to save the password; nothing runs set twice for one code.
// If set fails, a new code is made and printed to the log, as on a restart,
// so the user can try again. Use returns ErrSetupCodeWrong, ErrClaimClosed,
// set's error, or nil.
func (c *SetupCode) Use(code string, set func() error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	stored, err := c.state.ReadFile(fileSetupCode)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrClaimClosed
	}
	if err != nil {
		return err
	}
	if !matches(stored, code) {
		return ErrSetupCodeWrong
	}
	// Use it up: move it aside, then make sure what was moved is the code
	// just checked. reset-password, in another process, may have replaced it
	// in between; then put the new one back.
	used := fileSetupCode + ".used"
	if err := c.state.Rename(fileSetupCode, used); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ErrClaimClosed
		}
		return err
	}
	moved, err := c.state.ReadFile(used)
	if err != nil || !bytes.Equal(moved, stored) {
		c.state.Rename(used, fileSetupCode)
		return ErrSetupCodeWrong
	}
	if err := c.state.Remove(used); err != nil {
		return err
	}
	if err := set(); err != nil {
		if text, rerr := c.renew(); rerr == nil {
			fmt.Fprintln(c.log, "web: the claim failed after the code was used, so here is a new one.")
			printCode(c.log, text)
		}
		return err
	}
	return nil
}

// atStart opens the claim with a fresh code unless a password is set and no
// claim is open. It returns the code to print, or "" when the UI is claimed.
func (c *SetupCode) atStart() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, pwErr := c.state.Lstat(filePassword)
	if pwErr == nil && !c.Open() {
		return "", nil
	}
	if pwErr != nil && !errors.Is(pwErr, fs.ErrNotExist) {
		return "", pwErr
	}
	return c.renew()
}

// reset is `docker compose exec hearthgate hearthgate reset-password`: a new code, then no password.
func (c *SetupCode) reset() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	text, err := c.renew()
	if err != nil {
		return "", err
	}
	if err := c.state.Remove(filePassword); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return text, nil
}

// renew writes a new code's hash and returns the code, grouped for reading.
func (c *SetupCode) renew() (string, error) {
	code, err := newCode()
	if err != nil {
		return "", err
	}
	if err := writeFileAtomic(c.state, fileSetupCode, []byte(hashCode(code)+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("saving the setup code: %w", err)
	}
	return groupCode(code), nil
}

func newCode() (string, error) {
	b := make([]byte, codeLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	for i := range b {
		b[i] = codeAlphabet[b[i]&31] // 256 is a multiple of 32: uniform
	}
	return string(b), nil
}

func groupCode(code string) string {
	var parts []string
	for i := 0; i < len(code); i += 4 {
		parts = append(parts, code[i:i+4])
	}
	return strings.Join(parts, "-")
}

// normalizeCode accepts a code as a person types it: any case, with or
// without the dashes and spaces, O for 0 and I or L for 1.
func normalizeCode(s string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch r {
		case '-', ' ':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if r > 127 || !strings.ContainsRune(codeAlphabet, r) || b.Len() >= codeLen {
			return "", false
		}
		b.WriteRune(r)
	}
	return b.String(), b.Len() == codeLen
}

func hashCode(normalized string) string {
	sum := sha256.Sum256([]byte(normalized))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func matches(stored []byte, typed string) bool {
	norm, ok := normalizeCode(typed)
	want := strings.TrimSpace(string(stored))
	got := hashCode(norm)
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 && ok
}

// writeFileAtomic writes name in root through a temporary file and a rename,
// so a reader sees the old content or the new, never part of it.
func writeFileAtomic(root *os.Root, name string, data []byte, perm fs.FileMode) error {
	var rnd [8]byte
	rand.Read(rnd[:])
	tmp := name + ".tmp-" + hex.EncodeToString(rnd[:])
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, name)
	}
	if err != nil {
		root.Remove(tmp)
	}
	return err
}
