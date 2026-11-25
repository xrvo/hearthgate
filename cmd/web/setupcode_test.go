package main

import (
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func testState(t *testing.T) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root
}

func TestSetupCodeWorksOnce(t *testing.T) {
	state := testState(t)
	c := &SetupCode{state: state, log: io.Discard}
	code, err := c.atStart()
	if err != nil || code == "" {
		t.Fatalf("atStart: %q, %v", code, err)
	}
	stored, _ := state.ReadFile(fileSetupCode)
	if strings.Contains(string(stored), strings.ReplaceAll(code, "-", "")) {
		t.Error("web-data holds the code itself, not its hash")
	}
	if err := c.Use("0000-0000-0000-0000", func() error { t.Error("set ran on a wrong code"); return nil }); !errors.Is(err, ErrSetupCodeWrong) {
		t.Errorf("wrong code: %v", err)
	}
	sets := 0
	if err := c.Use(code, func() error { sets++; return nil }); err != nil {
		t.Fatalf("right code: %v", err)
	}
	if c.Open() {
		t.Error("claim still open after use")
	}
	if err := c.Use(code, func() error { sets++; return nil }); !errors.Is(err, ErrClaimClosed) {
		t.Errorf("second use: %v", err)
	}
	if sets != 1 {
		t.Errorf("set ran %d times", sets)
	}
}

func TestSetupCodeConcurrentClaimsOneWins(t *testing.T) {
	c := &SetupCode{state: testState(t), log: io.Discard}
	code, err := c.atStart()
	if err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if c.Use(code, func() error { return nil }) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Errorf("%d claims won", wins.Load())
	}
}

func TestSetupCodeTypedLoosely(t *testing.T) {
	c := &SetupCode{state: testState(t), log: io.Discard}
	code, err := c.atStart()
	if err != nil {
		t.Fatal(err)
	}
	// Lower case, spaces for dashes, and O/I/L for 0/1 all match.
	typed := strings.ToLower(strings.ReplaceAll(code, "-", " "))
	typed = strings.NewReplacer("0", "o", "1", "l").Replace(typed)
	if err := c.Use(typed, func() error { return nil }); err != nil {
		t.Errorf("Use(%q) for %q: %v", typed, code, err)
	}
}

func TestNormalizeCode(t *testing.T) {
	for in, want := range map[string]string{
		"abcd-efgh-jkmn-pqrs":   "ABCDEFGHJKMNPQRS",
		" ABCD EFGH JKMN PQRS ": "ABCDEFGHJKMNPQRS",
		"oooo-iiii-llll-0000":   "0000111111110000",
		"ABCD-EFGH-JKMN-PQR":    "", // short
		"ABCD-EFGH-JKMN-PQRST":  "", // long
		"ABCD-EFGH-JKMN-PQRU":   "", // U is not in the alphabet
		"ABCD-EFGH-JKMN-PQRÅ":   "", // not ASCII
		"ABCD\nEFGH-JKMN-PQRS":  "", // control character
		"":                      "",
	} {
		got, ok := normalizeCode(in)
		if (want != "") != ok || (ok && got != want) {
			t.Errorf("normalizeCode(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func TestNewCodeAlphabetAndGrouping(t *testing.T) {
	seen := map[string]bool{}
	for range 100 {
		code, err := newCode()
		if err != nil {
			t.Fatal(err)
		}
		if n, ok := normalizeCode(code); !ok || n != code {
			t.Fatalf("newCode %q doesn't normalize to itself", code)
		}
		if seen[code] {
			t.Fatalf("repeated code %q", code)
		}
		seen[code] = true
		g := groupCode(code)
		if len(g) != 19 || strings.Count(g, "-") != 3 {
			t.Fatalf("groupCode(%q) = %q", code, g)
		}
	}
}

func TestSetupCodeAtStart(t *testing.T) {
	state := testState(t)
	c := &SetupCode{state: state, log: io.Discard}
	first, err := c.atStart()
	if err != nil || first == "" {
		t.Fatalf("no password: %q, %v", first, err)
	}
	// Unclaimed: every start makes a new code, and the old one stops working.
	second, err := c.atStart()
	if err != nil || second == "" || second == first {
		t.Fatalf("restart: %q, %v", second, err)
	}
	if err := c.Use(first, func() error { return nil }); !errors.Is(err, ErrSetupCodeWrong) {
		t.Errorf("old code after restart: %v", err)
	}
	if err := c.Use(second, func() error { return state.WriteFile(filePassword, []byte("h"), 0o600) }); err != nil {
		t.Fatal(err)
	}
	// Claimed: no code.
	if code, err := c.atStart(); err != nil || code != "" {
		t.Errorf("claimed: %q, %v", code, err)
	}
	if c.Open() {
		t.Error("claimed start opened the claim")
	}
}

func TestSetupCodeReset(t *testing.T) {
	state := testState(t)
	if err := state.WriteFile(filePassword, []byte("h"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &SetupCode{state: state, log: io.Discard}
	code, err := c.reset()
	if err != nil || code == "" {
		t.Fatalf("reset: %q, %v", code, err)
	}
	if _, err := state.Lstat(filePassword); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("password kept: %v", err)
	}
	if !c.Open() {
		t.Error("claim closed after reset")
	}
	// The server restarting before anyone claims makes yet another code.
	if again, err := c.atStart(); err != nil || again == "" || again == code {
		t.Errorf("start after reset: %q, %v", again, err)
	}
	// A reset with no password at all works too.
	if _, err := c.reset(); err != nil {
		t.Errorf("reset without password: %v", err)
	}
}

// reset-password runs in another process: the server sees its code at once,
// and the code printed before stops working.
func TestSetupCodeResetFromAnotherProcess(t *testing.T) {
	state := testState(t)
	server := &SetupCode{state: state, log: io.Discard}
	other := &SetupCode{state: state, log: io.Discard} // reset-password's process
	old, err := server.atStart()
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := other.reset()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Use(old, func() error { t.Error("set ran with a replaced code"); return nil }); !errors.Is(err, ErrSetupCodeWrong) {
		t.Errorf("old code after reset: %v", err)
	}
	if err := server.Use(fresh, func() error { return nil }); err != nil {
		t.Errorf("fresh code: %v", err)
	}
}

func TestSetupCodeSetFailsPrintsNewCode(t *testing.T) {
	var log syncBuffer
	c := &SetupCode{state: testState(t), log: &log}
	code, err := c.atStart()
	if err != nil {
		t.Fatal(err)
	}
	boom := errors.New("disk full")
	if err := c.Use(code, func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("Use: %v", err)
	}
	m := codeLine.FindStringSubmatch(log.String())
	if m == nil {
		t.Fatalf("no new code logged: %q", log.String())
	}
	if m[1] == code {
		t.Error("logged the used code again")
	}
	if err := c.Use(code, func() error { return nil }); !errors.Is(err, ErrSetupCodeWrong) {
		t.Errorf("used code works again: %v", err)
	}
	if err := c.Use(m[1], func() error { return nil }); err != nil {
		t.Errorf("new code: %v", err)
	}
}

func TestSetupCodeFilesArePrivate(t *testing.T) {
	state := testState(t)
	c := &SetupCode{state: state, log: io.Discard}
	if _, err := c.atStart(); err != nil {
		t.Fatal(err)
	}
	info, err := state.Lstat(fileSetupCode)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Errorf("setup-code mode %v", info.Mode())
	}
	entries, _ := state.FS().(interface {
		ReadDir(string) ([]os.DirEntry, error)
	}).ReadDir(".")
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("left a temporary file %s", e.Name())
		}
	}
}
