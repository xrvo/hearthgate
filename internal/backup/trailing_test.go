package backup

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// TestOpenRefusesTrailingData: a payload is one JSON object and nothing
// after it, not even a stray '}' (which json.Decoder.More lets through).
func TestOpenRefusesTrailingData(t *testing.T) {
	plain, err := json.Marshal(payload{Format: formatName, Created: time.Unix(1, 0).UTC(), Files: map[string][]byte{"a": []byte("b")}})
	if err != nil {
		t.Fatal(err)
	}
	ok, err := seal(plain, "pass")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ok, "pass"); err != nil {
		t.Fatalf("a clean payload: %v", err)
	}
	for _, tail := range []string{"}", "]", " {}", "x", "\n1"} {
		data, err := seal(append(append([]byte(nil), plain...), tail...), "pass")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Open(data, "pass"); !errors.Is(err, ErrDamaged) {
			t.Errorf("trailing %q: err = %v, want ErrDamaged", tail, err)
		}
	}
	// Trailing white space is no token: still fine.
	data, err := seal(append(append([]byte(nil), plain...), " \n"...), "pass")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(data, "pass"); err != nil {
		t.Errorf("trailing white space: %v", err)
	}
}
