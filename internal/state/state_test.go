package state

import (
	"strings"
	"testing"
)

func TestParseChecksEveryKey(t *testing.T) {
	st, err := New()
	if err != nil {
		t.Fatal(err)
	}
	enc, err := st.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(enc, "state.json"); err != nil {
		t.Fatalf("a state New made: %v", err)
	}

	// The keys are written into wg0.conf as they are: none may carry a line
	// break, padding tricks, or a length other than 32 bytes.
	psk := st.Preshared
	for name, bad := range map[string]string{
		"empty":            "",
		"short":            "AAAA",
		"newline injected": psk[:20] + "\nPostUp = id\n" + psk[20:],
		"trailing newline": psk + "\n",
		"hand-built":       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nPostUp = x",
		"not base64":       strings.Repeat("!", 44),
		"64 bytes":         strings.Repeat("A", 86) + "==",
		"url alphabet":     strings.Repeat("-", 43) + "=",
	} {
		for field, edit := range map[string]func(*State){
			"preshared":    func(s *State) { s.Preshared = bad },
			"home_private": func(s *State) { s.HomePrivate = bad },
			"edge_private": func(s *State) { s.EdgePrivate = bad },
		} {
			s := *st
			edit(&s)
			data, err := s.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Parse(data, "state.json"); err == nil {
				t.Errorf("Parse accepts %s %s", name, field)
			} else if strings.Contains(err.Error(), bad) && bad != "" && len(bad) > 8 {
				t.Errorf("the error quotes the key: %v", err)
			}
		}
	}
}
