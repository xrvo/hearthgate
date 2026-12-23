package render

import (
	"fmt"
	"strings"
	"testing"
)

// Every hardening line says why, at the end of the line:
// "hardening: …" for a power taken away, "needed: …" for one given back.
// These keys are the hardening lines; a sysctl is a power given back.
var hardeningKeys = map[string]string{
	"cap_drop":     "# hardening:",
	"security_opt": "# hardening:",
	"read_only":    "# hardening:",
	"pids_limit":   "# hardening:",
	"logging":      "# hardening:",
	"user":         "# hardening:",
	"dns_search":   "# hardening:",
	"dns_opt":      "# hardening:",
	"cap_add":      "# needed:",
	"tmpfs":        "# needed:",
	"sysctls.":     "# needed:", // each sysctl under sysctls:
}

func commentProblems(text string) []string {
	var out []string
	inSysctls := false
	for i, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		key, _, ok := strings.Cut(trimmed, ":")
		if !ok || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if inSysctls && indent <= 4 {
			inSysctls = false
		}
		want := hardeningKeys[key]
		switch {
		case key == "sysctls":
			inSysctls = true
			continue
		case inSysctls:
			want = hardeningKeys["sysctls."]
		case indent != 4:
			continue // a service's own keys only
		}
		if want != "" && !strings.Contains(line, want) {
			out = append(out, fmt.Sprintf("line %d (%s) lacks its %q comment", i+1, trimmed, want))
		}
	}
	return out
}

func TestHardeningLinesSayWhy(t *testing.T) {
	for name, text := range map[string]string{"docker-compose.yml": homeComposeText(t), "edge compose": edgeComposeText(t)} {
		for _, p := range commentProblems(text) {
			t.Errorf("%s: %s", name, p)
		}
		if n := strings.Count(text, "# hardening:") + strings.Count(text, "# needed:"); n < 10 {
			t.Errorf("%s has only %d hardening comments", name, n)
		}
	}
}

// Each kind of line is checked: drop its comment, or give it the other one.
func TestHardeningCommentCheckCatchesBreaks(t *testing.T) {
	home := homeComposeText(t)
	for _, tc := range []struct{ old, new string }{
		{"cap_add: [NET_ADMIN]                      # needed: create wg0", "cap_add: [NET_ADMIN]                      # create wg0"},
		{"cap_add: [NET_ADMIN]                      # needed:", "cap_add: [NET_ADMIN]                      # hardening:"},
		{"user: \"65532:0\"                           # hardening:", "user: \"65532:0\"                           #"},
		{"net.ipv4.ip_forward: \"1\"                # needed:", "net.ipv4.ip_forward: \"1\"                #"},
		{"pids_limit: 256                           # hardening:", "pids_limit: 256"},
		{"logging: { driver: json-file, options: { max-size: 10m, max-file: \"3\" } }   # hardening:", "logging: { driver: json-file, options: { max-size: 10m, max-file: \"3\" } }"},
		{"tmpfs: [/tmp]                             # needed:", "tmpfs: [/tmp]"},
		{"read_only: true                           # hardening:", "read_only: true"},
		{"security_opt: [no-new-privileges:true]    # hardening:", "security_opt: [no-new-privileges:true]"},
		{"cap_drop: [ALL]                           # hardening:", "cap_drop: [ALL]"},
	} {
		if !strings.Contains(home, tc.old) {
			t.Fatalf("docker-compose.yml lacks %q", tc.old)
		}
		if p := commentProblems(strings.Replace(home, tc.old, tc.new, 1)); len(p) != 1 {
			t.Errorf("%q → %q: want one problem, got %v", tc.old, tc.new, p)
		}
	}
}
