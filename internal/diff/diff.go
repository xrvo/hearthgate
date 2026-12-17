// Package diff produces a small line diff for previewing config changes.
package diff

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

var reSecret = regexp.MustCompile(`(?m)^(\s*(?:PrivateKey|PresharedKey)\s*=\s*)(\S+).*$`)

// Redact replaces WireGuard secrets with a short fingerprint, so a diff shows
// that a key changed without printing it.
func Redact(s string) string {
	return reSecret.ReplaceAllStringFunc(s, func(line string) string {
		m := reSecret.FindStringSubmatch(line)
		sum := sha256.Sum256([]byte(m[2]))
		return m[1] + "<redacted " + hex.EncodeToString(sum[:4]) + ">"
	})
}

// Bounds on Lines' memory: the LCS table holds at most maxCells entries,
// past which the changed middle is shown as all removed then all added; and
// at most MaxLines lines come back, the last saying how many more there were.
const (
	maxCells = 1 << 20
	MaxLines = 2000
)

// Lines returns the removed ("-") and added ("+") lines that turn a into b,
// in order. It returns nil when the two are equal. Past MaxLines the rest
// is summed up in one last "  …" line.
func Lines(a, b string) []string {
	if a == b {
		return nil
	}
	x, y := split(a), split(b)
	// Common ends are no part of the diff; dropping them keeps the table to
	// the changed middle.
	for len(x) > 0 && len(y) > 0 && x[0] == y[0] {
		x, y = x[1:], y[1:]
	}
	for len(x) > 0 && len(y) > 0 && x[len(x)-1] == y[len(y)-1] {
		x, y = x[:len(x)-1], y[:len(y)-1]
	}

	var out []string
	more := 0
	emit := func(l string) {
		if len(out) < MaxLines {
			out = append(out, l)
		} else {
			more++
		}
	}
	if (len(x)+1)*(len(y)+1) > maxCells {
		for _, l := range x {
			emit("- " + l)
		}
		for _, l := range y {
			emit("+ " + l)
		}
		return capped(out, more)
	}

	// Longest common subsequence table; these files are a few dozen lines.
	lcs := make([][]int, len(x)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(y)+1)
	}
	for i := len(x) - 1; i >= 0; i-- {
		for j := len(y) - 1; j >= 0; j-- {
			if x[i] == y[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}

	i, j := 0, 0
	for i < len(x) && j < len(y) {
		switch {
		case x[i] == y[j]:
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			emit("- " + x[i])
			i++
		default:
			emit("+ " + y[j])
			j++
		}
	}
	for ; i < len(x); i++ {
		emit("- " + x[i])
	}
	for ; j < len(y); j++ {
		emit("+ " + y[j])
	}
	return capped(out, more)
}

func capped(out []string, more int) []string {
	if more > 0 {
		out = append(out, fmt.Sprintf("  … %d more changed lines not shown", more))
	}
	return out
}

func split(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}
