package main

import "strings"

// The hints internal/project writes for ctl mark commands with backticks
// ("`docker compose ps` shows …"), which read well in a terminal. Pages show
// them through the hint-text template: the backticked parts as <code>, the
// rest as text, every part escaped by html/template.

func init() {
	addTemplateFunc("hintParts", hintParts)
}

// hintPart is one run of a hint: Code when it was between backticks.
type hintPart struct {
	Text string
	Code bool
}

// hintParts splits s on backticks. An unpaired backtick stays as text.
func hintParts(s string) []hintPart {
	segs := strings.Split(s, "`")
	if len(segs)%2 == 0 { // odd number of backticks: keep the last one literal
		segs[len(segs)-2] += "`" + segs[len(segs)-1]
		segs = segs[:len(segs)-1]
	}
	var out []hintPart
	for i, seg := range segs {
		if seg != "" {
			out = append(out, hintPart{Text: seg, Code: i%2 == 1})
		}
	}
	return out
}
