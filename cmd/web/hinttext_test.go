package main

import (
	"reflect"
	"testing"
)

func TestHintParts(t *testing.T) {
	for _, c := range []struct {
		in   string
		want []hintPart
	}{
		{"start it (`docker compose ps` shows it)", []hintPart{{"start it (", false}, {"docker compose ps", true}, {" shows it)", false}}},
		{"no commands", []hintPart{{"no commands", false}}},
		{"`a` and `b`", []hintPart{{"a", true}, {" and ", false}, {"b", true}}},
		{"one ` left", []hintPart{{"one ` left", false}}},
		{"<script>`x`", []hintPart{{"<script>", false}, {"x", true}}},
	} {
		if got := hintParts(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("hintParts(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}
