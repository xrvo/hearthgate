package render_test

import (
	"regexp"
	"strings"
	"testing"
)

// TestDindImagesMatchTheSuite: tests/e2e/dind.sh copies the images the suite
// runs into its sandbox; its tags must be run.sh's (and the Dockerfile's Go
// image), or the sandbox pulls what this host already has.
func TestDindImagesMatchTheSuite(t *testing.T) {
	dind := readRepoFile(t, "tests/e2e/dind.sh")
	run := readRepoFile(t, "tests/e2e/run.sh")
	docker := readRepoFile(t, "Dockerfile")
	assign := func(src, name string) string {
		m := regexp.MustCompile(`(?m)^` + name + `=(\S+)$`).FindStringSubmatch(src)
		if m == nil {
			t.Fatalf("no %s= line", name)
		}
		return m[1]
	}
	if a, b := assign(dind, "ALPINE"), assign(run, "ALPINE"); a != b {
		t.Errorf("dind.sh's ALPINE %s differs from run.sh's %s", a, b)
	}
	preload := regexp.MustCompile(`(?m)^PRELOAD="([^\n]*)`).FindStringSubmatch(dind)
	if preload == nil {
		t.Fatal("dind.sh has no PRELOAD")
	}
	words := strings.Fields(preload[1])
	has := func(img string) bool {
		for _, w := range words {
			if w == img {
				return true
			}
		}
		return false
	}
	if w := assign(run, "WHOAMI"); !has(w) {
		t.Errorf("dind.sh's PRELOAD lacks run.sh's WHOAMI %s: %q", w, preload[1])
	}
	gm := regexp.MustCompile(`(?m)^FROM --platform=\$BUILDPLATFORM (golang:\S+) AS build$`).FindStringSubmatch(docker)
	if gm == nil {
		t.Fatal("the Dockerfile has no golang build stage")
	}
	if !has(gm[1]) {
		t.Errorf("dind.sh's PRELOAD lacks the Dockerfile's %s: %q", gm[1], preload[1])
	}
}

// TestDindRefusesRootOwnedCheckout: dind.sh makes its runner user with the
// checkout owner's uid; uid 0 would make that user root.
func TestDindRefusesRootOwnedCheckout(t *testing.T) {
	dind := readRepoFile(t, "tests/e2e/dind.sh")
	if !regexp.MustCompile(`(?m)^if \[ "\$UID_E2E" = 0 \]; then`).MatchString(dind) {
		t.Error("dind.sh does not refuse a checkout owned by uid 0")
	}
}
