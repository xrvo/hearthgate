package render_test

// Guard tests for the repo-wide rules (no outside program, no
// new dependency, no ctl) and for README's commands matching what the UI shows.

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
)

// repoRoot walks up from the package directory to the directory with go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		up := filepath.Dir(dir)
		if up == dir {
			t.Fatal("go.mod not found above the test's directory")
		}
		dir = up
	}
}

func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestGoModRequires: no new dependency without the owner.
// golang.org/x/crypto is for ssh, golang.org/x/sys is its indirect
// dependency, and gopkg.in/yaml.v3 was approved earlier for hearthgate.yml.
func TestGoModRequires(t *testing.T) {
	allowed := map[string]bool{
		"golang.org/x/crypto": true,
		"golang.org/x/sys":    true,
		"gopkg.in/yaml.v3":    true,
	}
	req := regexp.MustCompile(`^\s*(?:require\s+)?([a-z0-9.\-]+\.[a-z]+/\S+)\s+v\S+`)
	for _, line := range strings.Split(readRepoFile(t, "go.mod"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "module ") {
			continue
		}
		if m := req.FindStringSubmatch(line); m != nil && !allowed[m[1]] {
			t.Errorf("go.mod requires %s: a new dependency needs the owner", m[1])
		}
	}
}

// TestGoPatchAndVulnerabilityCheck: go.mod names a patch release, so no build
// uses an older one, and CI runs govulncheck at the exact version
// CONTRIBUTING.md lists.
func TestGoPatchAndVulnerabilityCheck(t *testing.T) {
	if !regexp.MustCompile(`(?m)^go 1\.\d+\.\d+$`).MatchString(readRepoFile(t, "go.mod")) {
		t.Error("go.mod's go line names no patch release")
	}
	run := regexp.MustCompile(`(?m)^\s+run: go run (golang\.org/x/vuln/cmd/govulncheck@v\d+\.\d+\.\d+) \./\.\.\.$`)
	m := run.FindStringSubmatch(readRepoFile(t, ".github/workflows/ci.yml"))
	if m == nil {
		t.Fatal("ci.yml doesn't run govulncheck at a pinned version")
	}
	if !strings.Contains(readRepoFile(t, "CONTRIBUTING.md"), "`"+m[1]+"`") {
		t.Errorf("CONTRIBUTING.md's Upstream versions doesn't list %s", m[1])
	}
}

// TestNoOsExec: Hearthgate runs no outside program (the image is FROM scratch).
func TestNoOsExec(t *testing.T) {
	root := repoRoot(t)
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (d.Name() == ".local" || d.Name() == ".git" || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			if imp.Path.Value == `"os/exec"` {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s imports os/exec: Hearthgate runs no outside program", rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestNoCtl: ctl is gone and the UI is the only way in. cmd/ holds only the
// web program, the Dockerfile builds one binary, and no ctl command is left in
// the code, templates, compose file, Dockerfile or the e2e. Compose's services
// and the final image stage are held by TestComposeServicesAndLeftovers and
// TestDockerfileIsScratch.
func TestNoCtl(t *testing.T) {
	root := repoRoot(t)
	ents, err := os.ReadDir(filepath.Join(root, "cmd"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() != "web" {
			t.Errorf("cmd/%s: the repo has one program, cmd/web", e.Name())
		}
	}
	if n := strings.Count(readRepoFile(t, "Dockerfile"), "go build "); n != 1 {
		t.Errorf("the Dockerfile runs go build %d times, want once (hearthgate only)", n)
	}
	c := "ctl" // kept apart so this file doesn't match its own search
	cmdRe := regexp.MustCompile(`(run --rm( -T)? ` + c + `\b|--entrypoint ` + c + `\b|\b` + c + ` (init|apply|push|deploy|bundle|edge|status|check|rotate)\b)`)
	exts := map[string]bool{".go": true, ".tmpl": true, ".js": true, ".css": true, ".sh": true, ".yml": true}
	check := func(path string) {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if cmdRe.MatchString(line) {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s:%d still runs %s: %s", rel, i+1, c, strings.TrimSpace(line))
			}
		}
	}
	check(filepath.Join(root, "docker-compose.yml"))
	check(filepath.Join(root, "Dockerfile"))
	for _, dir := range []string{"cmd", "internal", "tests/e2e"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || strings.HasSuffix(path, "_test.go") || !exts[filepath.Ext(path)] {
				return err
			}
			check(path)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// TestReadmeEarlyRelease: the notice stays right under the title block.
func TestReadmeEarlyRelease(t *testing.T) {
	readme := readRepoFile(t, "README.md")
	title := strings.Index(readme, "<h1")
	notice := strings.Index(readme, "> **Early release.**")
	if title < 0 || notice < 0 {
		t.Fatal("README.md lost its title or its early-release notice")
	}
	between := readme[title:notice]
	if strings.Contains(between, "\n#") || strings.Count(between, "\n") > 15 {
		t.Error("README.md's early-release notice is no longer under its title")
	}
}

// uiHostRules are README's optional host rules that keep apps on dmz and mgmt
// away from the UI's published port, one shell command per line, built from
// the networks and port Hearthgate uses. iptables inserts one rule per source:
// DOCKER-USER catches what Docker forwards; INPUT catches what Docker before
// 28 hands to docker-proxy instead. tests/e2e/dind.sh runs README's
// lines on both of Docker's firewall backends.
var uiHostRules = []string{
	"iptables -I DOCKER-USER -s " + config.DMZSubnet + "," + config.MgmtSubnet +
		" -p tcp -m conntrack --ctorigdstport " + strconv.Itoa(config.UIPort) + " --ctdir ORIGINAL -j DROP",
	"iptables -I INPUT -s " + config.DMZSubnet + "," + config.MgmtSubnet + " -p tcp --dport " + strconv.Itoa(config.UIPort) + " -j DROP",
}

// uiHostNftRules are the same for Docker's nftables backend, which has no
// DOCKER-USER chain: a table of Hearthgate's own on the forward hook, whose
// drop holds whatever Docker's tables accept.
var uiHostNftRules = []string{
	"nft add table ip hearthgate",
	"nft add chain ip hearthgate forward '{ type filter hook forward priority filter; policy accept; }'",
	"nft add rule ip hearthgate forward ip saddr '{ " + config.DMZSubnet + ", " + config.MgmtSubnet + " }'" +
		" meta l4proto tcp ct original proto-dst " + strconv.Itoa(config.UIPort) + " ct direction original drop",
}

// TestReadmeMatchesUI: README's commands are the ones the UI renders, and its
// host rules are exactly uiHostRules and uiHostNftRules.
func TestReadmeMatchesUI(t *testing.T) {
	readme := readRepoFile(t, "README.md")
	// The start-up hint in cmd/web/main.go (package main, so read its source).
	m := regexp.MustCompile(`Run: (docker compose exec \S+ \S+ reset-password)`).FindStringSubmatch(readRepoFile(t, "cmd/web/main.go"))
	if m == nil {
		t.Fatal("cmd/web/main.go no longer prints the reset-password command")
	}
	want := map[string]string{
		"reset-password": m[1],
	}
	for what, s := range want {
		if !strings.Contains(readme, s) {
			t.Errorf("README.md's %s differs from the UI's %q", what, s)
		}
	}
	// README's lines starting "iptables " and "nft " (in its code blocks,
	// which tests/e2e/dind.sh runs) are the rules, in order, with nothing
	// extra.
	for prefix, rules := range map[string][]string{"iptables ": uiHostRules, "nft ": uiHostNftRules} {
		var got []string
		for _, l := range strings.Split(readme, "\n") {
			if strings.HasPrefix(l, prefix) {
				got = append(got, l)
			}
		}
		if strings.Join(got, "\n") != strings.Join(rules, "\n") {
			t.Errorf("README.md's %scommands\n%s\ndiffer from\n%s", prefix, strings.Join(got, "\n"), strings.Join(rules, "\n"))
		}
	}
}
