package project

// The look at the edge directory before a send: what counts as this
// Hearthgate's, the listing script (also run under a real sh), the owner file
// it writes, and SendEdge stopping before it writes anything into a
// directory someone else filled.

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func listing(names []string, total int, owner *string) string {
	var b strings.Builder
	for _, n := range names {
		b.WriteString("name:" + n + "\x00")
	}
	b.WriteString("total:" + strconv.Itoa(total) + "\x00")
	if owner != nil {
		b.WriteString("owner:" + *owner + "\x00")
	}
	return b.String()
}

func TestEdgeDirOurs(t *testing.T) {
	id := testOwner.ID
	other := "SHA256:" + strings.Repeat("B", 43)
	own := []string{"compose.yml", "nginx", "wireguard"}
	many := make([]string, edgeListMax)
	for i := range many {
		many[i] = "compose.yml"
	}
	for _, c := range []struct {
		name string
		out  string
		ours bool
	}{
		{"missing", "", true},
		{"empty", listing(nil, 0, nil), true},
		{"ours by the owner file", listing([]string{EdgeOwnerFile, "compose.yml", "notes.txt"}, 3, &id), true},
		{"another Hearthgate's", listing(append([]string{EdgeOwnerFile}, own...), 4, &other), false},
		{"an owner file that says nothing", listing(append([]string{EdgeOwnerFile}, own...), 4, new(string)), false},
		{"an owner entry that isn't a file", listing(append([]string{EdgeOwnerFile}, own...), 4, nil), false},
		{"installed before the owner file", listing(append(own, ".incoming", ".nginx.conf.old"), 5, nil), true},
		{"Hearthgate's files and another", listing(append(own, "notes.txt"), 4, nil), false},
		{"a foreign file alone", listing([]string{"compose.yaml"}, 1, nil), false},
		{"more names than listed", listing(many, edgeListMax+1, nil), false},
	} {
		if got := parseEdgeDir([]byte(c.out)).Ours(id); got != c.ours {
			t.Errorf("%s: Ours = %v", c.name, got)
		}
	}
}

func TestParseEdgeDirCaps(t *testing.T) {
	var b strings.Builder
	for range edgeListMax + 10 {
		b.WriteString("name:x\x00")
	}
	b.WriteString("name:two\nlines\x00total:3\x00junk\x00")
	d := parseEdgeDir([]byte(b.String()))
	if len(d.Names) != edgeListMax || d.Total != edgeListMax || d.HasOwner {
		t.Errorf("parsed %d names, total %d, owner %v", len(d.Names), d.Total, d.HasOwner)
	}
	d = parseEdgeDir([]byte("name:two\nlines\x00total:9\x00"))
	if !slices.Equal(d.Names, []string{"two\nlines"}) || d.Total != 9 {
		t.Errorf("parsed %q, total %d", d.Names, d.Total)
	}
}

func TestEdgeDirTakenMessage(t *testing.T) {
	long := strings.Repeat("n", 100)
	d := parseEdgeDir([]byte(listing([]string{"compose.yml", "\x1b[31mred", "nginx", long, "a", "b", "c"}, 9, nil)))
	e := d.taken("hearthgate")
	want := "~/hearthgate on the VPS already has files Hearthgate didn't put there: [31mred, " +
		strings.Repeat("n", edgeNameMaxRune-1) + "…, a, b, c (and 4 more)"
	if e.Error() != want {
		t.Errorf("message:\n%s\nwant\n%s", e.Error(), want)
	}
	if got := parseEdgeDir([]byte(listing([]string{"x"}, 1, nil))).taken("/srv/edge").Error(); got != "/srv/edge on the VPS already has files Hearthgate didn't put there: x" {
		t.Errorf("message: %s", got)
	}
}

func TestEdgeListScript(t *testing.T) {
	got, err := edgeListScript("hearthgate")
	if err != nil {
		t.Fatal(err)
	}
	want := `if [ ! -e "hearthgate" ] && [ ! -L "hearthgate" ]; then exit 0; fi
[ ! -L "hearthgate" ] && [ -d "hearthgate" ] && [ -r "hearthgate" ] && [ -x "hearthgate" ] || { echo "edge directory is not a readable directory" >&2; exit 1; }
cd "hearthgate" || exit 1
if [ -n "${ZSH_VERSION:-}" ]; then emulate sh 2>/dev/null || true; fi
n=0
for f in * .[!.]* ..?*; do
  if [ -e "$f" ] || [ -L "$f" ]; then
    n=$((n+1))
    if [ "$n" -le 20 ]; then printf 'name:%s\000' "$f"; fi
  fi
done
printf 'total:%d\000' "$n"
if [ -f .hearthgate-owner ] && [ ! -L .hearthgate-owner ]; then printf 'owner:'; head -c 80 .hearthgate-owner | tr -cd 'A-Za-z0-9+/:'; printf '\000'; fi
exit 0
`
	if got != want {
		t.Errorf("script:\n%s", got)
	}
	for _, dir := range []string{"", "/", ".", "a b", "$(id)", "x;y", "../etc"} {
		if _, err := edgeListScript(dir); err == nil {
			t.Errorf("dir %q made a script", dir)
		}
	}
}

func TestEdgeOwnerLinesRefuseABadID(t *testing.T) {
	for _, id := range []string{"", "ED25519 " + testOwner.ID, testOwner.ID + "x", "SHA256:" + strings.Repeat("A", 42) + "'",
		"SHA256:" + strings.Repeat("A", 40) + "$()", "MD5:" + strings.Repeat("A", 43)} {
		if _, err := edgeOwnerLines(id); !errors.Is(err, ErrEdgeOwnerID) {
			t.Errorf("id %q: %v", id, err)
		}
		if _, err := edgeOwnerScript("hearthgate", id); err == nil {
			t.Errorf("id %q made an owner script", id)
		}
		if _, err := edgeSendScript("hearthgate", []string{"compose.yml"}, nil, id, "testnonce"); err == nil {
			t.Errorf("id %q made a send script", id)
		}
		f := &fakeSender{}
		if _, err := SendEdge(context.Background(), f, parse(t, sshConfig), sendFiles(), EdgeOwner{ID: id}, "push", nil); !errors.Is(err, ErrEdgeOwnerID) || len(f.calls)+len(f.lists) != 0 {
			t.Errorf("id %q: %v, calls %q", id, err, f.calls)
		}
	}
}

// The listing and the owner file under a real sh.
func TestEdgeListAndOwnerScriptsRun(t *testing.T) {
	for _, tool := range []string{"sh", "head", "tr"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip("no " + tool)
		}
	}
	home := t.TempDir()
	run := func(script string) []byte {
		t.Helper()
		cmd := exec.Command("sh", "-c", script)
		cmd.Dir = home
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return out
	}
	list, err := edgeListScript("edge")
	if err != nil {
		t.Fatal(err)
	}
	if out := run(list); len(out) != 0 {
		t.Errorf("missing dir: %q", out)
	}
	dir := filepath.Join(home, "edge")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if d := parseEdgeDir(run(list)); d.Total != 0 || len(d.Names) != 0 || d.HasOwner || !d.Ours(testOwner.ID) {
		t.Errorf("empty dir: %+v", d)
	}
	for _, n := range []string{"compose.yml", ".env", "..x", "two\nlines", "-n", "*"} {
		if err := os.WriteFile(filepath.Join(dir, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "nginx"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("nowhere", filepath.Join(dir, "dangling")); err != nil {
		t.Fatal(err)
	}
	d := parseEdgeDir(run(list))
	want := []string{"*", "-n", "compose.yml", "dangling", "nginx", "two\nlines", ".env", "..x"}
	got := slices.Clone(d.Names)
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) || d.Total != len(want) || d.HasOwner || d.Ours(testOwner.ID) {
		t.Errorf("listing: %q, total %d, owner %v", d.Names, d.Total, d.HasOwner)
	}

	owner, err := edgeOwnerScript("edge", testOwner.ID)
	if err != nil {
		t.Fatal(err)
	}
	run(owner)
	st, err := os.Stat(filepath.Join(dir, EdgeOwnerFile))
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("owner file: %v %v", st, err)
	}
	d = parseEdgeDir(run(list))
	if !d.HasOwner || d.Owner != testOwner.ID || !d.Ours(testOwner.ID) || d.Ours("SHA256:"+strings.Repeat("B", 43)) {
		t.Errorf("after the owner file: %+v", d)
	}

	// More entries than the listing names.
	for i := range edgeListMax + 5 {
		if err := os.WriteFile(filepath.Join(dir, "f"+strings.Repeat("x", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if d := parseEdgeDir(run(list)); len(d.Names) != edgeListMax || d.Total != len(want)+1+edgeListMax+5 {
		t.Errorf("many: %d names, total %d", len(d.Names), d.Total)
	}

	// Non-directory, symlink, dangling symlink, and unreadable/untraversable
	// directories fail loudly instead of looking empty (which would bypass EdgeDirTaken).
	mustFail := func(name string) {
		t.Helper()
		s, err := edgeListScript(name)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("sh", "-c", s)
		cmd.Dir = home
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "not a readable directory") {
			t.Errorf("%s: got err=%v out=%q, want failure with 'not a readable directory'", name, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(home, "notadir"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustFail("notadir")
	if err := os.Symlink(dir, filepath.Join(home, "dirlink")); err != nil {
		t.Fatal(err)
	}
	mustFail("dirlink")
	if err := os.Symlink(filepath.Join(home, "missing-target"), filepath.Join(home, "danglingdir")); err != nil {
		t.Fatal(err)
	}
	mustFail("danglingdir")
	if os.Geteuid() != 0 {
		for _, tc := range []struct {
			name string
			mode os.FileMode
		}{{"noexec", 0o600}, {"noread", 0o100}} {
			p := filepath.Join(home, tc.name)
			if err := os.Mkdir(p, tc.mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(p, 0o700) })
			mustFail(tc.name)
		}
	}
}

func TestSendEdgeAsksBeforeAForeignDir(t *testing.T) {
	cfg := parse(t, sshConfig)
	files := sendFiles()
	foreign := listing([]string{"compose.yml", "notes.txt"}, 2, nil)

	// Stopped before anything is written.
	f := &fakeSender{dir: foreign}
	res, err := SendEdge(context.Background(), f, cfg, files, testOwner, "push", nil)
	var taken *EdgeDirTaken
	if !errors.As(err, &taken) || len(f.calls) != 0 || len(f.lists) != 1 || res.Copied || len(res.Sent) != 0 {
		t.Fatalf("foreign dir: %v, calls %q", err, f.calls)
	}
	if !slices.Equal(taken.Names, []string{"notes.txt", "compose.yml"}) || taken.More != 0 || taken.Dir != "hearthgate" {
		t.Errorf("taken: %+v", taken)
	}

	// Confirmed: the send goes ahead and writes the owner file.
	f = &fakeSender{dir: foreign, query: "::absent\n"}
	res, err = SendEdge(context.Background(), f, cfg, files, EdgeOwner{ID: testOwner.ID, Replace: true}, "push", nil)
	if err != nil || !res.Copied || len(f.calls) != 2 || !strings.Contains(f.calls[1], "> .hearthgate-owner\n") {
		t.Fatalf("replace: %+v %v, calls %q", res, err, f.calls)
	}

	// Another Hearthgate's edge: the question names it, and only taking over
	// from that very one goes ahead.
	const other = "SHA256:AAAAg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"
	id := other
	theirs := listing([]string{"compose.yml", "nginx", "wireguard", ".hearthgate-owner"}, 4, &id)
	for name, c := range map[string]struct {
		takeOver string
		ok       bool
	}{"not asked": {"", false}, "asked of a third one": {testOwner.ID, false}, "asked of it": {other, true}} {
		f = &fakeSender{dir: theirs, query: "::absent\n"}
		res, err = SendEdge(context.Background(), f, cfg, files, EdgeOwner{ID: testOwner.ID, TakeOver: c.takeOver}, "push", nil)
		if c.ok {
			if err != nil || !res.Copied {
				t.Errorf("%s: %+v, %v", name, res, err)
			}
			continue
		}
		if taken = nil; !errors.As(err, &taken) || taken.Owner != other || len(f.calls) != 0 || !strings.Contains(err.Error(), "another Hearthgate installed the edge in ~/hearthgate") {
			t.Errorf("%s: %v, calls %q", name, err, f.calls)
		}
	}
	// TakeOver covers no files that nobody signed.
	f = &fakeSender{dir: foreign}
	if _, err = SendEdge(context.Background(), f, cfg, files, EdgeOwner{ID: testOwner.ID, TakeOver: other}, "push", nil); !errors.As(err, &taken) || taken.Owner != "" || len(f.calls) != 0 {
		t.Errorf("unsigned files: %v", err)
	}

	// An edge installed before the owner file, already up to date: no
	// question, and the owner file alone is written.
	f = &fakeSender{dir: listing([]string{"compose.yml", "nginx", "wireguard"}, 3, nil), query: queryAnswer(files, nil)}
	res, err = SendEdge(context.Background(), f, cfg, files, testOwner, "push", nil)
	if err != nil || len(res.Sent) != 0 || len(f.calls) != 2 || !strings.HasPrefix(f.calls[1], "run set -eu\numask 077\n[ ! -L \"hearthgate\" ]\ncd \"hearthgate\"\nrm -f .hearthgate-owner\n") {
		t.Fatalf("legacy: %+v %v, calls %q", res, err, f.calls)
	}

	// The edge can't be asked: nothing is sent.
	f = &fakeSender{}
	bad := &failingLister{f}
	if _, err := SendEdge(context.Background(), bad, cfg, files, testOwner, "push", nil); err == nil || len(f.calls) != 0 {
		t.Errorf("listing failed: %v, calls %q", err, f.calls)
	}
}

// failingLister fails the listing.
type failingLister struct{ *fakeSender }

func (f *failingLister) Run(ctx context.Context, script string, stdin io.Reader) ([]byte, error) {
	if strings.Contains(script, "printf 'total:") {
		return nil, errors.New("connection refused")
	}
	return f.fakeSender.Run(ctx, script, stdin)
}
