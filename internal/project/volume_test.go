package project

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

// testVolumes makes the data and /out volumes under one parent, as the image
// does, and returns them with that parent.
func testVolumes(t *testing.T) (Volumes, string) {
	t.Helper()
	parent := t.TempDir()
	v := Volumes{Data: filepath.Join(parent, "data"), Out: filepath.Join(parent, "out")}
	for _, d := range []string{v.Data, filepath.Join(v.Out, "wireguard"), filepath.Join(v.Out, "caddy")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	return v, parent
}

// A reader never sees a half-written file: while one goroutine keeps
// replacing caddy.json with one of two large contents, every read gets one of
// them whole.
func TestWriteHomeNeverShowsAHalfFile(t *testing.T) {
	v, _ := testVolumes(t)
	a := bytes.Repeat([]byte("a"), 1<<20)
	b := bytes.Repeat([]byte("b"), 1<<20+7)
	if err := v.WriteHome(render.HomeCaddyJSON, a); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(v.Out, "caddy", "caddy.json")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			data := a
			if i%2 == 1 {
				data = b
			}
			if err := v.WriteHome(render.HomeCaddyJSON, data); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for range 300 {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, a) && !bytes.Equal(got, b) {
			t.Fatalf("read a half-written file: %d bytes", len(got))
		}
	}
	close(stop)
	wg.Wait()
	entries, _ := os.ReadDir(filepath.Join(v.Out, "caddy"))
	if len(entries) != 1 {
		t.Errorf("temporary files left: %v", entries)
	}
}

func TestWriteHomeModesAndNames(t *testing.T) {
	v, _ := testVolumes(t)
	for _, key := range []string{render.HomeWireGuardConf, render.HomeRules, render.HomeCaddyJSON} {
		if err := v.WriteHome(key, []byte(key)); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		path := filepath.Join(v.Out, strings.TrimPrefix(key, render.HomePrefix))
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != render.HomeFileMode {
			t.Errorf("%s: %v, %v", path, info, err)
		}
		if got, err := v.ReadHome(key); err != nil || string(got) != key {
			t.Errorf("ReadHome(%s) = %q, %v", key, got, err)
		}
	}
	for _, key := range []string{
		"home/caddy", "home/caddy/", "home/caddy/../wireguard/wg0.conf", "home/../data/state.json",
		"home/caddy/sub/caddy.json", "home/other/x", "edge/compose.yml", "caddy/caddy.json",
		"home/caddy/.hidden", "/home/caddy/caddy.json", "home//caddy.json",
	} {
		if err := v.WriteHome(key, []byte("x")); err == nil {
			t.Errorf("WriteHome(%q) accepted", key)
		}
	}
	for _, name := range []string{"", ".", "..", "../x", "a/b", "/x"} {
		if err := v.WriteData(name, []byte("x"), DataFileMode); err == nil {
			t.Errorf("WriteData(%q) accepted", name)
		}
	}
	if err := v.WriteData(StateFile, []byte("{}"), DataFileMode); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(filepath.Join(v.Data, StateFile)); info == nil || info.Mode().Perm() != DataFileMode {
		t.Errorf("state.json mode: %v", info)
	}
}

func TestFirstStart(t *testing.T) {
	v, _ := testVolumes(t)
	if err := v.CaddyReady(); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("CaddyReady before the first start: %v", err)
	}
	if wrote, err := v.FirstStart(); err != nil || !wrote {
		t.Fatalf("first: %v, %v", wrote, err)
	}
	if err := v.CaddyReady(); err != nil {
		t.Error(err)
	}
	if got, _ := v.ReadHome(render.HomeCaddyJSON); string(got) != render.CaddyFirstStart {
		t.Errorf("caddy.json = %q", got)
	}
	// Saved config: never rewritten, whatever it holds.
	for _, saved := range []string{`{"apps":{}}`, "", "not json"} {
		if err := v.WriteHome(render.HomeCaddyJSON, []byte(saved)); err != nil {
			t.Fatal(err)
		}
		before, _ := os.Stat(filepath.Join(v.Out, "caddy", "caddy.json"))
		if wrote, err := v.FirstStart(); err != nil || wrote {
			t.Errorf("over %q: %v, %v", saved, wrote, err)
		}
		after, _ := os.Stat(filepath.Join(v.Out, "caddy", "caddy.json"))
		if got, _ := v.ReadHome(render.HomeCaddyJSON); string(got) != saved || !os.SameFile(before, after) {
			t.Errorf("over %q: rewritten as %q", saved, got)
		}
	}
	// No caddy volume: an error, and nothing made.
	v2, _ := testVolumes(t)
	os.Remove(filepath.Join(v2.Out, "caddy"))
	if _, err := v2.FirstStart(); err == nil {
		t.Error("FirstStart without the caddy volume")
	}
	mustNotExist(t, filepath.Join(v2.Out, "caddy"), "FirstStart made the volume")
}

// Nothing is written outside the data and /out volumes: the project's own
// writes (settings, keys), the home files and the
// first start, with links planted to lead them out, leave every file under
// data/ or out/ and the targets of the links untouched.
func TestNothingWrittenOutsideTheVolumes(t *testing.T) {
	v, parent := testVolumes(t)
	outside := filepath.Join(parent, "outside")
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(outside, "target")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Links where the files go: each must be replaced, never followed.
	for _, link := range []string{
		filepath.Join(v.Data, SettingsFile), filepath.Join(v.Data, StateFile),
		filepath.Join(v.Out, "caddy", "caddy.json"), filepath.Join(v.Out, "wireguard", "wg0.conf"),
	} {
		symlink(t, target, link)
	}
	// FirstStart refuses a symlink (matching CaddyReady) and writes nothing.
	if wrote, err := v.FirstStart(); err == nil || wrote {
		t.Errorf("FirstStart over a link: wrote=%v, err=%v (want error)", wrote, err)
	}

	p := &Project{Dir: v.Data}
	if err := p.writeData(ConfigName, []byte("edge: {}\n"), DataFileMode); err != nil {
		t.Fatal(err)
	}
	st, err := state.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.LoadState(); err == nil {
		t.Error("LoadState read through a link")
	}
	if err := p.SaveState(st); err != nil {
		t.Fatal(err)
	}
	if err := p.SaveState(&state.State{Version: 1, HomePrivate: st.EdgePrivate, EdgePrivate: st.HomePrivate, Preshared: st.Preshared}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{render.HomeWireGuardConf, render.HomeRules, render.HomeCaddyJSON} {
		if err := v.WriteHome(key, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if err := v.WriteData("update-check.json", []byte("{}"), DataFileMode); err != nil {
		t.Fatal(err)
	}

	// A volume that is itself a link is refused.
	caddy := filepath.Join(v.Out, "caddy")
	if err := os.Rename(caddy, filepath.Join(outside, "caddy")); err != nil {
		t.Fatal(err)
	}
	symlink(t, filepath.Join(outside, "caddy"), caddy)
	if err := v.WriteHome(render.HomeCaddyJSON, []byte("y")); err == nil {
		t.Error("WriteHome through a linked volume")
	}
	if _, err := v.FirstStart(); err == nil {
		t.Error("FirstStart through a linked volume")
	}
	os.Remove(caddy)
	os.Rename(filepath.Join(outside, "caddy"), caddy)

	if data, _ := os.ReadFile(target); string(data) != "keep" {
		t.Errorf("a write went through a link: %q", data)
	}
	err = filepath.WalkDir(parent, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(parent, path)
		rel = filepath.ToSlash(rel)
		if rel != "outside/target" && !strings.HasPrefix(rel, "data/") && !strings.HasPrefix(rel, "out/") {
			t.Errorf("written outside the volumes: %s", rel)
		}
		if d.Type()&fs.ModeSymlink != 0 {
			t.Errorf("a link survived a write: %s", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{SettingsFile, StateFile} {
		if info, err := os.Lstat(filepath.Join(v.Data, name)); err != nil || info.Mode().Perm() != DataFileMode {
			t.Errorf("%s: %v, %v", name, info, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(v.Data, StateFile+".bak")); err == nil {
		t.Error("SaveState kept the replaced keys as state.json.bak")
	}
}

func TestRemoveHomeAndData(t *testing.T) {
	v, _ := testVolumes(t)
	if err := v.WriteHome(render.HomeCaddyJSON, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := v.RemoveHome(render.HomeCaddyJSON); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ReadHome(render.HomeCaddyJSON); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("still exists after RemoveHome: %v", err)
	}
	if err := v.RemoveHome(render.HomeCaddyJSON); err != nil {
		t.Errorf("RemoveHome on missing file: %v", err)
	}
	if err := v.RemoveHome("home/../../etc/passwd"); err == nil {
		t.Error("RemoveHome allowed traversal")
	}

	if err := v.WriteData(ResolvedEdgeFile, []byte("{}"), DataFileMode); err != nil {
		t.Fatal(err)
	}
	if err := v.RemoveData(ResolvedEdgeFile); err != nil {
		t.Fatal(err)
	}
	if err := v.RemoveData(ResolvedEdgeFile); err != nil {
		t.Errorf("RemoveData on missing file: %v", err)
	}
	if err := v.RemoveData("../outside"); err == nil {
		t.Error("RemoveData allowed traversal")
	}
}

// SweepTemp removes exactly what an interrupted write leaves, in the data
// volume, the named subdirectory and both home volumes, and nothing else.
func TestSweepTempRemovesOnlyUnfinishedFiles(t *testing.T) {
	v, parent := testVolumes(t)
	const rnd = ".tmp-0123456789abcdef"
	put := func(path string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	gone := []string{
		put(filepath.Join(v.Data, "."+StateFile+rnd)),
		put(filepath.Join(v.Data, "."+SettingsFile+rnd)),
		put(filepath.Join(v.Data, "monitoring.json"+rnd)),
		put(filepath.Join(v.Data, "metrics", ".history.json.gz"+rnd)),
		put(filepath.Join(v.Out, "wireguard", ".wg0.conf"+rnd)),
		put(filepath.Join(v.Out, "caddy", ".caddy.json"+rnd)),
	}
	outside := filepath.Join(parent, "outside")
	kept := []string{
		put(filepath.Join(v.Data, StateFile)),
		put(filepath.Join(v.Data, StateFile+rnd)),              // no leading dot
		put(filepath.Join(v.Data, rnd)),                        // no name
		put(filepath.Join(v.Data, ".a.tmp-0123456789abcde")),   // 15 digits
		put(filepath.Join(v.Data, ".a.tmp-0123456789abcdef0")), // 17 digits
		put(filepath.Join(v.Data, ".a.tmp-0123456789ABCDEF")),  // upper case
		put(filepath.Join(v.Data, ".a.tmp-0123456789abcdeg")),  // not hex
		put(filepath.Join(v.Data, ".a"+rnd+".bak")),            // more after it
		put(filepath.Join(v.Data, "other", ".a"+rnd)),          // a directory not named
		put(filepath.Join(v.Data, ".dir"+rnd, ".a"+rnd)),       // a directory with such a name
		put(filepath.Join(v.Out, ".a"+rnd)),                    // beside the home volumes
		put(filepath.Join(outside, "."+StateFile+rnd)),         // reached only by links
		filepath.Join(v.Data, ".link"+rnd),
		filepath.Join(v.Data, "linked"),
	}
	symlink(t, filepath.Join(outside, "."+StateFile+rnd), filepath.Join(v.Data, ".link"+rnd))
	symlink(t, outside, filepath.Join(v.Data, "linked"))

	// The linked directory is refused; the others are still swept.
	n, err := v.SweepTemp(context.Background(), "linked", "missing", "metrics")
	if err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("SweepTemp = %v, want the linked directory refused", err)
	}
	if n != len(gone) {
		t.Errorf("removed %d files, want %d", n, len(gone))
	}
	for _, path := range gone {
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is still there (%v)", path, err)
		}
	}
	for _, path := range kept {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("SweepTemp touched %s: %v", path, err)
		}
	}
	if n, err := v.SweepTemp(context.Background(), "missing", "metrics"); n != 0 || err != nil {
		t.Errorf("second SweepTemp = %d, %v", n, err)
	}
}

// What WriteAtomic names its temporary file is what SweepTemp looks for.
func TestSweepTempMatchesWriteAtomic(t *testing.T) {
	v, _ := testVolumes(t)
	root, err := OpenDir(v.Data)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	// A directory in the way fails the rename; the error names both files.
	if err := root.Mkdir("taken", 0o700); err != nil {
		t.Fatal(err)
	}
	err = WriteAtomic(root, "taken", []byte("x"), 0o600)
	var le *os.LinkError
	if !errors.As(err, &le) {
		t.Fatalf("WriteAtomic over a directory = %v, want a LinkError", err)
	}
	if !tempName.MatchString(filepath.Base(le.Old)) {
		t.Errorf("SweepTemp would leave WriteAtomic's %q", le.Old)
	}
}

// With the project lock held elsewhere, SweepTemp removes nothing.
func TestSweepTempNeedsTheLock(t *testing.T) {
	v, _ := testVolumes(t)
	left := filepath.Join(v.Data, ".a.tmp-0123456789abcdef")
	if err := os.WriteFile(left, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	unlock, err := (&Project{Dir: v.Data}).Lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if n, err := v.SweepTemp(ctx); n != 0 || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("SweepTemp = %d, %v, want the deadline", n, err)
	}
	if _, err := os.Lstat(left); err != nil {
		t.Errorf("SweepTemp ran without the lock: %v", err)
	}
}
