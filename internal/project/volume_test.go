package project

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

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
	// SR6: FirstStart refuses a symlink (matching CaddyReady) and writes nothing.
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
