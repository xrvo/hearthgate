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

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/state"
)

// initedProject is a project after Init, with its saved keys.
func initedProject(t *testing.T) (*Project, *state.State) {
	t.Helper()
	p, cfg := applyTestProject(t)
	if _, err := p.Init(cfg, nil); err != nil {
		t.Fatal(err)
	}
	st, err := p.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	return p, st
}

// snapshot is every regular file under dir by relative path, with its content.
func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			data, _ := os.ReadFile(path)
			rel, _ := filepath.Rel(dir, path)
			out[filepath.ToSlash(rel)] = string(data)
		}
		return nil
	})
	return out
}

func TestSaveStateReplacesAndKeepsTheOldKeys(t *testing.T) {
	p, old := initedProject(t)
	before, _ := os.ReadFile(p.StatePath())
	held, err := os.Open(p.StatePath()) // keeps the old inode from being reused
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	heldInfo, _ := held.Stat()

	fresh, err := state.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SaveState(fresh); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(p.StatePath())
	if err != nil || os.SameFile(heldInfo, info) || info.Mode().Perm() != state.Mode {
		t.Errorf("state.json was written in place or is %v: %v", info.Mode(), err)
	}
	bak, err := os.ReadFile(p.StatePath() + ".bak")
	if err != nil || !bytes.Equal(bak, before) {
		t.Errorf("state.json.bak = %q, %v; want the old keys", bak, err)
	}
	if info, _ := os.Stat(p.StatePath() + ".bak"); info == nil || info.Mode().Perm() != state.Mode {
		t.Errorf("state.json.bak is not private: %v", info)
	}
	if got, _ := p.LoadState(); got == nil || got.HomePrivate != fresh.HomePrivate || got.HomePrivate == old.HomePrivate {
		t.Errorf("the new keys were not saved: %+v", got)
	}

	// A write that fails leaves the saved keys whole.
	saved, _ := os.ReadFile(p.StatePath())
	os.Remove(p.StatePath() + ".bak")
	if err := os.Mkdir(p.StatePath()+".bak", 0o755); err != nil {
		t.Fatal(err)
	}
	third, _ := state.New()
	if err := p.SaveState(third); err == nil {
		t.Fatal("SaveState succeeded although the backup could not be written")
	}
	if now, _ := os.ReadFile(p.StatePath()); !bytes.Equal(now, saved) {
		t.Error("a failed SaveState changed state.json")
	}
	entries, _ := os.ReadDir(filepath.Join(p.Dir, GeneratedDir))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("left %s behind", e.Name())
		}
	}
}

func TestApplyChecksEveryTargetBeforeWriting(t *testing.T) {
	p, old := initedProject(t)
	fresh, err := state.New()
	if err != nil {
		t.Fatal(err)
	}
	files, err := p.Render(mustConfig(t), fresh)
	if err != nil {
		t.Fatal(err)
	}
	// Home's wg0.conf cannot be replaced: a directory sits where it goes.
	wg := filepath.Join(p.Dir, filepath.FromSlash(homeTunnelConf))
	os.Remove(wg)
	if err := os.Mkdir(wg, 0o755); err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, p.Dir)

	if _, err := p.Apply(fresh, files, true, nil); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("Apply = %v, want a refusal", err)
	}
	if after := snapshot(t, p.Dir); !mapsEqual(before, after) {
		t.Errorf("Apply wrote before it refused: %v", diffKeys(before, after))
	}
	if got, _ := p.LoadState(); got.HomePrivate != old.HomePrivate {
		t.Error("the new keys were saved although a file could not be written")
	}
}

func TestApplyFailureMidwayCanBeRerun(t *testing.T) {
	p, old := initedProject(t)
	fresh, _ := state.New()
	files, err := p.Render(mustConfig(t), fresh)
	if err != nil {
		t.Fatal(err)
	}

	var order []string
	beforeWrite = func(path string) error {
		order = append(order, path)
		if path == homeTunnelConf {
			return errors.New("disk full")
		}
		return nil
	}
	_, err = p.Apply(fresh, files, true, nil)
	beforeWrite = nil
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("Apply = %v", err)
	}
	if len(order) < 2 || order[len(order)-1] != homeTunnelConf {
		t.Errorf("home's wg0.conf was not written last: %v", order)
	}
	if got, _ := p.LoadState(); got.HomePrivate != fresh.HomePrivate {
		t.Error("the new keys are not saved")
	}
	bak, _ := os.ReadFile(p.StatePath() + ".bak")
	if parsed, err := state.Parse(bak, "bak"); err != nil || parsed.HomePrivate != old.HomePrivate {
		t.Errorf("state.json.bak does not hold the old keys: %v", err)
	}
	// The edge files are new, and only home's wg0.conf is still pending, so
	// that is all the rerun has to write.
	pending, err := p.Pending(files)
	if err != nil || len(pending) != 1 || pending[0].Path != homeTunnelConf {
		t.Fatalf("Pending after the failure = %v, %v", pending, err)
	}
	if _, err := p.Apply(fresh, files, false, nil); err != nil {
		t.Fatal(err)
	}
	if pending, _ := p.Pending(files); len(pending) != 0 {
		t.Errorf("still pending after the rerun: %v", pending)
	}
}

func TestApplyRefusesAfterTheKeysChanged(t *testing.T) {
	p, _ := initedProject(t)
	other, _ := state.New()
	files, err := p.Render(mustConfig(t), other)
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, p.Dir)
	if _, err := p.Apply(other, files, false, nil); !errors.Is(err, ErrKeysChanged) {
		t.Fatalf("Apply with keys that are not the saved ones = %v", err)
	}
	if after := snapshot(t, p.Dir); !mapsEqual(before, after) {
		t.Errorf("wrote %v", diffKeys(before, after))
	}
}

func TestKeyFilesAreReplacedAndTheirModeChecked(t *testing.T) {
	p, st := initedProject(t)
	files, err := p.Render(mustConfig(t), st)
	if err != nil {
		t.Fatal(err)
	}
	wg := filepath.Join(p.Dir, filepath.FromSlash(homeTunnelConf))
	if err := os.Chmod(wg, 0o644); err != nil {
		t.Fatal(err)
	}
	pending, err := p.Pending(files)
	if err != nil || len(pending) != 1 || pending[0].Path != homeTunnelConf {
		t.Fatalf("a 0644 wg0.conf with the right content: Pending = %v, %v", pending, err)
	}
	if got := strings.Join(pending[0].Lines, "|"); got != "- mode 0644|+ mode 0600" {
		t.Errorf("lines = %q", got)
	}
	held, _ := os.Open(wg)
	defer held.Close()
	heldInfo, _ := held.Stat()
	if _, err := p.Apply(st, files, false, nil); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(wg)
	if info.Mode().Perm() != 0o600 || os.SameFile(heldInfo, info) {
		t.Errorf("wg0.conf is %v, same file %v: want a new 0600 file", info.Mode(), os.SameFile(heldInfo, info))
	}
	if pending, _ := p.Pending(files); len(pending) != 0 {
		t.Errorf("still pending: %v", pending)
	}
}

func TestLockIsExclusive(t *testing.T) {
	p, _ := applyTestProject(t)
	other := &Project{Dir: p.Dir} // another command, in another process
	old := lockWait
	lockWait = 150 * time.Millisecond
	defer func() { lockWait = old }()

	unlock, err := p.Lock(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Lock(context.Background()); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Lock = %v, want ErrLocked", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := other.Lock(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("Lock with a done context = %v", err)
	}

	got := make(chan error, 1)
	lockWait = 5 * time.Second
	go func() {
		u, err := other.Lock(context.Background())
		if err == nil {
			u()
		}
		got <- err
	}()
	time.Sleep(60 * time.Millisecond)
	unlock()
	unlock() // releasing twice is harmless
	select {
	case err := <-got:
		if err != nil {
			t.Errorf("the waiting Lock = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the waiting Lock never got the lock")
	}
}

func TestInitRacesLeaveOneSetOfKeys(t *testing.T) {
	p, cfg := applyTestProject(t)
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = (&Project{Dir: p.Dir}).Init(cfg, nil)
		}()
	}
	wg.Wait()
	ok := 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case !errors.Is(err, ErrInitialized):
			t.Errorf("Init = %v", err)
		}
	}
	if ok != 1 {
		t.Fatalf("%d Inits succeeded, want 1: %v", ok, errs)
	}
	st, err := p.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	files, err := p.Render(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	if pending, err := p.Pending(files); err != nil || len(pending) != 0 {
		t.Errorf("the files do not match the saved keys: %v, %v", pending, err)
	}
}

func TestSettleConfigKeepsTheGeneratedFileItReplaces(t *testing.T) {
	p := &Project{Dir: t.TempDir()}
	gen := filepath.Join(p.Dir, ConfigLink)
	top := filepath.Join(p.Dir, ConfigName)
	os.MkdirAll(filepath.Dir(gen), 0o755)
	os.WriteFile(gen, []byte("edge: {address: old}\n"), 0o644)
	os.WriteFile(top, []byte("edge: {address: new}\n"), 0o644)
	past := time.Now().Add(-time.Hour)
	os.Chtimes(gen, past, past)

	var notes []string
	oldNotice := SettleNotice
	SettleNotice = func(msg string) { notes = append(notes, msg) }
	defer func() { SettleNotice = oldNotice }()

	if err := p.SettleConfig(); err != nil {
		t.Fatal(err)
	}
	if bak, _ := os.ReadFile(gen + ".bak"); string(bak) != "edge: {address: old}\n" {
		t.Errorf("hearthgate.yml.bak = %q", bak)
	}
	if now, _ := os.ReadFile(gen); string(now) != "edge: {address: new}\n" {
		t.Errorf("generated/hearthgate.yml = %q", now)
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "hearthgate.yml.bak") {
		t.Errorf("notes = %q", notes)
	}
}

func mustConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(applyTestConfig))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func diffKeys(a, b map[string]string) []string {
	var out []string
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			out = append(out, k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			out = append(out, k)
		}
	}
	return out
}

func TestRemoveStateBackup(t *testing.T) {
	p := &Project{Dir: t.TempDir()}
	if err := p.RemoveStateBackup(); err != nil { // no generated/ at all
		t.Fatal(err)
	}
	gen := filepath.Join(p.Dir, GeneratedDir)
	os.MkdirAll(gen, 0o755)
	secret := filepath.Join(p.Dir, "secret")
	os.WriteFile(secret, []byte("keep"), 0o600)
	bak := filepath.Join(gen, "state.json.bak")
	if err := os.Symlink(secret, bak); err != nil {
		t.Skip("no symlinks:", err)
	}
	if err := p.RemoveStateBackup(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(bak); err == nil {
		t.Error("state.json.bak is still there")
	}
	if got, _ := os.ReadFile(secret); string(got) != "keep" {
		t.Error("RemoveStateBackup followed the link")
	}
	if err := p.RemoveStateBackup(); err != nil { // already gone
		t.Fatal(err)
	}
}
