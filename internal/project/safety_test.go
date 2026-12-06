package project

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/state"
)

// initedProject is a project with saved keys.
func initedProject(t *testing.T) (*Project, *state.State) {
	t.Helper()
	p, _ := applyTestProject(t)
	st, err := state.New()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SaveState(st); err != nil {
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

func TestSaveStateReplacesTheKeys(t *testing.T) {
	p, old := initedProject(t)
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
	if _, err := os.Lstat(p.StatePath() + ".bak"); err == nil {
		t.Error("SaveState kept the replaced keys as state.json.bak")
	}
	if got, _ := p.LoadState(); got == nil || got.HomePrivate != fresh.HomePrivate || got.HomePrivate == old.HomePrivate {
		t.Errorf("the new keys were not saved: %+v", got)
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
