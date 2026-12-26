//go:build unix

package monitor_test

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO where the log should be must neither block the sampler on the open
// nor be read as a log.
func TestRequestLogRefusesFIFO(t *testing.T) {
	e := newLogEnv(t)
	if err := mkfifo(e.path); err != nil {
		t.Skip("mkfifo:", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := e.tail.Collect(context.Background(), e.hosts, e.after)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO was read as the request log")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Collect blocked on a FIFO")
	}
}

// A link to some other file is not followed, even to a regular file.
func TestRequestLogRefusesSymlink(t *testing.T) {
	e := newLogEnv(t)
	target := filepath.Join(t.TempDir(), "other.log")
	e.appendTo(target, line(float64(minuteA.Unix())+1, "app.test", 200, 1, 0.01))
	if err := os.Symlink(target, e.path); err != nil {
		t.Skip("symlink:", err)
	}
	got, err := e.tail.Collect(context.Background(), e.hosts, e.after)
	if err == nil || len(got.Samples) != 0 {
		t.Fatalf("followed a link: %+v, %v", got, err)
	}
}

// A log rolled into a link or a FIFO is refused too, not only the first open.
func TestRequestLogRefusesFIFOAfterRoll(t *testing.T) {
	e := newLogEnv(t)
	e.append(line(float64(minuteA.Unix())+1, "app.test", 200, 1, 0.01))
	wantTotal(t, e.collect(), map[string]uint64{"app.test": 1})
	if err := os.Rename(e.path, e.path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := mkfifo(e.path); err != nil {
		t.Skip("mkfifo:", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := e.tail.Collect(context.Background(), e.hosts, e.after)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO was read after the roll")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Collect blocked on a FIFO after a roll")
	}
}

func mkfifo(path string) error { return syscall.Mkfifo(path, 0o644) }
