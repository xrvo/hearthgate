package main

import (
	"context"
	"io"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/project"
)

// TestCloseWaitsForBackgroundWork: Close returns only once every goroutine
// goBG started has ended, and goBG starts nothing after Close.
func TestCloseWaitsForBackgroundWork(t *testing.T) {
	s, err := newServer(Startup{Context: context.Background(), Dir: t.TempDir(), Out: t.TempDir(), State: testState(t), Log: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	var done atomic.Bool
	if !s.goBG(func() {
		<-s.ctx.Done()
		time.Sleep(50 * time.Millisecond)
		done.Store(true)
	}) {
		t.Fatal("goBG refused before Close")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if !done.Load() {
		t.Error("Close returned before the background work ended")
	}
	if s.goBG(func() { t.Error("ran after Close") }) {
		t.Error("goBG started work after Close")
	}
	s.Close() // twice is harmless
}

// TestLiveViewsBeforeSetup: before setup is done /live streams only the
// wizard's and the operations' views; the others answer as unknown.
func TestLiveViewsBeforeSetup(t *testing.T) {
	h := newHarness(t)
	for _, name := range []string{"setup", opsBarViewName, opsPageViewName, dashViewName, edgeLiveName, changesViewName} {
		v := testView()
		v.Name = name
		h.s.views.Register(v)
	}
	saved := serveLive
	t.Cleanup(func() { serveLive = saved })
	var streamed []string
	serveLive = func(_ *server, _ http.ResponseWriter, _ *http.Request, lr liveRequest) {
		streamed = append(streamed, lr.View.Name)
	}
	token := h.claim()

	for name, want := range map[string]int{
		"setup": http.StatusOK, opsBarViewName: http.StatusOK, opsPageViewName: http.StatusOK,
		dashViewName: http.StatusNotFound, edgeLiveName: http.StatusNotFound, changesViewName: http.StatusNotFound,
	} {
		if w := h.get("/live?view="+name, token); w.Code != want {
			t.Errorf("before setup, view %s: %d, want %d", name, w.Code, want)
		}
	}
	if len(streamed) != 3 {
		t.Errorf("streamed before setup: %v", streamed)
	}

	writeTestFile(t, filepath.Join(h.s.dir, project.ConfigName), "")
	for _, name := range []string{dashViewName, edgeLiveName, changesViewName} {
		if w := h.get("/live?view="+name, token); w.Code != http.StatusOK {
			t.Errorf("after setup, view %s: %d", name, w.Code)
		}
	}
}
