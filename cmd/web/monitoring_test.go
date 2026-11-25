package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

func TestMonitoringWired(t *testing.T) {
	state := testState(t)
	ui, err := newUI(Startup{Context: context.Background(), Dir: t.TempDir(), State: state, Log: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	s := ui.(*server)
	if s.store == nil || s.control == nil {
		t.Fatal("the store and the sampler aren't wired")
	}
	set := s.control.Settings()
	set.ProbeInterval = 5 * time.Minute
	if err := s.control.SetSettings(set); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(state.Name(), monitor.SettingsName)); err != nil {
		t.Errorf("the settings aren't in web-data: %v", err)
	}
	s.ops.record(monitor.Event{At: time.Now(), Kind: monitor.EventApplied, Message: "test"})
	if err := ui.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(state.Name(), metricsDir, monitor.SnapshotName)); err != nil {
		t.Errorf("Close didn't save the history: %v", err)
	}
}
