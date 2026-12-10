package monitor_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

func openRoot(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root, dir
}

func TestSettingsSaveLoad(t *testing.T) {
	root, dir := openRoot(t)
	got, err := monitor.LoadSettings(root)
	if err != nil || got.ProbeInterval != monitor.DefaultProbeInterval || got.HistoryDays != 90 {
		t.Fatalf("missing file: %+v, %v; want the defaults", got, err)
	}
	want := monitor.Settings{ProbeInterval: 30 * time.Second, EdgePollInterval: 0, HistoryDays: 30,
		HandshakeOnly: []string{"b.example.com", "A.example.com", "b.example.com"}}
	if err := monitor.SaveSettings(root, want); err != nil {
		t.Fatal(err)
	}
	got, err = monitor.LoadSettings(root)
	if err != nil {
		t.Fatal(err)
	}
	if got.ProbeInterval != 30*time.Second || got.EdgePollInterval != 0 || got.HistoryDays != 30 ||
		strings.Join(got.HandshakeOnly, ",") != "a.example.com,b.example.com" {
		t.Fatalf("read back %+v", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 || entries[0].Name() != monitor.SettingsName {
		t.Fatalf("data dir holds %v; want only %s (no temp file)", entries, monitor.SettingsName)
	}
	if fi, _ := os.Stat(filepath.Join(dir, monitor.SettingsName)); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v; want 0600", fi.Mode().Perm())
	}
	if err := monitor.SaveSettings(root, monitor.Settings{ProbeInterval: 7 * time.Second, HistoryDays: 90}); err == nil {
		t.Error("saved a probe interval outside the choices")
	}
	if got, _ := monitor.LoadSettings(root); got.ProbeInterval != 30*time.Second {
		t.Error("a refused save changed the file")
	}
}

func TestSettingsHostileFiles(t *testing.T) {
	good := `{"version":1,"probe_interval_s":60,"edge_poll_interval_s":300,"history_days":90}`
	for name, content := range map[string]string{
		"not json":       "probe 60\n",
		"unknown field":  `{"version":1,"probe_interval_s":60,"edge_poll_interval_s":300,"history_days":90,"cmd":"x"}`,
		"wrong version":  strings.Replace(good, `"version":1`, `"version":2`, 1),
		"no version":     strings.Replace(good, `"version":1,`, ``, 1),
		"bad interval":   strings.Replace(good, `"probe_interval_s":60`, `"probe_interval_s":1`, 1),
		"huge interval":  strings.Replace(good, `"probe_interval_s":60`, `"probe_interval_s":99999999999999999`, 1),
		"negative":       strings.Replace(good, `"edge_poll_interval_s":300`, `"edge_poll_interval_s":-300`, 1),
		"bad days":       strings.Replace(good, `"history_days":90`, `"history_days":365`, 1),
		"float":          strings.Replace(good, `"history_days":90`, `"history_days":90.5`, 1),
		"trailing data":  good + `{}`,
		"two objects":    good + "\n" + good,
		"array":          "[" + good + "]",
		"bad hostname":   strings.Replace(good, `}`, `,"handshake_only":["a.example.com/../x"]}`, 1),
		"html hostname":  strings.Replace(good, `}`, `,"handshake_only":["<script>"]}`, 1),
		"empty hostname": strings.Replace(good, `}`, `,"handshake_only":[""]}`, 1),
		"too large":      strings.Replace(good, `}`, `,"handshake_only":["`+strings.Repeat("a", 70<<10)+`"]}`, 1),
		"empty":          "",
	} {
		t.Run(name, func(t *testing.T) {
			root, dir := openRoot(t)
			os.WriteFile(filepath.Join(dir, monitor.SettingsName), []byte(content), 0o600)
			got, err := monitor.LoadSettings(root)
			if !errors.Is(err, monitor.ErrInvalidSettings) {
				t.Fatalf("error %v; want ErrInvalidSettings", err)
			}
			if strings.Contains(err.Error(), "script") || strings.Contains(err.Error(), "aaaa") {
				t.Errorf("the error repeats the file: %v", err)
			}
			if d := monitor.DefaultSettings(); got.ProbeInterval != d.ProbeInterval || got.HistoryDays != d.HistoryDays ||
				got.EdgePollInterval != d.EdgePollInterval || got.HandshakeOnly != nil {
				t.Errorf("got %+v; want the defaults", got)
			}
		})
	}
	t.Run("directory", func(t *testing.T) {
		root, dir := openRoot(t)
		os.Mkdir(filepath.Join(dir, monitor.SettingsName), 0o700)
		if _, err := monitor.LoadSettings(root); !errors.Is(err, monitor.ErrInvalidSettings) {
			t.Fatalf("error %v; want ErrInvalidSettings", err)
		}
	})
	t.Run("link", func(t *testing.T) {
		root, dir := openRoot(t)
		os.WriteFile(filepath.Join(dir, "other"), []byte(good), 0o600)
		if err := os.Symlink("other", filepath.Join(dir, monitor.SettingsName)); err != nil {
			t.Skip("no symlinks here:", err)
		}
		if _, err := monitor.LoadSettings(root); !errors.Is(err, monitor.ErrInvalidSettings) {
			t.Fatalf("error %v; want a link refused", err)
		}
	})
}

func TestSettingsStaleness(t *testing.T) {
	skipTestTiming(t)
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	s := monitor.DefaultSettings()
	for _, c := range []struct {
		src  monitor.Source
		want time.Duration
	}{
		{monitor.SourceProbe, 3 * time.Minute},
		{monitor.SourceGateway, 30 * time.Second},
		{monitor.SourceEdge, 15 * time.Minute},
	} {
		if got := monitor.StaleAfter * s.Cadence(c.src); got != c.want {
			t.Errorf("StaleAfter * Cadence(%s) = %s; want %s", c.src, got, c.want)
		}
		if s.Stale(c.src, now.Add(-c.want), now) || !s.Stale(c.src, now.Add(-c.want-time.Second), now) {
			t.Errorf("%s: the edge of staleness is not at %s", c.src, c.want)
		}
		if !s.Stale(c.src, time.Time{}, now) {
			t.Errorf("%s: a value never taken is not stale", c.src)
		}
	}
	s.ProbeInterval, s.EdgePollInterval = 30*time.Second, 0
	if s.Stale(monitor.SourceProbe, now.Add(-90*time.Second), now) || !s.Stale(monitor.SourceProbe, now.Add(-91*time.Second), now) ||
		s.Stale(monitor.SourceEdge, now.Add(-45*time.Minute), now) || !s.Stale(monitor.SourceEdge, now.Add(-45*time.Minute-time.Second), now) {
		t.Errorf("staleness doesn't follow the settings: probe cadence %s, edge cadence %s", s.Cadence(monitor.SourceProbe), s.Cadence(monitor.SourceEdge))
	}
	if !s.Stale("nonsense", now, now) {
		t.Error("an unknown source is not stale")
	}
}
