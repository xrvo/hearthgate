package monitor

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"
)

// The monitoring settings file (Settings → Monitoring, P6): JSON in the
// web-data volume, written through a temp file and a rename and read back as
// untrusted input. hearthgate.yml's monitoring.traffic is not in it.
const (
	// SettingsName is the settings file's name in the web-data volume.
	SettingsName = "monitoring.json"

	settingsVersion = 1
	// maxSettingsFile bounds what is read of the file; a larger one is
	// refused whole.
	maxSettingsFile = 64 << 10
	// maxHandshakeOnly bounds Settings.HandshakeOnly.
	maxHandshakeOnly = maxStoreHostnames
)

// ErrInvalidSettings wraps every reason a settings file is refused. The
// message never repeats the file's content.
var ErrInvalidSettings = errors.New("monitoring settings: invalid file")

// settingsJSON is the file's form. Durations are whole seconds.
type settingsJSON struct {
	Version          int      `json:"version"`
	ProbeInterval    int64    `json:"probe_interval_s"`
	EdgePollInterval int64    `json:"edge_poll_interval_s"`
	HistoryDays      int      `json:"history_days"`
	HandshakeOnly    []string `json:"handshake_only,omitempty"`
}

// Normalize returns s with HandshakeOnly lower-cased, sorted and without
// duplicates, or an error when s is outside its choices (Validate) or a
// HandshakeOnly entry isn't a hostname.
func (s Settings) Normalize() (Settings, error) {
	if err := s.Validate(); err != nil {
		return Settings{}, err
	}
	if len(s.HandshakeOnly) > maxHandshakeOnly {
		return Settings{}, fmt.Errorf("%d handshake-only hostnames: at most %d", len(s.HandshakeOnly), maxHandshakeOnly)
	}
	var ho []string
	for _, h := range s.HandshakeOnly {
		h = strings.ToLower(h)
		if !settingsHostname(h) {
			return Settings{}, errors.New("a handshake-only entry is not a hostname")
		}
		ho = append(ho, h)
	}
	slices.Sort(ho)
	s.HandshakeOnly = slices.Compact(ho)
	return s, nil
}

// settingsHostname accepts what a published hostname can be: letters,
// digits, dots, hyphens and a leading "*." , at most 253 bytes.
func settingsHostname(h string) bool {
	if h == "" || len(h) > maxHostnameLen {
		return false
	}
	h = strings.TrimPrefix(h, "*.")
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			return false
		}
	}
	return h != ""
}

// MarshalSettings returns the settings file's content for s, after
// Normalize.
func MarshalSettings(s Settings) ([]byte, error) {
	s, err := s.Normalize()
	if err != nil {
		return nil, err
	}
	raw, err := json.MarshalIndent(settingsJSON{
		Version:          settingsVersion,
		ProbeInterval:    int64(s.ProbeInterval / time.Second),
		EdgePollInterval: int64(s.EdgePollInterval / time.Second),
		HistoryDays:      s.HistoryDays,
		HandshakeOnly:    s.HandshakeOnly,
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// ParseSettings reads a settings file's content as untrusted input: one
// JSON object of the known fields, the current version, and values within
// their choices. Every error wraps ErrInvalidSettings.
func ParseSettings(data []byte) (Settings, error) {
	bad := func(why string) (Settings, error) {
		return Settings{}, fmt.Errorf("%w: %s", ErrInvalidSettings, why)
	}
	if len(data) > maxSettingsFile {
		return bad("too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var f settingsJSON
	if err := dec.Decode(&f); err != nil {
		return bad("not the expected JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return bad("data after the object")
	}
	if f.Version != settingsVersion {
		return bad("unknown version")
	}
	const maxSeconds = int64(24 * time.Hour / time.Second)
	if f.ProbeInterval < 0 || f.ProbeInterval > maxSeconds || f.EdgePollInterval < 0 || f.EdgePollInterval > maxSeconds {
		return bad("an interval is out of range")
	}
	s, err := Settings{
		ProbeInterval:    time.Duration(f.ProbeInterval) * time.Second,
		EdgePollInterval: time.Duration(f.EdgePollInterval) * time.Second,
		HistoryDays:      f.HistoryDays,
		HandshakeOnly:    f.HandshakeOnly,
	}.Normalize()
	if err != nil {
		return bad(err.Error())
	}
	return s, nil
}

// LoadSettings reads SettingsName from root (the web-data volume). A
// missing file is DefaultSettings and no error. A file that can't be used
// (not a regular file, too large, invalid) is DefaultSettings with an error
// that says why; the next save replaces it.
func LoadSettings(root *os.Root) (Settings, error) {
	data, err := readSettingsFile(root)
	if errors.Is(err, fs.ErrNotExist) {
		return DefaultSettings(), nil
	}
	if err != nil {
		return DefaultSettings(), err
	}
	s, err := ParseSettings(data)
	if err != nil {
		return DefaultSettings(), err
	}
	return s, nil
}

func readSettingsFile(root *os.Root) ([]byte, error) {
	if fi, err := root.Lstat(SettingsName); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: not a regular file", ErrInvalidSettings)
	}
	f, err := root.Open(SettingsName)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() || fi.Size() > maxSettingsFile {
		return nil, fmt.Errorf("%w: not a regular file of at most %d bytes", ErrInvalidSettings, maxSettingsFile)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSettingsFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSettingsFile {
		return nil, fmt.Errorf("%w: too large", ErrInvalidSettings)
	}
	return data, nil
}

// SaveSettings writes s to SettingsName in root through a temp file and a
// rename, mode 0600, so a crash leaves the old file or the new one.
func SaveSettings(root *os.Root, s Settings) error {
	data, err := MarshalSettings(s)
	if err != nil {
		return err
	}
	var rnd [8]byte
	rand.Read(rnd[:])
	tmp := SettingsName + ".tmp-" + hex.EncodeToString(rnd[:])
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = root.Rename(tmp, SettingsName)
	}
	if err != nil {
		root.Remove(tmp)
	}
	return err
}

// ---------------------------------------------------------------------------
// Freshness (B11): every number turns grey once it is older than StaleAfter
// of its source's cadence.

// AccessLogInterval is how often the sampler reads Caddy's access log.
const AccessLogInterval = 10 * time.Second

// EdgeAskedCadence is the cadence staleness assumes for the edge poll when
// it runs only when asked (EdgePollInterval 0): the longest interval offered.
const EdgeAskedCadence = 15 * time.Minute

// Cadence returns how often src runs under s: the probe and the edge poll
// as set, the status file every GatewayStatusInterval, the access log every
// AccessLogInterval. An edge poll that runs only when asked counts as
// EdgeAskedCadence. An unknown src is 0.
func (s Settings) Cadence(src Source) time.Duration {
	switch src {
	case SourceProbe:
		if s.ProbeInterval > 0 {
			return Scaled(s.ProbeInterval)
		}
		return Scaled(DefaultProbeInterval)
	case SourceGateway:
		return GatewayStatusInterval
	case SourceAccessLog:
		return AccessLogInterval
	case SourceEdge:
		if s.EdgePollInterval > 0 {
			return Scaled(s.EdgePollInterval)
		}
		return Scaled(EdgeAskedCadence)
	}
	return 0
}

// StaleAfter is the age past which a value from src is stale under s:
// StaleAfter cadences. Pages put it in data-stale-after so app.js greys the
// value by itself.
func (s Settings) StaleAfter(src Source) time.Duration { return StaleAfter * s.Cadence(src) }

// Stale reports whether a value src took at at is stale at now under s
// (always, for a zero at or an unknown src).
func (s Settings) Stale(src Source, at, now time.Time) bool {
	c := s.Cadence(src)
	return c == 0 || Stale(at, now, c)
}
