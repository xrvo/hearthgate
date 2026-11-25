package monitor

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// The snapshot (B6): the history as gzip JSON in web-data/metrics, written
// every SaveInterval and on shutdown through a temp file and a rename. It is
// read back as untrusted input: anything outside the limits below, or not
// well formed, discards the whole file and starts an empty history.
const (
	// SnapshotName is the snapshot's file name in StoreOptions.Dir.
	SnapshotName = "history.json.gz"
	// SaveInterval is how often Run writes the snapshot.
	SaveInterval = 5 * time.Minute

	snapshotVersion = 1
	// maxSnapshotFile bounds the compressed file, and maxSnapshotJSON what
	// it may expand to, so a crafted file can't exhaust memory.
	maxSnapshotFile = 64 << 20
	maxSnapshotJSON = 512 << 20

	// Limits on persisted events' fields. Producers stay far below them.
	maxEventKind    = 64
	maxEventText    = 4096
	maxEventStrings = 1024
)

// snapshot is the persisted form of the store. Latest samples are not in it:
// they hold DNS answers and findings' text, and go stale within minutes.
type snapshot struct {
	Version  int                           `json:"version"`
	Probes   map[string]*tier[probeSlot]   `json:"probes,omitempty"`
	Traffic  map[string]*tier[trafficSlot] `json:"traffic,omitempty"`
	Coverage tier[covSlot]                 `json:"coverage"`
	ReadTo   time.Time                     `json:"read_to,omitzero"`
	Gateway  tier[gatewaySlot]             `json:"gateway"`
	Edge     tier[edgeSlot]                `json:"edge"`
	// Rx and Tx are the last tunnel counters seen, so the first reading
	// after a restart still gives a delta.
	Rx       uint64  `json:"rx,omitempty"`
	Tx       uint64  `json:"tx,omitempty"`
	HaveCtrs bool    `json:"have_ctrs,omitempty"`
	Events   []Event `json:"events,omitempty"`
}

func (s *HistoryStore) snapshotPath() string { return filepath.Join(s.dir, SnapshotName) }

// Run saves the snapshot every SaveInterval until ctx ends, then once more,
// and returns. Errors are logged; the next save tries again.
func (s *HistoryStore) Run(ctx context.Context) {
	t := s.clock.NewTimer(SaveInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if err := s.Save(); err != nil {
				s.logf("monitor: saving the history: %v", err)
			}
			return
		case <-t.C():
			if err := s.Save(); err != nil {
				s.logf("monitor: saving the history: %v", err)
			}
			t.Reset(SaveInterval)
		}
	}
}

// Save writes the snapshot when anything changed since the last save. The
// file is replaced whole: a crash leaves either the old or the new one.
// Without a Dir it does nothing.
func (s *HistoryStore) Save() error {
	if s.dir == "" {
		return nil
	}
	s.fileMu.Lock()
	defer s.fileMu.Unlock()

	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	s.pruneLocked(s.clock.Now(), true)
	raw, err := json.Marshal(s.snapshotLocked())
	s.dirty = false
	s.mu.Unlock()
	if err == nil {
		err = s.writeSnapshot(raw)
	}
	if err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
	}
	return err
}

func (s *HistoryStore) snapshotLocked() *snapshot {
	return &snapshot{
		Version:  snapshotVersion,
		Probes:   s.probes,
		Traffic:  s.traffic,
		Coverage: s.cov,
		ReadTo:   s.lastReadTo,
		Gateway:  s.gateway,
		Edge:     s.edge,
		Rx:       s.lastRx,
		Tx:       s.lastTx,
		HaveCtrs: s.haveCtrs,
		Events:   s.events,
	}
}

// writeSnapshot compresses raw into a temp file next to the snapshot and
// renames it into place. The gzip header carries no name or time, so the
// same history gives the same bytes.
func (s *HistoryStore) writeSnapshot(raw []byte) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, SnapshotName+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // a no-op after the rename
	zw := gzip.NewWriter(f)
	_, err = zw.Write(raw)
	if e := zw.Close(); err == nil {
		err = e
	}
	if e := f.Chmod(0o600); err == nil {
		err = e
	}
	if e := f.Sync(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return fmt.Errorf("writing %s: %w", tmp, err)
	}
	return os.Rename(tmp, s.snapshotPath())
}

// removeSnapshots deletes the snapshot (Reset). Call with fileMu held.
func (s *HistoryStore) removeSnapshots() {
	if s.dir == "" {
		return
	}
	if err := os.Remove(s.snapshotPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.logf("monitor: removing the history snapshot: %v", err)
	}
}

// loadSnapshot reads the snapshot into the empty store, before it is
// shared. A file that can't be used is moved aside and the history starts
// empty.
func (s *HistoryStore) loadSnapshot() {
	if s.dir == "" {
		return
	}
	path := s.snapshotPath()
	snap, err := readSnapshot(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil {
		err = s.applySnapshot(snap)
	}
	if err != nil {
		s.reset()
		s.loadErr = err
		s.logf("monitor: starting an empty history: the snapshot %s can't be used: %v", path, err)
		if e := os.Rename(path, path+".corrupt"); e != nil {
			s.logf("monitor: moving the history snapshot aside: %v", e)
		}
	}
}

func readSnapshot(path string) (*snapshot, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if fi.Size() > maxSnapshotFile {
		return nil, fmt.Errorf("%d bytes, over the limit of %d", fi.Size(), maxSnapshotFile)
	}
	br := bufio.NewReader(io.LimitReader(f, maxSnapshotFile))
	zr, err := gzip.NewReader(br)
	if err != nil {
		return nil, fmt.Errorf("not gzip: %w", err)
	}
	zr.Multistream(false)
	// Read it all first: gzip checks its checksum only at the end, and a
	// truncated or altered file must fail as a whole.
	raw, err := io.ReadAll(io.LimitReader(zr, maxSnapshotJSON+1))
	if err != nil {
		return nil, fmt.Errorf("reading: %w", err)
	}
	if len(raw) > maxSnapshotJSON {
		return nil, fmt.Errorf("expands past %d bytes", maxSnapshotJSON)
	}
	if _, err := br.Peek(1); err != io.EOF {
		return nil, errors.New("data after the gzip stream")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var snap snapshot
	if err := dec.Decode(&snap); err != nil {
		return nil, fmt.Errorf("decoding: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the snapshot")
	}
	return &snap, nil
}

// applySnapshot checks snap and installs it. On an error the store is left
// partly filled; the caller resets it.
func (s *HistoryStore) applySnapshot(snap *snapshot) error {
	if snap.Version != snapshotVersion {
		return fmt.Errorf("version %d, want %d", snap.Version, snapshotVersion)
	}
	if len(snap.Probes) > maxStoreHostnames || len(snap.Traffic) > maxStoreHostnames+1 {
		return errors.New("too many hostnames")
	}
	for h, t := range snap.Probes {
		if !validHostname(h) || t == nil || !validTier(t, probeSlot.ok) {
			return fmt.Errorf("probe series %.64q is invalid", h)
		}
	}
	for h, t := range snap.Traffic {
		if (h != "" && !validHostname(h)) || t == nil || !validTier(t, trafficSlot.ok) {
			return fmt.Errorf("traffic series %.64q is invalid", h)
		}
	}
	if !validTier(&snap.Coverage, covSlot.ok) {
		return errors.New("traffic coverage is invalid")
	}
	if !validTier(&snap.Gateway, gatewaySlot.ok) {
		return errors.New("tunnel series is invalid")
	}
	if !validTier(&snap.Edge, edgeSlot.ok) {
		return errors.New("edge series is invalid")
	}
	if err := validEvents(snap.Events); err != nil {
		return err
	}

	now := s.clock.Now()
	if snap.Probes != nil {
		s.probes = snap.Probes
	}
	if snap.Traffic != nil {
		s.traffic = snap.Traffic
	}
	s.cov, s.gateway, s.edge = snap.Coverage, snap.Gateway, snap.Edge
	s.lastRx, s.lastTx, s.haveCtrs = snap.Rx, snap.Tx, snap.HaveCtrs
	s.events = snap.Events
	if !s.tooFuture(now, snap.ReadTo) {
		s.lastReadTo = snap.ReadTo
	}
	s.dropFutureLocked(now)
	s.pruneLocked(now, true)
	return nil
}

// dropFutureLocked removes slots and events ahead of the clock (it was set
// back, or the file was edited), so they can't hide new samples.
func (s *HistoryStore) dropFutureLocked(now time.Time) {
	limit := now.Add(maxFutureSkew)
	mk, hk := minuteKey(limit)+1, hourKey(limit)+1
	for h, t := range s.probes {
		t.Min.dropFrom(mk)
		t.Hour.dropFrom(hk)
		if t.empty() {
			delete(s.probes, h)
		}
	}
	for h, t := range s.traffic {
		t.Min.dropFrom(mk)
		t.Hour.dropFrom(hk)
		if t.empty() {
			delete(s.traffic, h)
		}
	}
	s.cov.Min.dropFrom(mk)
	s.cov.Hour.dropFrom(hk)
	s.gateway.Min.dropFrom(mk)
	s.gateway.Hour.dropFrom(hk)
	s.edge.Min.dropFrom(mk)
	s.edge.Hour.dropFrom(hk)
	s.events = s.events[:firstEventAtOrAfter(s.events, limit.Add(time.Nanosecond))]
	if len(s.events) == 0 {
		s.events = nil
	}
}

func validTier[T any](t *tier[T], ok func(T) bool) bool {
	if !t.valid() {
		return false
	}
	for _, v := range t.Min.V {
		if !ok(v) {
			return false
		}
	}
	for _, v := range t.Hour.V {
		if !ok(v) {
			return false
		}
	}
	return true
}

func validEvents(ev []Event) error {
	if len(ev) > maxStoreEvents {
		return fmt.Errorf("%d events, over the limit of %d", len(ev), maxStoreEvents)
	}
	for i, e := range ev {
		switch {
		case e.At.IsZero() || e.Kind == "" || len(e.Kind) > maxEventKind:
			return fmt.Errorf("event %d has no time or kind", i)
		case i > 0 && e.At.Before(ev[i-1].At):
			return fmt.Errorf("event %d is out of order", i)
		case len(e.Hostname) > maxHostnameLen, len(e.Hop) > maxEventKind, len(e.Message) > maxEventText,
			len(e.By) > maxEventKind, len(e.Operation) > maxEventKind,
			len(e.Addrs) > maxEventStrings, len(e.Files) > maxEventStrings:
			return fmt.Errorf("event %d is over the size limits", i)
		}
		for _, v := range append(e.Addrs[:len(e.Addrs):len(e.Addrs)], e.Files...) {
			if len(v) > maxEventText {
				return fmt.Errorf("event %d is over the size limits", i)
			}
		}
	}
	return nil
}

// Each slot type's ok reports whether its numbers are consistent: counts
// within their totals, sums and ratios non-negative and finite.

func (sl probeSlot) ok() bool {
	return sl.Up <= sl.N && sl.ConnN <= sl.N && sl.TLSN <= sl.N && sl.CertN <= sl.N &&
		nonNeg(float64(sl.Conn)) && nonNeg(float64(sl.TLS))
}

func (sl trafficSlot) ok() bool { return nonNeg(sl.Dur) }

func (sl covSlot) ok() bool { return sl.N <= 60 }

func (sl gatewaySlot) ok() bool {
	return sl.Up <= sl.N && sl.AgeN <= sl.N && sl.DN <= sl.N && nonNeg(float64(sl.MaxAge))
}

func (sl edgeSlot) ok() bool {
	return sl.MemN <= sl.N && sl.DiskN <= sl.N && nonNeg(float64(sl.Load)) &&
		nonNeg(float64(sl.Mem)) && sl.Mem <= 1 && nonNeg(float64(sl.Disk)) && sl.Disk <= 1
}

func nonNeg(f float64) bool { return finite(f) && f >= 0 }
