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
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/xrvo/hearthgate/internal/project"
)

// The snapshot: the history as gzip JSON in the metrics directory, written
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
	maxSnapshotJSON = 64 << 20

	// Limits on persisted events' fields. Producers stay far below them.
	maxEventKind    = 64
	maxEventText    = 4096
	maxEventStrings = 1024
)

// snapshot is the persisted form of the store. Latest samples are not in it:
// they hold DNS answers and findings' text, and go stale within minutes.
type snapshot struct {
	Version int                         `json:"version"`
	Probes  map[string]*tier[probeSlot] `json:"probes,omitempty"`
	Gateway tier[gatewaySlot]           `json:"gateway"`
	Edge    tier[edgeSlot]              `json:"edge"`
	Traffic tier[trafficSlot]           `json:"traffic,omitzero"`
	Counts  trafficCounts               `json:"counts,omitzero"`
	Events  []Event                     `json:"events,omitempty"`

	Requests map[string]*tier[requestSlot] `json:"requests,omitempty"`
	ReadTo   time.Time                     `json:"requests_to,omitzero"`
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
// file is replaced whole: a crash leaves either the old or the new one. A
// history over the limits loading has is saved without its oldest detail; the
// history in memory keeps it. Without a Dir it does nothing.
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
	snap := s.snapshotLocked()
	s.dirty = false
	s.mu.Unlock()
	// Marshalled outside s.mu: snap is a copy, so samples go on landing.
	data, err := s.encodeSnapshot(snap)
	if err == nil {
		err = s.writeSnapshot(data)
	}
	if err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
	}
	return err
}

// snapshotLocked copies what Save writes, so it can be marshalled after
// s.mu is released. Slots change in place, so their lists are copied too.
func (s *HistoryStore) snapshotLocked() *snapshot {
	return &snapshot{
		Version: snapshotVersion,
		Probes:  cloneTiers(s.probes),
		Gateway: s.gateway.clone(),
		Edge:    s.edge.clone(),
		Traffic: s.traffic.clone(),
		Counts:  s.counts,
		Events:  slices.Clone(s.events),

		Requests: cloneTiers(s.requests),
		ReadTo:   s.readTo,
	}
}

func cloneTiers[T any](m map[string]*tier[T]) map[string]*tier[T] {
	if m == nil {
		return nil
	}
	out := make(map[string]*tier[T], len(m))
	for host, t := range m {
		c := t.clone()
		out[host] = &c
	}
	return out
}

// encodeSnapshot returns snap as gzip JSON within maxJSON and maxFile. While
// it is over either, the oldest detail goes from snap, enough to end a little
// under the limit; each further round aims at half as much, so the rounds end.
func (s *HistoryStore) encodeSnapshot(snap *snapshot) ([]byte, error) {
	aim := 0.95
	for trimmed := false; ; trimmed, aim = true, aim/2 {
		raw, err := json.Marshal(snap)
		if err != nil {
			return nil, err
		}
		keep := float64(s.maxJSON) / float64(len(raw))
		if keep >= 1 {
			data, err := compress(raw)
			if err != nil {
				return nil, err
			}
			if len(data) <= s.maxFile {
				if trimmed && !s.trimmed {
					s.logf("monitor: the history is over what its file may hold: saving it without the oldest detail")
				}
				s.trimmed = trimmed
				return data, nil
			}
			keep = float64(s.maxFile) / float64(len(data))
		}
		if !snap.dropOldest(int(float64(len(raw)) * (1 - keep*aim))) {
			return nil, fmt.Errorf("an empty history is over the size limit of %s", SnapshotName)
		}
	}
}

// dropOldest removes about size bytes of JSON from snap: the oldest minute
// slots first and, when those are gone, the oldest hourly slots and events.
// It reports whether there was anything to remove.
func (snap *snapshot) dropOldest(size int) bool {
	minutes, hours := map[int64]int{}, map[int64]int{}
	for _, t := range snap.Probes {
		addSizes(minutes, &t.Min)
		addSizes(hours, &t.Hour)
	}
	addSizes(minutes, &snap.Gateway.Min)
	addSizes(hours, &snap.Gateway.Hour)
	addSizes(minutes, &snap.Edge.Min)
	addSizes(hours, &snap.Edge.Hour)
	addSizes(minutes, &snap.Traffic.Min)
	addSizes(hours, &snap.Traffic.Hour)
	for _, t := range snap.Requests {
		addSizes(minutes, &t.Min)
		addSizes(hours, &t.Hour)
	}

	minCut, size := cutOldest(minutes, size)
	hourCut := int64(math.MinInt64)
	if size > 0 {
		for _, e := range snap.Events {
			hours[hourKey(e.At)] += jsonSize(e)
		}
		hourCut, _ = cutOldest(hours, size)
	}
	for h, t := range snap.Probes {
		if t.prune(minCut, hourCut); t.empty() {
			delete(snap.Probes, h)
		}
	}
	snap.Gateway.prune(minCut, hourCut)
	snap.Edge.prune(minCut, hourCut)
	snap.Traffic.prune(minCut, hourCut)
	for h, t := range snap.Requests {
		if t.prune(minCut, hourCut); t.empty() {
			delete(snap.Requests, h)
		}
	}
	n := 0
	for n < len(snap.Events) && hourKey(snap.Events[n].At) < hourCut {
		n++
	}
	snap.Events = snap.Events[n:]
	return len(minutes)+len(hours) > 0
}

// addSizes adds l's JSON size to sizes, spread evenly over its keys.
func addSizes[T any](sizes map[int64]int, l *slotList[T]) {
	if len(l.K) == 0 {
		return
	}
	per := jsonSize(l) / len(l.K)
	for _, k := range l.K {
		sizes[k] += per
	}
}

// jsonSize is v's size in the snapshot's JSON.
func jsonSize(v any) int {
	b, _ := json.Marshal(v)
	return len(b)
}

// cutOldest returns the first key to keep so that the ones before it add up
// to size, and how much is missing when all of them don't.
func cutOldest(sizes map[int64]int, size int) (cut int64, missing int) {
	cut = math.MinInt64
	for _, k := range slices.Sorted(maps.Keys(sizes)) {
		if size <= 0 {
			break
		}
		cut = k + 1
		size -= sizes[k]
	}
	return cut, max(size, 0)
}

// openMetricsDir opens dir as an os.Root without following a symlink at dir
// (or its immediate parent when creating dir).
func openMetricsDir(dir string, create bool) (*os.Root, error) {
	dir = filepath.Clean(dir)
	if create {
		info, err := os.Lstat(dir)
		switch {
		case err == nil:
			if !info.IsDir() {
				return nil, fmt.Errorf("%s is not a directory: Hearthgate writes only into a real directory", dir)
			}
		case errors.Is(err, fs.ErrNotExist):
			if parent := filepath.Dir(dir); parent != "" && parent != dir {
				if pinfo, perr := os.Lstat(parent); perr == nil && !pinfo.IsDir() {
					return nil, fmt.Errorf("%s is not a directory: Hearthgate writes only into a real directory", parent)
				}
			}
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, err
			}
		default:
			return nil, err
		}
	}
	return project.OpenDir(dir)
}

// compress gzips raw. The header carries no name or time, so the same history
// gives the same bytes.
func compress(raw []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, fmt.Errorf("compressing %s: %w", SnapshotName, err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("compressing %s: %w", SnapshotName, err)
	}
	return buf.Bytes(), nil
}

// writeSnapshot writes data atomically inside the confined metrics directory.
func (s *HistoryStore) writeSnapshot(data []byte) error {
	root, err := openMetricsDir(s.dir, true)
	if err != nil {
		return err
	}
	defer root.Close()
	return project.WriteAtomic(root, SnapshotName, data, 0o600)
}

// removeSnapshots deletes the snapshot (Reset). Call with fileMu held.
func (s *HistoryStore) removeSnapshots() {
	if s.dir == "" {
		return
	}
	root, err := openMetricsDir(s.dir, false)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		s.logf("monitor: removing the history snapshot: %v", err)
		return
	}
	defer root.Close()
	if err := root.Remove(SnapshotName); err != nil && !errors.Is(err, fs.ErrNotExist) {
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
	root, err := openMetricsDir(s.dir, false)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		s.loadErr = err
		s.logf("monitor: starting an empty history: the snapshot directory %s can't be used: %v", s.dir, err)
		return
	}
	defer root.Close()
	snap, err := readSnapshot(root, SnapshotName)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil {
		err = s.applySnapshot(snap)
	}
	if err != nil {
		s.reset()
		s.loadErr = err
		s.logf("monitor: starting an empty history: the snapshot %s can't be used: %v", s.snapshotPath(), err)
		if e := root.Rename(SnapshotName, SnapshotName+".corrupt"); e != nil {
			s.logf("monitor: moving the history snapshot aside: %v", e)
		}
	}
}

func readSnapshot(root *os.Root, name string) (*snapshot, error) {
	linfo, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !linfo.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if linfo.Size() > maxSnapshotFile {
		return nil, fmt.Errorf("%d bytes, over the limit of %d", linfo.Size(), maxSnapshotFile)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(linfo, fi) {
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
	if len(snap.Probes) > maxStoreHostnames {
		return errors.New("too many hostnames")
	}
	for h, t := range snap.Probes {
		if !validHostname(h) || t == nil || !validTier(t, probeSlot.ok) {
			return fmt.Errorf("probe series %.64q is invalid", h)
		}
	}
	if !validTier(&snap.Gateway, gatewaySlot.ok) {
		return errors.New("tunnel series is invalid")
	}
	if !validTier(&snap.Edge, edgeSlot.ok) {
		return errors.New("edge series is invalid")
	}
	if !validTier(&snap.Traffic, trafficSlot.ok) || !snap.Counts.ok() {
		return errors.New("traffic series is invalid")
	}
	if len(snap.Requests) > maxStoreHostnames {
		return errors.New("too many hostnames")
	}
	for h, t := range snap.Requests {
		if !validHostname(h) || t == nil || !validTier(t, requestSlot.ok) {
			return fmt.Errorf("request series %.64q is invalid", h)
		}
	}
	if err := validEvents(snap.Events); err != nil {
		return err
	}

	now := s.clock.Now()
	if snap.Probes != nil {
		s.probes = snap.Probes
	}
	s.gateway, s.edge = snap.Gateway, snap.Edge
	s.traffic, s.counts = snap.Traffic, snap.Counts
	s.events = snap.Events
	if snap.Requests != nil {
		s.requests = snap.Requests
	}
	if !s.tooFuture(now, snap.ReadTo) {
		s.readTo = snap.ReadTo
	}
	s.dropFutureLocked(now)
	s.pruneLocked(now, true)
	s.deriveEverUpLocked()
	return nil
}

// deriveEverUpLocked marks every hostname whose stored slots hold at least
// one successful probe, so a restart keeps counting later failures.
func (s *HistoryStore) deriveEverUpLocked() {
	s.everUp = map[string]bool{}
	for h, t := range s.probes {
		if tierHasUp(t) {
			s.everUp[h] = true
		}
	}
	up := func(sl gatewaySlot) bool { return sl.Up > 0 }
	s.tunUp = slices.ContainsFunc(s.gateway.Min.V, up) || slices.ContainsFunc(s.gateway.Hour.V, up)
}

func tierHasUp(t *tier[probeSlot]) bool {
	for _, sl := range t.Min.V {
		if sl.Up > 0 {
			return true
		}
	}
	for _, sl := range t.Hour.V {
		if sl.Up > 0 {
			return true
		}
	}
	return false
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
	s.gateway.Min.dropFrom(mk)
	s.gateway.Hour.dropFrom(hk)
	s.edge.Min.dropFrom(mk)
	s.edge.Hour.dropFrom(hk)
	s.traffic.Min.dropFrom(mk)
	s.traffic.Hour.dropFrom(hk)
	for h, t := range s.requests {
		t.Min.dropFrom(mk)
		t.Hour.dropFrom(hk)
		if t.empty() {
			delete(s.requests, h)
		}
	}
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

// probeSlot's latency and certificate counts are not capped by N: failed
// probes before a hostname's first success record them without counting
// toward availability.
func (sl probeSlot) ok() bool {
	return sl.Up <= sl.N && nonNeg(float64(sl.Conn)) && nonNeg(float64(sl.TLS))
}

func (sl gatewaySlot) ok() bool {
	return sl.Up <= sl.N
}

func (sl edgeSlot) ok() bool {
	return sl.LoadN <= sl.N && sl.MemN <= sl.N && sl.DiskN <= sl.N && nonNeg(float64(sl.Load)) &&
		nonNeg(float64(sl.Mem)) && sl.Mem <= 1 && nonNeg(float64(sl.Disk)) && sl.Disk <= 1
}

func nonNeg(f float64) bool { return finite(f) && f >= 0 }
