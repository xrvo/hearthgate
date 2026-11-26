package monitor

// The access log tailer (B4, ticket M4): follows Caddy's filtered JSON log
// (AccessLogEntry, spikes/formats.md) and counts requests per published
// hostname and minute.
//
// The log is written by a container the edge can talk to, so every line is
// hostile: each is decoded into the fixed AccessLogEntry, lines longer than
// AccessLogMaxLine are skipped whole without being buffered, hosts that aren't
// published are dropped, and only counts leave this file. Memory is bounded by
// one read buffer, one line and at most accessLogMaxSamples samples per
// Collect; what doesn't fit is read by the next call.
//
// Caddy rolls the log by renaming it and creating a new access.log. The
// tailer keeps the open descriptor and its offset; when the path names
// another file it finishes the old one through the descriptor, then reads the
// new one from 0. A file that shrinks under the same identity was truncated
// and is read again from 0.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

const (
	// accessLogReadBuf is the read buffer.
	accessLogReadBuf = 64 << 10
	// accessLogMaxSamples caps the samples one Collect builds. A log whose
	// lines spread over more hostname-minutes than this is read over
	// several calls.
	accessLogMaxSamples = 4096
	// accessLogMaxSkew is how far past the Clock's now a line's `ts` may
	// be; later lines are skipped, so a hostile log can't fill minutes that
	// haven't happened.
	accessLogMaxSkew = time.Minute
	// accessLogMaxDuration bounds one line's duration (about 292 years, the
	// largest time.Duration in whole seconds), so the conversion can't
	// overflow.
	accessLogMaxDuration = float64(math.MaxInt64/int64(time.Second)) - 1
)

// AccessLogOptions configure NewAccessLogTailer.
type AccessLogOptions struct {
	// Path is the log; AccessLogPath when "".
	Path string
	// Clock bounds `ts` from above (see accessLogMaxSkew); SystemClock when
	// nil.
	Clock Clock
	// FromStart reads the file found by the first Collect from its start.
	// When false (the default) that file is read from its end, so a
	// restarted UI doesn't count again what its persisted history already
	// holds. A file that appears later (created after a missing file, or by
	// a roll) is always read from its start.
	FromStart bool
}

// AccessLogTailer is the AccessLog of B4. Make one with NewAccessLogTailer.
// Like the interface, it is not safe for concurrent use. Close releases the
// open file.
type AccessLogTailer struct {
	path      string
	clock     Clock
	fromStart bool

	started bool     // a Collect has looked at the path
	f       *os.File // the file being tailed; nil: none open
	off     int64    // where the next read of f starts
	line    []byte   // the current line so far, at most AccessLogMaxLine
	skip    bool     // the current line is over AccessLogMaxLine: drop to '\n'
	buf     []byte   // read buffer

	hosts   map[string]bool               // this call's published hostnames
	samples map[trafficKey]*TrafficSample // this call's counts
}

type trafficKey struct {
	host   string
	minute int64 // Unix seconds of the minute's start
}

var _ AccessLog = (*AccessLogTailer)(nil)

// NewAccessLogTailer returns a tailer. It opens nothing until the first
// Collect.
func NewAccessLogTailer(o AccessLogOptions) *AccessLogTailer {
	t := &AccessLogTailer{path: o.Path, clock: o.Clock, fromStart: o.FromStart}
	if t.path == "" {
		t.path = AccessLogPath
	}
	if t.clock == nil {
		t.clock = SystemClock
	}
	return t
}

// Close closes the open file, if any. A later Collect opens the path again
// and reads it from its start.
func (t *AccessLogTailer) Close() error {
	if t.f == nil {
		return nil
	}
	err := t.f.Close()
	t.reset(nil)
	return err
}

// reset forgets the current file and starts f, if any, at 0.
func (t *AccessLogTailer) reset(f *os.File) {
	t.f, t.off = f, 0
	t.line, t.skip = t.line[:0], false
}

// Collect implements AccessLog. Samples are returned in minute, then
// hostname, order. On an error (ctx ended, a read failed) the samples counted
// before it are returned with it: the offset has moved past their lines, so
// the caller should record them.
func (t *AccessLogTailer) Collect(ctx context.Context, cfg *config.Config) ([]TrafficSample, error) {
	t.hosts = make(map[string]bool, len(cfg.Publish))
	for _, p := range cfg.Publish {
		t.hosts[strings.ToLower(p.Hostname)] = true
	}
	t.samples = map[trafficKey]*TrafficSample{}
	defer func() { t.hosts, t.samples = nil, nil }()

	err := t.collect(ctx)
	return t.result(), err
}

func (t *AccessLogTailer) collect(ctx context.Context) error {
	// Look at the path before draining the open file: Caddy only writes to
	// the old file before it renames it, so whatever it wrote there before
	// this Stat is read below, before the switch.
	cur, statErr := os.Stat(t.path)
	if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return statErr
	}
	first := !t.started
	t.started = true

	if t.f == nil {
		if statErr != nil {
			return nil // missing: traffic off, or nothing logged yet
		}
		f, err := openLog(t.path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		t.reset(f)
		if first && !t.fromStart {
			end, err := f.Seek(0, io.SeekEnd)
			if err != nil {
				return err
			}
			t.off = end
		}
		_, err = t.drain(ctx)
		return err
	}

	open, err := t.f.Stat()
	if err != nil {
		return err
	}
	if statErr == nil && !os.SameFile(open, cur) {
		// Rolled: finish the old file through its descriptor, then start
		// the new one.
		if open.Size() < t.off {
			t.reset(t.f)
		}
		if full, err := t.drain(ctx); full || err != nil {
			return err
		}
		t.f.Close()
		t.reset(nil)
		f, err := openLog(t.path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil // renamed again since the Stat: next call
		}
		if err != nil {
			return err
		}
		t.reset(f)
		_, err = t.drain(ctx)
		return err
	}
	// Same file, or the path is gone (renamed, the new one not created
	// yet): keep reading the descriptor.
	if open.Size() < t.off {
		t.reset(t.f) // truncated
	}
	_, err = t.drain(ctx)
	return err
}

// drain reads t.f from t.off to its end, or until ctx ends or the sample cap
// is reached (full). A partial last line stays in t.line for the next read.
func (t *AccessLogTailer) drain(ctx context.Context) (full bool, err error) {
	if t.buf == nil {
		t.buf = make([]byte, accessLogReadBuf)
	}
	if t.line == nil {
		t.line = make([]byte, 0, AccessLogMaxLine)
	}
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		n, err := t.f.ReadAt(t.buf, t.off)
		if n > 0 && t.consume(t.buf[:n]) {
			return true, nil
		}
		if err == io.EOF || n == 0 {
			return false, nil
		}
		if err != nil {
			return false, err
		}
	}
}

// consume takes b, read from t.off, and moves t.off past what it used. It
// reports full, and leaves t.off at the start of the line, when that line
// needs a sample past the cap: the next Collect reads it again.
func (t *AccessLogTailer) consume(b []byte) (full bool) {
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			t.appendLine(b)
			t.off += int64(len(b))
			return false
		}
		t.appendLine(b[:i])
		if !t.skip && !t.count(t.line) {
			// The line's earlier bytes came from earlier reads.
			t.off -= int64(len(t.line) - i)
			t.line = t.line[:0]
			return true
		}
		t.line, t.skip = t.line[:0], false
		t.off += int64(i + 1)
		b = b[i+1:]
	}
	return false
}

// appendLine adds b to the current line, switching to skip mode once the
// line is over the cap.
func (t *AccessLogTailer) appendLine(b []byte) {
	if t.skip {
		return
	}
	if len(t.line)+len(b) > AccessLogMaxLine {
		t.line, t.skip = t.line[:0], true
		return
	}
	t.line = append(t.line, b...)
}

// count decodes one line and adds it to its sample. It returns false, having
// counted nothing, only when the line needs a new sample and the cap is
// reached; bad lines are skipped and return true.
func (t *AccessLogTailer) count(line []byte) bool {
	host, minute, e, ok := t.parse(line)
	if !ok {
		return true
	}
	k := trafficKey{host, minute}
	s := t.samples[k]
	if s == nil {
		if len(t.samples) >= accessLogMaxSamples {
			return false
		}
		s = &TrafficSample{Hostname: host, Minute: time.Unix(minute, 0).UTC()}
		t.samples[k] = s
	}
	d := time.Duration(e.Duration * float64(time.Second))
	s.ByClass[e.Status/100-1]++
	s.Bytes = satAdd(s.Bytes, uint64(e.Size))
	s.DurationSum = time.Duration(min(satAdd(uint64(s.DurationSum), uint64(d)), math.MaxInt64))
	s.Latency[LatencyBucket(d)]++
	return true
}

// parse decodes and checks one line (spikes/formats.md, "Fields the UI
// reads"). ok is false for anything that isn't counted.
func (t *AccessLogTailer) parse(line []byte) (host string, minute int64, e AccessLogEntry, ok bool) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return "", 0, e, false
	}
	if json.Unmarshal(line, &e) != nil {
		return "", 0, e, false
	}
	host = normalizeLogHost(e.Request.Host)
	if !t.hosts[host] {
		return "", 0, e, false
	}
	if e.Status < 100 || e.Status > 599 || e.Size < 0 {
		return "", 0, e, false
	}
	if math.IsNaN(e.Duration) || e.Duration < 0 || e.Duration > accessLogMaxDuration {
		return "", 0, e, false
	}
	latest := float64(t.clock.Now().Add(accessLogMaxSkew).Unix())
	if math.IsNaN(e.TS) || e.TS <= 0 || e.TS > latest {
		return "", 0, e, false
	}
	sec := int64(e.TS)
	return host, sec - sec%60, e, true
}

// normalizeLogHost strips one trailing ":digits" and lower-cases.
func normalizeLogHost(h string) string {
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		port := h[i+1:]
		if port != "" && strings.Trim(port, "0123456789") == "" {
			h = h[:i]
		}
	}
	return strings.ToLower(h)
}

func satAdd(a, b uint64) uint64 {
	if s := a + b; s >= a {
		return s
	}
	return math.MaxUint64
}

// result returns the samples by minute, then hostname.
func (t *AccessLogTailer) result() []TrafficSample {
	if len(t.samples) == 0 {
		return nil
	}
	out := make([]TrafficSample, 0, len(t.samples))
	for _, s := range t.samples {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Minute.Equal(out[j].Minute) {
			return out[i].Minute.Before(out[j].Minute)
		}
		return out[i].Hostname < out[j].Hostname
	})
	return out
}

// openLog opens the access log for reading. The volume is Caddy's to write,
// but anything that can write there could swap the file for a symbolic link
// (to read a file of the UI's, as counts) or a FIFO (to stall the sampler on
// the open or the read), so it opens with the gateway status reader's flags
// and checks the descriptor, not the path, for a regular file.
func openLog(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|statusOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("access log: %s is not a regular file", path)
	}
	return f, nil
}
