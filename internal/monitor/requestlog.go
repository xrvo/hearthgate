package monitor

// The request log: Caddy writes a line for each request to a published
// hostname (render.CaddyRequestLogFile) while Settings → Monitoring says to
// count them, without who asked or for what. The tailer follows that file and
// counts requests per hostname and minute; only the counts are kept.
//
// The log is written by a container the edge can talk to, so every line is
// hostile: each is decoded into the fixed requestLine, lines longer than
// RequestLogMaxLine are skipped whole without being buffered, hosts that
// aren't published are dropped, and only counts leave this file. Memory is
// bounded by one read buffer, one line and at most requestLogMaxSamples
// samples per Collect; what doesn't fit is read by the next call.
//
// Caddy rolls the log by renaming it and creating a new one. The tailer keeps
// the open descriptor and its offset; when the path names another file it
// finishes the old one through the descriptor, then reads the new one from 0.
// A file that shrinks under the same identity was truncated and is read again
// from 0.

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
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
)

const (
	// RequestLogPath is the request log as Hearthgate's container sees it.
	RequestLogPath = project.CaddyLogsDir + "/requests.log"
	// RequestLogMaxLine is the longest line read. Caddy's are under 300 bytes
	// unless the Host header is absurd.
	RequestLogMaxLine = 4 << 10
	// RequestLogInterval is how often the sampler reads the log.
	RequestLogInterval = 15 * time.Second

	// requestLogReadBuf is the read buffer.
	requestLogReadBuf = 64 << 10
	// requestLogMaxSamples caps the samples one Collect builds. A log whose
	// lines spread over more hostname-minutes than this is read over
	// several calls.
	requestLogMaxSamples = 4096
	// requestLogMaxSkew is how far past the Clock's now a line's `ts` may
	// be; later lines are skipped, so a hostile log can't fill minutes that
	// haven't happened.
	requestLogMaxSkew = time.Minute
	// requestLogMaxDuration bounds one line's duration (about 292 years, the
	// largest time.Duration in whole seconds), so the conversion can't
	// overflow.
	requestLogMaxDuration = float64(math.MaxInt64/int64(time.Second)) - 1
)

// RequestLogOptions configure NewRequestLogTailer.
type RequestLogOptions struct {
	// Path is the log; RequestLogPath when "".
	Path string
	// Clock bounds `ts` from above (see requestLogMaxSkew); SystemClock when
	// nil.
	Clock Clock
}

// RequestLog reads the request log. Implementations need not be safe for
// concurrent use: the sampler is the one caller.
type RequestLog interface {
	// Collect returns what the log says of hosts since
	// the last call. The first call reads the file it finds from its start
	// and skips the lines up to after, which an earlier run counted; with a
	// zero after it skips all of them. A missing log is an empty batch. On an
	// error the batch holds what was counted before it: record it, the
	// lines aren't read again.
	Collect(ctx context.Context, hosts []string, after time.Time) (RequestBatch, error)
}

// RequestBatch is what one Collect read.
type RequestBatch struct {
	Samples []RequestSample // by minute, then hostname
	// Last is the time of the latest line counted; zero for none.
	Last time.Time
	// Gap, when set, is the time of the first line of a file that has
	// nothing from before after: what came between the two may have been
	// rolled away uncounted. Only the first Collect sets it.
	Gap time.Time
	// More says the batch was full: call Collect again.
	More bool
}

// RequestSample is one hostname's requests in one minute.
type RequestSample struct {
	Hostname string
	Minute   time.Time // the minute's start, UTC
	ByClass  [5]uint64 // by status: 1xx to 5xx
	ByCode   [len(StatusCodes)]uint64
	Bytes    uint64 // of the answers' bodies
	Received uint64 // of the requests' bodies
	Scans    uint64 // for a page only scanners look for (render.CaddyScanKey)
	// Latency counts how long Caddy took to answer, by LatencyBucket. A 1xx
	// answer isn't in it: a WebSocket lasts as long as the page is open.
	Latency [LatencyBuckets]uint64
}

// Requests is how many there were.
func (s RequestSample) Requests() (n uint64) {
	for _, c := range s.ByClass {
		n += c
	}
	return n
}

// requestLine is what is read of a line.
type requestLine struct {
	TS      float64 `json:"ts"` // Unix seconds, when the answer was done
	Request struct {
		Host string `json:"host"`
	} `json:"request"`
	Status   int     `json:"status"`
	Size     int64   `json:"size"`       // bytes of the answer's body
	Read     int64   `json:"bytes_read"` // bytes of the request's body
	Scan     string  `json:"scan"`       // render.CaddyScanKey: see scans
	Duration float64 `json:"duration"`   // seconds
}

// scans reports whether the request asked for a page only scanners look for.
// One that some other app does have counts only when this app hasn't.
func (e requestLine) scans() bool {
	return e.Scan == render.CaddyScan || e.Scan == render.CaddyMaybeScan && e.Status >= 400
}

// RequestLogTailer is the RequestLog. Make one with NewRequestLogTailer.
// Close releases the open file.
type RequestLogTailer struct {
	path  string
	clock Clock

	started bool     // a Collect has found the log, or that there was none
	f       *os.File // the file being tailed; nil: none open
	off     int64    // where the next read of f starts
	line    []byte   // the current line so far, at most RequestLogMaxLine
	skip    bool     // the current line is over RequestLogMaxLine: drop to '\n'
	buf     []byte   // read buffer

	// The lines before old (the size of the first file when it was opened) are
	// skipped up to after.
	old     int64
	after   float64
	sawOld  bool    // one was skipped
	firstTS float64 // the first line past after, before old

	last    float64                       // this call's latest line counted
	hosts   map[string]bool               // this call's hostnames
	samples map[requestKey]*RequestSample // this call's counts
}

type requestKey struct {
	host   string
	minute int64 // Unix seconds of the minute's start
}

var _ RequestLog = (*RequestLogTailer)(nil)

// NewRequestLogTailer returns a tailer. It opens nothing until the first
// Collect.
func NewRequestLogTailer(o RequestLogOptions) *RequestLogTailer {
	t := &RequestLogTailer{path: o.Path, clock: o.Clock}
	if t.path == "" {
		t.path = RequestLogPath
	}
	if t.clock == nil {
		t.clock = SystemClock
	}
	return t
}

// Close closes the open file, if any. A later Collect opens the path again
// and reads it from its start.
func (t *RequestLogTailer) Close() error {
	if t.f == nil {
		return nil
	}
	err := t.f.Close()
	t.reset(nil)
	return err
}

// reset forgets the current file and starts f, if any, at 0.
func (t *RequestLogTailer) reset(f *os.File) {
	t.f, t.off = f, 0
	t.line, t.skip, t.old = t.line[:0], false, 0
}

// Collect implements RequestLog.
func (t *RequestLogTailer) Collect(ctx context.Context, hosts []string, after time.Time) (RequestBatch, error) {
	t.hosts = make(map[string]bool, len(hosts))
	for _, h := range hosts {
		t.hosts[strings.ToLower(h)] = true
	}
	t.samples, t.last = map[requestKey]*RequestSample{}, 0
	first := !t.started
	if first {
		t.after = math.Inf(1)
		if !after.IsZero() {
			t.after = float64(after.UnixNano()) / 1e9
		}
	}

	full, err := t.collect(ctx)
	b := RequestBatch{Samples: t.result(), Last: secondsTime(t.last), More: full && err == nil}
	if first && !t.sawOld {
		b.Gap = secondsTime(t.firstTS)
	}
	t.hosts, t.samples = nil, nil
	return b, err
}

// secondsTime is Unix seconds as a time, rounded up, so the line it came from
// isn't after it; 0 is no time.
func secondsTime(ts float64) time.Time {
	if ts == 0 {
		return time.Time{}
	}
	return time.UnixMicro(int64(math.Ceil(ts*1e6)) + 1).UTC()
}

func (t *RequestLogTailer) collect(ctx context.Context) (full bool, err error) {
	// Look at the path before draining the open file: Caddy only writes to
	// the old file before it renames it, so whatever it wrote there before
	// this Stat is read below, before the switch.
	cur, statErr := os.Lstat(t.path)
	if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return false, statErr
	}
	if t.f == nil {
		if statErr != nil {
			t.started = true // what appears later is all new
			return false, nil
		}
		f, err := openLog(t.path)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		t.reset(f)
		if !t.started {
			fi, err := f.Stat()
			if err != nil {
				t.Close()
				return false, err
			}
			t.old, t.started = fi.Size(), true
		}
		return t.drain(ctx)
	}

	open, err := t.f.Stat()
	if err != nil {
		return false, err
	}
	if statErr == nil && !os.SameFile(open, cur) {
		// Rolled: finish the old file through its descriptor, then start
		// the new one.
		if open.Size() < t.off {
			t.reset(t.f)
		}
		if full, err := t.drain(ctx); full || err != nil {
			return full, err
		}
		t.f.Close()
		t.reset(nil)
		f, err := openLog(t.path)
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil // renamed again since the Stat: next call
		}
		if err != nil {
			return false, err
		}
		t.reset(f)
		return t.drain(ctx)
	}
	// Same file, or the path is gone (renamed, the new one not created
	// yet): keep reading the descriptor.
	if open.Size() < t.off {
		t.reset(t.f) // truncated
	}
	return t.drain(ctx)
}

// drain reads t.f from t.off to its end, or until ctx ends or the sample cap
// is reached (full). A partial last line stays in t.line for the next read.
func (t *RequestLogTailer) drain(ctx context.Context) (full bool, err error) {
	if t.buf == nil {
		t.buf = make([]byte, requestLogReadBuf)
	}
	if t.line == nil {
		t.line = make([]byte, 0, RequestLogMaxLine)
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
func (t *RequestLogTailer) consume(b []byte) (full bool) {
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
func (t *RequestLogTailer) appendLine(b []byte) {
	if t.skip {
		return
	}
	if len(t.line)+len(b) > RequestLogMaxLine {
		t.line, t.skip = t.line[:0], true
		return
	}
	t.line = append(t.line, b...)
}

// count decodes one line and adds it to its sample. It returns false, having
// counted nothing, only when the line needs a new sample and the cap is
// reached; bad lines are skipped and return true.
func (t *RequestLogTailer) count(line []byte) bool {
	host, minute, e, ok := t.parse(line)
	if !ok {
		return true
	}
	if t.off < t.old {
		if e.TS <= t.after {
			t.sawOld = true
			return true
		}
		if t.firstTS == 0 {
			t.firstTS = e.TS
		}
	}
	k := requestKey{host, minute}
	s := t.samples[k]
	if s == nil {
		if len(t.samples) >= requestLogMaxSamples {
			return false
		}
		s = &RequestSample{Hostname: host, Minute: time.Unix(minute, 0).UTC()}
		t.samples[k] = s
	}
	d := time.Duration(e.Duration * float64(time.Second))
	s.ByClass[e.Status/100-1]++
	if i := slices.Index(StatusCodes[:], e.Status); i >= 0 {
		s.ByCode[i]++
	}
	s.Bytes = satAdd(s.Bytes, uint64(e.Size))
	if e.scans() {
		s.Scans++
	}
	s.Received = satAdd(s.Received, uint64(e.Read))
	if e.Status >= 200 {
		s.Latency[LatencyBucket(d)]++
	}
	t.last = max(t.last, e.TS)
	return true
}

// parse decodes and checks one line. ok is false for anything that isn't counted.
func (t *RequestLogTailer) parse(line []byte) (host string, minute int64, e requestLine, ok bool) {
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
	if e.Status < 100 || e.Status > 599 || e.Size < 0 || e.Read < 0 {
		return "", 0, e, false
	}
	if math.IsNaN(e.Duration) || e.Duration < 0 || e.Duration > requestLogMaxDuration {
		return "", 0, e, false
	}
	latest := float64(t.clock.Now().Add(requestLogMaxSkew).Unix())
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
func (t *RequestLogTailer) result() []RequestSample {
	if len(t.samples) == 0 {
		return nil
	}
	out := make([]RequestSample, 0, len(t.samples))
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

// openLog opens the request log for reading. The volume is Caddy's to write,
// and anything that can write there could swap the file for a link (to have
// another file read as counts) or a FIFO (to stall the sampler), so neither is
// opened, and the descriptor, not the path, is checked for a regular file.
func openLog(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|requestLogOpenFlags, 0)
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
		return nil, fmt.Errorf("request log: %s is not a regular file", path)
	}
	return f, nil
}
