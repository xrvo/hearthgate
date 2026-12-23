// What Caddy's TLS log says about each hostname's certificate.
//
// caddy.json sends Caddy's tls loggers to render.CaddyTLSLogFile, a file in
// the caddy-logs volume that Hearthgate mounts read only at CaddyTLSLogPath.
// Hearthgate reads its tail only, and treats it as untrusted: a line longer
// than caddyLogLineMax is skipped, only tls.obtain and tls.renew lines for a
// configured hostname count, and the text kept is cleaned and capped like a peer's TLS
// text (cleanTLSText). The lines it reads:
//
//   - "could not get certificate from issuer": identifier, error =
//     "HTTP <status> urn:ietf:params:acme:error:<type> - <detail>";
//   - "will retry": the name is error's "[name]" prefix; retrying_in (s); the
//     authority tried is error's "(ca=…)" (a renewal due while Caddy runs has
//     no such line);
//   - a rateLimited problem says "retry after <time> UTC" in its detail;
//   - "certificate obtained successfully", "certificate renewed
//     successfully": identifier.
//
// Lines whose error is "context canceled" (Caddy reloading) are ignored.

package project

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
)

// CaddyTLSLogPath is Caddy's TLS log as Hearthgate's container sees it.
const CaddyTLSLogPath = CaddyLogsDir + "/tls.log"

const (
	caddyLogTail      = 256 << 10 // bytes read from the end of the log
	caddyLogLineMax   = 8 << 10   // a longer line is skipped
	maxACMEDetailRune = 300       // the detail kept from an ACME problem
	acmeProblemPrefix = "urn:ietf:params:acme:error:"
)

// CertLog is what the log says about one hostname's certificate.
type CertLog struct {
	// ErrAt is the last failure; ErrStatus, ErrType ("connection",
	// "rateLimited"; "" when the error isn't an ACME problem) and ErrDetail
	// (cleaned, capped) say what it was.
	ErrAt     time.Time
	ErrStatus int
	ErrType   string
	ErrDetail string
	// Practice says the last failure was at Let's Encrypt's practice service.
	// Once a try at the real one has failed, Caddy sends every retry there
	// first, whatever tls.ca says.
	Practice bool
	// RetryAt is when Caddy said it will try again.
	RetryAt time.Time
	// LimitedUntil is the "retry after" of a rateLimited problem.
	LimitedUntil time.Time
	// OKAt is the last certificate obtained or renewed.
	OKAt time.Time
}

// Failing reports whether the last word is a failure.
func (c CertLog) Failing() bool { return !c.ErrAt.IsZero() && c.ErrAt.After(c.OKAt) }

// RateLimited reports whether the last word is Let's Encrypt's rate limit,
// still in force at now.
func (c CertLog) RateLimited(now time.Time) bool {
	return c.Failing() && c.ErrType == "rateLimited" && c.LimitedUntil.After(now)
}

// CertLogs is CertLog by hostname.
type CertLogs map[string]CertLog

// StuckAtPractice reports whether Caddy's last try, for the authority ca,
// was refused over CAA by the practice service instead: a record that names
// home's real account refuses the practice one, so no retry gets past it.
func (c CertLog) StuckAtPractice(ca string) bool {
	return ca == config.CALetsEncrypt && c.Failing() && c.ErrType == "caa" && c.Practice
}

// RateLimited returns the first hostname in hosts (in order) whose
// certificate is rate limited at now, and until when.
func (l CertLogs) RateLimited(hosts []string, now time.Time) (string, time.Time, bool) {
	for _, h := range hosts {
		if c, ok := l[h]; ok && c.RateLimited(now) {
			return h, c.LimitedUntil, true
		}
	}
	return "", time.Time{}, false
}

var (
	acmeErrorRe  = regexp.MustCompile(`HTTP ([0-9]{3}) ` + regexp.QuoteMeta(acmeProblemPrefix) + `([A-Za-z]{1,40}) - (.*)$`)
	retryAfterRe = regexp.MustCompile(`retry after ([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}) UTC`)
	namePrefixRe = regexp.MustCompile(`^\[([a-z0-9.-]{1,253})\] `)
	caError      = regexp.MustCompile(` \(ca=[^)]*\)$`)
)

type tlsLogLine struct {
	Logger     string   `json:"logger"`
	Msg        string   `json:"msg"`
	TS         float64  `json:"ts"`
	Identifier string   `json:"identifier"`
	Error      string   `json:"error"`
	RetryingIn *float64 `json:"retrying_in"`
}

// logTime turns a log's ts into a time, refusing what no log of now holds.
func logTime(ts float64) (time.Time, bool) {
	if math.IsNaN(ts) || ts < 1e9 || ts > 1e11 {
		return time.Time{}, false
	}
	sec, frac := math.Modf(ts)
	return time.Unix(int64(sec), int64(frac*1e9)), true
}

// ParseCaddyTLSLog reads JSON lines from data, keeping what they say about
// hosts (lowercase DNS names, as in hearthgate.yml); anything else is
// skipped.
func ParseCaddyTLSLog(data []byte, hosts []string) CertLogs {
	want := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		want[h] = true
	}
	out := CertLogs{}
	for len(data) > 0 {
		line, rest, _ := bytes.Cut(data, []byte{'\n'})
		data = rest
		if len(line) <= caddyLogLineMax { // a longer one is skipped whole
			parseTLSLine(line, want, out)
		}
	}
	return out
}

func parseTLSLine(line []byte, want map[string]bool, out CertLogs) {
	var l tlsLogLine
	if len(line) > caddyLogLineMax || json.Unmarshal(line, &l) != nil || (l.Logger != "tls.obtain" && l.Logger != "tls.renew") {
		return
	}
	at, ok := logTime(l.TS)
	if !ok || strings.Contains(l.Error, "context canceled") {
		return
	}
	switch l.Msg {
	case "certificate obtained successfully", "certificate renewed successfully":
		if !want[l.Identifier] {
			return
		}
		c := out[l.Identifier]
		if at.After(c.OKAt) {
			c.OKAt = at
			if !at.Before(c.ErrAt) {
				c.RetryAt = time.Time{}
			}
		}
		out[l.Identifier] = c
	case "could not get certificate from issuer":
		if !want[l.Identifier] {
			return
		}
		c := out[l.Identifier]
		if !at.Before(c.ErrAt) {
			c.setError(at, l.Error)
		}
		out[l.Identifier] = c
	case "will retry":
		m := namePrefixRe.FindStringSubmatch(l.Error)
		if m == nil || !want[m[1]] {
			return
		}
		c := out[m[1]]
		// Its own failure line comes just before; without one, this says it.
		if c.ErrAt.Before(at.Add(-2*time.Second)) || c.ErrAt.IsZero() {
			c.setError(at, caError.ReplaceAllString(l.Error, ""))
		}
		if !at.Before(c.ErrAt) {
			c.Practice = strings.HasSuffix(l.Error, "(ca="+render.LetsEncryptStagingDir+")")
			if in := l.RetryingIn; in != nil && *in >= 0 && *in <= 30*24*3600 {
				c.RetryAt = at.Add(time.Duration(*in * float64(time.Second)))
			}
		}
		out[m[1]] = c
	}
}

// setError keeps a failure: the ACME problem in text when there is one,
// else the cleaned text.
func (c *CertLog) setError(at time.Time, text string) {
	c.ErrAt, c.ErrStatus, c.ErrType, c.RetryAt, c.LimitedUntil, c.Practice = at, 0, "", time.Time{}, time.Time{}, false
	c.ErrDetail = cleanTLSText(text, maxACMEDetailRune)
	m := acmeErrorRe.FindStringSubmatch(text)
	if m == nil {
		return
	}
	c.ErrStatus, _ = strconv.Atoi(m[1])
	c.ErrType = m[2]
	c.ErrDetail = cleanTLSText(m[3], maxACMEDetailRune)
	if c.ErrType != "rateLimited" {
		return
	}
	c.LimitedUntil = at.Add(time.Hour) // when the problem doesn't say
	if r := retryAfterRe.FindStringSubmatch(m[3]); r != nil {
		if t, err := time.Parse(time.DateTime, r[1]); err == nil && t.After(at.Add(-time.Hour)) && t.Before(at.Add(8*24*time.Hour)) {
			c.LimitedUntil = t
		}
	}
}

// TLSLog reads Caddy's TLS log at Path, keeping the last tail read until
// the file's size or time changes.
type TLSLog struct {
	Path string

	mu   sync.Mutex
	size int64
	mod  time.Time
	data []byte
}

// Logs reads the log (or uses the last read) and parses it for hosts. A
// missing log is no error: nothing is known.
func (t *TLSLog) Logs(hosts []string) (CertLogs, error) {
	data, err := t.read()
	if errors.Is(err, fs.ErrNotExist) {
		return CertLogs{}, nil
	}
	if err != nil {
		return CertLogs{}, err
	}
	return ParseCaddyTLSLog(data, hosts), nil
}

func (t *TLSLog) read() ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	root, err := os.OpenRoot(filepath.Dir(t.Path))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	name := filepath.Base(t.Path)
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", t.Path)
	}
	if t.data != nil && info.Size() == t.size && info.ModTime().Equal(t.mod) {
		return t.data, nil
	}
	// O_NONBLOCK: a FIFO swapped in after the Lstat can't hold the read.
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", t.Path)
	}
	off := max(0, info.Size()-caddyLogTail)
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, caddyLogTail))
	if err != nil {
		return nil, err
	}
	if off > 0 { // the first line is cut: drop it
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			data = data[i+1:]
		} else {
			data = nil
		}
	}
	if data == nil {
		data = []byte{}
	}
	t.size, t.mod, t.data = info.Size(), info.ModTime(), data
	return data, nil
}

// CertCause says in one plain sentence why Caddy has no certificate for
// host, from what its log says, for the authority ca (tls.ca); raw is the
// problem as Let's Encrypt put it, cleaned, for a More. ok is false when
// the log's last word for host isn't a failure. Times are in now's
// location.
func CertCause(c CertLog, host, ca string, now time.Time) (text, raw string, ok bool) {
	if !c.Failing() {
		return "", "", false
	}
	who := "Let's Encrypt"
	switch ca {
	case config.CALetsEncryptStaging:
		who = "Let's Encrypt (practice)"
	case config.CAInternal:
		who = "Caddy's own authority"
	}
	d := strings.ToLower(c.ErrDetail)
	why := func(pairs ...string) string {
		for i := 0; i+1 < len(pairs); i += 2 {
			if strings.Contains(d, pairs[i]) {
				return " (" + pairs[i+1] + ")"
			}
		}
		return ""
	}
	reach := why("connection reset", "connection reset", "refused", "connection refused",
		"timeout", "timed out", "failed to connect", "couldn't connect", "no route", "no route to the VPS")
	limited := c.RateLimited(now)
	switch {
	case limited:
		text = fmt.Sprintf("%s is refusing new tries for %s until %s%s.", who, host, ClockText(c.LimitedUntil, now),
			why("failed authorizations", "too many failed attempts", "certificates", "too many certificates lately", "", "a rate limit"))
	case c.ErrType == "connection", c.ErrType == "unauthorized" && reach != "":
		text = fmt.Sprintf("%s couldn't reach %s through the edge%s.", who, host, reach)
	case c.ErrType == "unauthorized":
		text = fmt.Sprintf("%s reached %s, but the answer to its challenge wasn't Caddy's: something else may answer for it.", who, host)
	case c.ErrType == "dns":
		text = fmt.Sprintf("%s couldn't find %s in DNS.", who, host)
	case c.ErrType == "tls":
		text = fmt.Sprintf("%s couldn't make a secure connection to %s through the edge.", who, host)
	case c.StuckAtPractice(ca):
		text = fmt.Sprintf("A CAA record in %s's DNS refuses Let's Encrypt's practice service, where Caddy retries after a failed try.", host)
	case c.ErrType == "caa":
		text = fmt.Sprintf("A CAA record in %s's DNS doesn't allow %s to issue its certificate.", host, who)
	case c.ErrType == "rateLimited":
		text = fmt.Sprintf("%s refused a try for %s (a rate limit).", who, host)
	default:
		text = fmt.Sprintf("Caddy couldn't get a certificate for %s from %s.", host, who)
	}
	if !limited && c.RetryAt.After(now) {
		text += " Caddy will try again at " + ClockText(c.RetryAt, now) + "."
	}
	if c.Practice {
		who = "Let's Encrypt (practice)"
	}
	raw = "Caddy's log, " + ClockText(c.ErrAt, now) + ": " + c.ErrDetail
	if c.ErrType != "" {
		raw = fmt.Sprintf("%s's answer, %s: HTTP %d %s%s - %s", who, ClockText(c.ErrAt, now), c.ErrStatus, acmeProblemPrefix, c.ErrType, c.ErrDetail)
	}
	return text, raw, true
}

// clockAt is t as a time of day in now's location, with the day when it
// isn't now's, and "UTC" when that is the location.
func ClockText(t, now time.Time) string {
	t = t.In(now.Location())
	s := t.Format("15:04")
	if y, m, d := t.Date(); y != now.Year() || m != now.Month() || d != now.Day() {
		s = t.Format("2 Jan 15:04")
	}
	if zone, _ := t.Zone(); zone == "UTC" {
		s += " UTC"
	}
	return s
}
