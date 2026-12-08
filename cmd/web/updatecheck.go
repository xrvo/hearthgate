// Ticket CX4: the opt-in update check (plan C Decision 13). It is off by
// default, and while it is off Hearthgate makes no request for it. Turned on
// in Settings, it asks GitHub's release API for the latest release once a
// day (an hour after a failed try), and when that release is newer than the
// running version the Dashboard and Settings say so. It installs nothing.
//
//	POST /settings/updates   check (on|off)
//
// The setting is web-data/update-check.json, {"enabled":true}; a missing or
// unreadable file is off. What the feed said is kept in memory only. Of the
// feed's answer only the tag and the release's name reach a page: the answer
// is read up to updateMaxBody, the tag must be a version, the name is cut to
// updateMaxName printable characters, the link is built here from the tag,
// and the templates escape both.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/xrvo/hearthgate/internal/config"
)

func init() {
	addRoute("POST", "/settings/updates", (*server).settingsUpdates)
	settingsMessages["updates-on"] = "The update check is on. Hearthgate asks GitHub for the latest release now, then once a day."
	settingsMessages["updates-off"] = "The update check is off. Hearthgate no longer asks GitHub for releases."
}

const (
	updateFile       = "update-check.json"
	updateFileMax    = 4096
	updateFeedURL    = "https://api.github.com/repos/xrvo/hearthgate/releases/latest"
	updateReleaseURL = "https://github.com/xrvo/hearthgate/releases/tag/"
	updateEvery      = 24 * time.Hour
	updateRetry      = time.Hour // after a failed check
	updateMaxBody    = 256 << 10 // bytes of the feed's answer read at most
	updateMaxName    = 80        // characters of the release's name shown at most
	updateTimeout    = 20 * time.Second
)

// updateSetting is update-check.json.
type updateSetting struct {
	Enabled bool `json:"enabled"`
}

// updateCheck is the checker: the setting, the last result, and the loop
// (run) that asks the feed when a check is due.
type updateCheck struct {
	state   *os.Root
	version string // the running version, as built (main.version)
	feed    string
	client  *http.Client
	now     func() time.Time
	logf    func(string, ...any)
	wake    chan struct{} // the setting changed: run re-plans

	mu      sync.Mutex
	enabled bool
	next    time.Time // when the next check is due; zero: now
	latest  string    // the latest release's tag, "" before a check succeeded
	name    string    // its name, cleaned; "" when it is only the tag
	checked time.Time // when latest was read
	problem string    // why the last check failed, in the UI's words; "" after a success
}

// checkUpdateEndpoint refuses disallowed resolved IPs (loopback, link-local,
// internal subnets, etc.) before the update-check client dials.
func checkUpdateEndpoint(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("invalid endpoint address %q", address)
	}
	ip := ap.Addr().Unmap()
	if !config.ValidEndpointIP(ip) {
		return fmt.Errorf("endpoint address %s is not allowed", ip)
	}
	return nil
}

func newUpdateCheck(state *os.Root, version string, now func() time.Time, logf func(string, ...any)) *updateCheck {
	if version == "" {
		version = "dev"
	}
	u := &updateCheck{
		state: state, version: version, feed: updateFeedURL, now: now, logf: logf,
		wake: make(chan struct{}, 1),
	}
	strictDialer := &net.Dialer{Timeout: 10 * time.Second, Control: checkUpdateEndpoint}
	plainDialer := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if u.feed == updateFeedURL {
				return strictDialer.DialContext(ctx, network, addr)
			}
			return plainDialer.DialContext(ctx, network, addr)
		},
	}
	u.client = &http.Client{
		Timeout:   updateTimeout,
		Transport: tr,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" || len(via) == 0 || len(via) >= 3 || !strings.EqualFold(r.URL.Host, via[0].URL.Host) {
				return errors.New("redirect refused")
			}
			return nil
		},
	}
	b, err := readRegularLimit(state, updateFile, updateFileMax)
	var set updateSetting
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		logf("update check: %v; it stays off", err)
	case json.Unmarshal(b, &set) != nil:
		logf("update check: %s isn't valid; it stays off", updateFile)
	default:
		u.enabled = set.Enabled
	}
	return u
}

// set turns the check on or off and saves the choice. Turning it on makes a
// check due at once; turning it off forgets what the feed said.
func (u *updateCheck) set(on bool) error {
	b, _ := json.Marshal(updateSetting{Enabled: on})
	u.mu.Lock()
	defer u.mu.Unlock()
	if err := writeFileAtomic(u.state, updateFile, append(b, '\n'), 0o600); err != nil {
		return err
	}
	u.enabled = on
	u.next, u.latest, u.name, u.checked, u.problem = time.Time{}, "", "", time.Time{}, ""
	select {
	case u.wake <- struct{}{}:
	default:
	}
	return nil
}

// run checks whenever a check is due until ctx ends. While the check is off
// it only waits for set.
func (u *updateCheck) run(ctx context.Context) {
	for {
		var due <-chan time.Time
		var t *time.Timer
		if wait, on := u.wait(); on {
			t = time.NewTimer(wait)
			due = t.C
		}
		select {
		case <-ctx.Done():
		case <-u.wake:
		case <-due:
			u.tick(ctx)
		}
		if t != nil {
			t.Stop()
		}
		if ctx.Err() != nil {
			return
		}
	}
}

// wait is how long until the next check, and whether there is one.
func (u *updateCheck) wait() (time.Duration, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return max(u.next.Sub(u.now()), 0), u.enabled
}

// tick asks the feed if the check is on and due. It is the only place a
// request is made.
func (u *updateCheck) tick(ctx context.Context) {
	u.mu.Lock()
	now := u.now()
	if !u.enabled || now.Before(u.next) {
		u.mu.Unlock()
		return
	}
	u.next = now.Add(updateRetry) // no second request while this one runs
	u.mu.Unlock()

	tag, name, err := u.fetch(ctx)

	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.enabled { // turned off meanwhile: keep nothing
		return
	}
	if err != nil {
		u.logf("update check: %v", err)
		u.problem = "The last check failed: GitHub couldn't be reached or its answer wasn't understood. Hearthgate tries again in an hour."
		return
	}
	u.next = now.Add(updateEvery)
	u.latest, u.name, u.checked, u.problem = tag, name, now, ""
}

// fetch reads the latest release's tag and name from the feed.
func (u *updateCheck) fetch(ctx context.Context) (tag, name string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.feed, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "hearthgate-update-check")
	resp, err := u.client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("the release feed answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, updateMaxBody+1))
	if err != nil {
		return "", "", err
	}
	if len(body) > updateMaxBody {
		return "", "", fmt.Errorf("the release feed's answer is over %d bytes", updateMaxBody)
	}
	var rel struct {
		Tag  string `json:"tag_name"`
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return "", "", fmt.Errorf("the release feed's answer: %v", err)
	}
	if _, ok := parseVersion(rel.Tag); !ok {
		return "", "", fmt.Errorf("the release feed's tag %.40q isn't a version", rel.Tag)
	}
	name = cleanReleaseName(rel.Name)
	if name == rel.Tag {
		name = ""
	}
	return rel.Tag, name, nil
}

// cleanReleaseName keeps the printable characters of s, with runs of space
// made one, cut to updateMaxName characters.
func cleanReleaseName(s string) string {
	var b strings.Builder
	n, space := 0, false
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsSpace(r) {
			space = true
			continue
		}
		if !unicode.IsPrint(r) {
			continue
		}
		if n == updateMaxName {
			b.WriteRune('…')
			break
		}
		if space && n > 0 {
			b.WriteByte(' ')
			n++
		}
		space = false
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Versions

// versionRE is a release tag: an optional v, three numbers, and an optional
// pre-release part. Build metadata is not allowed.
var versionRE = regexp.MustCompile(`^v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(?:-([0-9A-Za-z-]{1,20}(?:\.[0-9A-Za-z-]{1,20}){0,4}))?$`)

type semver struct {
	core [3]int
	pre  []string // nil for a release
}

func parseVersion(s string) (semver, bool) {
	m := versionRE.FindStringSubmatch(s)
	if m == nil {
		return semver{}, false
	}
	var v semver
	for i := range v.core {
		v.core[i], _ = strconv.Atoi(m[i+1])
	}
	if m[4] != "" {
		v.pre = strings.Split(m[4], ".")
	}
	return v, true
}

// newerThan reports whether v is a later version than w, by semver's order.
func (v semver) newerThan(w semver) bool {
	for i := range v.core {
		if v.core[i] != w.core[i] {
			return v.core[i] > w.core[i]
		}
	}
	if v.pre == nil || w.pre == nil {
		return v.pre == nil && w.pre != nil
	}
	for i := 0; i < len(v.pre) && i < len(w.pre); i++ {
		a, b := v.pre[i], w.pre[i]
		an, aerr := strconv.Atoi(a)
		bn, berr := strconv.Atoi(b)
		switch {
		case aerr == nil && berr == nil:
			if an != bn {
				return an > bn
			}
		case aerr == nil: // numbers sort before words
			return false
		case berr == nil:
			return true
		case a != b:
			return a > b
		}
	}
	return len(v.pre) > len(w.pre)
}

// ---------------------------------------------------------------------------
// Pages

// updateView is what the Dashboard and Settings show (page.Update).
type updateView struct {
	On      bool
	Current string // the running version
	Latest  string // the latest release's tag, "" before a check succeeded
	Name    string // its name, cleaned, or ""
	URL     string // its release page
	Newer   bool   // Latest is newer than Current
	Dev     bool   // Current isn't a version (a development build): nothing to compare
	Checked time.Time
	Problem string
}

// view returns the check's state for a page; nil for a server without one.
func (u *updateCheck) view() *updateView {
	if u == nil {
		return nil
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	v := &updateView{On: u.enabled, Current: u.version, Latest: u.latest, Name: u.name, Checked: u.checked, Problem: u.problem}
	cur, ok := parseVersion(v.Current)
	v.Dev = !ok
	if v.Latest != "" {
		v.URL = updateReleaseURL + url.PathEscape(v.Latest)
		lat, ok2 := parseVersion(v.Latest)
		v.Newer = ok && ok2 && lat.newerThan(cur)
	}
	return v
}

func (s *server) settingsUpdates(w http.ResponseWriter, r *http.Request) {
	v := r.PostFormValue("check")
	if v != "on" && v != "off" { // a missing field is not "off"
		s.renderSettings(w, r, http.StatusUnprocessableEntity, &settingsData{Refusal: "Choose on or off for the update check. Nothing was changed."})
		return
	}
	if err := s.updates.set(v == "on"); err != nil {
		s.log.Printf("update check setting: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The setting wasn't saved", "Hearthgate couldn't write it to its data folder.")
		return
	}
	http.Redirect(w, r, "/settings?msg=updates-"+v, http.StatusSeeOther)
}
