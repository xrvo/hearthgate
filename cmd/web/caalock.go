// Which published hostnames only home can get certificates for, for the pages
// that show all of them: the Dashboard's notices, the Hostnames list and the
// wizard's last step. They read what the last lookups found and never ask DNS
// themselves. certSampled looks every hostname up in the background (due), and
// "Check DNS again" asks at once.
//
//	POST /hostnames/lock/check     hostname (that one only) or none, back
//	                               ("dashboard", with range, or "hostname")
//	POST /hostnames/lock/dismiss   range (the Dashboard's): hide the line about
//	                               the hostnames that aren't locked now
//
// A missing record is information, so its line can be dismissed; that is kept
// in caa-dismissed.json, by hostname, so one published later brings it back.
// A record that will have home's renewal refused is a warning and stays.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

func init() {
	addRoute("POST", "/hostnames/lock/check", (*server).lockCheckNow)
	addRoute("POST", "/hostnames/lock/dismiss", (*server).lockDismiss)
}

const (
	caaEvery = 4 * time.Hour    // between background lookups of a hostname locked to home
	caaOpen  = 30 * time.Minute // the same while it isn't, at most: its record may be on the way
	caaKept  = 24 * time.Hour   // how long an answer counts while DNS fails

	caaAgain     = 10 * time.Second // "Check DNS again" takes an answer this old
	caaCheckWait = 4 * time.Second  // how long it holds its page; the lookups go on
	caaAtOnce    = 8                // lookups it runs side by side

	lockFile    = "caa-dismissed.json"
	lockFileMax = 128 << 10 // config.MaxPublish names fit
)

// caaSeen is the last answer DNS gave for a hostname.
type caaSeen struct {
	at    time.Time
	found project.CAAFound
}

// saw keeps DNS's answer for host, asked at at.
func (c *caaState) saw(host string, at time.Time, found project.CAAFound) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil || len(c.seen) >= caaMaxCached {
		c.seen = map[string]caaSeen{}
	}
	c.seen[host] = caaSeen{at, found}
}

// hostLock is what the last answer says of host, given home's account, or ""
// when there is none or it is too old.
func (s *server) hostLock(host string, account project.ACMEAccount) project.CAAState {
	c := s.caa()
	c.mu.Lock()
	seen, ok := c.seen[host]
	c.mu.Unlock()
	if age := s.now().Sub(seen.at); !ok || age < 0 || age >= caaKept {
		return ""
	}
	state, _ := project.JudgeCAA(seen.found.Records, account.URI)
	return state
}

// refreshLocks looks up the hostnames whose answer is due, one at a time.
func (s *server) refreshLocks() {
	cfg, err := readConfig(s.dir)
	if err != nil || cfg.TLS.CA != config.CALetsEncrypt {
		return
	}
	account := s.acmeAccount()
	for _, h := range publishedNames(cfg) {
		if s.ctx.Err() != nil {
			return
		}
		if s.caa().due(h, s.now(), account.URI) {
			s.lookupCAA(s.ctx, h, 0, caaTimeout)
		}
	}
}

// due reports whether it is time to look host up again: caaEvery after an
// answer that has it locked to home's account. While a record blocks home's
// renewal, or the lookup fails, caaFresh after, so the warning goes soon after
// the record is right; otherwise once the DNS server may have a new answer,
// between caaFresh and caaOpen.
func (c *caaState) due(host string, now time.Time, account string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.hosts[host]
	if e == nil {
		return true
	}
	select {
	case <-e.done:
	default:
		return false // it runs
	}
	every := caaFresh
	if e.err == nil {
		switch state, _ := project.JudgeCAA(e.found.Records, account); {
		case state == project.CAARight:
			every = caaEvery
		case !state.Blocks():
			every = min(max(e.found.Keep, caaFresh), caaOpen)
		}
	}
	age := now.Sub(e.at)
	return age < 0 || age >= every
}

// checkLocks looks names up now, several at a time, waiting at most
// caaCheckWait for the answers. One check runs at a time: another waits for it.
func (s *server) checkLocks(ctx context.Context, names []string) {
	c := s.caa()
	c.mu.Lock()
	done := c.checking
	if done == nil {
		done = make(chan struct{})
		started := s.goBG(func() {
			next := make(chan string)
			var wg sync.WaitGroup
			for range min(caaAtOnce, len(names)) {
				wg.Go(func() {
					for h := range next {
						s.lookupCAA(s.ctx, h, caaAgain, caaTimeout)
					}
				})
			}
			for _, h := range names {
				if s.ctx.Err() != nil {
					break
				}
				next <- h
			}
			close(next)
			wg.Wait()
			c.mu.Lock()
			c.checking = nil
			c.mu.Unlock()
			close(done)
			s.ops.notify(view.TopicPending) // the open pages show what it found
		})
		if !started {
			c.mu.Unlock()
			return
		}
		c.checking = done
	}
	c.mu.Unlock()
	t := time.NewTimer(caaCheckWait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	case <-ctx.Done():
	}
}

// lockCheckNow is "Check DNS again".
func (s *server) lockCheckNow(w http.ResponseWriter, r *http.Request) {
	cfg, _ := s.dashConfig()
	name := r.PostFormValue("hostname")
	back := "/hostnames?msg=checked"
	if r.PostFormValue("back") == "dashboard" {
		back = "/?range=" + parseRange(r.PostFormValue("range")).Key
	}
	var names []string
	if cfg != nil {
		names = publishedNames(cfg)
	}
	if name != "" {
		if cfg == nil || hostEntry(cfg, name) < 0 {
			s.message(w, r, http.StatusNotFound, "No such hostname", "That hostname isn’t published, so there is no certificate to protect.")
			return
		}
		name = strings.ToLower(cfg.Publish[hostEntry(cfg, name)].Hostname)
		names, back = []string{name}, s.lockHref(name)
	}
	if cfg != nil && cfg.TLS.CA == config.CALetsEncrypt && len(names) > 0 {
		s.checkLocks(r.Context(), names)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// lockCheck is what stands beside "Check DNS again" (the "lock-check"
// partial): how old the answers are and whether they may be out of date.
type lockCheck struct {
	CSRF, Range string
	Host        string // the hostname page's, else ""
	Dashboard   bool
	Running     bool
	Since, Text string // the age of the oldest answer; "" without any
	Failed      int    // hostnames DNS didn't answer for last time
	Keep        string // how long DNS may still repeat an answer that has a hostname open
}

func (s *server) lockCheck(names []string, account project.ACMEAccount, csrf string) lockCheck {
	v := lockCheck{CSRF: csrf}
	now := s.now()
	var oldest time.Time
	var keep time.Duration
	c := s.caa()
	c.mu.Lock()
	defer c.mu.Unlock()
	v.Running = c.checking != nil
	for _, h := range names {
		e := c.hosts[h]
		if e == nil {
			continue
		}
		select {
		case <-e.done:
		default:
			continue // it runs
		}
		if oldest.IsZero() || e.at.Before(oldest) {
			oldest = e.at
		}
		if e.err != nil {
			v.Failed++
		} else if state, _ := project.JudgeCAA(e.found.Records, account.URI); state != project.CAARight {
			keep = max(keep, e.at.Add(e.found.Keep).Sub(now))
		}
	}
	if !oldest.IsZero() {
		v.Since, v.Text = oldest.UTC().Format(time.RFC3339), agoSince(now, oldest)
	}
	if keep >= time.Minute {
		v.Keep = spanWords(keep)
	}
	return v
}

// noAnswer reports whether DNS didn't answer the last time host was looked up.
func (c *caaState) noAnswer(host string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.hosts[host]
	if e == nil {
		return false
	}
	select {
	case <-e.done:
		return e.err != nil
	default:
		return false
	}
}

// lockView is the Dashboard's notices about CAA records; Open and Broken are
// empty when there is nothing to say.
type lockView struct {
	CSRF, Range string
	Total       int
	Open        []lockHost // others can get certificates for these too
	Loose       int        // those of Open whose record allows others as well
	Broken      []lockHost // home's next renewal will be refused
	Check       lockCheck
}

type lockHost struct{ Name, Href string }

func (s *server) lockView(cfg *config.Settings, csrf, rangeKey string) lockView {
	v := lockView{CSRF: csrf, Range: rangeKey}
	if cfg == nil || cfg.TLS.CA != config.CALetsEncrypt || !s.setupDone() {
		return v
	}
	account := s.acmeAccount()
	hidden, fresh := s.lockDismissed(), false
	names := publishedNames(cfg)
	v.Check = s.lockCheck(names, account, csrf)
	v.Check.Dashboard, v.Check.Range = true, rangeKey
	for _, h := range names {
		v.Total++
		switch state := s.hostLock(h, account); {
		case state.Blocks():
			v.Broken = append(v.Broken, lockHost{h, s.lockHref(h)})
		case notLocked(state):
			v.Open = append(v.Open, lockHost{h, s.lockHref(h)})
			if state == project.CAALoose {
				v.Loose++
			}
			fresh = fresh || !slices.Contains(hidden, h)
		}
	}
	if !fresh {
		v.Open = nil
	}
	return v
}

// notLocked reports whether somebody besides home can get a certificate.
func notLocked(state project.CAAState) bool {
	return state == project.CAAMissing || state == project.CAALoose
}

// lockHref is the part of host's page that shows its record.
func (s *server) lockHref(host string) string { return s.hostHref(host) + "#caa-t" }

// lockDismissed are the hostnames the Dashboard's line was dismissed for. A
// file that can't be read hides nothing.
func (s *server) lockDismissed() []string {
	if s.state == nil {
		return nil
	}
	b, err := readRegularLimit(s.state, lockFile, lockFileMax)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	var names []string
	if err == nil {
		err = json.Unmarshal(b, &names)
	}
	if err != nil {
		s.log.Printf("certificates: %s: %v", lockFile, err)
		return nil
	}
	return names
}

func (s *server) lockDismiss(w http.ResponseWriter, r *http.Request) {
	if cfg, _ := s.dashConfig(); cfg != nil {
		account := s.acmeAccount()
		names := []string{}
		for _, h := range publishedNames(cfg) {
			// Not looked up since a start counts as shown: the line may have
			// been on screen since before it.
			if state := s.hostLock(h, account); state == "" || notLocked(state) {
				names = append(names, h)
			}
		}
		b, _ := json.Marshal(names)
		if err := writeFileAtomic(s.state, lockFile, append(b, '\n'), 0o600); err != nil {
			s.log.Printf("certificates: %s: %v", lockFile, err)
			s.message(w, r, http.StatusInternalServerError, "The line wasn’t dismissed", "Hearthgate couldn’t write to its data folder.")
			return
		}
	}
	http.Redirect(w, r, "/?range="+parseRange(r.PostFormValue("range")).Key, http.StatusSeeOther)
}
