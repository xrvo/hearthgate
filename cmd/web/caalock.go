// Which published hostnames only home can get certificates for, for the pages
// that show all of them: the Dashboard's notices, the Hostnames list and the
// wizard's last step. They read what the last lookups found and never ask DNS
// themselves. certSampled looks every hostname up in the background, every
// caaEvery, and again after caaFresh while a record blocks home's renewal.
//
//	POST /hostnames/lock/dismiss   range (the Dashboard's): hide the line about
//	                               the hostnames that aren't locked now
//
// A missing record is information, so its line can be dismissed; that is kept
// in caa-dismissed.json, by hostname, so one published later brings it back.
// A record that will have home's renewal refused is a warning and stays.

package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"slices"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

func init() {
	addRoute("POST", "/hostnames/lock/dismiss", (*server).lockDismiss)
}

const (
	caaEvery = 4 * time.Hour  // between background lookups of a hostname
	caaKept  = 24 * time.Hour // how long an answer counts while DNS fails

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
		every := caaEvery
		if s.hostLock(h, account).Blocks() {
			every = caaFresh // so the warning goes soon after the record is right
		}
		if s.caa().due(h, s.now(), every) {
			s.lookupCAA(s.ctx, h, 0, caaTimeout)
		}
	}
}

// due reports whether host's last lookup is every old, or failed caaFresh ago.
func (c *caaState) due(host string, now time.Time, every time.Duration) bool {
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
	if e.err != nil {
		every = caaFresh
	}
	age := now.Sub(e.at)
	return age < 0 || age >= every
}

// lockView is the Dashboard's notices about CAA records; Open and Broken are
// empty when there is nothing to say.
type lockView struct {
	CSRF, Range string
	Total       int
	Open        []lockHost // others can get certificates for these too
	Broken      []lockHost // home's next renewal will be refused
}

type lockHost struct{ Name, Href string }

func (s *server) lockView(cfg *config.Settings, csrf, rangeKey string) lockView {
	v := lockView{CSRF: csrf, Range: rangeKey}
	if cfg == nil || cfg.TLS.CA != config.CALetsEncrypt || !s.setupDone() {
		return v
	}
	account := s.acmeAccount()
	hidden, fresh := s.lockDismissed(), false
	for _, h := range publishedNames(cfg) {
		v.Total++
		switch state := s.hostLock(h, account); {
		case state.Blocks():
			v.Broken = append(v.Broken, lockHost{h, s.lockHref(h)})
		case notLocked(state):
			v.Open = append(v.Open, lockHost{h, s.lockHref(h)})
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
