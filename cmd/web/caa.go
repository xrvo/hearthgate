// Who may get a hostname's certificate. DNS points every published hostname
// at the VPS, so whoever controls it could get a certificate of their own,
// unless a CAA record names home's Let's Encrypt account. The hostname page
// shows that record and what DNS says now. It is advice: a missing record is
// no warning, a failed lookup is no error, and nothing here holds up Apply.
//
//	POST /hostname/caa/account   hostname, account: the account's address,
//	                             pasted, until Caddy's log says it
//
// The account's address comes from Caddy's ACME log (project/acmeaccount.go).
// The records come from DNS, unauthenticated, through home's resolver.
//
// The same record can leave Caddy stuck: after a failed try it retries at
// Let's Encrypt's practice service, whose account the record refuses. Once DNS
// shows the right record, certSampled asks Caddy to start over, within the
// automatic kick's gap and rate-limit guard (certcaddy.go).

package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

func init() {
	addRoute("POST", "/hostname/caa/account", (*server).hostnameCAAAccount)
	caddyACMELog.Store(&project.TLSLog{Path: project.CaddyACMELogPath})
}

const (
	caaTimeout   = 5 * time.Second         // one lookup in all
	caaPageWait  = 1500 * time.Millisecond // how long a page waits for it
	caaFresh     = 10 * time.Minute        // a page's answer may be this old
	caaRetry     = time.Minute             // a failed lookup's, and an automatic kick's
	caaCheckGap  = 30 * time.Second        // between certSampled's checks
	caaMaxCached = 2 * config.MaxPublish

	// caaCommand prints the newest account's address from Caddy's volume.
	caaCommand = `docker compose exec caddy sh -c 'grep -ho "https://[^\"]*/acct/[0-9]*" "$(ls -t /data/caddy/acme/acme-v02*/users/*/*.json | head -1)"'`
)

var (
	// caddyACMELog is Caddy's ACME log, read only. Tests point it elsewhere.
	caddyACMELog atomic.Pointer[project.TLSLog]
	// caaLookup asks DNS; tests replace it.
	caaLookup = project.LookupCAA
)

type caaState struct {
	acct sync.Mutex // the saved account's reads and writes

	mu       sync.Mutex
	hosts    map[string]*caaEntry
	seen     map[string]caaSeen // the last answers (caalock.go)
	checking chan struct{}      // "Check DNS again" runs; closes when it ends
	checked  time.Time          // certSampled's last check
	busy     bool               // it runs
	asked    time.Time          // its last kick, written or not
}

// caaEntry is a lookup: done closes when found and err are set.
type caaEntry struct {
	at    time.Time
	done  chan struct{}
	found project.CAAFound
	err   error
}

func (s *server) caa() *caaState {
	return part(s, &s.parts.caa, func() *caaState { return &caaState{hosts: map[string]*caaEntry{}} })
}

// acmeAccount is home's account at Let's Encrypt: the saved one, brought up
// to date from Caddy's log.
func (s *server) acmeAccount() project.ACMEAccount {
	if s.dir == "" {
		return project.ACMEAccount{}
	}
	c := s.caa()
	c.acct.Lock()
	defer c.acct.Unlock()
	saved, err := s.ops.project().ACMEAccount()
	if err != nil {
		s.log.Printf("certificates: the saved Let's Encrypt account: %v", err)
	}
	logged, err := caddyACMELog.Load().Account()
	if err != nil {
		s.log.Printf("certificates: Caddy's ACME log: %v", err)
	}
	now := saved.Update(logged)
	if now.URI == saved.URI && now.Source == saved.Source && now.Contact == saved.Contact {
		return now // only the time it was seen: not worth a write
	}
	if err := s.ops.project().SaveACMEAccount(now); err != nil {
		s.log.Printf("certificates: the Let's Encrypt account couldn't be saved: %v", err)
	}
	return now
}

// lookupCAA is host's CAA records, no older than fresh, waiting at most wait
// for DNS. ready is false when the answer isn't there yet; the lookup goes on.
func (s *server) lookupCAA(ctx context.Context, host string, fresh, wait time.Duration) (found project.CAAFound, ready bool, err error) {
	c := s.caa()
	c.mu.Lock()
	e := c.hosts[host]
	if e != nil {
		select {
		case <-e.done:
			if age := s.now().Sub(e.at); age < 0 || age >= fresh || (e.err != nil && age >= caaRetry) {
				e = nil
			}
		default: // it runs
		}
	}
	if e == nil {
		e = &caaEntry{at: s.now(), done: make(chan struct{})}
		started := s.goBG(func() {
			defer close(e.done)
			ctx, cancel := context.WithTimeout(s.ctx, caaTimeout)
			defer cancel()
			if e.found, e.err = caaLookup(ctx, host); e.err == nil {
				c.saw(host, e.at, e.found)
			}
		})
		if !started {
			c.mu.Unlock()
			return project.CAAFound{}, false, nil
		}
		if len(c.hosts) >= caaMaxCached { // hostnames no longer published
			clear(c.hosts)
		}
		c.hosts[host] = e
	}
	c.mu.Unlock()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-e.done:
		return e.found, true, e.err
	case <-t.C:
	case <-ctx.Done():
	}
	return project.CAAFound{}, false, nil
}

// hostCAA is the hostname page's "Who can get its certificate".
type hostCAA struct {
	Show    bool
	State   project.CAAState // "" when DNS wasn't asked or didn't answer
	Warn    bool             // the next renewal will be refused
	Text    string
	Others  string    // why others may be allowed without the user's doing
	Check   lockCheck // only when DNS was asked
	Found   []string  // the records DNS shows, as text
	At      string    // the name that has them
	Put     string    // what to do with Record
	Record  string    // the record to add
	Form    string    // the same, field by field
	Account string    // about the account's address
	Paste   bool      // offer Command and the field
	Command string
}

func (s *server) hostCAA(ctx context.Context, cfg *config.Settings, host, csrf string) hostCAA {
	if cfg == nil {
		return hostCAA{}
	}
	switch cfg.TLS.CA {
	case config.CALetsEncrypt:
	case config.CALetsEncryptStaging:
		return hostCAA{Show: true, Text: "Whoever controls the VPS could get a certificate for " + host + ", because DNS points there. " +
			"A CAA record that names home’s account prevents it, but it needs the real Let’s Encrypt account: this page shows it once the certificates come from there."}
	default:
		return hostCAA{}
	}
	account := s.acmeAccount()
	fresh := caaFresh
	if s.hostLock(host, account) != project.CAARight {
		fresh = caaRetry // somebody may be waiting for the record to show
	}
	found, ready, err := s.lookupCAA(ctx, host, fresh, caaPageWait)
	d := caaView(host, cfg.TLS.Email, account, found, ready, err)
	d.Check = s.lockCheck([]string{host}, account, csrf)
	d.Check.Host, d.Check.Failed = host, 0 // Text says it
	return d
}

// caaView puts a lookup into words.
func caaView(host, email string, account project.ACMEAccount, found project.CAAFound, ready bool, err error) hostCAA {
	d := hostCAA{Show: true}
	switch {
	case !account.Known():
		d.Account = "Home’s account address isn’t known yet. Hearthgate reads it from Caddy’s log at the next certificate or renewal. To have the record now, run this where home’s docker-compose.yml is and paste what it prints:"
		d.Paste, d.Command = true, caaCommand
	case account.Source == project.ACMEPasted:
		d.Account = "The account address was pasted. Caddy’s log replaces it at the next certificate or renewal. To correct it, run this and paste what it prints:"
		d.Paste, d.Command = true, caaCommand
	case email != "" && !strings.EqualFold(email, account.Contact):
		d.Account = "The contact email isn’t this account’s, so Caddy opens a new account at the next certificate or renewal. A record that names this one refuses it until you change the record; the new one is shown here then."
	}
	switch {
	case !ready:
		d.Text = "Looking up the CAA records of " + host + " is taking a while. Reload the page in a few seconds."
		return d
	case err != nil:
		d.Text = "The CAA records of " + host + " couldn’t be looked up (" + err.Error() + "). If this lasts, Let’s Encrypt may have the same trouble."
		return d
	}

	state, named := project.JudgeCAA(found.Records, account.URI)
	d.State, d.Warn = state, state.Blocks()
	d.Found, d.At = project.CAAText(found.Records), found.At()
	const fails = ", so home’s next certificate or renewal will be refused."
	switch state {
	case project.CAARight:
		d.Text = "DNS shows that only home’s Let’s Encrypt account may get certificates for " + host + "."
		return d
	case project.CAAMissing:
		d.Text = "Optional: let only home get certificates for " + host + ". Whoever controls the VPS could get one today, because DNS points there. A CAA record prevents it."
	case project.CAALoose:
		d.Text = "DNS lets home get certificates for " + host + ", and others too."
		if len(found.Records) > 1 {
			d.Others = "If you didn’t add all of these, your DNS provider did. Cloudflare adds its own to every domain with a CAA record while Universal SSL is on, and doesn’t show them in its dashboard. " +
				"If Cloudflare proxies none of the domain’s names, turn Universal SSL off there, under SSL/TLS → Edge Certificates, and check again."
		}
	case project.CAAOtherAccount:
		d.Text = "The CAA record on " + d.At + " names another Let’s Encrypt account" + fails
		for _, uri := range named {
			if uri == account.Previous {
				d.Text = "The CAA record on " + d.At + " names the Let’s Encrypt account home had before" + fails
			}
		}
	case project.CAAOtherAuthority:
		d.Text = "The CAA record on " + d.At + " doesn’t allow Let’s Encrypt" + fails
	case project.CAAUnusable:
		d.Text = "Let’s Encrypt can’t use the CAA record on " + d.At + fails
	case project.CAAAccountUnknown:
		d.Text = "The CAA record on " + d.At + " names a Let’s Encrypt account. Whether it is home’s can’t be said yet."
	}
	if !account.Known() {
		return d
	}

	at := host
	_, parent, _ := strings.Cut(host, ".")
	switch {
	case found.Name == host && found.Alias != "":
		d.Put = host + " is a CNAME for " + found.Alias + ", and the record there counts. If that name is yours, it needs this record. Otherwise point " + host + " at the VPS with an A record, which can have a record of its own:"
		at = found.Alias
	case found.HostAlias != "" && strings.Contains(parent, "."):
		d.Put = host + " is a CNAME, so it can’t have a record of its own. This one covers every name below " + parent + " that has none, so check that nothing else there needs another authority or account:"
		at = parent
	case found.HostAlias != "":
		d.Put = host + " is a CNAME, so it can’t have a record of its own. Point it at the VPS with an A record first, then add:"
	case found.Name != "" && found.Name != host:
		d.Put = "The record on " + found.Name + " counts for " + host + " too. Give " + host + " its own, which leaves the other names as they are:"
	case state == project.CAAMissing:
		d.Put = "Add this record at your DNS provider:"
	default:
		d.Put = "Make this the only “issue” record on " + host + ":"
	}
	value := project.CAAValue(account.URI)
	d.Record = at + ". CAA 0 issue \"" + value + "\""
	d.Form = "In a form with fields:\nName: " + at + "\nType: CAA\nFlags: 0\nTag: issue (only allow specific hostnames)\nValue or CA: " + value
	return d
}

// hostnameCAAAccount saves a pasted account address.
func (s *server) hostnameCAAAccount(w http.ResponseWriter, r *http.Request) {
	cfg, _ := s.dashConfig()
	name := r.PostFormValue("hostname")
	if cfg == nil || hostEntry(cfg, name) < 0 {
		s.message(w, r, http.StatusNotFound, "No such hostname", "That hostname isn’t published, so there is no certificate to protect.")
		return
	}
	name = cfg.Publish[hostEntry(cfg, name)].Hostname
	uri := strings.TrimSpace(r.PostFormValue("account"))
	if !project.ValidACMEAccount(uri) {
		s.message(w, r, http.StatusBadRequest, "That isn’t an account address", "A Let’s Encrypt account address looks like https://acme-v02.api.letsencrypt.org/acme/acct/1234567890. Nothing was saved.")
		return
	}
	if a := s.acmeAccount(); a.Source == project.ACMEFromLog {
		s.message(w, r, http.StatusConflict, "The address is known already", "Caddy’s log says which account Caddy uses, so nothing needs to be pasted.")
		return
	}
	c := s.caa()
	c.acct.Lock()
	p := s.ops.project()
	saved, err := p.ACMEAccount()
	if err == nil || !saved.Known() { // a damaged file is replaced
		err = p.SaveACMEAccount(saved.Paste(uri, s.now().UTC()))
	}
	c.acct.Unlock()
	if err != nil {
		s.log.Printf("certificates: the pasted account: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The address wasn’t saved", "Hearthgate couldn’t write to its data folder.")
		return
	}
	http.Redirect(w, r, "/hostname?name="+url.QueryEscape(name)+"&msg=account", http.StatusSeeOther)
}

// certSampled is the sampler's word of a new sample once setup is done: it
// keeps the account's address up to date from Caddy's log, frees retries
// stuck at the practice service, and looks up the records that are due.
func (s *server) certSampled() {
	c := s.caa()
	now := s.now()
	c.mu.Lock()
	skip := c.busy || (!c.checked.IsZero() && now.Sub(c.checked) >= 0 && now.Sub(c.checked) < caaCheckGap)
	if !skip {
		c.busy, c.checked = true, now
	}
	c.mu.Unlock()
	if skip {
		return
	}
	free := func() {
		c.mu.Lock()
		c.busy = false
		c.mu.Unlock()
	}
	if !s.goBG(func() { defer free(); s.checkCertAccount(); s.refreshLocks() }) {
		free()
	}
}

func (s *server) checkCertAccount() {
	cfg, err := readConfig(s.dir)
	if err != nil || cfg.TLS.CA != config.CALetsEncrypt {
		return
	}
	account := s.acmeAccount()
	logs := certLogs(cfg)
	c := s.caa()
	c.mu.Lock()
	recent := !c.asked.IsZero() && s.now().Sub(c.asked) < autoKickGap
	c.mu.Unlock()
	if !account.Known() || recent {
		return
	}
	for _, h := range publishedNames(cfg) {
		if !logs[h].StuckAtPractice(cfg.TLS.CA) {
			continue
		}
		if why, _ := s.kickRefusal(cfg, true, s.now()); why != "" {
			return
		}
		found, ready, err := s.lookupCAA(s.ctx, h, caaRetry, caaTimeout)
		if err != nil || !ready {
			continue
		}
		if state, _ := project.JudgeCAA(found.Records, account.URI); state != project.CAARight {
			continue
		}
		_, err = s.kickCaddy(s.ctx, cfg, true)
		var refused errKick
		if errors.As(err, &refused) {
			return // busy: the next sample tries again
		}
		c.mu.Lock()
		c.asked = s.now() // also when caddy.json waits for Apply
		c.mu.Unlock()
		if err != nil {
			s.log.Printf("certificates: %s is stuck at the practice service, and Caddy wasn't asked: %v", h, err)
		}
		return
	}
}
