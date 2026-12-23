// Home's account at Let's Encrypt: its address (RFC 8555's account URL),
// which a CAA record names so that no other account gets certificates.
//
// Caddy keeps the account in caddy-data, which Hearthgate must not read: the
// certificate keys are there. Caddy logs the address before every order, even
// one that is then refused, as "using ACME account" from its http logger;
// caddy.json sends that logger to render.CaddyACMELogFile. A restart with
// valid certificates logs nothing, so the address is kept in ACMEAccountsFile
// and, until Caddy has logged it, can be pasted by the owner. Log, paste and
// file are all held to the same grammar.

package project

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

const (
	// CaddyACMELogPath is that log as Hearthgate's container sees it.
	CaddyACMELogPath = CaddyLogsDir + "/acme.log"
	// ACMEAccountsFile, in DataDir, holds the account by tls.ca. Only Let's
	// Encrypt's own is kept: its practice service has an account of its own,
	// which no record needs. It isn't in backups: a new machine gets a new
	// account.
	ACMEAccountsFile = "acme-accounts.json"

	acmeAccountsMax = 16 << 10
)

// Where an ACMEAccount's address came from.
const (
	ACMEFromLog = "log"
	ACMEPasted  = "pasted"
)

var (
	acmeAccountRe = regexp.MustCompile(`^https://acme-v02\.api\.letsencrypt\.org/acme/acct/[1-9][0-9]{0,19}$`)
	acmeContactRe = regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)
)

// ValidACMEAccount reports whether uri is an account address at Let's
// Encrypt (not the practice service).
func ValidACMEAccount(uri string) bool { return acmeAccountRe.MatchString(uri) }

// ACMEAccount is home's account at Let's Encrypt; the zero value is unknown.
type ACMEAccount struct {
	URI string `json:"uri"`
	// Contact is the account's contact email ("" for none, or when pasted).
	// Another one in tls.email makes Caddy open a new account.
	Contact string    `json:"contact,omitempty"`
	Seen    time.Time `json:"seen"`
	Source  string    `json:"source"` // ACMEFromLog or ACMEPasted
	// Previous is the address before this one, or "".
	Previous string `json:"previous,omitempty"`
}

// Known reports whether the address is known.
func (a ACMEAccount) Known() bool { return a.URI != "" }

// Update is a with what Caddy's log says: the newest address there wins over
// a pasted one and over an older one from the log.
func (a ACMEAccount) Update(logged ACMEAccount) ACMEAccount {
	if !logged.Known() {
		return a
	}
	if a.Known() && a.Source == ACMEFromLog && logged.Seen.Before(a.Seen) {
		return a // an older log
	}
	return a.replacedBy(logged)
}

// Paste is a with uri, which must be valid, in place of what is known.
func (a ACMEAccount) Paste(uri string, now time.Time) ACMEAccount {
	return a.replacedBy(ACMEAccount{URI: uri, Seen: now, Source: ACMEPasted})
}

func (a ACMEAccount) replacedBy(b ACMEAccount) ACMEAccount {
	b.Previous = a.Previous
	if a.Known() && a.URI != b.URI {
		b.Previous = a.URI
	}
	if b.Previous == b.URI {
		b.Previous = ""
	}
	return b
}

// valid drops what doesn't pass the grammar; a bad address drops it all.
func (a ACMEAccount) valid() ACMEAccount {
	if !ValidACMEAccount(a.URI) || (a.Source != ACMEFromLog && a.Source != ACMEPasted) {
		return ACMEAccount{}
	}
	if !validContact(a.Contact) {
		a.Contact = ""
	}
	if !ValidACMEAccount(a.Previous) {
		a.Previous = ""
	}
	return a
}

func validContact(s string) bool { return len(s) <= config.MaxEmailLen && acmeContactRe.MatchString(s) }

// ACMEAccount reads the saved account; none saved is the zero value.
func (p *Project) ACMEAccount() (ACMEAccount, error) {
	data, err := p.readData(ACMEAccountsFile)
	if errors.Is(err, fs.ErrNotExist) {
		return ACMEAccount{}, nil
	}
	if err != nil {
		return ACMEAccount{}, err
	}
	return parseACMEAccounts(data)
}

func parseACMEAccounts(data []byte) (ACMEAccount, error) {
	if len(data) > acmeAccountsMax {
		return ACMEAccount{}, fmt.Errorf("%s is too large", ACMEAccountsFile)
	}
	var m map[string]ACMEAccount
	if err := json.Unmarshal(data, &m); err != nil {
		return ACMEAccount{}, fmt.Errorf("%s: %w", ACMEAccountsFile, err)
	}
	return m[config.CALetsEncrypt].valid(), nil
}

// SaveACMEAccount saves a, refusing an address that isn't one.
func (p *Project) SaveACMEAccount(a ACMEAccount) error {
	if a = a.valid(); !a.Known() {
		return errors.New("not a Let's Encrypt account address")
	}
	data, err := json.MarshalIndent(map[string]ACMEAccount{config.CALetsEncrypt: a}, "", "  ")
	if err != nil {
		return err
	}
	return p.writeData(ACMEAccountsFile, append(data, '\n'), DataFileMode)
}

// ParseCaddyACMELog is the last account at Let's Encrypt that data, the JSON
// lines of Caddy's ACME log, says Caddy used. The log is untrusted: other
// loggers, other messages, long lines and addresses that don't pass the
// grammar (the practice service's too) are skipped.
func ParseCaddyACMELog(data []byte) ACMEAccount {
	var a ACMEAccount
	for len(data) > 0 {
		line, rest, _ := bytes.Cut(data, []byte{'\n'})
		data = rest
		if len(line) > caddyLogLineMax || !bytes.Contains(line, []byte("using ACME account")) {
			continue
		}
		var l struct {
			Logger  string   `json:"logger"`
			Msg     string   `json:"msg"`
			TS      float64  `json:"ts"`
			Account string   `json:"account_id"`
			Contact []string `json:"account_contact"`
		}
		if json.Unmarshal(line, &l) != nil || l.Msg != "using ACME account" ||
			(l.Logger != "http" && l.Logger != "tls.issuance.acme") || !ValidACMEAccount(l.Account) {
			continue
		}
		at, ok := logTime(l.TS)
		if !ok || at.Before(a.Seen) {
			continue
		}
		a = ACMEAccount{URI: l.Account, Seen: at.UTC(), Source: ACMEFromLog}
		if len(l.Contact) == 1 {
			if c := strings.TrimPrefix(l.Contact[0], "mailto:"); validContact(c) {
				a.Contact = c
			}
		}
	}
	return a
}

// Account reads the ACME log at t.Path for the last account Caddy used. A
// missing log is no error: nothing is known.
func (t *TLSLog) Account() (ACMEAccount, error) {
	data, err := t.read()
	if errors.Is(err, fs.ErrNotExist) {
		return ACMEAccount{}, nil
	}
	if err != nil {
		return ACMEAccount{}, err
	}
	return ParseCaddyACMELog(data), nil
}
