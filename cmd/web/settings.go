// The Settings page:
//
//   - the certificate authority in use, with "Change…" to a page that saves
//     changes to the authority and contact email into the pending edits,
//   - the Monitoring section link (settings_monitoring.go),
//   - the account: change password (/password) and active sessions.
//
// Certificate edits go through configedit.go like the Hostnames page and wait
// in the tray; Apply runs the authority switch when tls.ca changes. The subnets
// are fixed, so there is no form for them.
//
//	GET  /settings
//	GET  /settings/certificates   choose the certificate authority and email
//	POST /settings/certificates   ca, email, config-hash: save a pending edit
//	POST /settings/sessions       ends every session but this one
package main

import (
	"net/http"

	"github.com/xrvo/hearthgate/internal/config"
)

func init() {
	addRoute("GET", "/settings", (*server).settingsPage)
	addRoute("GET", "/settings/certificates", (*server).settingsCertsPage)
	addRoute("POST", "/settings/certificates", (*server).settingsCertsSave)
	addRoute("POST", "/settings/sessions", (*server).settingsSessions)
}

var settingsMessages = map[string]string{
	"saved":    "Saved. Apply it from the changes in the top bar.",
	"sessions": "Every other session was signed out.",
}

// certOption is a certificate authority as Settings and the wizard name it
// (one source for both), with the line Settings shows under it.
type certOption struct {
	Value, Label, Text string
}

var certOptions = []certOption{
	{config.CALetsEncrypt, "Let’s Encrypt",
		"Real certificates that every browser trusts. Pick this once your hostnames point at the VPS."},
	{config.CALetsEncryptStaging, "Let’s Encrypt (practice)",
		"The same checks, but browsers show a warning. Use it while you set things up: its limits are far higher, so a mistake can’t lock you out."},
	{config.CAInternal, "Self-signed",
		"Works without any DNS, for trying Hearthgate on your own network. Browsers show a warning."},
}

// caLabel names the certificate authority ca as the UI does.
func caLabel(ca string) string {
	for _, o := range certOptions {
		if o.Value == ca {
			return o.Label
		}
	}
	return "Let’s Encrypt"
}

// certOptionOf is ca's option, the first (Let's Encrypt, the default) when
// ca is none of them.
func certOptionOf(ca string) certOption {
	for _, o := range certOptions {
		if o.Value == ca {
			return o
		}
	}
	return certOptions[0]
}

// leLimits is the More under the confirm page's warning: Let's Encrypt's
// rate limits (letsencrypt.org/docs/rate-limits).
const leLimits = `Each switch to Let’s Encrypt asks it for certificates again; while DNS or the tunnel is wrong, every try fails and counts.
Failed tries: 5 per hostname an hour, one more allowed every 12 minutes.
New certificates: 5 a week for the same set of hostnames. Reinstalling home with docker compose down -v deletes the stored ones and spends these.
All hostnames under one domain: 50 certificates a week.
The practice option allows 200 failed tries an hour, which is why it is safe to experiment with.
Source: letsencrypt.org/docs/rate-limits`

type settingsData struct {
	File    *configFile
	CA      certOption // in hearthgate.yml now
	Email   string     // in hearthgate.yml now
	Account accountView
	Msg     string
	Refusal string
}

func (s *server) settingsPage(w http.ResponseWriter, r *http.Request) {
	s.renderSettings(w, r, http.StatusOK, &settingsData{Msg: settingsMessages[r.URL.Query().Get("msg")]})
}

func (s *server) renderSettings(w http.ResponseWriter, r *http.Request, status int, d *settingsData) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	d.File = f
	if f.Cfg != nil {
		d.CA = certOptionOf(f.Doc.TLSCA)
		d.Email = f.Doc.TLSEmail
	}
	d.Account = s.accountOf(mustSession(r))
	d.Account.Since, d.Account.Expires = d.Account.Since.In(zoneOf(r)), d.Account.Expires.In(zoneOf(r))
	s.render(w, r, status, "settings/index", page{Title: "Settings", Nav: "settings", Data: d})
}

// ---------------------------------------------------------------------------
// Certificates

func isLetsEncrypt(ca string) bool {
	return ca == config.CALetsEncrypt || ca == config.CALetsEncryptStaging
}

// certOptionView is an option on the certificates page.
type certOptionView struct {
	certOption
	Current, On bool
}

type certsData struct {
	File    *configFile
	Options []certOptionView
	Current certOption
	// WarnHidden hides the Let's Encrypt warning when the choice can't be a
	// switch to it; app.js follows the choice.
	WarnHidden   bool
	Email        string
	CurrentEmail string
	// EmailHidden hides the contact email for self-signed certificates; app.js
	// follows the choice.
	EmailHidden bool
	Limits      string
	Errs        fieldErrors
	Refusal     string
	// AccountKnown is home having a Let's Encrypt account that a CAA record
	// may name (SE11): another contact email replaces it.
	AccountKnown bool
	// Lock shows how to let only home get certificates; LockLater says the
	// record needs the real Let's Encrypt.
	Lock, LockLater bool
}

func (s *server) settingsCertsPage(w http.ResponseWriter, r *http.Request) {
	s.renderCerts(w, r, http.StatusOK, "", nil, "", nil)
}

// renderCerts renders the certificates page with picked chosen ("" for the CA
// in use) and email shown (nil for the saved email).
func (s *server) renderCerts(w http.ResponseWriter, r *http.Request, status int, picked string, email *string, refusal string, errs fieldErrors) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	d := &certsData{File: f, Limits: leLimits, Refusal: refusal, Errs: errs}
	if f.Cfg != nil {
		d.Current = certOptionOf(f.Doc.TLSCA)
		d.CurrentEmail = f.Doc.TLSEmail
		d.Email = f.Doc.TLSEmail
	}
	if email != nil {
		d.Email = *email
	}
	if picked == "" || !validCA(picked) {
		picked = d.Current.Value
	}
	for _, o := range certOptions {
		d.Options = append(d.Options, certOptionView{certOption: o, Current: o.Value == d.Current.Value, On: o.Value == picked})
	}
	// Without app.js the warning shows until another option than Let's
	// Encrypt was chosen; there is nothing to warn of while it is in use.
	d.WarnHidden = d.Current.Value == config.CALetsEncrypt || (picked != config.CALetsEncrypt && picked != d.Current.Value)
	d.Lock, d.LockLater = isLetsEncrypt(d.Current.Value), d.Current.Value == config.CALetsEncryptStaging
	d.AccountKnown = d.Current.Value == config.CALetsEncrypt && s.acmeAccount().Known()
	d.EmailHidden = !isLetsEncrypt(picked) && !errs.Has("tls.email")
	s.render(w, r, status, "settings/certificates", page{Title: "Certificates", Nav: "settings", Data: d})
}

// settingsCertsSave saves the chosen certificate authority and contact email
// into hearthgate.yml as a pending edit. Apply detects any authority
// change and runs the certificate drop and wait sequence.
func (s *server) settingsCertsSave(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	ca := f.Text("ca")
	email := f.Text("email")
	if !validCA(ca) {
		f.Errs.add("tls.ca", "Choose one of the three options.")
	}
	cur, err := s.configEdit().load()
	caChanged := err != nil || cur.Cfg == nil || cur.Doc.TLSCA != ca
	emailChanged := isLetsEncrypt(ca) && (err != nil || cur.Cfg == nil || cur.Doc.TLSEmail != email)
	if len(f.Errs) == 0 && err == nil && cur.Managed() && f.Hash() == cur.Hash && !caChanged && !emailChanged {
		http.Redirect(w, r, "/settings", http.StatusSeeOther) // nothing changed
		return
	}
	title := "Change the certificate contact email"
	if caChanged {
		title = "Switch the certificates to " + caLabel(ca)
	}
	err = s.configEdit().save(f, title, func(d *configDoc) error {
		if validCA(ca) {
			d.TLSCA = ca
		}
		if !validCA(ca) || isLetsEncrypt(ca) {
			d.TLSEmail = email
		}
		return nil
	})
	s.finishSave(w, r, err, "/settings?msg=saved", func(status int, refusal string) {
		s.renderCerts(w, r, status, ca, &email, refusal, f.Errs)
	})
}
