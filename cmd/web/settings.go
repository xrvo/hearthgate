// The Settings page:
//
//   - the certificate authority in use, with "Change…" to a confirm page that
//     switches it at once (UX13), and the contact email,
//   - the Monitoring section link (settings_monitoring.go),
//   - the account: change password (/password) and active sessions.
//
// The email form goes through configedit.go like the Hostnames page and waits
// in the tray; a switch of certificate authority is saved the same way and
// then applied at once, as Apply would. The subnets are fixed, so there is no
// form for them.
//
//	GET  /settings
//	GET  /settings/certificates   the confirm page: the three options
//	POST /settings/certificates   ca, config-hash: save and apply at once
//	POST /settings/tls            email, config-hash
//	POST /settings/sessions       ends every session but this one
package main

import (
	"net/http"

	"github.com/xrvo/hearthgate/internal/config"
)

func init() {
	addRoute("GET", "/settings", (*server).settingsPage)
	addRoute("GET", "/settings/certificates", (*server).settingsCertsPage)
	addRoute("POST", "/settings/certificates", (*server).settingsCertsSwitch)
	addRoute("POST", "/settings/tls", (*server).settingsTLS)
	addRoute("POST", "/settings/sessions", (*server).settingsSessions)
}

var settingsMessages = map[string]string{
	"saved":     "Saved. Apply it from Review when you're ready.",
	"sessions":  "Every other session was signed out.",
	"switching": "Switching the certificates: the progress is at the top of the page.",
}

// certOption is a certificate authority as Settings and the wizard name it
// (UX13: one source for both), with the line Settings shows under it.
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
	TLS     tlsForm
	Account accountView
	Msg     string
	Refusal string
}

func (s *server) settingsPage(w http.ResponseWriter, r *http.Request) {
	s.renderSettings(w, r, http.StatusOK, &settingsData{Msg: settingsMessages[r.URL.Query().Get("msg")]})
}

// renderSettings renders the page with d's forms as they are, or, for a
// form being shown again (Errs set), with the values posted.
func (s *server) renderSettings(w http.ResponseWriter, r *http.Request, status int, d *settingsData) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	d.File = f
	if f.Cfg != nil {
		d.CA = certOptionOf(f.Doc.TLSCA)
	}
	if d.TLS.Errs == nil && f.Cfg != nil {
		d.TLS.CA, d.TLS.Email = f.Doc.TLSCA, f.Doc.TLSEmail
	}
	d.Account = s.accountOf(mustSession(r))
	s.render(w, r, status, "settings/index", page{Title: "Settings", Nav: "settings", Data: d})
}

// settingsTLS saves the contact email. The certificate authority changes
// only through the confirm page (settingsCertsSwitch): a "ca" posted here
// is ignored.
func (s *server) settingsTLS(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	email := f.Text("email")
	err := s.configEdit().save(f, "Change the certificate contact email", func(d *configDoc) error {
		d.TLSEmail = email
		return nil
	})
	s.finishSave(w, r, err, "/settings?msg=saved", func(status int, refusal string) {
		s.renderSettings(w, r, status, &settingsData{TLS: tlsForm{Email: email, Errs: errsOrEmpty(f.Errs)}, Refusal: refusal})
	})
}

// ---------------------------------------------------------------------------
// Switching the certificate authority (UX13)

// certOptionView is an option on the confirm page.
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
	WarnHidden bool
	Button     string // "Switch to Self-signed"; app.js follows the choice
	Limits     string
	Others     int // edits waiting in the tray, applied with the switch
	Errs       []string
	Refusal    string
}

func (s *server) settingsCertsPage(w http.ResponseWriter, r *http.Request) {
	s.renderCerts(w, r, http.StatusOK, "", "", nil)
}

// renderCerts renders the confirm page with picked chosen ("" for the CA in
// use).
func (s *server) renderCerts(w http.ResponseWriter, r *http.Request, status int, picked, refusal string, errs []string) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	d := &certsData{File: f, Limits: leLimits, Refusal: refusal, Errs: errs}
	if f.Cfg != nil {
		d.Current = certOptionOf(f.Doc.TLSCA)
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
	d.Button = "Switch"
	if picked != d.Current.Value {
		d.Button = "Switch to " + caLabel(picked)
	}
	d.Others = len(s.ops.pending.Edits())
	s.render(w, r, status, "settings/certificates", page{Title: "Certificates", Nav: "settings", Data: d})
}

// settingsCertsSwitch saves the chosen certificate authority and applies it
// at once: the same save as any edit (CSRF, config hash), then the Apply that
// Review's button starts, which writes caddy.json and, as tls.ca changed,
// waits for the new certificates in its endpoint check.
func (s *server) settingsCertsSwitch(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	ca := f.Text("ca")
	if !validCA(ca) {
		s.renderCerts(w, r, http.StatusUnprocessableEntity, "", "", []string{"Choose one of the three options."})
		return
	}
	if s.ops.running() {
		s.renderCerts(w, r, http.StatusConflict, ca, "Another operation is running. Wait for it to finish at the top of the page, then switch.", nil)
		return
	}
	cur, err := s.configEdit().load()
	if err == nil && cur.Cfg != nil && cur.Doc.TLSCA == ca && f.Hash() == cur.Hash {
		http.Redirect(w, r, "/settings", http.StatusSeeOther) // already in use: nothing to switch
		return
	}
	err = s.configEdit().save(f, "Switch the certificates to "+caLabel(ca), func(d *configDoc) error {
		d.TLSCA = ca
		return nil
	})
	if err != nil {
		s.finishSave(w, r, err, "/settings", func(status int, refusal string) {
			s.renderCerts(w, r, status, ca, refusal, f.Errs.Except())
		})
		return
	}
	pd, err := s.ops.compute()
	if err != nil {
		s.message(w, r, http.StatusConflict, "Saved, but not applied",
			"The switch to "+caLabel(ca)+" is saved; apply it from Review. "+reviewError(err))
		return
	}
	if len(pd.changes) == 0 {
		http.Redirect(w, r, "/settings", http.StatusSeeOther)
		return
	}
	if _, err := s.ops.start(s.ops.applySpec(pd)); err != nil {
		s.message(w, r, http.StatusConflict, "Saved, but not applied",
			"The switch to "+caLabel(ca)+" is saved, but another operation started first; apply it from Review once that one ends.")
		return
	}
	http.Redirect(w, r, "/settings?msg=switching", http.StatusSeeOther)
}

// errsOrEmpty is errs, never nil: a form shown again with a refusal and no
// problems still shows what was typed, not the saved values.
func errsOrEmpty(errs fieldErrors) fieldErrors {
	if errs == nil {
		return fieldErrors{}
	}
	return errs
}
