// Ticket P3: the Settings page (plan A Decisions 20, 21 and the defaults
// list; plan B Decision "Navigation": Account lives here). It holds
//
//   - the certificate options, with the email (Decisions 20 and 21),
//   - the subnets,
//   - a slot for P6's Monitoring section (see templates/settings/index.tmpl),
//   - the account: change password (W2's /password page) and the sessions.
//
// The two config forms go through P0's core like the Hostnames page.
//
//	GET  /settings
//	POST /settings/tls        ca, email, config-hash
//	POST /settings/subnets    tunnel, dmz, mgmt, agents, config-hash
//	POST /settings/sessions   ends every session but this one
package main

import (
	"net/http"

	"github.com/xrvo/hearthgate/internal/config"
)

func init() {
	addRoute("GET", "/settings", (*server).settingsPage)
	addRoute("POST", "/settings/tls", (*server).settingsTLS)
	addRoute("POST", "/settings/subnets", (*server).settingsSubnets)
	addRoute("POST", "/settings/sessions", (*server).settingsSessions)
}

var settingsMessages = map[string]string{
	"saved":    "Saved. Apply it from Review when you're ready.",
	"sessions": "Every other session was signed out.",
}

// certOption is a certificate authority as Settings presents it
// (Decision 20): what it needs and its trade-off.
type certOption struct {
	Value, Label, Needs, Tradeoff string
}

var certOptions = []certOption{
	{config.CALetsEncrypt, "Let's Encrypt",
		"Each hostname's DNS pointing straight at the VPS: Caddy proves control through the tunnel on port 443.",
		"Trusted everywhere and renewed automatically. Every published hostname appears in public Certificate Transparency logs, and five failed attempts in an hour (for example while DNS is wrong) lock that hostname out for the rest of the hour."},
	{config.CALetsEncryptStaging, "Let's Encrypt staging",
		"The same DNS as Let's Encrypt.",
		"Much looser rate limits, but browsers and apps don't trust the certificates. Switch to Let's Encrypt once issuance works."},
	{config.CAInternal, "Self-signed (Caddy's own certificate authority)",
		"Nothing: it works straight away, needs no DNS and publishes nothing.",
		"Every browser warns until Caddy's root certificate is installed on each device, and many phone apps and API clients refuse the connection."},
}

// subnetForm is the subnets form's values and problems.
type subnetForm struct {
	Tunnel, DMZ, Mgmt, Agents string
	Errs                      fieldErrors
}

type settingsData struct {
	File     *configFile
	CAs      []certOption
	TLS      tlsForm // P0's type
	Subnets  subnetForm
	Defaults subnetForm // the defaults, for the labels
	Account  accountView
	Msg      string
	Refusal  string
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
	d.File, d.CAs = f, certOptions
	d.Defaults = subnetForm{Tunnel: config.DefaultTunnelSubnet, DMZ: config.DefaultDMZSubnet, Mgmt: config.DefaultMgmtSubnet, Agents: config.DefaultAgentsSubnet}
	if d.TLS.Errs == nil && f.Cfg != nil {
		d.TLS.CA, d.TLS.Email = f.Doc.TLSCA, f.Doc.TLSEmail
	}
	if d.Subnets.Errs == nil && f.Cfg != nil {
		d.Subnets.Tunnel, d.Subnets.DMZ, d.Subnets.Mgmt, d.Subnets.Agents = f.Doc.TunnelSubnet, f.Doc.DMZSubnet, f.Doc.MgmtSubnet, f.Doc.AgentsSubnet
	}
	d.Account = s.accountOf(mustSession(r))
	s.render(w, r, status, "settings/index", page{Title: "Settings", Nav: "settings", Data: d})
}

func (s *server) settingsTLS(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	ca, email := f.Text("ca"), f.Text("email")
	err := s.configEdit().save(f, "Change the certificate settings", func(d *configDoc) error {
		d.TLSCA, d.TLSEmail = ca, email
		return nil
	})
	s.finishSave(w, r, err, "/settings?msg=saved", func(status int, refusal string) {
		s.renderSettings(w, r, status, &settingsData{TLS: tlsForm{CA: ca, Email: email, Errs: errsOrEmpty(f.Errs)}, Refusal: refusal})
	})
}

func (s *server) settingsSubnets(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	sub := subnetForm{Tunnel: f.Text("tunnel"), DMZ: f.Text("dmz"), Mgmt: f.Text("mgmt"), Agents: f.Text("agents")}
	err := s.configEdit().save(f, "Change the subnets", func(d *configDoc) error {
		d.TunnelSubnet, d.DMZSubnet, d.MgmtSubnet, d.AgentsSubnet = sub.Tunnel, sub.DMZ, sub.Mgmt, sub.Agents
		return nil
	})
	s.finishSave(w, r, err, "/settings?msg=saved", func(status int, refusal string) {
		sub.Errs = errsOrEmpty(f.Errs)
		s.renderSettings(w, r, status, &settingsData{Subnets: sub, Refusal: refusal})
	})
}

// errsOrEmpty is errs, never nil: a form shown again with a refusal and no
// problems still shows what was typed, not the saved values.
func errsOrEmpty(errs fieldErrors) fieldErrors {
	if errs == nil {
		return fieldErrors{}
	}
	return errs
}
