// Ticket P0: the hearthgate.yml page, which shows the file, adopts one
// changed outside Hearthgate, undoes saved edits, and holds one small form
// (the certificate settings) that goes through the whole core: the form,
// config.Parse's problems by field, the canonical write.
//
// How a page uses the core (P2, P3, P6):
//
//	f := readConfigForm(r)
//	email := f.Text("email")
//	err := s.configEdit().save(f, "Change the certificate email", func(d *configDoc) error {
//		d.TLSEmail = email
//		return nil
//	})
//	switch {
//	case err == nil: // redirect
//	case errors.Is(err, errConfigInvalid): // render the form again with f.Errs
//	case configRefusal(err) != "": // stale, changed outside, read-only: say so
//	default: // a failure to read or write
//	}
//
// The page's form carries {{template "configedit-hash" .File}} (File from
// s.configEdit().load()) and shows {{template "configedit-banner" .File}}.
package main

import (
	"errors"
	"net/http"

	"github.com/xrvo/hearthgate/internal/config"
)

func init() {
	addRoute("GET", "/config", (*server).configPage)
	addRoute("POST", "/config/tls", (*server).configTLS)
	addRoute("POST", "/config/adopt", (*server).configAdopt)
	addRoute("POST", "/config/undo", (*server).configUndo)
	addRoute("POST", "/config/discard", (*server).configDiscard)
	addTemplateFunc("configUndo", configUndoOf)
}

// configMessages are the notes /config?msg= shows; nothing else is.
var configMessages = map[string]string{
	"saved":     "Saved. Apply it from Review when you're ready.",
	"unchanged": "Nothing changed.",
	"adopted":   "Adopted: hearthgate.yml is the web UI's again.",
	"undone":    "The last change was undone.",
	"discarded": "The changes were discarded.",
}

type configPageData struct {
	File *configFile
	Text string // the file as it is
	// Adopt is the file as adopting it writes it, for a file changed
	// outside; AdoptErr says why it can't be adopted.
	Adopt    string
	AdoptErr []string
	Edits    []PendingEdit
	TLS      tlsForm
	CAs      []caOption
	Msg      string
	Refusal  string // why the last action was refused
	CSRF     string
}

type tlsForm struct {
	CA, Email string
	Errs      fieldErrors
}

type caOption struct{ Value, Label string }

var caOptions = []caOption{
	{config.CALetsEncrypt, "Let's Encrypt"},
	{config.CALetsEncryptStaging, "Let's Encrypt staging"},
	{config.CAInternal, "Self-signed (Caddy's own certificate authority)"},
}

func (s *server) configPage(w http.ResponseWriter, r *http.Request) {
	s.renderConfig(w, r, http.StatusOK, &configPageData{Msg: configMessages[r.URL.Query().Get("msg")]})
}

// renderConfig renders /config with d, filling in the file as it is now and,
// unless the form is being shown again, the form's values from it.
func (s *server) renderConfig(w http.ResponseWriter, r *http.Request, status int, d *configPageData) {
	f, err := s.configEdit().load()
	if err != nil {
		s.log.Printf("reading hearthgate.yml: %v", err)
		s.message(w, r, http.StatusInternalServerError, "hearthgate.yml can't be read", sentence(err.Error()))
		return
	}
	d.File, d.Text, d.CAs, d.CSRF = f, string(f.Raw), caOptions, mustSession(r).csrf
	if f.Outside() {
		if out, _, err := adoption(f); err != nil {
			d.AdoptErr = parseErrors(err).Except()
		} else {
			d.Adopt = string(out)
		}
	}
	d.Edits = configPending{s}.Edits()
	if d.TLS.Errs == nil && f.Cfg != nil {
		d.TLS.CA, d.TLS.Email = f.Doc.TLSCA, f.Doc.TLSEmail
	}
	s.render(w, r, status, "configedit", page{Title: "hearthgate.yml", Nav: "settings", Data: d})
}

// configFailed answers a refused or failed save, adoption or undo.
func (s *server) configFailed(w http.ResponseWriter, r *http.Request, err error, d *configPageData) {
	if text := configRefusal(err); text != "" {
		d.Refusal = text
		s.renderConfig(w, r, http.StatusConflict, d)
		return
	}
	s.log.Printf("hearthgate.yml: %v", err)
	s.message(w, r, http.StatusInternalServerError, "hearthgate.yml wasn't changed", sentence(err.Error()))
}

func (s *server) configTLS(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	ca, email := f.Text("ca"), f.Text("email")
	err := s.configEdit().save(f, "Change the certificate settings", func(d *configDoc) error {
		d.TLSCA, d.TLSEmail = ca, email
		return nil
	})
	switch {
	case err == nil:
		http.Redirect(w, r, "/config?msg=saved", http.StatusSeeOther)
	case errors.Is(err, errConfigInvalid):
		s.renderConfig(w, r, http.StatusUnprocessableEntity, &configPageData{TLS: tlsForm{CA: ca, Email: email, Errs: f.Errs}})
	default:
		s.configFailed(w, r, err, &configPageData{})
	}
}

func (s *server) configAdopt(w http.ResponseWriter, r *http.Request) {
	err := s.configEdit().adopt(r.PostFormValue(configHashField))
	switch {
	case err == nil:
		http.Redirect(w, r, "/config?msg=adopted", http.StatusSeeOther)
	case configRefusal(err) != "":
		s.configFailed(w, r, err, &configPageData{})
	default:
		// Not valid, or not writable as the UI writes: the page lists why.
		s.log.Printf("adopting hearthgate.yml: %v", err)
		s.renderConfig(w, r, http.StatusUnprocessableEntity, &configPageData{Refusal: "hearthgate.yml wasn't adopted."})
	}
}

func (s *server) configUndo(w http.ResponseWriter, r *http.Request) {
	s.configRevert(w, r, s.configEdit().undo, "undone")
}

func (s *server) configDiscard(w http.ResponseWriter, r *http.Request) {
	s.configRevert(w, r, s.configEdit().discard, "discarded")
}

func (s *server) configRevert(w http.ResponseWriter, r *http.Request, revert func(hash string) error, msg string) {
	if err := revert(r.PostFormValue(configHashField)); err != nil {
		s.configFailed(w, r, err, &configPageData{})
		return
	}
	if r.PostFormValue("back") == "/review" {
		http.Redirect(w, r, "/review", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/config?msg="+msg, http.StatusSeeOther)
}

// configUndoView is the Undo and Discard buttons under a list of edits.
type configUndoView struct{ Hash, CSRF, Back string }

// configUndoOf is the template func configUndo: the buttons for edits, or
// nil when the last edit can't be undone. back is "/review" or "/config".
//
//	{{template "configedit-undo" (configUndo .Edits .CSRF "/review")}}
func configUndoOf(edits []PendingEdit, csrf, back string) *configUndoView {
	if len(edits) == 0 || !edits[len(edits)-1].Undo {
		return nil
	}
	if back != "/review" {
		back = "/config"
	}
	return &configUndoView{Hash: edits[len(edits)-1].Hash, CSRF: csrf, Back: back}
}
