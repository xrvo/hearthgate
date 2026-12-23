// The hearthgate.yml page: shows the file read-only, adopts one changed
// outside Hearthgate, and undoes or discards pending edits.
//
// How a page uses the core:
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
	"net/http"
)

func init() {
	addRoute("GET", "/config", (*server).configPage)
	addRoute("POST", "/config/adopt", (*server).configAdopt)
	addRoute("POST", "/config/undo", (*server).configUndo)
	addRoute("POST", "/config/discard", (*server).configDiscard)
	addTemplateFunc("configUndo", configUndoOf)
}

// configMessages are the notes /config?msg= shows; nothing else is.
var configMessages = map[string]string{
	"adopted":   "Adopted: hearthgate.yml is the web UI's again.",
	"undone":    "The last change was undone.",
	"discarded": "The changes were discarded.",
}

type configPageData struct {
	File *configFile
	Text string // the file as it is
	// Adopt is the file as adopting it writes it, for a file changed
	// outside; AdoptErr says why it can't be adopted, or why the UI's own
	// file can't be used.
	Adopt    string
	AdoptErr []string
	Edits    []PendingEdit
	Msg      string
	Refusal  string // why the last action was refused
	CSRF     string
}

// The certificate authorities' names are certOptions, in settings.go.

func (s *server) configPage(w http.ResponseWriter, r *http.Request) {
	s.renderConfig(w, r, http.StatusOK, &configPageData{Msg: configMessages[r.URL.Query().Get("msg")]})
}

// renderConfig renders /config with d, filling in the file as it is now.
func (s *server) renderConfig(w http.ResponseWriter, r *http.Request, status int, d *configPageData) {
	f, err := s.configEdit().load()
	if err != nil {
		s.log.Printf("reading hearthgate.yml: %v", err)
		s.message(w, r, http.StatusInternalServerError, "hearthgate.yml can't be read", sentence(err.Error()))
		return
	}
	if f.Missing() { // the setup gate keeps this away; the wizard writes the file
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	d.File, d.Text, d.CSRF = f, string(f.Raw), mustSession(r).csrf
	if f.Outside() {
		if out, _, err := adoption(f); err != nil {
			d.AdoptErr = parseErrors(err).Except()
		} else {
			d.Adopt = string(out)
		}
	} else if f.Err != nil { // SE8: written by a version that accepted it
		d.AdoptErr = parseErrors(f.Err).Except()
	}
	d.Edits = configPending{s}.Edits()
	s.render(w, r, status, "configedit", page{Title: "hearthgate.yml", Nav: "settings", Data: d})
}

// configFailed answers a refused or failed adoption or undo.
func (s *server) configFailed(w http.ResponseWriter, r *http.Request, err error, d *configPageData) {
	if text := configRefusal(err); text != "" {
		d.Refusal = text
		s.renderConfig(w, r, http.StatusConflict, d)
		return
	}
	s.log.Printf("hearthgate.yml: %v", err)
	s.message(w, r, http.StatusInternalServerError, "hearthgate.yml wasn't changed", sentence(err.Error()))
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
	back := r.PostFormValue("back")
	if back == "" {
		back = refererPath(r)
	}
	switch back {
	case "/changes", "/review":
		http.Redirect(w, r, "/changes", http.StatusSeeOther)
	case "", "/config":
		http.Redirect(w, r, "/config?msg="+msg, http.StatusSeeOther)
	default:
		to := s.backTo(back)
		if msg == "undone" && len(s.ops.pending.Edits()) > 0 {
			to += "?panel=1"
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
	}
}

// configUndoView is the Undo and Discard buttons under a list of edits.
type configUndoView struct{ Hash, CSRF, Back string }

// configUndoOf is the template func configUndo: the buttons for edits, or
// nil when the last edit can't be undone.
//
//	{{template "configedit-undo" (configUndo .Edits .CSRF "/changes")}}
func configUndoOf(edits []PendingEdit, csrf, back string) *configUndoView {
	if len(edits) == 0 || !edits[len(edits)-1].Undo {
		return nil
	}
	if back == "" {
		back = "/config"
	}
	return &configUndoView{Hash: edits[len(edits)-1].Hash, CSRF: csrf, Back: back}
}
