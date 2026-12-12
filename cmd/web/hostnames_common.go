// Shared helpers for the Hostnames, Agents and Settings pages: finishing a
// save through configedit.go and the "back" field's one rule.
package main

import (
	"errors"
	"net/http"
)

// finishSave answers a save's outcome: a redirect to ok when it worked, and
// otherwise again, which renders the page once more with the status and, for
// a refusal, the reason. Anything else is a 500.
func (s *server) finishSave(w http.ResponseWriter, r *http.Request, err error, ok string, again func(status int, refusal string)) {
	switch {
	case err == nil:
		http.Redirect(w, r, ok, http.StatusSeeOther)
	case errors.Is(err, errConfigMissing): // the setup gate keeps this away; the wizard writes the file
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
	case errors.Is(err, errConfigInvalid):
		again(http.StatusUnprocessableEntity, "")
	case configRefusal(err) != "":
		again(http.StatusConflict, configRefusal(err))
	default:
		s.log.Printf("hearthgate.yml: %v", err)
		s.message(w, r, http.StatusInternalServerError, "hearthgate.yml wasn't changed", sentence(err.Error()))
	}
}

// backOr returns back when it is exactly the path of one of this UI's pages
// (a form's "back" field never sends anyone elsewhere), and fallback
// otherwise, including when back is empty.
func (s *server) backOr(back, fallback string) string {
	if back != "" && s.backTo(back) == back {
		return back
	}
	return fallback
}

// loadConfig reads hearthgate.yml for a page, answering 500 itself when it
// can't be read.
func (s *server) loadConfig(w http.ResponseWriter, r *http.Request) (*configFile, bool) {
	f, err := s.configEdit().load()
	if err != nil {
		s.log.Printf("reading hearthgate.yml: %v", err)
		s.message(w, r, http.StatusInternalServerError, "hearthgate.yml can't be read", sentence(err.Error()))
		return nil, false
	}
	if f.Missing() { // the setup gate keeps this away; the wizard writes the file
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return nil, false
	}
	return f, true
}
