// Ticket P3: the Account section of Settings (plan A "Defaults I picked":
// sessions, change password). Changing the password is W2's /password page;
// this adds the sessions list and ending the others, using W2's session
// store as it is.
package main

import (
	"net/http"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
)

// accountView is what the Account section shows.
type accountView struct {
	Others  int       // sessions signed in besides this one
	Since   time.Time // when this session began
	Expires time.Time // the latest this session lasts, whatever the activity
}

// accountOf describes the account for the signed-in session sess.
func (s *server) accountOf(sess session) accountView {
	st := s.sessions
	st.mu.Lock()
	defer st.mu.Unlock()
	now := st.now()
	stamp, ok := st.stamp()
	v := accountView{Since: sess.created, Expires: sess.created.Add(sessionMax)}
	for id, p := range st.m {
		if id != sess.id && st.endReason(p, now, stamp, ok) == 0 {
			v.Others++
		}
	}
	return v
}

// settingsSessions signs out every session but this one.
func (s *server) settingsSessions(w http.ResponseWriter, r *http.Request) {
	keep := mustSession(r).id
	st := s.sessions
	st.mu.Lock()
	var gone []ended
	for id := range st.m {
		if id != keep {
			delete(st.m, id)
			gone = append(gone, ended{id, view.EndLogout})
		}
	}
	st.mu.Unlock()
	s.endAll(gone)
	http.Redirect(w, r, "/settings?msg=sessions", http.StatusSeeOther)
}
