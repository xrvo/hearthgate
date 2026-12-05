// Ticket P6: Settings → Monitoring (plan B step 6). P3's Settings page links
// here from its "settings-monitoring" block.
//
//	GET  /settings/monitoring          the page
//	POST /settings/monitoring/save     probe, edge, history: the UI's own settings, applied at once
//	GET  /settings/monitoring/reset    asks for confirmation
//	POST /settings/monitoring/reset    confirm=yes: empties the history
//
// The first group is monitor.Control (M7: validated, saved in web-data and
// applied from the next tick).
// Reset history is two steps with no script: a page that says what goes, and
// a form on it.
package main

import (
	"errors"
	"net/http"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
)

func init() {
	addRoute("GET", "/settings/monitoring", (*server).monitoringPage)
	addRoute("POST", "/settings/monitoring/save", (*server).monitoringSave)
	addRoute("GET", "/settings/monitoring/reset", (*server).monitoringResetAsk)
	addRoute("POST", "/settings/monitoring/reset", (*server).monitoringReset)
}

var monitoringMessages = map[string]string{
	"saved": "Saved. Hearthgate uses the new settings from its next sample.",
	"reset": "The history was emptied. It fills in again from the next sample.",
}

// monitoringChoice is one radio button.
type monitoringChoice struct {
	Value, Label string
	Checked      bool
}

var (
	probeChoices = []struct {
		Value, Label string
		D            time.Duration
	}{{"30s", "Every 30 seconds", 30 * time.Second}, {"1m", "Every minute", time.Minute}, {"5m", "Every 5 minutes", 5 * time.Minute}}
	edgeChoices = []struct {
		Value, Label string
		D            time.Duration
	}{{"1m", "Every minute", time.Minute}, {"5m", "Every 5 minutes", 5 * time.Minute}, {"15m", "Every 15 minutes", 15 * time.Minute}, {"manual", "Only when asked, and after an operation", 0}}
	historyChoices = []struct {
		Value, Label string
		Days         int
	}{{"30", "30 days", 30}, {"90", "90 days", 90}}
)

type monitoringData struct {
	Running bool // the sampler is wired
	Ignored bool // a saved settings file was refused at start
	Probe   []monitoringChoice
	Edge    []monitoringChoice
	History []monitoringChoice
	Msg     string
	Refusal string
}

func (s *server) monitoringPage(w http.ResponseWriter, r *http.Request) {
	s.renderMonitoring(w, r, http.StatusOK, &monitoringData{Msg: monitoringMessages[r.URL.Query().Get("msg")]})
}

// renderMonitoring renders the page with the saved choices.
func (s *server) renderMonitoring(w http.ResponseWriter, r *http.Request, status int, d *monitoringData) {
	d.Running = s.control != nil
	if s.control != nil {
		set := s.control.Settings()
		for _, c := range probeChoices {
			d.Probe = append(d.Probe, monitoringChoice{c.Value, c.Label, c.D == set.ProbeInterval})
		}
		for _, c := range edgeChoices {
			d.Edge = append(d.Edge, monitoringChoice{c.Value, c.Label, c.D == set.EdgePollInterval})
		}
		for _, c := range historyChoices {
			d.History = append(d.History, monitoringChoice{c.Value, c.Label, c.Days == set.HistoryDays})
		}
		if e, ok := s.control.(interface{ SettingsError() error }); ok && e.SettingsError() != nil {
			d.Ignored = true
		}
	}
	s.render(w, r, status, "settings/monitoring", page{Title: "Monitoring settings", Nav: "settings", Data: d})
}

func (s *server) monitoringSave(w http.ResponseWriter, r *http.Request) {
	if s.control == nil {
		s.message(w, r, http.StatusServiceUnavailable, "Monitoring isn't running", "There is nothing to change.")
		return
	}
	var probe, edge time.Duration
	var days int
	bad := false
	found := false
	for _, c := range probeChoices {
		if c.Value == r.PostFormValue("probe") {
			probe, found = c.D, true
		}
	}
	bad = bad || !found
	found = false
	for _, c := range edgeChoices {
		if c.Value == r.PostFormValue("edge") {
			edge, found = c.D, true
		}
	}
	bad = bad || !found
	found = false
	for _, c := range historyChoices {
		if c.Value == r.PostFormValue("history") {
			days, found = c.Days, true
		}
	}
	bad = bad || !found

	err := errors.New("choose one of the options")
	if !bad {
		// Update, not Settings then SetSettings: overlapping saves (here, or
		// with the probe method of a hostname) must not revert each other.
		err = s.control.Update(func(set *monitor.Settings) error {
			set.ProbeInterval, set.EdgePollInterval, set.HistoryDays = probe, edge, days
			return nil
		})
	}
	switch {
	case err == nil:
		http.Redirect(w, r, "/settings/monitoring?msg=saved", http.StatusSeeOther)
	case bad || errors.Is(err, monitor.ErrInvalidSettings):
		s.renderMonitoring(w, r, http.StatusUnprocessableEntity, &monitoringData{Refusal: "One of those choices isn't available. Nothing was changed."})
	default:
		s.log.Printf("monitoring settings: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The settings weren't saved", "Hearthgate couldn't write them to its data folder.")
	}
}

type monitoringResetData struct{ Running bool }

func (s *server) monitoringResetAsk(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "settings/monitoring_reset", page{Title: "Reset history", Nav: "settings", Data: &monitoringResetData{Running: s.control != nil}})
}

func (s *server) monitoringReset(w http.ResponseWriter, r *http.Request) {
	if s.control == nil {
		s.message(w, r, http.StatusServiceUnavailable, "Monitoring isn't running", "There is no history to reset.")
		return
	}
	if r.PostFormValue("confirm") != "yes" {
		http.Redirect(w, r, "/settings/monitoring/reset", http.StatusSeeOther)
		return
	}
	if err := s.control.ResetHistory(); err != nil {
		s.log.Printf("resetting the history: %v", err)
		s.message(w, r, http.StatusInternalServerError, "The history wasn't reset", "Hearthgate couldn't empty its data folder.")
		return
	}
	http.Redirect(w, r, "/settings/monitoring?msg=reset", http.StatusSeeOther)
}
