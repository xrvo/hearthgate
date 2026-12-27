// Hostnames that refused, or didn't find, far more requests than usual in the
// last day (monitor/surge.go): a notice on the Dashboard, and the same on the
// hostname's page with what to do about it.
//
//	POST /requests/surge/dismiss   seen (the newest one shown), range: hide the
//	                               Dashboard's notice until there is another
//
// The dismissal is kept in surge-dismissed.json. The hostname's page and
// Activity go on showing it.
package main

import (
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"slices"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
)

func init() {
	addRoute("POST", "/requests/surge/dismiss", (*server).surgeDismiss)
}

const (
	surgeShown = 24 * time.Hour // how long one stays on the pages
	surgeMost  = 3              // hostnames the notice names

	surgeFile    = "surge-dismissed.json"
	surgeFileMax = 1 << 10
)

// surgeView is one hostname's surge, for the "surge" partial.
type surgeView struct {
	Host, Href string
	Refused    bool // else missing pages
	Peak       string
	Usual      string
	Since, Ago string
	last       time.Time
}

// surgeCounts is "240 in an hour. Its usual busiest hour has 12."
func surgeCounts(n, usual int) string {
	return count(float64(n)) + " in an hour. " + surgeUsual(usual)
}

func surgeUsual(n int) string {
	if n == 0 {
		return "Usually there are none."
	}
	return "Its usual busiest hour has " + count(float64(n)) + "."
}

// surges are those of hosts in the last day, after seen, the newest first.
// Events of one hostname and kind are one: it went on, or came back.
func (s *server) surges(hosts []string, seen time.Time) []surgeView {
	now := s.now()
	var out []surgeView
	for _, e := range s.reader().Events(now.Add(-surgeShown), now.Add(time.Minute)) {
		refused := e.Kind == monitor.EventManyRefused
		if !refused && e.Kind != monitor.EventManyMissing || !e.At.After(seen) || !slices.Contains(hosts, e.Hostname) {
			continue
		}
		if i := slices.IndexFunc(out, func(v surgeView) bool { return v.Host == e.Hostname && v.Refused == refused }); i >= 0 {
			out[i].last = e.At
			continue
		}
		peak := max(e.Count, monitor.SurgePeak(s.reader(), e.Kind, e.Hostname, e.At.Add(-time.Hour), now))
		out = append(out, surgeView{Host: e.Hostname, Href: s.hostHref(e.Hostname) + "#hr-t", Refused: refused,
			Peak: count(float64(peak)), Usual: surgeUsual(e.Usual),
			Since: e.At.UTC().Format(time.RFC3339), Ago: agoSince(now, e.At), last: e.At})
	}
	slices.SortStableFunc(out, func(a, b surgeView) int { return b.last.Compare(a.last) })
	return out
}

// surgeNotice is the Dashboard's; List is empty when there is nothing to say.
type surgeNotice struct {
	CSRF, Range, Seen string
	List              []surgeView
	More              int
}

func (s *server) surgeNotice(cfg *config.Settings, csrf, rangeKey string) surgeNotice {
	v := surgeNotice{CSRF: csrf, Range: rangeKey}
	if cfg == nil {
		return v
	}
	v.List = s.surges(publishedNames(cfg), s.surgeSeen())
	if len(v.List) == 0 {
		return v
	}
	v.Seen = v.List[0].last.UTC().Format(time.RFC3339Nano)
	if n := len(v.List) - surgeMost; n > 0 {
		v.List, v.More = v.List[:surgeMost], n
	}
	return v
}

type surgeDismissed struct {
	Seen time.Time `json:"seen"`
}

// surgeSeen is the newest one that was dismissed. A file that can't be read
// hides nothing.
func (s *server) surgeSeen() time.Time {
	if s.state == nil {
		return time.Time{}
	}
	var d surgeDismissed
	b, err := readRegularLimit(s.state, surgeFile, surgeFileMax)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}
	}
	if err == nil {
		err = json.Unmarshal(b, &d)
	}
	if err != nil {
		s.log.Printf("requests: %s: %v", surgeFile, err)
		return time.Time{}
	}
	return d.Seen
}

func (s *server) surgeDismiss(w http.ResponseWriter, r *http.Request) {
	seen, err := time.Parse(time.RFC3339Nano, r.PostFormValue("seen"))
	if err != nil {
		s.message(w, r, http.StatusBadRequest, "The notice wasn’t dismissed", "The page didn’t say which one. Reload the Dashboard and try again.")
		return
	}
	if now := s.now(); seen.After(now) {
		seen = now
	}
	b, _ := json.Marshal(surgeDismissed{seen.UTC()})
	if err := writeFileAtomic(s.state, surgeFile, append(b, '\n'), 0o600); err != nil {
		s.log.Printf("requests: %s: %v", surgeFile, err)
		s.message(w, r, http.StatusInternalServerError, "The notice wasn’t dismissed", "Hearthgate couldn’t write to its data folder.")
		return
	}
	http.Redirect(w, r, "/?range="+parseRange(r.PostFormValue("range")).Key, http.StatusSeeOther)
}
