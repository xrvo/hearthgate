// The wizard first. Until setup is done (hearthgate.yml exists
// and no run of the wizard is still open, wizard.go), the claim and sign-in
// land in the wizard, every signed-in page but a few redirects to it
// (ServeHTTP), and monitoring watches nothing: the sampler's sources see no
// configuration, so the gateway probe, the hostname probes and the edge poll
// don't run, the address watch reads no probe round, and the Dashboard's map
// says "Not set up yet". The one exception is the wizard's install step,
// which watches the edge come up through the sampler: from Generate on, the
// sampler runs, but the events it finds aren't kept until setup is done.

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
)

// setupDone reports whether setup is done: hearthgate.yml exists (one that
// can't be read counts, as for setupNeeded) and the wizard's run marker is
// gone. A server without a project directory (some tests) counts as set up.
func (s *server) setupDone() bool {
	if s.dir == "" {
		return true
	}
	if _, err := os.Lstat(filepath.Join(s.dir, project.ConfigName)); errors.Is(err, fs.ErrNotExist) {
		return false
	}
	return !s.wizardMarked()
}

// homePath is where a signed-in browser lands: the wizard until setup is
// done, then the Dashboard.
func (s *server) homePath() string {
	if s.setupDone() {
		return "/"
	}
	return "/setup"
}

// beforeSetupPaths are the signed-in paths that answer before setup is
// done, besides the wizard's own (/setup and under it): the account
// (password, sign-out), the backup and the support bundle, the operations'
// output, which the wizard links to, the edge bundle its manual install
// downloads, and what every page loads (app.js, /live).
var beforeSetupPaths = map[string]bool{
	"/password": true, "/logout": true, "/static/app.js": true, "/live": true,
	"/settings/backup": true, "/settings/support": true, "/settings/support/bundle": true,
	"/ops": true, "/ops/close": true, "/ops/cancel": true, "/edge/bundle": true,
}

// beforeSetupViews are the /live views that stream while setup isn't done:
// the wizard's, and the operations' (the top-bar control on the pages
// above, and /ops). The others show the monitored project.
var beforeSetupViews = map[string]bool{
	"setup": true, opsBarViewName: true, opsPageViewName: true,
}

// beforeSetup reports whether path answers while setup isn't done.
func beforeSetup(path string) bool {
	return path == "/setup" || strings.HasPrefix(path, "/setup/") || beforeSetupPaths[path]
}

// errSetupNotDone is the sampler's Config before there is a project to
// watch; it wraps fs.ErrNotExist, which the sampler doesn't log.
var errSetupNotDone = fmt.Errorf("setup isn't done: %w", fs.ErrNotExist)

// monitorConfig is the sampler's Config: hearthgate.yml once setup is done,
// or once the wizard has generated the project and is on its install step,
// which watches the edge come up through the sampler. Before that nothing
// is sampled.
func (s *server) monitorConfig() (*config.Settings, error) {
	if !s.setupDone() {
		if ph, err := s.wizardPhase(); err != nil || ph != phaseInstall {
			return nil, errSetupNotDone
		}
	}
	return readConfig(s.dir)
}

// startWatching kicks every source once setup is done (the wizard closed, or
// a backup was restored), so monitoring starts now rather than at the next
// cadence.
func (s *server) startWatching() {
	if s.control == nil {
		return
	}
	for _, src := range []monitor.Source{monitor.SourceProbe, monitor.SourceGateway, monitor.SourceEdge} {
		s.control.Kick(src)
	}
}

// quietStore is the sampler's store: samples go in as they come, but the
// events the detector finds are dropped until setup is done (the tunnel and
// the hostname are down while the wizard builds them; that is no incident).
// Coming up after such a dropped down is no news either, even once setup is
// done: "reachable again" with no outage before it would count as one that
// began before the history does.
type quietStore struct {
	*monitor.HistoryStore
	done func() bool
	// dropped notes the downs dropped; nil keeps every up.
	dropped *droppedDowns
	// on, when set, sees each event found once setup is done, kept or not
	// (the tunnel back up kicks Caddy's certificates). It must not block.
	on func(monitor.Event)
	// sampled, when set, is told of each probe or gateway sample before
	// setup is done (the wizard's certificate hold ends once the path
	// is up, whether or not its page is open). It must not block.
	sampled func()
	// after, when set, is told of each one once setup is done (SE11: the ACME
	// account in Caddy's log, and retries stuck at the practice service). It
	// must not block.
	after func()
}

func (q quietStore) AddEvent(e monitor.Event) {
	done := q.done()
	if first := q.dropped.see(e, done); done {
		if !first {
			q.HistoryStore.AddEvent(e)
		}
		if q.on != nil {
			q.on(e)
		}
	}
}

// droppedDowns are the hostnames, and the tunnel as "", whose down was
// dropped and that haven't come up since. A restart forgets them, and with
// them the detector's states: it then starts from what it finds.
type droppedDowns struct {
	mu   sync.Mutex
	down map[string]bool
}

// see notes e, kept or not, and reports whether it is the up after a dropped
// down.
func (d *droppedDowns) see(e monitor.Event, kept bool) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	switch e.Kind {
	case monitor.EventHostnameDown, monitor.EventTunnelDown:
		if d.down == nil {
			d.down = map[string]bool{}
		}
		d.down[e.Hostname] = !kept
	case monitor.EventHostnameUp, monitor.EventTunnelUp:
		was := d.down[e.Hostname]
		delete(d.down, e.Hostname)
		return was
	}
	return false
}

func (q quietStore) AddProbe(p monitor.ProbeSample) {
	q.HistoryStore.AddProbe(p)
	q.tell()
}

func (q quietStore) AddGateway(g monitor.GatewaySample) {
	q.HistoryStore.AddGateway(g)
	q.tell()
}

func (q quietStore) tell() {
	tell := q.sampled
	if q.done() {
		tell = q.after
	}
	if tell != nil {
		tell()
	}
}
