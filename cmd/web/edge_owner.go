// Which Hearthgate has the edge. An edge works with one Hearthgate at a time:
// each has its own keys. An install leaves its Hearthgate's ID on the VPS
// (project.EdgeOwnerFile), the edge poll reads it, and when it is another
// one's, the pages say so and offer to take the edge over. Taking over names
// the Hearthgate the user was told about (project.EdgeOwner.TakeOver), so a
// third one, or files nobody signed, still stop the install.

package main

import (
	"net/http"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
)

// tookEdge records that the edge has this Hearthgate's files now: what a poll
// from before this said of them is out of date.
func (es *edgeState) tookEdge(at time.Time) {
	es.mu.Lock()
	es.sentAt, es.other, es.otherAt = at, "", time.Time{}
	es.mu.Unlock()
}

// foundOther records that an install found another Hearthgate's ID.
func (es *edgeState) foundOther(id string, at time.Time) {
	es.mu.Lock()
	es.other, es.otherAt = id, at
	es.mu.Unlock()
}

// How long the edge takes to follow an operation that changed it: nginx's old
// workers may still answer after a reload, and home's WireGuard tries again
// every few seconds when the edge starts.
const (
	edgeSettle   = 3 * time.Second
	tunnelSettle = 15 * time.Second
)

// changed records that an operation changed what the edge runs.
func (es *edgeState) changed(at time.Time, settle time.Duration) {
	es.mu.Lock()
	es.changedAt, es.settledAt = at, at.Add(settle)
	es.mu.Unlock()
}

// changedSince reports whether an operation changed what the edge runs after
// at.
func (es *edgeState) changedSince(at time.Time) bool {
	es.mu.Lock()
	defer es.mu.Unlock()
	return at.Before(es.changedAt)
}

// gatewayCurrent reports whether the tunnel's probe g is about the edge as it
// is now. One from before the last operation isn't; until the edge has had
// time to follow, only a good answer is.
func (s *server) gatewayCurrent(g monitor.GatewaySample) bool {
	es := s.edge()
	es.mu.Lock()
	changed, settled := es.changedAt, es.settledAt
	es.mu.Unlock()
	if changed.IsZero() || s.now().Before(changed) { // the clock was set back
		return true
	}
	return g.At.After(changed) && (g.Status == monitor.TunnelUp || !g.At.Before(settled))
}

// latestEdge is the latest edge poll, and whether it came after the last
// time Hearthgate sent the edge its files.
func (s *server) latestEdge() (e monitor.EdgeSample, current, ok bool) {
	e, ok = s.reader().LatestEdge()
	es := s.edge()
	es.mu.Lock()
	defer es.mu.Unlock()
	return e, ok && !e.At.Before(es.sentAt), ok
}

// otherHearthgate is the ID of another Hearthgate that has the edge, or "".
// An edge that holds exactly this one's files isn't another's, whatever its
// ID says: this Hearthgate has a new SSH key then.
func (s *server) otherHearthgate(bundle render.Files) string {
	if !s.edgeSSH() || bundle == nil {
		return ""
	}
	e, current, ok := s.latestEdge()
	es := s.edge()
	es.mu.Lock()
	other, at := es.other, es.otherAt
	es.mu.Unlock()
	if current && ok && e.At.After(at) {
		other = ""
		if e.Installed && len(project.Differing(bundle, e.Files)) > 0 {
			other = e.Owner
		}
	}
	if other == "" {
		return ""
	}
	if id, err := s.edgeOwnerID(); err != nil || id == other {
		return ""
	}
	return other
}

// otherHasEdge is otherHearthgate for the edge files as last applied.
func (s *server) otherHasEdge() string {
	bundle, err := s.readEdgeFiles()
	if err != nil {
		return ""
	}
	return s.otherHearthgate(bundle)
}

// takeOverForm is the form's "takeover": the ID the page named, or "".
func takeOverForm(r *http.Request) string {
	if id := r.PostFormValue("takeover"); project.ValidEdgeOwnerID(id) {
		return id
	}
	return ""
}
