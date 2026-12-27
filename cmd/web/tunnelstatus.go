// What the UI says when the tunnel is down, and the changed VPS address.
// tunnelMessages turns the latest probe of
// gateway:45899, with SSH the latest edge poll, and the address watch
// (internal/monitor/addrwatch.go) into the notices of the "tunnel-status"
// partial (templates/partials/tunnelstatus.tmpl), on the Dashboard and the
// Edge page. rewriteAddress is the watch's Rewrite: it puts the VPS's new IP
// into home's wg0.conf through Prepare and ApplyPlan, and with SSH
// starts "Install the edge files", which sends only what differs there.

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
)

// tunnelEdgeFresh is how old an edge poll may be and still say why the tunnel
// is down: the longest poll interval and a little.
const tunnelEdgeFresh = 16 * time.Minute

// tunnelMsg is one notice.
type tunnelMsg struct {
	Kind     string   // "ok", "warn" or "bad": the notice's look
	Title    string   // the first words, in bold
	Text     string   // the rest: one sentence at most
	More     string   // the detail, folded under "More", or ""
	Commands []string // to run on the Docker host, one per block
	Post     string   // a button posting here (an SSH operation), or ""
	Button   string   // its label
	Update   bool     // the button sends update=1
	TakeOver string   // the button sends takeover: the other Hearthgate's ID
	Link     string   // a link instead of a button, or ""
	LinkText string
}

// tunnelView is the partial's data.
type tunnelView struct {
	Msgs []tunnelMsg
	CSRF string
	Busy bool // an operation runs: buttons are off
}

// tunnelInput is what the messages are read from.
type tunnelInput struct {
	Gateway  monitor.GatewaySample
	Have     bool // a probe round exists, is fresh and is about the edge as it is now
	SSH      bool
	Edge     *monitor.EdgeSample // the latest edge poll when SSH is on, it is fresh and no operation came after it, else nil
	WGPort   int
	Change   *monitor.AddressChange
	Other    string // the other Hearthgate that has the edge, or ""
	Updating bool   // an operation is updating the edge; suppress TunnelOldFiles warning
}

// tunnelMessages is the step 4 table, row by row, plus the changed address.
func tunnelMessages(in tunnelInput) []tunnelMsg {
	var out []tunnelMsg
	if in.Change != nil {
		out = append(out, addressMessage(*in.Change, in.SSH))
	}
	if in.Other != "" && !in.Updating {
		// This is why the tunnel is down, so nothing else is said of it.
		return append(out, tunnelMsg{Kind: "bad", Title: "Another Hearthgate has the edge.",
			Text: "It installed its own files and keys on the VPS, so this one’s tunnel can’t connect.",
			More: "An edge works with one Hearthgate at a time. Taking over sends the VPS this Hearthgate’s files in place of the other’s, whose hostnames then go offline until it takes the edge back. Other files on the VPS stay as they are.",
			Post: "/edge/push", Button: "Take over the edge", Update: true, TakeOver: in.Other})
	}
	if !in.Have {
		return out
	}
	port := strconv.Itoa(in.WGPort)
	probe := config.GatewayAlias + ":" + strconv.Itoa(config.EdgeHashPort)
	switch in.Gateway.Status {
	case monitor.TunnelUp:
		// Nothing to say: a notice is for something to do or know, and the
		// status line already says all is well.
	case monitor.TunnelOldFiles:
		if in.Updating {
			break
		}
		m := tunnelMsg{Kind: "warn", Title: "The edge runs older files.",
			More: "The tunnel is up, but the edge's answer on " + probe + " isn't the one for the files Hearthgate last generated."}
		if in.SSH {
			m.Text = "Hearthgate can send it the current ones."
			m.Post, m.Button, m.Update = "/edge/push", "Update the edge", true
		} else {
			m.Text = "Copy the current ones to the VPS from the Edge page."
			m.Link, m.LinkText = "/edge", "Edge files"
		}
		out = append(out, m)
	case monitor.TunnelNoInterface:
		out = append(out, tunnelMsg{Kind: "bad", Title: "Home WireGuard has no tunnel interface.",
			Text:     "Its log on the Docker host says why:",
			More:     "Hearthgate's probe of " + probe + " was refused at once, which happens when home WireGuard didn't bring up its tunnel, for example after a bad wg0.conf.",
			Commands: []string{"docker compose logs --tail 50 wireguard"}})
	case monitor.TunnelDown:
		out = append(out, downMessage(in, port, probe))
	}
	return out
}

// downMessage is the row for a probe that timed out: with SSH the edge poll
// says which.
func downMessage(in tunnelInput, port, probe string) tunnelMsg {
	addr := " Hearthgate checks the VPS's address every 10 s and says here if it changed."
	if in.Change != nil {
		addr = ""
	}
	if e := in.Edge; e != nil {
		if !e.Installed {
			return tunnelMsg{Kind: "bad", Title: "The edge isn't installed.",
				Text: "Hearthgate reached the VPS over SSH and found no edge there.",
				Post: "/edge/push", Button: "Install the edge files"}
		}
		if !edgeRunning(*e) {
			return tunnelMsg{Kind: "bad", Title: "The edge isn't running.",
				Text: "Hearthgate reached the VPS over SSH, and the edge's containers are stopped.",
				Post: "/edge/up", Button: "Start the edge"}
		}
		m := tunnelMsg{Kind: "bad", Title: "Home can't reach the edge.",
			Text: "The edge runs, but home has no WireGuard handshake with it.",
			Post: "/edge/check", Button: "Run checks",
			More: "UDP " + port + " may be blocked by the VPS's firewall or provider, or the keys may be out of step: apply again so both sides get the current files." + addr}
		if in.Change != nil {
			m.Text = "The edge runs but has no handshake from home, whose wg0.conf still has the VPS's old address (above)."
			m.More = "If that isn't it, UDP " + port + " may be blocked by the VPS's firewall or provider, or the keys may be out of step: apply again so both sides get the current files."
		}
		return m
	}
	m := tunnelMsg{Kind: "bad", Title: "No tunnel to the edge.",
		Text: "Most likely the edge is stopped or UDP " + port + " is blocked on the way to the VPS; the checks narrow it down.",
		Post: "/edge/check", Button: "Run checks",
		More: "Hearthgate's probe of " + probe + " got no answer. The edge may be stopped, the VPS's address may have changed, or UDP " + port +
			" may be blocked on the way to the VPS." + addr}
	if in.Change != nil {
		m.Text = "The VPS's address changed (above), which is the likeliest reason."
	}
	return m
}

// edgeRunning reports whether every edge service runs.
func edgeRunning(e monitor.EdgeSample) bool {
	up := map[string]bool{}
	for _, c := range e.Containers {
		up[c.Service] = c.Running
	}
	for _, svc := range project.EdgeServices {
		if !up[svc] {
			return false
		}
	}
	return true
}

// addressMessage formats the changed-VPS-address notice.
func addressMessage(c monitor.AddressChange, ssh bool) tunnelMsg {
	m := tunnelMsg{Kind: "warn", Title: fmt.Sprintf("The VPS's address changed from %s to %s.", c.From, c.To)}
	switch {
	case c.Rewritten:
		m.Text = "Hearthgate wrote it into home's wg0.conf, which home WireGuard picks up by itself."
		m.More = fmt.Sprintf("%s now resolves to %s.", c.Name, c.To)
		if ssh {
			m.More += " Hearthgate also sends the edge its files there if they differ."
		}
	case errors.Is(c.Err, errAddressPending):
		m.Text = "Apply the pending changes, which writes the new address too."
		m.More = "Hearthgate didn't write it itself, because other changes are waiting to be applied."
		m.Link, m.LinkText = "/changes", "Review the changes"
	default:
		m.Text = "Hearthgate couldn't write it into home's wg0.conf: apply again from Changes."
		if c.Err != nil {
			m.More = sentence(capLine(c.Err.Error()))
		}
		m.Link, m.LinkText = "/changes", "Changes"
	}
	return m
}

// tunnelView is the notices for the Dashboard and the Edge page.
func (s *server) tunnelView(csrf string) *tunnelView {
	if !s.setupDone() { // no tunnel to report on before setup
		return nil
	}
	rd := s.reader()
	in := tunnelInput{SSH: s.edgeSSH(), WGPort: config.DefaultWireGuardPort, Updating: s.edgeUpdating()}
	if cfg, err := readConfig(s.dir); err == nil && cfg.Edge.WireGuardPort != 0 {
		in.WGPort = cfg.Edge.WireGuardPort
	}
	now := s.now()
	if g, ok := rd.LatestGateway(); ok && !monitor.Stale(g.At, now, monitor.GatewayStatusInterval) && s.gatewayCurrent(g) {
		in.Gateway, in.Have = g, true
	}
	if e, ok := rd.LatestEdge(); in.SSH && ok && now.Sub(e.At) <= tunnelEdgeFresh && !s.edge().changedSince(e.At) {
		in.Edge = &e
	}
	in.Other = s.otherHasEdge()
	if s.addrwatch != nil {
		if c, ok := s.addrwatch.Change(); ok {
			in.Change = &c
		}
	}
	msgs := tunnelMessages(in)
	if len(msgs) == 0 {
		return nil
	}
	return &tunnelView{Msgs: msgs, CSRF: csrf, Busy: s.ops.running()}
}

// ---------------------------------------------------------------------------
// The address watch

// startAddressWatch starts the watch on the running store; it stops with
// s.ctx. Servers without monitoring have none.
func (s *server) startAddressWatch() {
	s.addrwatch = s.newAddressWatch()
	s.goBG(func() { s.addrwatch.Run(s.ctx) })
}

func (s *server) newAddressWatch() *monitor.AddressWatch {
	return monitor.NewAddressWatch(monitor.AddressWatchOptions{
		Name:   s.vpsName,
		Lookup: s.ops.lookupUncached,
		Latest: func() (monitor.GatewaySample, bool) {
			if !s.setupDone() { // no VPS address to watch before setup
				return monitor.GatewaySample{}, false
			}
			return s.reader().LatestGateway()
		},
		Applied: s.appliedIP,
		Rewrite: s.rewriteAddress,
		Now:     s.now,
		Logf:    s.log.Printf,
	})
}

// vpsName is edge.address from the validated settings: the only name the
// watch looks up.
func (s *server) vpsName() (string, error) {
	settings, err := s.savedSettings()
	if err != nil {
		return "", err
	}
	return settings.Edge.Address, nil
}

func (s *server) savedSettings() (*config.Settings, error) {
	return s.ops.pending.Config()
}

// loadResolvedEdge reads vps-ip.json: the IP home's wg0.conf was last
// written with.
func (s *server) loadResolvedEdge() (*config.ResolvedEdge, error) {
	f, err := os.OpenInRoot(s.dir, project.ResolvedEdgeFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, config.MaxResolvedSize+1))
	if err != nil {
		return nil, err
	}
	return config.ParseResolvedEdge(data)
}

func (s *server) appliedIP() (netip.Addr, bool) {
	r, err := s.loadResolvedEdge()
	if err != nil {
		return netip.Addr{}, false
	}
	return r.IP, true
}

// errAddressPending: home has changes not applied yet, so rewriting wg0.conf
// alone would apply them unseen.
var errAddressPending = errors.New("changes are waiting to be applied")

// fixedLookup answers every lookup with ip, so Prepare renders exactly the
// address the watch decided on (ResolveEndpoint still checks it).
func fixedLookup(ip netip.Addr) project.Lookup {
	return func(context.Context, string) ([]string, error) { return []string{ip.String()}, nil }
}

// rewriteAddress writes home's wg0.conf with the VPS's new IP to (the
// watch's Rewrite). It refuses while the tunnel is up, and when anything else
// at home is pending: rendered with the IP in vps-ip.json, every home file
// must match what is in place, so the only change written is the Endpoint.
// With SSH on it then starts "Install the edge files", which sends the edge
// only the files that differ there.
func (s *server) rewriteAddress(ctx context.Context, from, to netip.Addr) error {
	if g, ok := s.reader().LatestGateway(); ok && g.TunnelUp() {
		return errors.New("the tunnel is up again: nothing was rewritten")
	}
	// Reserve the operation runner + OpLock exclusively while reading,
	// comparing and applying the plan so a concurrent Apply/Generate/Restore
	// cannot race with us or get overwritten by a stale plan.
	lockCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	release, err := s.ops.beginExclusive(lockCtx)
	cancel()
	if err != nil {
		return err
	}
	pushSSH, err := func() (bool, error) {
		defer release()
		if g, ok := s.reader().LatestGateway(); ok && g.TunnelUp() {
			return false, errors.New("the tunnel is up again: nothing was rewritten")
		}
		settings, err := s.ops.pending.Config()
		if err != nil {
			return false, err
		}
		applied, err := s.loadResolvedEdge()
		if err != nil {
			return false, err
		}
		if applied.Address != settings.Edge.Address {
			return false, errAddressPending // the VPS address itself was edited
		}
		p := s.ops.project()
		if !p.HasState() {
			return false, errNotSetUp
		}
		st, err := p.LoadState()
		if err != nil {
			return false, err
		}
		before := *p
		before.Resolve = fixedLookup(applied.IP)
		old, err := before.Prepare(ctx, settings, st)
		if err != nil {
			return false, err
		}
		if pend, err := before.Compare(old.Files, nil); err != nil {
			return false, err
		} else if len(pend) > 0 {
			return false, errAddressPending
		}
		after := *p
		after.Resolve = fixedLookup(to)
		plan, err := after.Prepare(ctx, settings, st)
		if err != nil {
			return false, err
		}
		if g, ok := s.reader().LatestGateway(); ok && g.TunnelUp() {
			return false, errors.New("the tunnel is up again: nothing was rewritten")
		}
		if _, err := after.ApplyPlan(plan, nil, false, nil); err != nil {
			return false, err
		}
		return settings.Edge.SSH != nil, nil
	}()
	if err != nil {
		return err
	}
	// Release happened before starting the background push because ops.start
	// refuses while busy is held.
	if pushSSH {
		if _, err := s.ops.start(s.pushSpec(false)); err != nil {
			s.log.Printf("the VPS address changed; sending the edge its files waits: %v", err)
		}
	}
	return nil
}
