package main

// CR1: the tunnel's status messages (the step 4 table) and the changed VPS
// address.

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

func TestTunnelMessages(t *testing.T) {
	running := &monitor.EdgeSample{Installed: true, Containers: []monitor.EdgeContainer{
		{Service: "nginx", Running: true}, {Service: "wireguard", Running: true}}}
	stopped := &monitor.EdgeSample{Installed: true, Containers: []monitor.EdgeContainer{
		{Service: "nginx", Running: true}, {Service: "wireguard"}}}
	g := func(s monitor.TunnelStatus) monitor.GatewaySample { return monitor.GatewaySample{Status: s} }
	for _, tc := range []struct {
		name   string
		in     tunnelInput
		title  string
		text   string // a part of the text
		post   string // the button's action
		update bool
		link   string
		cmds   []string
	}{
		{name: "timeout, edge containers down",
			in:    tunnelInput{Have: true, Gateway: g(monitor.TunnelDown), SSH: true, Edge: stopped},
			title: "The edge isn't running.", text: "containers are stopped", post: "/edge/up"},
		{name: "timeout, edge up, no handshake",
			in:    tunnelInput{Have: true, Gateway: g(monitor.TunnelDown), SSH: true, Edge: running, WGPort: 51820},
			title: "Home can't reach the edge.", text: "home has no WireGuard handshake with it", post: "/edge/check"},
		{name: "timeout, no SSH",
			in:    tunnelInput{Have: true, Gateway: g(monitor.TunnelDown), WGPort: 51999},
			title: "No tunnel to the edge.", text: "UDP 51999", post: "/edge/check"},
		{name: "timeout, SSH but no fresh poll",
			in:    tunnelInput{Have: true, Gateway: g(monitor.TunnelDown), SSH: true, WGPort: 51820},
			title: "No tunnel to the edge.", text: "checks the VPS's address", post: "/edge/check"},
		{name: "timeout, edge not installed",
			in:    tunnelInput{Have: true, Gateway: g(monitor.TunnelDown), SSH: true, Edge: &monitor.EdgeSample{}},
			title: "The edge isn't installed.", post: "/edge/push"},
		{name: "old hash, SSH",
			in:    tunnelInput{Have: true, Gateway: g(monitor.TunnelOldFiles), SSH: true},
			title: "The edge runs older files.", text: "send it the current ones", post: "/edge/push", update: true},
		{name: "old hash, no SSH",
			in:    tunnelInput{Have: true, Gateway: g(monitor.TunnelOldFiles)},
			title: "The edge runs older files.", text: "Copy the current ones", link: "/edge"},
		{name: "45899 refused",
			in:    tunnelInput{Have: true, Gateway: g(monitor.TunnelNoInterface)},
			title: "Home WireGuard has no tunnel interface.", text: "Its log on the Docker host says why",
			cmds: []string{"docker compose logs --tail 50 wireguard"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msgs := tunnelMessages(tc.in)
			if len(msgs) != 1 {
				t.Fatalf("%d messages: %+v", len(msgs), msgs)
			}
			m := msgs[0]
			if m.Title != tc.title || !strings.Contains(m.Text+" "+m.More, tc.text) || m.Post != tc.post || m.Update != tc.update || m.Link != tc.link {
				t.Errorf("got %+v", m)
			}
			if strings.Join(m.Commands, "|") != strings.Join(tc.cmds, "|") {
				t.Errorf("commands %q", m.Commands)
			}
		})
	}
	if msgs := tunnelMessages(tunnelInput{Have: true, Gateway: g(monitor.TunnelUp)}); len(msgs) != 0 {
		t.Errorf("a healthy tunnel says %+v", msgs)
	}
	if msgs := tunnelMessages(tunnelInput{Gateway: g(monitor.TunnelDown)}); len(msgs) != 0 {
		t.Errorf("a stale probe says %+v", msgs)
	}
	if msgs := tunnelMessages(tunnelInput{Have: true, Gateway: g(monitor.TunnelUnknown)}); len(msgs) != 0 {
		t.Errorf("an unknown tunnel says %+v", msgs)
	}
	// UX17: TunnelOldFiles warning is suppressed while an SSH Apply updates the edge,
	// whereas a real TunnelDown still warns.
	if msgs := tunnelMessages(tunnelInput{Have: true, Gateway: g(monitor.TunnelOldFiles), SSH: true, Updating: true}); len(msgs) != 0 {
		t.Errorf("old files while edge updating says %+v", msgs)
	}
	if msgs := tunnelMessages(tunnelInput{Have: true, Gateway: g(monitor.TunnelDown), SSH: true, Updating: true}); len(msgs) != 1 {
		t.Errorf("tunnel down while edge updating: %+v", msgs)
	}

	// The changed address comes first, with no command: home WireGuard picks
	// up the rewritten wg0.conf by itself.
	c := &monitor.AddressChange{Name: "vps.example.com", From: netip.MustParseAddr("198.51.100.7"),
		To: netip.MustParseAddr("203.0.113.9"), Rewritten: true}
	msgs := tunnelMessages(tunnelInput{Have: true, Gateway: g(monitor.TunnelDown), Change: c})
	if len(msgs) != 2 || msgs[0].Title != "The VPS's address changed from 198.51.100.7 to 203.0.113.9." ||
		len(msgs[0].Commands) != 0 || !strings.Contains(msgs[0].Text, "picks up by itself") || !strings.Contains(msgs[1].Text, "changed (above)") {
		t.Errorf("changed address: %+v", msgs)
	}
	c.Rewritten, c.Err = false, errAddressPending
	if m := tunnelMessages(tunnelInput{Change: c})[0]; m.Link != "/changes" || !strings.Contains(m.More, "waiting to be applied") {
		t.Errorf("pending: %+v", m)
	}
}

// tunnelHarness is the ops harness with a fake store and the probe's clock.
type tunnelHarness struct {
	*opsHarness
	st *fake.Store
}

func newTunnelHarness(t *testing.T, doc string, lookup project.Lookup) *tunnelHarness {
	o := newOpsHarness(t)
	o.s.wizard().lookup = lookup
	o.pending.set(doc)
	setUpS3(t, o.s, doc)
	if err := os.WriteFile(filepath.Join(o.s.dir, project.ConfigName), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	th := &tunnelHarness{opsHarness: o, st: &fake.Store{}}
	o.s.store = th.st
	return th
}

func (th *tunnelHarness) probe(s monitor.TunnelStatus) {
	th.st.AddGateway(monitor.GatewaySample{At: th.s.now(), Status: s})
}

const tunnelTestConfig = `
edge:
  address: vps.example.com
publish:
  photos.example.net: immich-server:2283
`

func TestAddressChangeRewritesWG0(t *testing.T) {
	addr := "198.51.100.7"
	var looked []string
	lookup := func(_ context.Context, name string) ([]string, error) {
		looked = append(looked, name)
		return []string{addr}, nil
	}
	th := newTunnelHarness(t, tunnelTestConfig, lookup)
	wg0 := func() string { return th.readOut(render.HomeWireGuardConf[len(render.HomePrefix):]) }
	if !strings.Contains(wg0(), "Endpoint = 198.51.100.7:51820") {
		t.Fatalf("wg0.conf:\n%s", wg0())
	}
	w := monitor.NewAddressWatch(monitor.AddressWatchOptions{
		Name: th.s.vpsName, Lookup: lookup,
		Latest:  th.st.LatestGateway,
		Applied: th.s.appliedIP, Rewrite: th.s.rewriteAddress, Now: th.s.now,
	})
	th.s.addrwatch = w
	step := func(s monitor.TunnelStatus) {
		th.advance(monitor.PathTunnelInterval)
		th.probe(s)
		w.Step(context.Background())
	}

	// Up: remembered. The name moves while up: nothing rewritten.
	step(monitor.TunnelUp)
	addr = "203.0.113.9"
	before := wg0()
	step(monitor.TunnelUp)
	if wg0() != before {
		t.Fatal("wg0.conf rewritten while the tunnel is up")
	}
	// Directly, while up: refused.
	if err := th.s.rewriteAddress(context.Background(), netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.9")); err == nil || wg0() != before {
		t.Fatalf("rewrite while up: %v", err)
	}

	// Down: requires 2 consecutive TunnelDown rounds before rewriting, then the Dashboard says so.
	step(monitor.TunnelDown)
	if wg0() != before {
		t.Fatal("wg0.conf rewritten on a single TunnelDown")
	}
	step(monitor.TunnelDown)
	if !strings.Contains(wg0(), "Endpoint = 203.0.113.9:51820") {
		t.Fatalf("wg0.conf after the move:\n%s", wg0())
	}
	if r, err := th.s.loadResolvedEdge(); err != nil || r.IP.String() != "203.0.113.9" || r.Address != "vps.example.com" {
		t.Fatalf("vps-ip.json: %+v, %v", r, err)
	}
	body := th.get("/", th.token).Body.String()
	if strings.Contains(body, "restart wireguard") {
		t.Error("the dashboard asks for a restart of home WireGuard")
	}
	for _, want := range []string{"The VPS’s address changed from 198.51.100.7 to 203.0.113.9.", "picks up by itself", "No tunnel to the edge."} {
		if !strings.Contains(strings.ReplaceAll(body, "&#39;", "’"), want) && !strings.Contains(body, strings.ReplaceAll(want, "’", "&#39;")) {
			t.Errorf("dashboard lacks %q", want)
		}
	}
	if body := th.get("/edge", th.token).Body.String(); !strings.Contains(body, "203.0.113.9") {
		t.Error("the Edge page lacks the change")
	}
	for _, n := range looked {
		if n != "vps.example.com" {
			t.Errorf("looked up %q", n)
		}
	}
	// Back up: the notice goes.
	step(monitor.TunnelUp)
	if body := th.get("/", th.token).Body.String(); strings.Contains(body, "203.0.113.9") {
		t.Error("the notice outlived the tunnel")
	}
}

func TestAddressChangeLeavesPendingEditsAlone(t *testing.T) {
	th := newTunnelHarness(t, tunnelTestConfig, fixedLookup(netip.MustParseAddr("198.51.100.7")))
	th.pending.set(tunnelTestConfig + "  wiki.example.net: wiki:80\n")
	caddy := th.readOut("caddy/caddy.json")
	wg := th.readOut("wireguard/wg0.conf")
	th.probe(monitor.TunnelDown)
	err := th.s.rewriteAddress(context.Background(), netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.9"))
	if !errors.Is(err, errAddressPending) {
		t.Fatalf("err = %v", err)
	}
	if th.readOut("caddy/caddy.json") != caddy || th.readOut("wireguard/wg0.conf") != wg {
		t.Fatal("files written with edits pending")
	}
}

func TestAddressChangeWithSSHUpdatesTheEdge(t *testing.T) {
	doc := strings.Replace(tunnelTestConfig, "  address: vps.example.com\n", "  address: vps.example.com\n  ssh:\n    user: deploy\n", 1)
	th := newTunnelHarness(t, doc, fixedLookup(netip.MustParseAddr("198.51.100.7")))
	th.s.edgeSSH = func() bool { return true }
	sent := make(chan render.Files, 1)
	th.s.edge().steps = edgeSteps{
		send: func(ctx context.Context, c *remote.Client, cfg *config.Settings, edge render.Files, _ project.EdgeOwner, step string, p project.Progress) (*project.EdgeSend, error) {
			sent <- edge
			return &project.EdgeSend{Same: project.EdgeFilePaths}, nil
		},
	}
	th.probe(monitor.TunnelDown)
	if err := th.s.rewriteAddress(context.Background(), netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.9")); err != nil {
		t.Fatal(err)
	}
	select {
	case files := <-sent:
		if len(files) != 4 {
			t.Errorf("sent %v", files.Paths())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the edge wasn't sent its files")
	}
	if !strings.Contains(th.readOut("wireguard/wg0.conf"), "Endpoint = 203.0.113.9:") {
		t.Error("wg0.conf not rewritten")
	}
}

// TestAddressChangeSkipsWhileOpRuns verifies SEC-29: rewriteAddress refuses
// while another exclusive operation (beginExclusive) or background operation
// (ops.start) holds ops, then succeeds once it finishes.
func TestAddressChangeSkipsWhileOpRuns(t *testing.T) {
	th := newTunnelHarness(t, tunnelTestConfig, fixedLookup(netip.MustParseAddr("198.51.100.7")))
	wgBefore := th.readOut("wireguard/wg0.conf")
	th.probe(monitor.TunnelDown)

	// 1. Exclusive op (e.g. restore) holds ops.
	release, err := th.s.ops.beginExclusive(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := th.s.rewriteAddress(context.Background(), netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.9")); !errors.Is(err, errBusy) {
		release()
		t.Fatalf("during beginExclusive: err = %v, want errBusy", err)
	}
	if th.readOut("wireguard/wg0.conf") != wgBefore {
		release()
		t.Fatal("wg0.conf modified during beginExclusive")
	}
	release()

	// 2. Background op (e.g. Apply) holds ops.
	started := make(chan struct{})
	hold := make(chan struct{})
	if _, err := th.s.ops.start(opSpec{
		Kind: "apply", Title: "Applying", Done: "Applied",
		Run: func(ctx context.Context, _ project.Progress) (opResult, error) {
			close(started)
			select {
			case <-hold:
			case <-ctx.Done():
			}
			return opResult{}, nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	<-started
	if err := th.s.rewriteAddress(context.Background(), netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.9")); !errors.Is(err, errBusy) {
		close(hold)
		th.s.ops.wg.Wait()
		t.Fatalf("during running op: err = %v, want errBusy", err)
	}
	if th.readOut("wireguard/wg0.conf") != wgBefore {
		close(hold)
		th.s.ops.wg.Wait()
		t.Fatal("wg0.conf modified during running op")
	}
	close(hold)
	th.s.ops.wg.Wait()

	// 3. Once idle, rewriteAddress succeeds.
	if err := th.s.rewriteAddress(context.Background(), netip.MustParseAddr("198.51.100.7"), netip.MustParseAddr("203.0.113.9")); err != nil {
		t.Fatalf("after op finished: %v", err)
	}
	if !strings.Contains(th.readOut("wireguard/wg0.conf"), "Endpoint = 203.0.113.9:51820") {
		t.Fatal("wg0.conf not rewritten after ops became idle")
	}
}

// TestNewAddressWatchUsesUncachedLookup verifies that newAddressWatch bypasses
// ops.lookup's 60 s tray cache so IP changes are confirmed across two real DNS
// lookups without waiting for the cache TTL.
func TestNewAddressWatchUsesUncachedLookup(t *testing.T) {
	addr := "198.51.100.7"
	lookups := 0
	lookup := func(_ context.Context, name string) ([]string, error) {
		lookups++
		return []string{addr}, nil
	}
	th := newTunnelHarness(t, tunnelTestConfig, lookup)

	// Warm ops.lookup's 60 s cache with the old IP.
	if got, err := th.s.ops.lookup(context.Background(), "vps.example.com"); err != nil || len(got) != 1 || got[0] != "198.51.100.7" {
		t.Fatalf("warm lookup: %v %v", got, err)
	}
	warmedCalls := lookups

	// DNS moves to the new IP; ops.lookup still serves the cached old IP.
	addr = "203.0.113.9"
	if got, err := th.s.ops.lookup(context.Background(), "vps.example.com"); err != nil || len(got) != 1 || got[0] != "198.51.100.7" {
		t.Fatalf("expected cached old IP from ops.lookup: %v %v", got, err)
	}
	if lookups != warmedCalls {
		t.Fatalf("ops.lookup did not use cache: %d vs %d", lookups, warmedCalls)
	}

	// newAddressWatch bypasses the cache: two TunnelDown rounds each query DNS
	// fresh and rewrite wg0.conf immediately.
	w := th.s.newAddressWatch()
	for range 2 {
		th.advance(monitor.PathTunnelInterval)
		th.probe(monitor.TunnelDown)
		w.Step(context.Background())
	}
	if lookups-warmedCalls != 2 {
		t.Errorf("newAddressWatch made %d DNS lookups across 2 down rounds, want 2", lookups-warmedCalls)
	}
	if !strings.Contains(th.readOut("wireguard/wg0.conf"), "Endpoint = 203.0.113.9:51820") {
		t.Fatalf("wg0.conf not rewritten to new IP:\n%s", th.readOut("wireguard/wg0.conf"))
	}
}
