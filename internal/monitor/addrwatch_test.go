package monitor

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

// addrHarness drives an AddressWatch by hand: one probe round per round().
type addrHarness struct {
	t        *testing.T
	now      time.Time
	g        GatewaySample
	addr     string // what the name resolves to
	lookups  []string
	applied  netip.Addr
	rewrites [][2]netip.Addr
	fail     error
	w        *AddressWatch
}

func newAddrHarness(t *testing.T) *addrHarness {
	h := &addrHarness{t: t, now: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC), addr: "203.0.113.5",
		applied: netip.MustParseAddr("203.0.113.5")}
	h.w = NewAddressWatch(AddressWatchOptions{
		Name: func() (string, error) { return "vps.example.com", nil },
		Lookup: func(_ context.Context, host string) ([]string, error) {
			h.lookups = append(h.lookups, host)
			return []string{h.addr}, nil
		},
		Latest:  func() (GatewaySample, bool) { return h.g, true },
		Applied: func() (netip.Addr, bool) { return h.applied, h.applied.IsValid() },
		Rewrite: func(_ context.Context, from, to netip.Addr) error {
			if h.g.TunnelUp() {
				t.Fatalf("rewrite called while the tunnel is up")
			}
			h.rewrites = append(h.rewrites, [2]netip.Addr{from, to})
			if h.fail == nil {
				h.applied = to
			}
			return h.fail
		},
		Now: func() time.Time { return h.now },
	})
	return h
}

func (h *addrHarness) round(s TunnelStatus) {
	h.now = h.now.Add(PathTunnelInterval)
	h.g = GatewaySample{At: h.now, Status: s}
	h.w.Step(context.Background())
}

func TestAddressWatchRemembersWhileUpAndRewritesWhenDown(t *testing.T) {
	h := newAddrHarness(t)
	h.round(TunnelUp)
	if got := h.w.Known(); got.String() != "203.0.113.5" {
		t.Fatalf("Known = %v", got)
	}
	// The name moves while the tunnel is still up: remembered, never rewritten.
	h.addr = "198.51.100.7"
	for range 12 {
		h.round(TunnelUp)
	}
	if len(h.rewrites) != 0 {
		t.Fatalf("rewritten while up: %v", h.rewrites)
	}
	if got := h.w.Known(); got.String() != "198.51.100.7" {
		t.Fatalf("Known after a minute up = %v", got)
	}
	// Old files on the edge count as up too.
	h.addr = "192.0.2.9"
	for range 7 {
		h.round(TunnelOldFiles)
	}
	if len(h.rewrites) != 0 {
		t.Fatalf("rewritten while up with old files: %v", h.rewrites)
	}
	if got := h.w.Known(); got.String() != "192.0.2.9" {
		t.Fatalf("Known with old files = %v", got)
	}
	// Down, and the name resolves elsewhere: one rewrite from the remembered address.
	h.addr = "198.51.100.100"
	h.round(TunnelDown)
	h.round(TunnelDown)
	if len(h.rewrites) != 1 || h.rewrites[0][0].String() != "192.0.2.9" {
		t.Fatalf("rewrites = %v", h.rewrites)
	}
	h.addr = "198.51.100.200"
	h.round(TunnelDown)
	if len(h.rewrites) != 2 || h.rewrites[1] != [2]netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("198.51.100.200")} {
		t.Fatalf("rewrites = %v", h.rewrites)
	}
	c, ok := h.w.Change()
	if !ok || !c.Rewritten || c.From.String() != "192.0.2.9" || c.To.String() != "198.51.100.200" || c.Name != "vps.example.com" {
		t.Fatalf("Change = %+v, %v", c, ok)
	}
	// Back up: the message goes.
	h.round(TunnelUp)
	if _, ok := h.w.Change(); ok {
		t.Fatal("the change outlived the tunnel coming back")
	}
	for _, l := range h.lookups {
		if l != "vps.example.com" {
			t.Fatalf("looked up %q", l)
		}
	}
}

func TestAddressWatchOnlyActsOnTimeouts(t *testing.T) {
	h := newAddrHarness(t)
	h.addr = "198.51.100.7"
	for _, s := range []TunnelStatus{TunnelNoInterface, TunnelUnknown, TunnelUp, TunnelOldFiles} {
		h.round(s)
	}
	if len(h.rewrites) != 0 {
		t.Fatalf("rewrites = %v", h.rewrites)
	}
}

func TestAddressWatchUsesAppliedBeforeTheTunnelIsUp(t *testing.T) {
	h := newAddrHarness(t)
	h.addr = "198.51.100.7"
	h.round(TunnelDown)
	if len(h.rewrites) != 1 || h.rewrites[0][0] != netip.MustParseAddr("203.0.113.5") {
		t.Fatalf("rewrites = %v", h.rewrites)
	}
	// Same address as applied: nothing to do.
	h = newAddrHarness(t)
	h.round(TunnelDown)
	if len(h.rewrites) != 0 {
		t.Fatalf("rewrites = %v", h.rewrites)
	}
}

func TestAddressWatchStaleAndRepeatedRounds(t *testing.T) {
	h := newAddrHarness(t)
	h.addr = "198.51.100.7"
	h.g = GatewaySample{At: h.now.Add(-time.Hour), Status: TunnelDown}
	h.w.Step(context.Background())
	if len(h.rewrites) != 0 || len(h.lookups) != 0 {
		t.Fatalf("acted on a stale round: %v %v", h.rewrites, h.lookups)
	}
	h.round(TunnelDown)
	n := len(h.lookups)
	h.w.Step(context.Background()) // the same round again
	if len(h.lookups) != n {
		t.Fatal("acted twice on one round")
	}
}

func TestAddressWatchRetriesAFailedRewrite(t *testing.T) {
	h := newAddrHarness(t)
	h.addr = "198.51.100.7"
	h.fail = errors.New("pending changes")
	h.round(TunnelDown)
	h.round(TunnelDown)
	if len(h.rewrites) != 1 {
		t.Fatalf("retried within a minute: %v", h.rewrites)
	}
	c, _ := h.w.Change()
	if c.Rewritten || c.Err == nil {
		t.Fatalf("Change = %+v", c)
	}
	h.fail = nil
	for range 6 {
		h.round(TunnelDown)
	}
	if len(h.rewrites) != 2 {
		t.Fatalf("rewrites = %v", h.rewrites)
	}
	if c, _ := h.w.Change(); !c.Rewritten {
		t.Fatalf("Change = %+v", c)
	}
}

func TestAddressWatchRefusesUnusableAddresses(t *testing.T) {
	h := newAddrHarness(t)
	h.addr = "127.0.0.1"
	h.round(TunnelDown)
	if len(h.rewrites) != 0 {
		t.Fatalf("rewrites = %v", h.rewrites)
	}
}
