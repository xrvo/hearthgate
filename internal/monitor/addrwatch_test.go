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

func (w *AddressWatch) knownAddr() netip.Addr {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.known
}

func TestAddressWatchRemembersWhileUpAndRewritesWhenDown(t *testing.T) {
	h := newAddrHarness(t)
	h.round(TunnelUp)
	if got := h.w.knownAddr(); got.String() != "203.0.113.5" {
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
	if got := h.w.knownAddr(); got.String() != "198.51.100.7" {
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
	if got := h.w.knownAddr(); got.String() != "192.0.2.9" {
		t.Fatalf("Known with old files = %v", got)
	}
	// Down, and the name resolves elsewhere: requires 2 consecutive matching
	// TunnelDown rounds before rewriting from the applied address.
	h.addr = "198.51.100.100"
	h.round(TunnelDown)
	if len(h.rewrites) != 0 {
		t.Fatalf("rewrote on a single TunnelDown: %v", h.rewrites)
	}
	h.round(TunnelDown)
	if len(h.rewrites) != 1 || h.rewrites[0][0].String() != "203.0.113.5" || h.rewrites[0][1].String() != "198.51.100.100" {
		t.Fatalf("rewrites = %v", h.rewrites)
	}
	// Moving again immediately is held back by the watch-wide AddressRetry
	// cooldown, then rewrites once AddressRetry has passed.
	h.addr = "198.51.100.200"
	h.round(TunnelDown)
	h.round(TunnelDown)
	if len(h.rewrites) != 1 {
		t.Fatalf("rewrote within watch-wide cooldown: %v", h.rewrites)
	}
	for range 4 {
		h.round(TunnelDown)
	}
	if len(h.rewrites) != 2 || h.rewrites[1] != [2]netip.Addr{netip.MustParseAddr("198.51.100.100"), netip.MustParseAddr("198.51.100.200")} {
		t.Fatalf("rewrites = %v", h.rewrites)
	}
	c, ok := h.w.Change()
	if !ok || !c.Rewritten || c.From.String() != "198.51.100.100" || c.To.String() != "198.51.100.200" || c.Name != "vps.example.com" {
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
	if len(h.rewrites) != 0 {
		t.Fatalf("rewrote on first TunnelDown: %v", h.rewrites)
	}
	h.round(TunnelDown)
	if len(h.rewrites) != 1 || h.rewrites[0][0] != netip.MustParseAddr("203.0.113.5") {
		t.Fatalf("rewrites = %v", h.rewrites)
	}
	// Same address as applied: nothing to do.
	h = newAddrHarness(t)
	h.round(TunnelDown)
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
	h.round(TunnelDown)
	if len(h.rewrites) != 1 {
		t.Fatalf("retried within a minute: %v", h.rewrites)
	}
	c, _ := h.w.Change()
	if c.Rewritten || c.Err == nil {
		t.Fatalf("Change = %+v", c)
	}
	h.fail = nil
	for range 5 {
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
	h.round(TunnelDown)
	if len(h.rewrites) != 0 {
		t.Fatalf("rewrites = %v", h.rewrites)
	}
}

// TestAddressWatchDebouncesSingleDown verifies SEC-29: a single transient
// TunnelDown (or alternating Down/Up or Down/NoInterface) never rewrites.
func TestAddressWatchDebouncesSingleDown(t *testing.T) {
	h := newAddrHarness(t)
	h.round(TunnelUp)
	h.addr = "198.51.100.7"
	for range 5 {
		h.round(TunnelDown)
		h.round(TunnelUp)
	}
	for range 5 {
		h.round(TunnelDown)
		h.round(TunnelNoInterface)
	}
	if len(h.rewrites) != 0 {
		t.Fatalf("transient single TunnelDown triggered rewrites: %v", h.rewrites)
	}
}

// TestAddressWatchFlappingDNSThrottled verifies SEC-29: round-robin / flapping
// A/B DNS neither confirms a rewrite when alternating every round nor bypasses
// the watch-wide AddressRetry cooldown when switching between IPs.
func TestAddressWatchFlappingDNSThrottled(t *testing.T) {
	h := newAddrHarness(t)
	h.round(TunnelUp)

	// Alternating A/B every round: never gets 2 consecutive matching IPs.
	for i := range 10 {
		if i%2 == 0 {
			h.addr = "198.51.100.10"
		} else {
			h.addr = "198.51.100.20"
		}
		h.round(TunnelDown)
	}
	if len(h.rewrites) != 0 {
		t.Fatalf("flapping A/B DNS triggered rewrites: %v", h.rewrites)
	}

	// Settle on A for 2 rounds -> 1 rewrite, then switch to B for 2 rounds
	// within AddressRetry -> throttled until AddressRetry passes.
	h.addr = "198.51.100.10"
	h.round(TunnelDown)
	h.round(TunnelDown)
	if len(h.rewrites) != 1 {
		t.Fatalf("expected 1 rewrite after 2 matching rounds, got %v", h.rewrites)
	}
	h.addr = "198.51.100.20"
	for range 5 { // 50s < AddressRetry (60s)
		h.round(TunnelDown)
	}
	if len(h.rewrites) != 1 {
		t.Fatalf("watch-wide cooldown failed to throttle switch to B: %v", h.rewrites)
	}
	h.round(TunnelDown) // 60s == AddressRetry
	if len(h.rewrites) != 2 || h.rewrites[1][1] != netip.MustParseAddr("198.51.100.20") {
		t.Fatalf("expected rewrite to B after cooldown, got %v", h.rewrites)
	}
}

// TestAddressWatchFlipABARecovery checks that an A -> B -> A DNS flip while
// the tunnel stays down rewrites back to A instead of staying wedged on B.
func TestAddressWatchFlipABARecovery(t *testing.T) {
	h := newAddrHarness(t)
	addrA := netip.MustParseAddr("203.0.113.5")
	addrB := netip.MustParseAddr("198.51.100.10")

	h.round(TunnelUp)
	if got := h.w.knownAddr(); got != addrA {
		t.Fatalf("known = %v, want %v", got, addrA)
	}

	// DNS moves A -> B while tunnel is down: rewrites A -> B.
	h.addr = addrB.String()
	h.round(TunnelDown)
	h.round(TunnelDown)
	if len(h.rewrites) != 1 || h.rewrites[0] != [2]netip.Addr{addrA, addrB} {
		t.Fatalf("first rewrite = %v, want [%v -> %v]", h.rewrites, addrA, addrB)
	}
	if got := h.w.knownAddr(); got != addrB {
		t.Fatalf("known after rewrite to B = %v, want %v", got, addrB)
	}

	// DNS flips back B -> A while tunnel is still down: after AddressRetry,
	// rewrites B -> A instead of comparing A == A and staying wedged on B.
	h.addr = addrA.String()
	for range 6 { // 60s == AddressRetry
		h.round(TunnelDown)
	}
	if len(h.rewrites) != 2 || h.rewrites[1] != [2]netip.Addr{addrB, addrA} {
		t.Fatalf("second rewrite = %v, want [%v -> %v]", h.rewrites, addrB, addrA)
	}
	if h.applied != addrA || h.w.knownAddr() != addrA {
		t.Fatalf("after A->B->A: applied=%v known=%v, want %v", h.applied, h.w.knownAddr(), addrA)
	}
	c, ok := h.w.Change()
	if !ok || !c.Rewritten || c.From != addrB || c.To != addrA {
		t.Fatalf("Change = %+v, %v", c, ok)
	}
}

// TestAddressWatchBackwardClockReResolves checks that a backward clock jump
// does not stall DNS re-resolution behind AddressKeep.
func TestAddressWatchBackwardClockReResolves(t *testing.T) {
	h := newAddrHarness(t)
	h.round(TunnelUp)
	if got := h.w.knownAddr(); got.String() != "203.0.113.5" {
		t.Fatalf("known = %v", got)
	}

	// Clock jumps backward 5 minutes while DNS moves to a new IP.
	h.now = h.now.Add(-5 * time.Minute)
	h.addr = "198.51.100.77"
	h.round(TunnelUp)
	if got := h.w.knownAddr(); got.String() != "198.51.100.77" {
		t.Fatalf("known after backward clock jump = %v, want 198.51.100.77", got)
	}
}

// TestAddressWatchRewritesWhenDNSMovedBeforeTunnelDropped checks that if DNS
// updates from A to B while the latest sample is still TunnelUp (updating
// w.known to B after AddressKeep), dropping the tunnel still rewrites wg0.conf
// from the applied IP (A) to B instead of wedging on known == B.
func TestAddressWatchRewritesWhenDNSMovedBeforeTunnelDropped(t *testing.T) {
	h := newAddrHarness(t)
	addrA := netip.MustParseAddr("203.0.113.5")
	addrB := netip.MustParseAddr("198.51.100.61")

	h.round(TunnelUp)
	// DNS updates to B before the tunnel probe notices the drop, after AddressKeep.
	h.addr = addrB.String()
	h.now = h.now.Add(AddressKeep)
	h.round(TunnelUp)
	if got := h.w.knownAddr(); got != addrB {
		t.Fatalf("known = %v, want %v", got, addrB)
	}
	if len(h.rewrites) != 0 {
		t.Fatalf("rewrote while tunnel was up: %v", h.rewrites)
	}

	// Now the tunnel drops: Applied() is still A, so two TunnelDown rounds must
	// rewrite A -> B.
	h.round(TunnelDown)
	h.round(TunnelDown)
	if len(h.rewrites) != 1 || h.rewrites[0] != [2]netip.Addr{addrA, addrB} {
		t.Fatalf("rewrites = %v, want [%v -> %v]", h.rewrites, addrA, addrB)
	}
	if h.applied != addrB {
		t.Fatalf("applied = %v, want %v", h.applied, addrB)
	}
}
