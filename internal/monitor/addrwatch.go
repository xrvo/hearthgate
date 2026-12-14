// The changed-address watch: home's Endpoint is the IP Hearthgate resolved
// from the VPS name, so when the VPS moves, home keeps knocking on the old
// address. Each probe round the watch resolves the stored name: while the
// tunnel is up it remembers the address; when gateway:45899 times out and the
// name now resolves elsewhere, it asks Rewrite to put the new IP into home's
// wg0.conf, and keeps the change for the Dashboard ("the VPS's address changed
// from A to B", which home WireGuard picks up by itself). Nothing is rewritten
// while the tunnel is up, and the only name it looks up is the one in the
// validated settings.

package monitor

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/internal/project"
)

const (
	// AddressKeep is how long an address resolved while the tunnel is up
	// stands before the watch looks the name up again.
	AddressKeep = time.Minute
	// AddressRetry is the watch-wide cooldown between rewrite attempts
	// (whether the previous attempt failed or DNS moved to another IP).
	AddressRetry = time.Minute
	// addressDownConfirm is how many consecutive TunnelDown rounds resolving
	// the same new IP are required before triggering a rewrite.
	addressDownConfirm = 2
)

// AddressChange is a VPS address change the watch saw while the tunnel was
// down.
type AddressChange struct {
	Name      string     // the VPS name, as in the settings
	From, To  netip.Addr // the address home used, and the one the name resolves to now
	At        time.Time  // when the watch last acted on it
	Rewritten bool       // home's wg0.conf holds To
	Err       error      // why it wasn't rewritten, when not
}

// AddressWatchOptions configure NewAddressWatch.
type AddressWatchOptions struct {
	// Name is edge.address from the validated settings; "" or an error
	// stops the round.
	Name func() (string, error)
	// Lookup resolves Name through project.ResolveEndpoint; nil is the
	// system resolver.
	Lookup project.Lookup
	// Latest is the newest probe round (Reader.LatestGateway).
	Latest func() (GatewaySample, bool)
	// Applied is the IP home's wg0.conf was last written with
	// (vps-ip.json), preferred as "from" so DNS moving before the tunnel
	// drops cannot poison the baseline and block a rewrite.
	Applied func() (netip.Addr, bool)
	// Rewrite puts to into home's wg0.conf. It is called only while the
	// latest probe round timed out.
	Rewrite func(ctx context.Context, from, to netip.Addr) error
	Now     func() time.Time     // default time.Now
	Logf    func(string, ...any) // may be nil
}

// AddressWatch watches for VPS IP changes while the tunnel is down. Make one
// with NewAddressWatch; Run it, or call Step once per probe round.
type AddressWatch struct {
	o AddressWatchOptions

	mu          sync.Mutex
	seen        time.Time  // At of the last round acted on
	name        string     // the name known and change belong to
	known       netip.Addr // resolved while the tunnel was up
	resolvedAt  time.Time
	downCount   int        // consecutive TunnelDown rounds resolving pendingTo
	pendingTo   netip.Addr // candidate new IP being confirmed across down rounds
	lastRewrite time.Time  // At of the last Rewrite attempt (watch-wide cooldown)
	change      *AddressChange
}

// NewAddressWatch builds a watch with o.
func NewAddressWatch(o AddressWatchOptions) *AddressWatch {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	return &AddressWatch{o: o}
}

// Change is the change seen since the tunnel was last up, if any.
func (w *AddressWatch) Change() (AddressChange, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.change == nil {
		return AddressChange{}, false
	}
	return *w.change, true
}

// Run calls Step every PathTunnelInterval until ctx ends.
func (w *AddressWatch) Run(ctx context.Context) {
	t := time.NewTicker(PathTunnelInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			w.Step(ctx)
		}
	}
}

// Step acts on the newest probe round, once per round: a stale round, or
// one already seen, does nothing.
func (w *AddressWatch) Step(ctx context.Context) {
	if w.o.Latest == nil || w.o.Name == nil {
		return
	}
	g, ok := w.o.Latest()
	now := w.o.Now()
	if !ok || Stale(g.At, now, GatewayStatusInterval) {
		return
	}
	w.mu.Lock()
	if g.At.Equal(w.seen) {
		w.mu.Unlock()
		return
	}
	w.seen = g.At
	w.mu.Unlock()

	name, err := w.o.Name()
	if err != nil || name == "" {
		return
	}
	w.mu.Lock()
	if name != w.name { // another VPS name: nothing known about it
		w.name, w.known, w.resolvedAt, w.change = name, netip.Addr{}, time.Time{}, nil
		w.downCount, w.pendingTo, w.lastRewrite = 0, netip.Addr{}, time.Time{}
	}
	known, resolvedAt := w.known, w.resolvedAt
	w.mu.Unlock()

	switch {
	case g.TunnelUp():
		w.mu.Lock()
		w.change = nil // the tunnel is back: the message goes
		w.downCount, w.pendingTo = 0, netip.Addr{}
		w.mu.Unlock()
		if known.IsValid() && !now.Before(resolvedAt) && now.Sub(resolvedAt) < AddressKeep {
			return
		}
		r, err := project.ResolveEndpoint(ctx, w.o.Lookup, name)
		if err != nil {
			return
		}
		w.mu.Lock()
		if w.name == name {
			w.known, w.resolvedAt = r.IP, now
		}
		w.mu.Unlock()

	case g.Status == TunnelDown:
		w.down(ctx, name, known, now)

	default:
		w.mu.Lock()
		w.downCount, w.pendingTo = 0, netip.Addr{}
		w.mu.Unlock()
	}
}

// down handles a round in which 45899 timed out.
func (w *AddressWatch) down(ctx context.Context, name string, known netip.Addr, now time.Time) {
	resetDebounce := func() {
		w.mu.Lock()
		w.downCount, w.pendingTo = 0, netip.Addr{}
		w.mu.Unlock()
	}
	r, err := project.ResolveEndpoint(ctx, w.o.Lookup, name)
	if err != nil {
		resetDebounce()
		return
	}
	to := r.IP
	var from netip.Addr
	if w.o.Applied != nil {
		from, _ = w.o.Applied()
	}
	if !from.IsValid() {
		from = known
	}
	if !from.IsValid() || to == from {
		resetDebounce()
		return
	}
	w.mu.Lock()
	if w.name != name {
		w.mu.Unlock()
		return
	}
	if w.pendingTo == to {
		w.downCount++
	} else {
		w.pendingTo = to
		w.downCount = 1
	}
	confirmed := w.downCount >= addressDownConfirm
	prev := w.change
	lastRewrite := w.lastRewrite
	w.mu.Unlock()
	if !confirmed {
		return
	}
	if prev != nil && prev.To == to && prev.From == from && prev.Rewritten {
		return
	}
	if !lastRewrite.IsZero() && !now.Before(lastRewrite) && now.Sub(lastRewrite) < AddressRetry {
		return
	}
	if w.o.Rewrite == nil {
		return
	}
	err = w.o.Rewrite(ctx, from, to)
	if ctx.Err() != nil {
		return
	}
	c := &AddressChange{Name: name, From: from, To: to, At: now, Rewritten: err == nil, Err: err}
	if err == nil {
		w.o.Logf("the VPS address %s moved from %s to %s: home's wg0.conf now uses %s, which home WireGuard picks up by itself", name, from, to, to)
	} else if prev == nil || prev.Err == nil || prev.Err.Error() != err.Error() {
		w.o.Logf("the VPS address %s moved from %s to %s, and home's wg0.conf wasn't rewritten: %v", name, from, to, err)
	}
	w.mu.Lock()
	if w.name == name {
		w.lastRewrite = now
		w.change = c
		if err == nil {
			w.known = to
			w.resolvedAt = now
			w.downCount, w.pendingTo = 0, netip.Addr{}
		}
	}
	w.mu.Unlock()
}
