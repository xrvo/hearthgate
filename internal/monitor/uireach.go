// The UI-reachable-from-apps check. Hairpin traffic from hearthgate-dmz and
// hearthgate-mgmt to the host's published UI port reaches the UI as the lan
// gateway, so the UI can't refuse it by source. Instead Hearthgate, which sits
// on mgmt, dials the host's published port from its own mgmt address every
// UIReachInterval: if that connects, apps on mgmt (and, by the same Docker
// behaviour, on dmz) can reach the UI, and the Dashboard shows the host rules
// that stop them: the DOCKER-USER rule for Docker's iptables backend and an
// nftables table for its nftables backend. Hearthgate has no Docker socket, so
// it can't tell which backend the host uses and gives both.
//
// The check is a bare TCP connect, closed at once: it sends no request, so it
// never reaches sign-in and can't count against the login backoff.

package monitor

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

const (
	UIReachInterval = 5 * time.Minute    // between checks
	UIReachFirst    = 30 * time.Second   // after start-up, before the first check
	UIReachTimeout  = PathConnectTimeout // per address dialed
)

// UIReachRules are the host rules the Dashboard shows when the check
// connects: they drop connections from dmz and mgmt to the published UI
// port. (iptables inserts one rule per source.) DOCKER-USER catches what
// Docker forwards; INPUT catches what Docker before 28 hands to docker-proxy
// instead, as it does for a container dialing the host's own address (DK9;
// tested on Docker 25.0 by tests/e2e/dind.sh with DIND_IMAGE).
var UIReachRules = []string{
	"iptables -I DOCKER-USER -s " + config.DMZSubnet + "," + config.MgmtSubnet +
		" -p tcp -m conntrack --ctorigdstport " + strconv.Itoa(config.UIPort) + " --ctdir ORIGINAL -j DROP",
	"iptables -I INPUT -s " + config.DMZSubnet + "," + config.MgmtSubnet + " -p tcp --dport " + strconv.Itoa(config.UIPort) + " -j DROP",
}

// uiReachRuleLine is UIReachRules as one shell line, for the log.
var uiReachRuleLine = strings.Join(UIReachRules, " && ")

// UIReachNftRules are the same rule for Docker's nftables firewall backend,
// which has no DOCKER-USER chain: a table of Hearthgate's own on the
// forward hook, whose drop holds whatever Docker's tables accept. Shell
// commands, one per line, as README gives them (tested on Docker 29.10.1 by
// tests/e2e/dind.sh nftables).
var UIReachNftRules = []string{
	"nft add table ip hearthgate",
	"nft add chain ip hearthgate forward '{ type filter hook forward priority filter; policy accept; }'",
	"nft add rule ip hearthgate forward ip saddr '{ " + config.DMZSubnet + ", " + config.MgmtSubnet + " }'" +
		" meta l4proto tcp ct original proto-dst " + strconv.Itoa(config.UIPort) + " ct direction original drop",
}

// uiReachNftLine is UIReachNftRules as one shell line, for the log.
var uiReachNftLine = strings.Join(UIReachNftRules, " && ")

// UIReachResult is the outcome of one check.
type UIReachResult struct {
	Ran       bool           // false: Hearthgate has no mgmt address, nothing was dialed
	Reachable bool           // a dial connected
	Addr      netip.AddrPort // the address that connected, when Reachable
	From      netip.Addr     // Hearthgate's mgmt address, when Ran
	At        time.Time
}

// UIReachDial opens a TCP connection from local to remote.
type UIReachDial func(ctx context.Context, local netip.Addr, remote netip.AddrPort) (net.Conn, error)

// DialFrom is the real UIReachDial: a TCP dial bound to local.
func DialFrom(ctx context.Context, local netip.Addr, remote netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0))}
	return d.DialContext(ctx, "tcp", remote.String())
}

// UIReachTargets are the host's addresses on mgmt with the published UI port:
// the first address of the network's ip_range (the gateway Docker gives a
// network with an ip_range: seen on 25.0 and 29) and of its subnet (Docker's
// usual gateway, kept in case an engine differs).
func UIReachTargets() []netip.AddrPort {
	rng := netip.MustParsePrefix(config.MgmtRange)
	sub := netip.MustParsePrefix(config.MgmtSubnet)
	return []netip.AddrPort{
		netip.AddrPortFrom(rng.Masked().Addr(), config.UIPort),
		netip.AddrPortFrom(sub.Masked().Addr().Next(), config.UIPort),
	}
}

// MgmtAddr picks Hearthgate's own address on mgmt from its interface
// addresses.
func MgmtAddr(addrs []net.Addr) (netip.Addr, bool) {
	sub := netip.MustParsePrefix(config.MgmtSubnet)
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if ip = ip.Unmap(); ok && sub.Contains(ip) {
			return ip, true
		}
	}
	return netip.Addr{}, false
}

// localMgmtAddr is MgmtAddr over this host's interfaces.
func localMgmtAddr() (netip.Addr, bool) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return netip.Addr{}, false
	}
	return MgmtAddr(addrs)
}

// CheckUIReach dials each target from local until one connects, closing it at
// once without sending anything.
func CheckUIReach(ctx context.Context, dial UIReachDial, local netip.Addr, targets []netip.AddrPort) UIReachResult {
	res := UIReachResult{Ran: true, From: local}
	for _, t := range targets {
		dctx, cancel := context.WithTimeout(ctx, UIReachTimeout)
		c, err := dial(dctx, local, t)
		cancel()
		if err == nil {
			c.Close()
			res.Reachable, res.Addr = true, t
			return res
		}
		if ctx.Err() != nil {
			break
		}
	}
	return res
}

// UIReachWatch runs the check every UIReachInterval and keeps the last result.
// The zero value is not ready: use NewUIReachWatch.
type UIReachWatch struct {
	dial    UIReachDial
	local   func() (netip.Addr, bool)
	targets []netip.AddrPort
	now     func() time.Time
	logf    func(string, ...any)

	mu   sync.Mutex
	last UIReachResult
}

// UIReachOptions replace the real dialer, interface lookup and clock (tests).
type UIReachOptions struct {
	Dial    UIReachDial               // default DialFrom
	Local   func() (netip.Addr, bool) // default: this host's mgmt address
	Targets []netip.AddrPort          // default UIReachTargets()
	Now     func() time.Time          // default time.Now
	Logf    func(string, ...any)      // a line when the result changes; may be nil
}

// NewUIReachWatch builds a watch; Run starts it.
func NewUIReachWatch(o UIReachOptions) *UIReachWatch {
	w := &UIReachWatch{dial: o.Dial, local: o.Local, targets: o.Targets, now: o.Now, logf: o.Logf}
	if w.dial == nil {
		w.dial = DialFrom
	}
	if w.local == nil {
		w.local = localMgmtAddr
	}
	if w.targets == nil {
		w.targets = UIReachTargets()
	}
	if w.now == nil {
		w.now = time.Now
	}
	if w.logf == nil {
		w.logf = func(string, ...any) {}
	}
	return w
}

// Last is the latest result; the zero value before the first check.
func (w *UIReachWatch) Last() UIReachResult {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.last
}

// Check runs one check now and keeps its result.
func (w *UIReachWatch) Check(ctx context.Context) UIReachResult {
	var res UIReachResult
	if local, ok := w.local(); ok {
		res = CheckUIReach(ctx, w.dial, local, w.targets)
	}
	res.At = w.now()
	w.mu.Lock()
	prev := w.last
	w.last = res
	w.mu.Unlock()
	switch {
	case res.Reachable && !prev.Reachable:
		// tests/e2e/dind.sh reads the commands back from this line.
		w.logf("WARNING: the UI's published port answers at %s from Hearthgate's mgmt address %s, so apps on %s and %s can reach it. Block them on the Docker host: %s; with Docker's nftables firewall backend, instead: %s",
			res.Addr, res.From, config.DMZNetwork, config.MgmtNetwork, uiReachRuleLine, uiReachNftLine)
	case !res.Reachable && prev.Reachable:
		w.logf("the UI's published port no longer answers from Hearthgate's mgmt address")
	case !res.Ran && prev.At.IsZero():
		w.logf("UI reachability check: Hearthgate has no address on %s %s; not checking", config.MgmtNetwork, config.MgmtSubnet)
	}
	return res
}

// Run checks after UIReachFirst, then every UIReachInterval, until ctx ends.
func (w *UIReachWatch) Run(ctx context.Context) {
	w.run(ctx, UIReachFirst, UIReachInterval)
}

func (w *UIReachWatch) run(ctx context.Context, first, every time.Duration) {
	t := time.NewTimer(first)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		w.Check(ctx)
		t.Reset(every)
	}
}
