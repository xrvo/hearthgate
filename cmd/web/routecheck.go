// Ticket DK3: Hearthgate's own default route. The compose file doesn't pin it
// (gw_priority and interface_name need Docker 28.1 and a recent Compose):
// Docker takes it from the network whose name sorts first, hearthgate-lan. If
// it lands on hearthgate-mgmt instead, or there is none, the start-up log says
// so and the Dashboard shows the "route-notice" template
// (templates/partials/routecheck.tmpl).

package main

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/xrvo/hearthgate/internal/config"
)

// lanNetwork is the name of the UI's own network in docker-compose.yml.
const lanNetwork = "hearthgate-lan"

// routeView is the notice's data: present only when the route is wrong.
type routeView struct {
	None  bool   // no IPv4 default route at all
	Iface string // the default route's interface, when on mgmt
	Addr  string // its address on mgmt
	Lan   string // network names, for the text
	Mgmt  string
}

// message is the start-up log line for v.
func (v *routeView) message() string {
	if v.None {
		return "Warning: Hearthgate has no default route, so it can't reach the VPS or GitHub. Recreate it: docker compose up -d --force-recreate hearthgate"
	}
	return "Warning: Hearthgate's default route is on " + v.Mgmt + " (" + v.Iface + ", " + v.Addr + "), not " + v.Lan +
		", so replies to the UI's published port may leave the wrong way. Recreate it: docker compose up -d --force-recreate hearthgate. If it stays, report it with the output of docker version."
}

// checkRoute reads the kernel's IPv4 routing table (the text of
// /proc/net/route) and returns the notice, or nil when the default route is
// fine. addrs lists an interface's addresses.
func checkRoute(table string, addrs func(iface string) ([]netip.Prefix, error)) *routeView {
	v := &routeView{Lan: lanNetwork, Mgmt: config.MgmtNetwork}
	iface := defaultRouteIface(table)
	if iface == "" {
		v.None = true
		return v
	}
	ps, err := addrs(iface)
	if err != nil {
		return nil // can't tell: say nothing rather than guess
	}
	mgmt := netip.MustParsePrefix(config.MgmtSubnet)
	for _, p := range ps {
		if mgmt.Contains(p.Addr()) {
			v.Iface, v.Addr = iface, p.Addr().String()
			return v
		}
	}
	return nil
}

// defaultRouteIface is the interface of the IPv4 default route with the lowest
// metric in a /proc/net/route table, or "" when there is none. Columns: Iface
// Destination Gateway Flags RefCnt Use Metric Mask ..., hex, with a header line.
func defaultRouteIface(table string) string {
	best, bestMetric := "", -1
	sc := bufio.NewScanner(strings.NewReader(table))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		if err != nil || flags&1 == 0 { // RTF_UP
			continue
		}
		metric, err := strconv.Atoi(f[6])
		if err != nil {
			continue
		}
		if bestMetric < 0 || metric < bestMetric {
			best, bestMetric = f[0], metric
		}
	}
	return best
}

// ownRoute is checkRoute on this process's network namespace; nil when the
// table can't be read (not Linux).
func ownRoute() *routeView {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil
	}
	return checkRoute(string(b), interfaceAddrs)
}

func interfaceAddrs(name string) ([]netip.Prefix, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	as, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	var ps []netip.Prefix
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				ones, _ := n.Mask.Size()
				ps = append(ps, netip.PrefixFrom(ip.Unmap(), ones))
			}
		}
	}
	return ps, nil
}
