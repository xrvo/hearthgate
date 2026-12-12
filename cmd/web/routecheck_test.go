package main

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

const routeHeader = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"

// A table as Docker leaves it: default via the gateway of eth0's network.
func routeTable(defaults ...string) string {
	t := routeHeader
	for _, d := range defaults {
		t += d + "\n"
	}
	return t + "eth0\t000013AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n" +
		"eth1\t0002D20A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
}

func fakeAddrs(m map[string]string) func(string) ([]netip.Prefix, error) {
	return func(iface string) ([]netip.Prefix, error) {
		p, ok := m[iface]
		if !ok {
			return nil, errors.New("no such interface")
		}
		return []netip.Prefix{netip.MustParsePrefix(p)}, nil
	}
}

func TestDefaultRouteIface(t *testing.T) {
	for name, tc := range map[string]struct{ table, want string }{
		"eth0":           {routeTable("eth0\t00000000\t010013AC\t0003\t0\t0\t0\t00000000\t0\t0\t0"), "eth0"},
		"eth1":           {routeTable("eth1\t00000000\t8002D20A\t0003\t0\t0\t0\t00000000\t0\t0\t0"), "eth1"},
		"lowest metric":  {routeTable("eth1\t00000000\t8002D20A\t0003\t0\t0\t20\t00000000\t0\t0\t0", "eth0\t00000000\t010013AC\t0003\t0\t0\t10\t00000000\t0\t0\t0"), "eth0"},
		"down skipped":   {routeTable("eth1\t00000000\t8002D20A\t0002\t0\t0\t0\t00000000\t0\t0\t0"), ""},
		"none":           {routeTable(), ""},
		"empty":          {"", ""},
		"garbage fields": {routeHeader + "eth0\t00000000\tzz\tzz\t0\t0\tx\t00000000\n", ""},
	} {
		if got := defaultRouteIface(tc.table); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestCheckRoute(t *testing.T) {
	addrs := fakeAddrs(map[string]string{"eth0": "172.19.0.2/16", "eth1": "10.210.2.129/24"})
	onLan := routeTable("eth0\t00000000\t010013AC\t0003\t0\t0\t0\t00000000\t0\t0\t0")
	onMgmt := routeTable("eth1\t00000000\t8002D20A\t0003\t0\t0\t0\t00000000\t0\t0\t0")

	if v := checkRoute(onLan, addrs); v != nil {
		t.Errorf("default on lan: got %+v, want no notice", v)
	}
	v := checkRoute(onMgmt, addrs)
	if v == nil || v.None || v.Iface != "eth1" || v.Addr != "10.210.2.129" || v.Lan != "hearthgate-lan" || v.Mgmt != "hearthgate-mgmt" {
		t.Fatalf("default on mgmt: got %+v", v)
	}
	if m := v.message(); !strings.Contains(m, "hearthgate-mgmt (eth1, 10.210.2.129), not hearthgate-lan") || !strings.Contains(m, "--force-recreate hearthgate") {
		t.Errorf("message: %s", m)
	}
	if v := checkRoute(routeTable(), addrs); v == nil || !v.None || !strings.Contains(v.message(), "no default route") {
		t.Errorf("no default route: got %+v", v)
	}
	if v := checkRoute(onMgmt, fakeAddrs(nil)); v != nil {
		t.Errorf("unreadable addresses: got %+v, want no notice", v)
	}
}

// The Dashboard shows the notice only when the route was wrong at start.
func TestRouteNotice(t *testing.T) {
	h := newHarness(t)
	markSetUp(t, h.s) // UX3
	token := h.claim()
	if body := h.get("/", token).Body.String(); strings.Contains(body, "default route") {
		t.Fatal("notice with the route fine")
	}
	h.s.route = &routeView{Iface: "eth1", Addr: "10.210.2.129", Lan: lanNetwork, Mgmt: "hearthgate-mgmt"}
	body := h.get("/", token).Body.String()
	for _, want := range []string{"default route is on hearthgate-mgmt, not hearthgate-lan", "eth1 (10.210.2.129)", "docker compose up -d --force-recreate hearthgate"} {
		if !strings.Contains(body, want) {
			t.Errorf("notice lacks %q", want)
		}
	}
	h.s.route = &routeView{None: true}
	if body := h.get("/", token).Body.String(); !strings.Contains(body, "Hearthgate has no default route.") {
		t.Error("no-route notice missing")
	}
}
