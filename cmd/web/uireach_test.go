package main

import (
	"context"
	"errors"
	"html"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// CX1: the Dashboard shows the DOCKER-USER rule only when the last check
// connected.
func TestUIReachNotice(t *testing.T) {
	h := newHarness(t)
	token := h.claim()
	const rule = "iptables -I DOCKER-USER -s 10.210.1.0/24,10.210.2.0/24 -p tcp -m conntrack --ctorigdstport 8484 --ctdir ORIGINAL -j DROP"
	const input = "iptables -I INPUT -s 10.210.1.0/24,10.210.2.0/24 -p tcp --dport 8484 -j DROP" // DK9

	// No check running (a server without monitoring): no notice.
	if body := h.get("/", token).Body.String(); strings.Contains(body, "DOCKER-USER") {
		t.Fatal("notice without a check")
	}

	open := false
	dial := func(ctx context.Context, local netip.Addr, remote netip.AddrPort) (net.Conn, error) {
		if !open {
			return nil, errors.New("i/o timeout")
		}
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	h.s.uireach = monitor.NewUIReachWatch(monitor.UIReachOptions{
		Dial:  dial,
		Local: func() (netip.Addr, bool) { return netip.MustParseAddr("10.210.2.130"), true },
	})
	for _, tc := range []struct {
		name string
		open bool
	}{{"closed", false}, {"open", true}, {"blocked again", false}} {
		open = tc.open
		h.s.uireach.Check(context.Background())
		body := h.get("/", token).Body.String()
		if got := strings.Contains(body, rule) && strings.Contains(body, input); got != tc.open {
			t.Errorf("%s: rule shown %v", tc.name, got)
		}
		// CY5: and the nftables commands, one per line, escaped.
		for _, l := range monitor.UIReachNftRules {
			if got := strings.Contains(body, html.EscapeString(l)); got != tc.open {
				t.Errorf("%s: nft command %q shown %v", tc.name, l, got)
			}
		}
		if got := strings.Contains(body, "Docker Desktop"); got != tc.open {
			t.Errorf("%s: Docker Desktop caveat shown %v", tc.name, got)
		}
		if got := strings.Contains(body, "flush table ip hearthgate"); got != tc.open {
			t.Errorf("%s: nftables flush hint shown %v", tc.name, got)
		}
	}
	// Only the Dashboard carries it.
	open = true
	h.s.uireach.Check(context.Background())
	if body := h.get("/activity", token).Body.String(); strings.Contains(body, "DOCKER-USER") {
		t.Error("notice on Activity")
	}
}

// CX1: the check's connections reach the UI from the same address as the
// owner (hairpin traffic arrives as the lan gateway, CS1) and must not count
// against the login backoff.
func TestUIReachSkipsBackoff(t *testing.T) {
	h := newHarness(t)
	h.claim()
	ts := httptest.NewServer(h.s)
	target := netip.MustParseAddrPort(ts.Listener.Addr().String())
	const owner = "127.0.0.1"
	// The owner uses up every free failure from the checker's address.
	for i := 0; i < freeFailures; i++ {
		wantStatus(t, h.postFrom(owner+":5000", "wrong password!", nil), http.StatusForbidden)
	}
	for i := 0; i < 5; i++ {
		res := monitor.CheckUIReach(context.Background(), monitor.DialFrom, netip.MustParseAddr(owner), []netip.AddrPort{target})
		if !res.Reachable {
			t.Fatalf("check %d didn't connect: %+v", i, res)
		}
	}
	ts.Close()
	// Had any check counted, the next try would wait.
	wantRedirect(t, h.postFrom(owner+":6000", testPassword, nil), "/")
}
