package monitor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestUIReachRule(t *testing.T) {
	want := []string{
		"iptables -I DOCKER-USER -s 10.210.1.0/24,10.210.2.0/24 -p tcp -m conntrack --ctorigdstport 8484 --ctdir ORIGINAL -j DROP",
		"iptables -I INPUT -s 10.210.1.0/24,10.210.2.0/24 -p tcp --dport 8484 -j DROP",
	}
	if fmt.Sprintf("%q", UIReachRules) != fmt.Sprintf("%q", want) {
		t.Errorf("rules\n got %q\nwant %q", UIReachRules, want)
	}
}

// README's nftables commands, which tests/e2e/dind.sh nftables verifies.
func TestUIReachNftRules(t *testing.T) {
	want := []string{
		"nft add table ip hearthgate",
		"nft add chain ip hearthgate forward '{ type filter hook forward priority filter; policy accept; }'",
		"nft add rule ip hearthgate forward ip saddr '{ 10.210.1.0/24, 10.210.2.0/24 }' meta l4proto tcp ct original proto-dst 8484 ct direction original drop",
	}
	if fmt.Sprintf("%q", UIReachNftRules) != fmt.Sprintf("%q", want) {
		t.Errorf("nft rules\n got %q\nwant %q", UIReachNftRules, want)
	}
}

func TestUIReachTargets(t *testing.T) {
	got := fmt.Sprint(UIReachTargets())
	if want := "[10.210.2.128:8484 10.210.2.1:8484]"; got != want {
		t.Errorf("targets %s, want %s", got, want)
	}
}

func TestMgmtAddr(t *testing.T) {
	ipnet := func(s string) *net.IPNet {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	addrs := []net.Addr{ipnet("127.0.0.1/8"), ipnet("172.18.0.5/16"), ipnet("fe80::1/64"), ipnet("10.210.2.130/24")}
	if a, ok := MgmtAddr(addrs); !ok || a.String() != "10.210.2.130" {
		t.Errorf("MgmtAddr = %v, %v", a, ok)
	}
	if a, ok := MgmtAddr(addrs[:3]); ok {
		t.Errorf("no mgmt address, got %v", a)
	}
	// A 16-byte form of the IPv4 address still counts.
	if _, ok := MgmtAddr([]net.Addr{&net.IPNet{IP: net.ParseIP("10.210.2.200"), Mask: net.CIDRMask(24, 32)}}); !ok {
		t.Error("IPv4-in-IPv6 form not recognised")
	}
}

// fakeDial records each dial and connects to the addresses in open.
type fakeDial struct {
	mu    sync.Mutex
	open  map[netip.AddrPort]bool
	calls []string
}

func (f *fakeDial) dial(ctx context.Context, local netip.Addr, remote netip.AddrPort) (net.Conn, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := ctx.Deadline(); !ok {
		return nil, errors.New("dial without a deadline")
	}
	f.calls = append(f.calls, local.String()+">"+remote.String())
	if !f.open[remote] {
		return nil, errors.New("i/o timeout")
	}
	a, b := net.Pipe()
	b.Close()
	return a, nil
}

func (f *fakeDial) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func TestCheckUIReach(t *testing.T) {
	local := netip.MustParseAddr("10.210.2.130")
	targets := UIReachTargets()
	for _, tc := range []struct {
		name  string
		open  []netip.AddrPort
		reach bool
		calls int
	}{
		{"nothing answers", nil, false, 2},
		{"Docker 29 gateway", targets[:1], true, 1},
		{"older Docker gateway", targets[1:], true, 2},
	} {
		f := &fakeDial{open: map[netip.AddrPort]bool{}}
		for _, a := range tc.open {
			f.open[a] = true
		}
		res := CheckUIReach(context.Background(), f.dial, local, targets)
		if !res.Ran || res.Reachable != tc.reach || res.From != local || len(f.calls) != tc.calls {
			t.Errorf("%s: %+v after %v", tc.name, res, f.calls)
		}
		if tc.reach && res.Addr != tc.open[0] {
			t.Errorf("%s: Addr %v", tc.name, res.Addr)
		}
		for _, c := range f.calls {
			if !strings.HasPrefix(c, "10.210.2.130>") {
				t.Errorf("%s: dialed from another address: %s", tc.name, c)
			}
		}
	}
}

func TestUIReachWatch(t *testing.T) {
	var logs []string
	logf := func(f string, a ...any) { logs = append(logs, fmt.Sprintf(f, a...)) }
	f := &fakeDial{open: map[netip.AddrPort]bool{}}
	have := false
	clock := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	w := NewUIReachWatch(UIReachOptions{
		Dial:  f.dial,
		Local: func() (netip.Addr, bool) { return netip.MustParseAddr("10.210.2.130"), have },
		Now:   func() time.Time { return clock },
		Logf:  logf,
	})
	if (w.Last() != UIReachResult{}) {
		t.Fatalf("Last before a check: %+v", w.Last())
	}

	// Not on mgmt: nothing is dialed, one log line.
	if res := w.Check(context.Background()); res.Ran || res.Reachable || f.count() != 0 || !res.At.Equal(clock) {
		t.Fatalf("no mgmt address: %+v, %d dials", res, f.count())
	}
	w.Check(context.Background())
	if len(logs) != 1 {
		t.Fatalf("logs %q", logs)
	}

	// On mgmt, closed: no notice, no new log line.
	have = true
	if res := w.Check(context.Background()); !res.Ran || res.Reachable || len(logs) != 1 {
		t.Fatalf("closed: %+v, logs %q", res, logs)
	}
	// Open: Last says so, and a warning names the rule, once.
	f.open[UIReachTargets()[0]] = true
	w.Check(context.Background())
	w.Check(context.Background())
	if res := w.Last(); !res.Reachable || len(logs) != 2 || !strings.Contains(logs[1], "Block them on the Docker host: "+strings.Join(UIReachRules, " && ")+";") {
		t.Fatalf("open: %+v, logs %q", res, logs)
	}
	// And the nftables commands, as one line dind.sh can split.
	if !strings.HasSuffix(logs[1], "; with Docker's nftables firewall backend, instead: "+strings.Join(UIReachNftRules, " && ")) {
		t.Fatalf("open: no nftables commands at the end of %q", logs[1])
	}
	// Blocked again: cleared, with one line.
	f.open = map[netip.AddrPort]bool{}
	if res := w.Check(context.Background()); res.Reachable || len(logs) != 3 {
		t.Fatalf("blocked: %+v, logs %q", res, logs)
	}
}

func TestUIReachRun(t *testing.T) {
	f := &fakeDial{open: map[netip.AddrPort]bool{}}
	w := NewUIReachWatch(UIReachOptions{
		Dial:  f.dial,
		Local: func() (netip.Addr, bool) { return netip.MustParseAddr("10.210.2.130"), true },
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.run(ctx, 0, time.Millisecond); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for f.count() < 6 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if f.count() < 6 {
		t.Fatalf("%d dials in 5 s", f.count())
	}
	if UIReachInterval < time.Minute || UIReachInterval > 10*time.Minute {
		t.Errorf("UIReachInterval %v is not every few minutes", UIReachInterval)
	}
}

// DialFrom binds the source address and sends nothing.
func TestDialFromSendsNothing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			got <- err.Error()
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b, err := io.ReadAll(c)
		got <- fmt.Sprintf("%s %d %v", c.RemoteAddr().(*net.TCPAddr).IP, len(b), err)
	}()
	local := netip.MustParseAddr("127.0.0.1")
	res := CheckUIReach(context.Background(), DialFrom, local, []netip.AddrPort{netip.MustParseAddrPort(ln.Addr().String())})
	if !res.Reachable {
		t.Fatalf("%+v", res)
	}
	if s := <-got; s != "127.0.0.1 0 <nil>" {
		t.Errorf("server saw %q, want a connection from 127.0.0.1 with no bytes", s)
	}
	// A closed port is not reachable.
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := netip.MustParseAddrPort(ln2.Addr().String())
	ln2.Close()
	if res := CheckUIReach(context.Background(), DialFrom, local, []netip.AddrPort{addr}); res.Reachable || !res.Ran {
		t.Errorf("closed port: %+v", res)
	}
}
