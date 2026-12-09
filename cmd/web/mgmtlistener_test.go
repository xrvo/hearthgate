package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

// pipeListener hands out the server ends of pipes, each with the local and
// remote addresses the test gives it.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   *sync.Once
}

func (l pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// Close ends Accept, so http.Server.Close, which waits for Serve, returns.
func (l pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}
func (l pipeListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4zero, Port: 8484} }

type localConn struct {
	net.Conn
	local  net.Addr
	remote net.Addr
}

func (c localConn) LocalAddr() net.Addr  { return c.local }
func (c localConn) RemoteAddr() net.Addr { return c.remote }

type rawAddr string

func (a rawAddr) Network() string { return "tcp" }
func (a rawAddr) String() string  { return string(a) }

// dial connects a client to l as if it arrived on local from a LAN peer.
func (l pipeListener) dial(local string) net.Conn {
	return l.dialFrom(local, "172.18.0.10:54321")
}

// dialFrom connects a client to l with explicit local and remote TCP addresses.
func (l pipeListener) dialFrom(local, remote string) net.Conn {
	return l.dialAddr(
		net.TCPAddrFromAddrPort(netip.MustParseAddrPort(local)),
		net.TCPAddrFromAddrPort(netip.MustParseAddrPort(remote)),
	)
}

func (l pipeListener) dialAddr(local, remote net.Addr) net.Conn {
	client, server := net.Pipe()
	l.conns <- localConn{server, local, remote}
	return client
}

func mgmtTestRequest(c net.Conn) (string, error) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	defer c.Close()
	go io.WriteString(c, "GET / HTTP/1.1\r\nHost: hearthgate\r\nConnection: close\r\n\r\n")
	b, err := io.ReadAll(bufio.NewReader(c))
	return string(b), err
}

// CM2 / SR8 / CY9: connections from mgmt, DMZ or link-local peers, or with an
// unparseable peer, are closed before TLS or HTTP, whichever local address
// they reached; any other peer is served, on the mgmt address too (Docker
// Desktop forwards the published port there at random, CY8).
func TestRefuseMgmt(t *testing.T) {
	ln := pipeListener{conns: make(chan net.Conn, 4), closed: make(chan struct{}), once: &sync.Once{}}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "served") })}
	go srv.Serve(refuseMgmt(ln))
	defer srv.Close()

	// Refused peers, on the LAN address (weak host model) and on the mgmt address.
	for _, local := range []string{"172.18.0.3:8484", "10.210.2.129:8484", "[::ffff:10.210.2.129]:8484"} {
		for _, remote := range []string{
			"10.210.2.130:54321",
			"10.210.2.1:54321", // the host, by its mgmt bridge address
			"[::ffff:10.210.2.130]:54321",
			"10.210.1.130:54321",
			"[::ffff:10.210.1.130]:54321",
			"[fe80::2%eth0]:54321",
			"[fe80::2]:54321",
			"169.254.1.20:54321",
			"[::ffff:169.254.1.20]:54321",
		} {
			if got, err := mgmtTestRequest(ln.dialFrom(local, remote)); got != "" {
				t.Errorf("%s <- %s: served %q (%v)", local, remote, got, err)
			}
		}
	}

	// Unparseable or missing peer addresses fail closed.
	validLAN := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("172.18.0.3:8484"))
	badCases := []struct {
		name   string
		remote net.Addr
	}{
		{"bad remote string", rawAddr("pipe")},
		{"nil remote", nil},
		{"typed nil remote TCPAddr", (*net.TCPAddr)(nil)},
		{"empty remote TCPAddr IP", &net.TCPAddr{Port: 54321}},
		{"string link-local remote", rawAddr("[fe80::2%eth0]:54321")},
		{"string mgmt remote", rawAddr("10.210.2.130:54321")},
	}
	for _, tc := range badCases {
		if got, err := mgmtTestRequest(ln.dialAddr(validLAN, tc.remote)); got != "" {
			t.Errorf("%s: served %q (%v)", tc.name, got, err)
		}
	}

	// CY9: a LAN peer is served whichever local address it reached, the mgmt
	// address included (Docker Desktop's forward from 192.168.65.1, a LAN
	// client, the lan gateway).
	for _, local := range []string{
		"172.18.0.3:8484", "10.210.2.129:8484", "[::ffff:10.210.2.129]:8484",
		"10.210.1.3:8484", "10.210.3.1:8484", "[fd00::3]:8484",
	} {
		for _, remote := range []string{"172.18.0.10:54321", "192.168.65.1:40000", "172.19.0.1:40001", "[::ffff:192.168.1.20]:40002"} {
			if got, err := mgmtTestRequest(ln.dialFrom(local, remote)); !strings.Contains(got, "served") {
				t.Errorf("%s <- %s: %q, %v; want it served", local, remote, got, err)
			}
		}
	}
	for _, pair := range [][2]string{
		{"127.0.0.1:8484", "127.0.0.1:54321"},
		{"[::1]:8484", "[::1]:54321"},
		{"[fd00::3]:8484", "[fd00::10]:54321"},
	} {
		if got, err := mgmtTestRequest(ln.dialFrom(pair[0], pair[1])); !strings.Contains(got, "served") {
			t.Errorf("%s <- %s: %q, %v; want it served", pair[0], pair[1], got, err)
		}
	}
	// The local address plays no part, even when it can't be read.
	for _, local := range []net.Addr{nil, rawAddr("pipe"), rawAddr("172.18.0.3:8484")} {
		if got, err := mgmtTestRequest(ln.dialAddr(local, rawAddr("172.18.0.10:54321"))); !strings.Contains(got, "served") {
			t.Errorf("local %v <- LAN peer: %q, %v; want it served", local, got, err)
		}
	}
}

// SR8 / CY9: a peer on any network of an interface carrying a
// config.MgmtSubnet address (such as an IPv6 ULA) or with that interface's
// zone is refused; a peer on another ULA is served, whatever it reached.
func TestRefuseMgmtInterfaceAddrsAndZones(t *testing.T) {
	ln := pipeListener{conns: make(chan net.Conn, 4), closed: make(chan struct{}), once: &sync.Once{}}
	wrapped := mgmtRefusingListener{
		Listener:     ln,
		mgmt:         netip.MustParsePrefix(config.MgmtSubnet),
		dmz:          netip.MustParsePrefix(config.DMZSubnet),
		mgmtPrefixes: []netip.Prefix{netip.MustParsePrefix("10.210.2.0/24"), netip.MustParsePrefix("fd00:2::/64")},
		mgmtZones:    map[string]struct{}{"eth1": {}, "7": {}},
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "served") })}
	go srv.Serve(wrapped)
	defer srv.Close()

	for _, pair := range [][2]string{
		{"[fd00::3]:8484", "[fd00:2::10]:54321"},
		{"[fd00:2::130]:8484", "[fd00:2::131]:54321"},
		{"[fd00::3]:8484", "[fd00::10%eth1]:54321"},
		{"[fd00::3]:8484", "[fd00::10%7]:54321"},
	} {
		if got, err := mgmtTestRequest(ln.dialFrom(pair[0], pair[1])); got != "" {
			t.Errorf("%s <- %s: served %q (%v)", pair[0], pair[1], got, err)
		}
	}
	for _, pair := range [][2]string{
		{"[fd00::3]:8484", "[fd00::10]:54321"},
		{"[fd00:2::130]:8484", "[fd00::10]:54321"},
		{"[fd00::3%eth1]:8484", "[fd00::10]:54321"},
	} {
		if got, err := mgmtTestRequest(ln.dialFrom(pair[0], pair[1])); !strings.Contains(got, "served") {
			t.Errorf("%s <- %s: %q, %v; want it served", pair[0], pair[1], got, err)
		}
	}
}

// CY9: interface addresses become their masked networks, whatever form the
// kernel reports them in.
func TestIfacePrefix(t *testing.T) {
	v4 := net.ParseIP("10.210.2.129") // 16-byte form
	for _, tc := range []struct {
		in   net.Addr
		want string
	}{
		{&net.IPNet{IP: v4, Mask: net.CIDRMask(24, 32)}, "10.210.2.0/24"},
		{&net.IPNet{IP: v4.To4(), Mask: net.CIDRMask(24, 32)}, "10.210.2.0/24"},
		{&net.IPNet{IP: v4, Mask: net.CIDRMask(120, 128)}, "10.210.2.0/24"},
		{&net.IPNet{IP: net.ParseIP("fd00:2::130"), Mask: net.CIDRMask(64, 128)}, "fd00:2::/64"},
		{&net.IPAddr{IP: v4}, "10.210.2.129/32"},
	} {
		got, ok := ifacePrefix(tc.in)
		if !ok || got.String() != tc.want {
			t.Errorf("ifacePrefix(%v) = %v, %v; want %s", tc.in, got, ok, tc.want)
		}
	}
	if _, ok := ifacePrefix(&net.IPNet{IP: v4, Mask: net.IPMask{0xff, 0, 0xff, 0}}); ok {
		t.Error("a non-canonical mask must not become a prefix")
	}
}
