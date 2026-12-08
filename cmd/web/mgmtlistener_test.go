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

// CM2 / SR8: connections arriving on mgmt or link-local addresses, from mgmt,
// DMZ, or link-local peers (weak-host-model bypass), or with unparseable
// addresses are closed before TLS or HTTP; LAN and loopback clients are served.
func TestRefuseMgmt(t *testing.T) {
	ln := pipeListener{conns: make(chan net.Conn, 4), closed: make(chan struct{}), once: &sync.Once{}}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "served") })}
	go srv.Serve(refuseMgmt(ln))
	defer srv.Close()

	// Refused local addresses: mgmt IPv4, IPv4-mapped mgmt, IPv6 & IPv4 link-local.
	for _, local := range []string{
		"10.210.2.130:8484",
		"10.210.2.2:8484",
		"[::ffff:10.210.2.200]:8484",
		"[fe80::1%eth0]:8484",
		"[fe80::1]:8484",
		"169.254.1.10:8484",
		"[::ffff:169.254.1.10]:8484",
	} {
		if got, err := mgmtTestRequest(ln.dial(local)); got != "" {
			t.Errorf("arriving on %s: served %q (%v)", local, got, err)
		}
	}

	// Refused remote addresses even when targeting the UI's LAN address
	// (weak-host-model bypass from mgmt/DMZ or link-local).
	for _, remote := range []string{
		"10.210.2.130:54321",
		"[::ffff:10.210.2.130]:54321",
		"10.210.1.130:54321",
		"[::ffff:10.210.1.130]:54321",
		"[fe80::2%eth0]:54321",
		"[fe80::2]:54321",
		"169.254.1.20:54321",
	} {
		if got, err := mgmtTestRequest(ln.dialFrom("172.18.0.3:8484", remote)); got != "" {
			t.Errorf("from %s to LAN: served %q (%v)", remote, got, err)
		}
	}

	// Unparseable or missing local/remote addresses fail closed.
	validLAN := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("172.18.0.3:8484"))
	validPeer := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("172.18.0.10:54321"))
	badCases := []struct {
		name          string
		local, remote net.Addr
	}{
		{"bad local string", rawAddr("pipe"), validPeer},
		{"bad remote string", validLAN, rawAddr("pipe")},
		{"nil local", nil, validPeer},
		{"nil remote", validLAN, nil},
		{"typed nil local TCPAddr", (*net.TCPAddr)(nil), validPeer},
		{"empty local TCPAddr IP", &net.TCPAddr{Port: 8484}, validPeer},
		{"empty remote TCPAddr IP", validLAN, &net.TCPAddr{Port: 54321}},
		{"string link-local local", rawAddr("[fe80::1%eth0]:8484"), validPeer},
		{"string link-local remote", validLAN, rawAddr("[fe80::2%eth0]:54321")},
	}
	for _, tc := range badCases {
		if got, err := mgmtTestRequest(ln.dialAddr(tc.local, tc.remote)); got != "" {
			t.Errorf("%s: served %q (%v)", tc.name, got, err)
		}
	}

	// Valid LAN, loopback, and IPv6 ULA addresses pass.
	for _, local := range []string{"172.18.0.3:8484", "10.210.1.3:8484", "10.210.3.1:8484", "[fd00::3]:8484"} {
		if got, err := mgmtTestRequest(ln.dial(local)); !strings.Contains(got, "served") {
			t.Errorf("arriving on %s: %q, %v; want it served", local, got, err)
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
	if got, err := mgmtTestRequest(ln.dialAddr(rawAddr("172.18.0.3:8484"), rawAddr("172.18.0.10:54321"))); !strings.Contains(got, "served") {
		t.Errorf("valid rawAddr pair: %q, %v; want it served", got, err)
	}
}

// SR8: any extra address (such as an IPv6 ULA) or zone discovered on an
// interface carrying a config.MgmtSubnet address is also refused, while a
// non-mgmt IPv6 ULA continues to be served.
func TestRefuseMgmtInterfaceAddrsAndZones(t *testing.T) {
	ln := pipeListener{conns: make(chan net.Conn, 4), closed: make(chan struct{}), once: &sync.Once{}}
	wrapped := mgmtRefusingListener{
		Listener:  ln,
		mgmt:      netip.MustParsePrefix(config.MgmtSubnet),
		dmz:       netip.MustParsePrefix(config.DMZSubnet),
		mgmtAddrs: map[netip.Addr]struct{}{netip.MustParseAddr("fd00:2::130"): {}},
		mgmtZones: map[string]struct{}{"eth1": {}, "7": {}},
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "served") })}
	go srv.Serve(wrapped)
	defer srv.Close()

	for _, pair := range [][2]string{
		{"[fd00:2::130]:8484", "[fd00::10]:54321"},
		{"[fd00::3%eth1]:8484", "[fd00::10]:54321"},
		{"[fd00::3%7]:8484", "[fd00::10]:54321"},
		{"[fd00::3]:8484", "[fd00::10%eth1]:54321"},
	} {
		if got, err := mgmtTestRequest(ln.dialFrom(pair[0], pair[1])); got != "" {
			t.Errorf("%s <- %s: served %q (%v)", pair[0], pair[1], got, err)
		}
	}
	if got, err := mgmtTestRequest(ln.dialFrom("[fd00::3]:8484", "[fd00::10]:54321")); !strings.Contains(got, "served") {
		t.Errorf("non-mgmt IPv6 ULA: %q, %v; want it served", got, err)
	}
}
