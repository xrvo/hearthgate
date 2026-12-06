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
)

// pipeListener hands out the server ends of pipes, each with the local
// address the test gives it.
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
	local net.Addr
}

func (c localConn) LocalAddr() net.Addr { return c.local }

// dial connects a client to l as if it arrived on local.
func (l pipeListener) dial(local string) net.Conn {
	client, server := net.Pipe()
	l.conns <- localConn{server, net.TCPAddrFromAddrPort(netip.MustParseAddrPort(local))}
	return client
}

// CM2: a connection that arrives on the UI's mgmt address is closed before
// TLS or HTTP; one from the LAN is served.
func TestRefuseMgmt(t *testing.T) {
	ln := pipeListener{conns: make(chan net.Conn, 4), closed: make(chan struct{}), once: &sync.Once{}}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "served") })}
	go srv.Serve(refuseMgmt(ln))
	defer srv.Close()

	request := func(c net.Conn) (string, error) {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		defer c.Close()
		go io.WriteString(c, "GET / HTTP/1.1\r\nHost: hearthgate\r\nConnection: close\r\n\r\n")
		b, err := io.ReadAll(bufio.NewReader(c))
		return string(b), err
	}
	for _, local := range []string{"10.210.2.130:8484", "10.210.2.2:8484", "[::ffff:10.210.2.200]:8484"} {
		if got, err := request(ln.dial(local)); got != "" {
			t.Errorf("arriving on %s: served %q (%v)", local, got, err)
		}
	}
	for _, local := range []string{"172.18.0.3:8484", "10.210.1.3:8484", "10.210.3.1:8484", "[fd00::3]:8484"} {
		if got, err := request(ln.dial(local)); !strings.Contains(got, "served") {
			t.Errorf("arriving on %s: %q, %v; want it served", local, got, err)
		}
	}
}
