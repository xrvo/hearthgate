package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UX6: the UI port speaks HTTPS only, so a plain http:// request used to get
// Go's "400 Client sent an HTTP request to an HTTPS server". redirectPlainHTTP
// answers it with a 308 to https://<Host><path?query> on the same port
// instead, then closes the connection.
//
// The sniff happens in the wrapped connection's first Read, not in Accept:
// http.Server reads (for the TLS handshake) in the goroutine it starts for
// each connection, so a client that sends nothing, or trickles bytes, stalls
// only its own goroutine and never the accept loop. Each step is bounded by
// sniffTimeout and the request head by redirectMaxHead.
//
// Wrap order: refuseMgmt(ln) first, so mgmt and DMZ peers are still reset
// before a byte is read, then redirectPlainHTTP.

const (
	sniffTimeout    = 5 * time.Second
	redirectMaxHead = 8 << 10
	tlsHandshakeRec = 0x16 // a TLS record of type handshake: a ClientHello
)

// errPlainHTTP ends the TLS handshake of a connection that spoke plain HTTP
// (answered or not). http.Server logs it as a TLS handshake error, which
// errorLog drops.
var errPlainHTTP = errors.New("plain HTTP on the HTTPS port")

func redirectPlainHTTP(ln net.Listener) net.Listener { return sniffListener{ln} }

type sniffListener struct{ net.Listener }

// Accept never reads: see the comment above.
func (l sniffListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &sniffConn{Conn: c}, nil
}

// sniffConn looks at the first byte on its first Read. A TLS handshake record
// passes on untouched; anything else is read as one HTTP request, answered
// with a redirect (or a 400 for a bad Host, or nothing if it isn't HTTP), and
// the connection closed.
type sniffConn struct {
	net.Conn

	mu     sync.Mutex
	readDL time.Time // the last read deadline the server set, restored after the sniff

	sniffed bool
	first   []byte // the sniffed byte, returned by the next Read on a TLS connection
	err     error  // set once the connection was answered as plain HTTP
}

func (c *sniffConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDL = t
	return c.Conn.SetDeadline(t)
}

func (c *sniffConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDL = t
	return c.Conn.SetReadDeadline(t)
}

func (c *sniffConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *sniffConn) Read(p []byte) (int, error) {
	if !c.sniffed {
		c.sniffed = true
		c.sniff()
	}
	if c.err != nil {
		return 0, c.err
	}
	if len(c.first) > 0 {
		if len(p) == 0 {
			return 0, nil
		}
		p[0] = c.first[0]
		c.first = nil
		return 1, nil
	}
	return c.Conn.Read(p)
}

func (c *sniffConn) sniff() {
	c.mu.Lock()
	dl := time.Now().Add(sniffTimeout)
	if !c.readDL.IsZero() && c.readDL.Before(dl) {
		dl = c.readDL
	}
	c.Conn.SetReadDeadline(dl)
	c.mu.Unlock()

	var b [1]byte
	if _, err := io.ReadFull(c.Conn, b[:]); err != nil {
		c.err = err
		return
	}
	if b[0] == tlsHandshakeRec {
		c.mu.Lock()
		c.Conn.SetReadDeadline(c.readDL)
		c.mu.Unlock()
		c.first = b[:]
		return
	}
	c.err = errPlainHTTP
	c.answerPlain(b[0])
}

// answerPlain reads one request head (bounded by redirectMaxHead and the
// sniff deadline) and answers it, or closes without a word if it isn't HTTP.
func (c *sniffConn) answerPlain(first byte) {
	defer c.Conn.Close()
	br := bufio.NewReaderSize(io.MultiReader(bytes.NewReader([]byte{first}), io.LimitReader(c.Conn, redirectMaxHead-1)), redirectMaxHead)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	c.SetWriteDeadline(time.Now().Add(sniffTimeout))
	if loc, ok := redirectLocation(req); ok {
		io.WriteString(c.Conn, "HTTP/1.1 308 Permanent Redirect\r\nLocation: "+loc+
			"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	} else {
		const body = "This port speaks HTTPS: open it with https://.\n"
		io.WriteString(c.Conn, "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: "+
			strconv.Itoa(len(body))+"\r\nConnection: close\r\n\r\n"+body)
	}
	// Half-close and drain a little, so a client still sending (a body)
	// gets the answer rather than a reset.
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
		c.SetReadDeadline(time.Now().Add(time.Second))
		io.Copy(io.Discard, io.LimitReader(c.Conn, 64<<10))
	}
}

// redirectLocation is https://<Host><path?query>, or false when the Host
// header isn't a hostname or IP address with an optional port.
func redirectLocation(r *http.Request) (string, bool) {
	if !validHostHeader(r.Host) {
		return "", false
	}
	uri := r.URL.RequestURI()
	if !strings.HasPrefix(uri, "/") {
		uri = "/"
	}
	return "https://" + r.Host + uri, true
}

// validHostHeader accepts host, host:port, IPv4[:port] and [IPv6][:port],
// where host is DNS labels of letters, digits and hyphens.
func validHostHeader(h string) bool {
	if h == "" || len(h) > 260 {
		return false
	}
	host := h
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return false
		}
		a, err := netip.ParseAddr(h[1:end])
		if err != nil || !a.Is6() || a.Zone() != "" {
			return false
		}
		rest := h[end+1:]
		if rest == "" {
			return true
		}
		return rest[0] == ':' && validPort(rest[1:])
	}
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		if !validPort(h[i+1:]) {
			return false
		}
		host = h[:i]
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return !strings.Contains(host, ":") // IPv4; IPv6 needs brackets ("::1:2" isn't [::1]:2)
	}
	return validDNSName(host)
}

func validPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	n, _ := strconv.Atoi(s)
	return n >= 1 && n <= 65535
}

func validDNSName(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
