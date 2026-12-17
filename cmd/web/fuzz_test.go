package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// fuzzConn serves fixed bytes and records what is written back.
type fuzzConn struct {
	net.Conn
	r *bytes.Reader
	w bytes.Buffer
}

func (c *fuzzConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *fuzzConn) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *fuzzConn) Close() error                     { return nil }
func (c *fuzzConn) SetDeadline(time.Time) error      { return nil }
func (c *fuzzConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fuzzConn) SetWriteDeadline(time.Time) error { return nil }

// Whatever a client sends first on the UI port, a TLS handshake passes on
// untouched, and anything else gets nothing, a 400, or a 308 to an https://
// URL on the Host it named: no header can be smuggled into the answer.
func FuzzPlainHTTPRedirect(f *testing.F) {
	for _, s := range []string{
		"GET /settings?tab=a&b=%20 HTTP/1.1\r\nHost: hg.example.com:8484\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: [fd00::1]:8484\r\n\r\n",
		"GET //evil.example/x HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: a\r\nb.example\r\n\r\n",
		"GET http://other.example/p HTTP/1.1\r\nHost: hg.lan\r\n\r\n",
		"\x16\x03\x01\x00\x05hello",
		"SSH-2.0-OpenSSH\r\n",
		"",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		fc := &fuzzConn{r: bytes.NewReader(in)}
		c := &sniffConn{Conn: fc}
		var p [1]byte
		n, err := c.Read(p[:])
		if len(in) > 0 && in[0] == tlsHandshakeRec {
			if n != 1 || err != nil || p[0] != tlsHandshakeRec || fc.w.Len() != 0 {
				t.Fatalf("TLS start not passed on: n=%d err=%v wrote %q", n, err, fc.w.Bytes())
			}
			return
		}
		if n != 0 || err == nil {
			t.Fatalf("plain bytes passed on: n=%d err=%v", n, err)
		}
		if fc.w.Len() == 0 {
			return
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(fc.w.Bytes())), nil)
		if err != nil {
			t.Fatalf("answer doesn't parse: %v: %q", err, fc.w.Bytes())
		}
		rest, _ := io.ReadAll(resp.Body)
		switch resp.StatusCode {
		case http.StatusBadRequest:
			if !strings.Contains(string(rest), "HTTPS") {
				t.Fatalf("400 body %q", rest)
			}
		case http.StatusPermanentRedirect:
			locs := resp.Header.Values("Location")
			if len(locs) != 1 || len(resp.Header) != 2 || !resp.Close {
				t.Fatalf("headers %v", resp.Header)
			}
			u, err := url.Parse(locs[0])
			if err != nil || u.Scheme != "https" || !validHostHeader(u.Host) || !strings.HasPrefix(u.RequestURI(), "/") {
				t.Fatalf("location %q: %v", locs[0], err)
			}
			req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(in)))
			if err != nil || u.Host != req.Host {
				t.Fatalf("location %q for Host %q (%v)", locs[0], req.Host, err)
			}
		default:
			t.Fatalf("status %d", resp.StatusCode)
		}
	})
}

// /proc/net/route is read as text: defaultRouteIface returns "" or the name
// field of a line of the table.
func FuzzDefaultRouteIface(f *testing.F) {
	f.Add(routeTable("eth1\t00000000\t0102D20A\t0003\t0\t0\t100\t00000000\t0\t0\t0", "eth0\t00000000\t010013AC\t0003\t0\t0\t0\t00000000\t0\t0\t0"))
	f.Add(routeTable())
	f.Add("eth0\t00000000\t0\tzz\t0\t0\t-5\t00000000\n")
	f.Add("eth0 00000000 0 1 0 0 99999999999999999999 00000000\n")
	f.Fuzz(func(t *testing.T, table string) {
		got := defaultRouteIface(table)
		if got == "" {
			return
		}
		if strings.ContainsAny(got, " \t\n\r") {
			t.Fatalf("name %q holds whitespace", got)
		}
		for _, line := range strings.Split(table, "\n") {
			if f := strings.Fields(line); len(f) > 0 && f[0] == got {
				return
			}
		}
		t.Fatalf("name %q is no line's first field", got)
	})
}
