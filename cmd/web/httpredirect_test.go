package main

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// startRedirectServer serves "served" over TLS on loopback, wrapped as main
// wraps it: refuseMgmt, then redirectPlainHTTP.
func startRedirectServer(t *testing.T) string {
	t.Helper()
	cert := redirectTestCert(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "served") })
	srv := newHTTPServer(h, cert, io.Discard)
	go srv.ServeTLS(redirectPlainHTTP(refuseMgmt(ln)), "", "")
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func redirectTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	cert, _, err := loadOrCreateCert(testState(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// rawExchange sends req on a plain TCP connection and returns all it gets back.
func rawExchange(t *testing.T, addr, req string) string {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(c, req) // may fail once the server closed on a request too large
	b, _ := io.ReadAll(c)
	return string(b)
}

func tlsGet(addr string) (string, error) {
	cl := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	defer cl.CloseIdleConnections()
	resp, err := cl.Get("https://" + addr + "/")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// UX6: plain HTTP on the UI port is redirected to https:// with the Host
// (port included), path and query kept; HTTPS on the same port still works.
func TestPlainHTTPRedirects(t *testing.T) {
	addr := startRedirectServer(t)
	for _, tc := range []struct{ req, loc string }{
		{"GET /hostnames?x=1&y=a%20b HTTP/1.1\r\nHost: hearthgate.lan:8484\r\n\r\n", "https://hearthgate.lan:8484/hostnames?x=1&y=a%20b"},
		{"HEAD / HTTP/1.0\r\nHost: 192.168.1.5:8484\r\n\r\n", "https://192.168.1.5:8484/"},
		{"GET /a HTTP/1.1\r\nHost: [fd00::5]:8484\r\n\r\n", "https://[fd00::5]:8484/a"},
		{"GET /a HTTP/1.1\r\nHost: hearthgate\r\n\r\n", "https://hearthgate/a"},
		{"POST /login HTTP/1.1\r\nHost: hearthgate:8484\r\nContent-Length: 5\r\n\r\nabcde", "https://hearthgate:8484/login"},
	} {
		got := rawExchange(t, addr, tc.req)
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(got)), nil)
		if err != nil {
			t.Errorf("%q: %v (%q)", tc.req, err, got)
			continue
		}
		if resp.StatusCode != http.StatusPermanentRedirect || resp.Header.Get("Location") != tc.loc {
			t.Errorf("%q: %d %q, want 308 %q", tc.req, resp.StatusCode, resp.Header.Get("Location"), tc.loc)
		}
	}
	if body, err := tlsGet(addr); body != "served" {
		t.Errorf("HTTPS: %q, %v", body, err)
	}
}

// UX6: a bad Host gets a 400 and no redirect; a first packet that isn't HTTP
// is closed without a word.
func TestPlainHTTPBadHostAndGarbage(t *testing.T) {
	addr := startRedirectServer(t)
	for _, host := range []string{"exa_mple.lan", "evil.com\"x", "[::1", "::1:8484", "host:99999", "host:", "-bad.lan", "a..b", ""} {
		got := rawExchange(t, addr, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
		if !strings.HasPrefix(got, "HTTP/1.1 400 ") || strings.Contains(got, "Location") {
			t.Errorf("Host %q: %q", host, got)
		}
	}
	for _, junk := range []string{"\x00\x01\x02junk\r\n\r\n", "hello\n", "GET / HTTP/1.1\r\nHost: a\r\n" + strings.Repeat("X: y\r\n", 3000) + "\r\n"} {
		if got := rawExchange(t, addr, junk); got != "" {
			t.Errorf("%.20q: answered %q", junk, got)
		}
	}
}

// UX6: a client that connects and sends nothing doesn't hold up another
// client's TLS handshake (the sniff runs in the connection's own goroutine).
func TestSilentClientDoesNotBlockTLS(t *testing.T) {
	addr := startRedirectServer(t)
	var silent []net.Conn
	for range 3 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		silent = append(silent, c)
	}
	defer func() {
		for _, c := range silent {
			c.Close()
		}
	}()
	start := time.Now()
	if body, err := tlsGet(addr); body != "served" {
		t.Fatalf("HTTPS behind silent clients: %q, %v", body, err)
	}
	if d := time.Since(start); d > sniffTimeout/2 {
		t.Errorf("HTTPS took %v behind silent clients", d)
	}
}

// UX6: refuseMgmt still resets mgmt peers before a byte is read, plain HTTP
// included; a LAN peer's plain HTTP is redirected.
func TestRedirectKeepsMgmtRefusal(t *testing.T) {
	ln := pipeListener{conns: make(chan net.Conn, 4), closed: make(chan struct{}), once: &sync.Once{}}
	srv := newHTTPServer(http.NotFoundHandler(), redirectTestCert(t), io.Discard)
	go srv.ServeTLS(redirectPlainHTTP(refuseMgmt(ln)), "", "")
	defer srv.Close()

	for _, remote := range []string{"10.210.2.130:54321", "10.210.1.130:54321", "169.254.1.20:54321"} {
		if got, err := mgmtTestRequest(ln.dialFrom("172.18.0.3:8484", remote)); got != "" {
			t.Errorf("%s: answered %q (%v)", remote, got, err)
		}
	}
	got, _ := mgmtTestRequest(ln.dialFrom("172.18.0.3:8484", "172.18.0.10:54321"))
	if !strings.HasPrefix(got, "HTTP/1.1 308 ") || !strings.Contains(got, "Location: https://hearthgate/\r\n") {
		t.Errorf("LAN peer: %q", got)
	}
}

func TestValidHostHeader(t *testing.T) {
	for _, h := range []string{"hearthgate", "hearthgate.lan:8484", "HG-1.example.net.", "10.0.0.2", "10.0.0.2:443", "[::1]", "[fd00::5]:8484"} {
		if !validHostHeader(h) {
			t.Errorf("%q refused", h)
		}
	}
	for _, h := range []string{"", "a b", "a\tb", "a/b", "a@b", "[fe80::1%eth0]", "[10.0.0.1]", "fd00::5", "h:0", "h:+80", "h:080080", strings.Repeat("a", 64) + ".lan"} {
		if validHostHeader(h) {
			t.Errorf("%q accepted", h)
		}
	}
}

type deadlineSpyConn struct {
	net.Conn
	mu       sync.Mutex
	lastRead time.Time
	inRead   chan struct{}
	unblock  chan struct{}
	once     sync.Once
}

func (d *deadlineSpyConn) Read(p []byte) (int, error) {
	d.once.Do(func() {
		close(d.inRead)
		<-d.unblock
	})
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = tlsHandshakeRec
	return 1, nil
}

func (d *deadlineSpyConn) SetDeadline(t time.Time) error {
	d.mu.Lock()
	d.lastRead = t
	d.mu.Unlock()
	return nil
}

func (d *deadlineSpyConn) SetReadDeadline(t time.Time) error {
	d.mu.Lock()
	d.lastRead = t
	d.mu.Unlock()
	return nil
}

func (d *deadlineSpyConn) SetWriteDeadline(t time.Time) error { return nil }

// SC4: a concurrent SetDeadline/SetReadDeadline (such as HandshakeContext
// cancelling) during sniff must not be overwritten when TLS byte 0x16 restores
// the read deadline.
func TestSniffConnDeadlineRestoreRace(t *testing.T) {
	spy := &deadlineSpyConn{
		inRead:  make(chan struct{}),
		unblock: make(chan struct{}),
	}
	sc := &sniffConn{Conn: spy}
	initial := time.Now().Add(time.Minute)
	sc.SetReadDeadline(initial)

	done := make(chan struct{})
	go func() {
		defer close(done)
		var b [1]byte
		if n, err := sc.Read(b[:]); err != nil || n != 1 || b[0] != tlsHandshakeRec {
			t.Errorf("Read = (%d, %v, %x)", n, err, b[0])
		}
	}()

	<-spy.inRead
	cancelled := time.Now().Add(-time.Second)
	sc.SetDeadline(cancelled)
	close(spy.unblock)
	<-done

	spy.mu.Lock()
	got := spy.lastRead
	spy.mu.Unlock()
	if !got.Equal(cancelled) {
		t.Fatalf("restored read deadline = %v, want cancelled %v (initial was %v)", got, cancelled, initial)
	}
}
