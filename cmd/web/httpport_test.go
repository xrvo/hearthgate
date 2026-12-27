package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHTTPListenAddr(t *testing.T) {
	for _, c := range []struct{ port, want, err string }{
		{"", "", ""},
		{"8485", ":8485", ""},
		{"80", ":80", ""},
		{"65535", ":65535", ""},
		{"0", "", "from 1 to 65535"},
		{"65536", "", "from 1 to 65535"},
		{"-1", "", "from 1 to 65535"},
		{"+8485", "", "from 1 to 65535"},
		{" 8485", "", "from 1 to 65535"},
		{"8485:8485", "", "from 1 to 65535"},
		{"true", "", "from 1 to 65535"},
		{"8484", "", "can't be 8484"},
		{"08484", "", "can't be 8484"},
	} {
		got, err := httpListenAddr(c.port, listenAddr)
		if got != c.want || (err == nil) != (c.err == "") || (err != nil && !strings.Contains(err.Error(), c.err)) {
			t.Errorf("%q: %q, %v; want %q, %q", c.port, got, err, c.want, c.err)
		}
	}
}

// freePort is a port nothing listens on just now.
func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return portOf(ln.Addr())
}

// serveWith starts serve and returns its HTTPS address and a stop that
// waits for the exit code.
func serveWith(t *testing.T, o options) (net.Addr, func() int) {
	t.Helper()
	addr := make(chan net.Addr, 1)
	o.ready = func(a net.Addr) { addr <- a }
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan int, 1)
	go func() { done <- run(ctx, nil, o) }()
	select {
	case a := <-addr:
		return a, func() int {
			cancel()
			select {
			case c := <-done:
				return c
			case <-time.After(30 * time.Second):
				t.Fatal("still serving 30s after cancel")
				return -1
			}
		}
	case c := <-done:
		t.Fatalf("exit %d before listening", c)
	case <-time.After(30 * time.Second):
		t.Fatal("not listening after 30s")
	}
	return nil, nil
}

// With the port set, the same UI answers there over plain HTTP, without the
// redirect the HTTPS port gives, and both stop together.
func TestServeHTTPPort(t *testing.T) {
	o, out, errw := testOptions(t)
	o.httpPort = freePort(t)
	_, stop := serveWith(t, o)
	resp, err := http.Get("http://127.0.0.1:" + o.httpPort + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "fake ui" {
		t.Errorf("%d %q", resp.StatusCode, body)
	}
	if !strings.Contains(out.String(), "Also listening for plain HTTP on port "+o.httpPort) {
		t.Errorf("log doesn't name the port: %s", out.String())
	}
	if c := stop(); c != 0 {
		t.Errorf("exit %d: %s", c, errw.String())
	}
	if c, err := net.Dial("tcp", "127.0.0.1:"+o.httpPort); err == nil {
		c.Close()
		t.Error("the plain port still answers after shutdown")
	}
}

// Without it, nothing says or serves plain HTTP: the UI's own port redirects.
func TestServeNoHTTPPort(t *testing.T) {
	o, out, _ := testOptions(t)
	a, stop := serveWith(t, o)
	defer stop()
	if strings.Contains(out.String(), "plain HTTP") {
		t.Errorf("log speaks of plain HTTP: %s", out.String())
	}
	c, err := net.Dial("tcp", a.String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+a.String()+"\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusPermanentRedirect || !strings.HasPrefix(resp.Header.Get("Location"), "https://") {
		t.Errorf("%d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// A bad port, or one already taken, stops the start and names the variable.
func TestServeBadHTTPPort(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	for _, port := range []string{"http", portOf(taken.Addr())} {
		o, _, errw := testOptions(t)
		o.httpPort = port
		o.ready = func(net.Addr) { t.Errorf("%s: serving", port) }
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if c := run(ctx, nil, o); c != 1 || !strings.Contains(errw.String(), httpPortEnv) {
			t.Errorf("%s: exit %d, %s", port, c, errw.String())
		}
		cancel()
	}
}

func TestProxyHint(t *testing.T) {
	const useHTTPS, passHost = "open it with https://", "pass on the Host header"
	for _, c := range []struct{ origin, host, want string }{
		{"", "hearthgate.home.example", ""},
		{"null", "hearthgate.home.example", ""},
		{"https://hearthgate.home.example", "hearthgate.home.example", ""},
		{"http://hearthgate.home.example", "hearthgate.home.example", useHTTPS},
		{"https://hearthgate.home.example", "hearthgate:8485", passHost},
		{"chrome-extension://abc", "hearthgate.home.example", ""},
	} {
		r := &http.Request{Host: c.host, Header: http.Header{}}
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if got := proxyHint(r); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%q to %q: %q", c.origin, c.host, got)
		}
	}
}

// The refusal page carries the hint, and a proxy's word for the host or the
// scheme doesn't make up for the wrong ones.
func TestProxyHeadersChangeNothing(t *testing.T) {
	h := newHarness(t)
	h.claim()
	for origin, want := range map[string]string{
		"http://" + testHost:            "open it with https://",
		"https://hearthgate.other.test": "pass on the Host header",
	} {
		w := h.postFrom("198.51.100.1:5000", testPassword, map[string]string{
			"Origin": origin, "X-Forwarded-Proto": "https", "X-Forwarded-Host": "hearthgate.other.test",
		})
		wantStatus(t, w, http.StatusForbidden)
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: no %q in the page", origin, want)
		}
	}
	wantRedirect(t, h.postFrom("198.51.100.1:5000", testPassword, nil), "/setup")
}
