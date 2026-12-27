// The optional plain HTTP port, for a reverse proxy that serves the UI under
// a name and certificate of its own. It is off unless HEARTHGATE_HTTP_PORT is
// set, and docker-compose.yml neither sets nor publishes it: only containers
// that share a network with Hearthgate can reach it, and those on
// hearthgate-dmz and hearthgate-mgmt are reset as on the HTTPS port.
//
// Nothing the proxy says is trusted. Its X-Forwarded-* headers are ignored,
// so everyone who comes through it counts as one client for the sign-in
// backoff and sessions (clientKey). The browser must still be on HTTPS: the
// session cookie is Secure, and sameOrigin takes an https:// Origin only.

package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const httpPortEnv = "HEARTHGATE_HTTP_PORT"

// httpListenAddr is where the plain HTTP port listens: port on the host of
// uiAddr, the HTTPS address, or "" when port is empty. A port that can't be
// used is an error, so a typo stops the start instead of leaving the proxy
// without an answer.
func httpListenAddr(port, uiAddr string) (string, error) {
	if port == "" {
		return "", nil
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return "", fmt.Errorf("%s must be a port number from 1 to 65535, or empty for no plain HTTP port (it is %q)", httpPortEnv, port)
	}
	host, uiPort, err := net.SplitHostPort(uiAddr)
	if err != nil {
		return "", err
	}
	port = strconv.FormatUint(n, 10)
	if port == uiPort {
		return "", fmt.Errorf("%s can't be %s: the UI listens for HTTPS there. Choose another port, such as 8485", httpPortEnv, port)
	}
	return net.JoinHostPort(host, port), nil
}

// newPlainServer is newHTTPServer without TLS.
func newPlainServer(h http.Handler, log io.Writer) *http.Server {
	srv := newHTTPServer(h, tls.Certificate{}, log)
	srv.TLSConfig = nil
	return srv
}

// proxyHint says what to change when a refused form looks like a reverse
// proxy's doing: the browser was on http://, or the proxy asked for the UI by
// another name than the browser did. "" when the Origin fits or says nothing.
func proxyHint(r *http.Request) string {
	origins := r.Header.Values("Origin")
	if len(origins) != 1 || sameOrigin(r) {
		return ""
	}
	o, err := url.Parse(origins[0])
	switch {
	case err != nil || o.Host == "":
		return ""
	case strings.EqualFold(o.Scheme, "http"):
		return "If you opened Hearthgate at an address that starts with http://, open it with https:// instead."
	case strings.EqualFold(o.Scheme, "https"):
		return "If you open Hearthgate through a reverse proxy, set the proxy to pass on the Host header it receives."
	}
	return ""
}
