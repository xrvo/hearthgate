package project

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/remote"
)

// TLSDialTimeout bounds the TCP connect of one endpoint check.
const TLSDialTimeout = 10 * time.Second

const (
	// maxIssuerCNRunes and maxTLSErrRunes bound attacker-controlled text
	// from peer certificates and TLS errors before it enters a Finding.
	maxIssuerCNRunes = 128
	maxTLSErrRunes   = 256
)

// tlsEndpointCheck validates the resolved IP before CheckTLS connects; tests
// dialing a local loopback listener override it explicitly.
var tlsEndpointCheck = config.ValidEndpointIP

func checkTLSEndpoint(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("invalid endpoint address %q", address)
	}
	ip := ap.Addr().Unmap()
	if !tlsEndpointCheck(ip) {
		return fmt.Errorf("endpoint address %s is not allowed", ip)
	}
	return nil
}

// cleanTLSText strips control characters and invalid UTF-8 from peer-supplied
// text and caps the result to maxRunes runes.
func cleanTLSText(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	s = remote.Clean(s)
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r == '\t' {
			continue
		}
		if count == maxRunes {
			if maxRunes == 1 {
				return "…"
			}
			out := b.String()
			_, lastSize := utf8.DecodeLastRuneInString(out)
			return out[:len(out)-lastSize] + "…"
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}

// formatTLSError formats a TLS/dial error without interpolating unbounded
// peer-certificate fields such as x509.HostnameError's SAN list.
func formatTLSError(hostname string, err error) string {
	if err == nil {
		return ""
	}
	var wrongHost x509.HostnameError
	if errors.As(err, &wrongHost) {
		h := hostname
		if h == "" {
			h = wrongHost.Host
		}
		return fmt.Sprintf("certificate is not valid for %s", cleanTLSText(h, maxIssuerCNRunes))
	}
	return cleanTLSText(err.Error(), maxTLSErrRunes)
}

// edgeHTTPSPort is the edge's public HTTPS port; tests dialing a local
// listener override it explicitly.
var edgeHTTPSPort = config.PublicHTTPSPort

// EdgeHTTPS is the address visitors connect to: edge.address:443.
func EdgeHTTPS(cfg *config.Settings) string {
	return net.JoinHostPort(cfg.Edge.Address, strconv.Itoa(edgeHTTPSPort))
}

// TLSConfig is how the checks dial hostname through the edge: with the
// hostname as SNI, verifying the chain only when tls.ca is the production CA,
// the only one that chains to a root this machine trusts. Without the
// verification, CertificateFinding still checks the name and the expiry.
func TLSConfig(cfg *config.Settings, hostname string) *tls.Config {
	verify := cfg.TLS.CA == config.CALetsEncrypt
	return &tls.Config{ServerName: hostname, InsecureSkipVerify: !verify}
}

// CheckEndpoints runs CheckTLS for each published hostname, in the order of
// cfg.Publish. onFinding, when set, gets each Finding as it is made.
func CheckEndpoints(ctx context.Context, cfg *config.Settings, onFinding func(Finding)) []Finding {
	fs := &findings{onFinding: onFinding}
	for _, p := range cfg.Publish {
		fs.add(CheckTLS(ctx, cfg, p.Hostname))
	}
	return fs.list
}

// CheckTLS connects to the edge's public HTTPS port the way a browser would
// and inspects the certificate the home gateway presents through it. The
// Finding's hop is the first that failed (HopEdge, HopGateway or
// HopCertificate), or HopCertificate with StatusOK when all passed.
func CheckTLS(ctx context.Context, cfg *config.Settings, hostname string) Finding {
	addr := EdgeHTTPS(cfg)
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{
			Timeout: TLSDialTimeout,
			Control: checkTLSEndpoint,
		},
		Config: TLSConfig(cfg, hostname),
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return TLSFailure(cfg, hostname, addr, err)
	}
	defer conn.Close()
	return CertificateFinding(cfg, hostname, addr, conn.(*tls.Conn).ConnectionState().PeerCertificates, time.Now())
}

// CertificateFinding judges the certificates the gateway presented for
// hostname through addr (EdgeHTTPS) after a handshake that succeeded with
// TLSConfig: whether there is one, whether it is for hostname, and how long
// it has left at now. The hop is HopCertificate.
func CertificateFinding(cfg *config.Settings, hostname, addr string, certs []*x509.Certificate, now time.Time) Finding {
	f := Finding{Hop: HopCertificate, Hostname: hostname, Status: StatusFail}
	if len(certs) == 0 {
		f.Message = fmt.Sprintf("%s: no certificate presented", hostname)
		return f
	}
	leaf := certs[0]
	if err := leaf.VerifyHostname(hostname); err != nil {
		f.Message = fmt.Sprintf("%s: certificate is for a different name: %s", hostname, formatTLSError(hostname, err))
		f.Hints = []string{"something other than this gateway may be answering on " + addr, caddyLogs}
		return f
	}
	verify := cfg.TLS.CA == config.CALetsEncrypt
	left := leaf.NotAfter.Sub(now)
	days := int(left.Hours() / 24)
	notRenewing := []string{"the gateway renews certificates on its own, so something is stopping it", caddyLogs}
	switch {
	case left <= 0:
		f.Message = fmt.Sprintf("%s: certificate expired on %s", hostname, leaf.NotAfter.Format(time.DateOnly))
		f.Hints = notRenewing
	case !verify:
		f.Status = StatusOK
		f.Message = fmt.Sprintf("%s: certificate from %q (%s CA, chain not verified), expires in %d days", hostname, cleanTLSText(leaf.Issuer.CommonName, maxIssuerCNRunes), cfg.TLS.CA, days)
	case CertificateLate(leaf.NotBefore, leaf.NotAfter, now):
		f.Message = fmt.Sprintf("%s: certificate expires in %d days and has not been renewed", hostname, days)
		f.Hints = notRenewing
	default:
		f.Status = StatusOK
		f.Message = fmt.Sprintf("%s: trusted certificate, expires in %d days", hostname, days)
	}
	return f
}

// TLSFailure classifies a failed TLS dial of hostname through addr
// (EdgeHTTPS), telling apart the places it can break:
//
//   - HopEdge: the edge's public port does not accept the connection;
//   - HopGateway: the edge accepted it, but no TLS answer came back from
//     home. From here a dead tunnel looks the same; a caller that knows the
//     tunnel's handshake age (MaxHandshakeAge) puts the blame there first;
//   - HopCertificate: home answered with a certificate that is not valid.
func TLSFailure(cfg *config.Settings, hostname, addr string, err error) Finding {
	var op *net.OpError
	var unknownCA x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var wrongHost x509.HostnameError
	f := Finding{Hostname: hostname, Status: StatusFail}
	switch {
	case errors.As(err, &op) && op.Op == "dial":
		f.Hop = HopEdge
		f.Message = fmt.Sprintf("%s: cannot connect to the edge at %s: %s", hostname, addr, formatTLSError(hostname, op.Err))
		f.Hints = []string{
			"if the edge stack is not running, start it from the Edge page",
			fmt.Sprintf("open %d/tcp in the VPS firewall and in the provider's security group", config.PublicHTTPSPort),
			fmt.Sprintf("check edge.address (%s) in hearthgate.yml", cfg.Edge.Address),
		}
	case errors.As(err, &unknownCA), errors.As(err, &invalid), errors.As(err, &wrongHost):
		f.Hop = HopCertificate
		f.Message = fmt.Sprintf("%s: the certificate served through %s is not valid: %s", hostname, addr, formatTLSError(hostname, err))
		f.Hints = []string{
			fmt.Sprintf("a certificate is issued the first time a hostname is requested, and only if DNS for %s points at %s", hostname, cfg.Edge.Address),
			"if you are testing with tls.ca set to letsencrypt-staging or internal, set it in hearthgate.yml so check expects that",
			caddyLogs,
		}
	default:
		f.Hop = HopGateway
		f.Message = fmt.Sprintf("%s: the edge at %s accepted the connection, but no TLS answer came back from home: %s", hostname, addr, formatTLSError(hostname, err))
		f.Hints = []string{
			"if the home stack is not running, start it: " + composeUp,
			"if the tunnel check below fails, fix that first",
			fmt.Sprintf("the gateway cannot answer for a hostname it has no certificate for; DNS for %s must point at %s", hostname, cfg.Edge.Address),
			caddyLogs,
		}
	}
	return f
}

// AppFailure is the finding for hostname when the gateway completed TLS
// through addr (EdgeHTTPS) but the app behind it did not answer: status is
// Caddy's 502 (cannot reach the app) or 504 (the app timed out), or 0 when
// no HTTP answer came back at all, with err saying why. The hop is HopApp.
// The checks send no requests, so only M5's probe makes it.
func AppFailure(cfg *config.Settings, hostname, addr string, status int, err error) Finding {
	app := "the app's container"
	for _, p := range cfg.Publish {
		if p.Hostname == hostname {
			app = fmt.Sprintf("%s (port %d)", p.Target.Host, p.Target.Port)
		}
	}
	f := Finding{Hop: HopApp, Hostname: hostname, Status: StatusFail}
	switch status {
	case 502:
		f.Message = fmt.Sprintf("%s: the gateway answered through %s, but cannot reach the app (502)", hostname, addr)
	case 504:
		f.Message = fmt.Sprintf("%s: the gateway answered through %s, but the app did not answer it in time (504)", hostname, addr)
	default:
		f.Message = fmt.Sprintf("%s: the gateway completed TLS through %s, but no HTTP answer came back: %s", hostname, addr, formatTLSError(hostname, err))
	}
	f.Hints = []string{
		fmt.Sprintf("check that %s is running and listening: docker compose ps", app),
		caddyLogs,
	}
	return f
}
