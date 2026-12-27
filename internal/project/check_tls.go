package project

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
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

// WaitEndpoints is CheckEndpoints right after tls.ca changed: Caddy
// keeps serving the certificate it had until the new authority issues one,
// so a hostname whose certificate fails (HopCertificate), or that gets no TLS
// answer yet (HopGateway), is checked again every `every` until it passes or
// wait has passed since the call; only then does its failure count. onLog
// gets one line per hostname it waits for.
func WaitEndpoints(ctx context.Context, cfg *config.Settings, wait, every time.Duration, onLog func(string), onFinding func(Finding)) []Finding {
	fs := &findings{onFinding: onFinding}
	start := waitNow()
	for _, p := range cfg.Publish {
		fs.add(waitTLS(ctx, cfg, p.Hostname, start, wait, every, onLog))
	}
	return fs.list
}

// The clock and the check WaitEndpoints uses; tests replace them.
var (
	waitNow   = time.Now
	waitAfter = time.After
	checkTLS  = CheckTLS
)

func waitTLS(ctx context.Context, cfg *config.Settings, hostname string, start time.Time, wait, every time.Duration, onLog func(string)) Finding {
	said := false
	for {
		f := checkTLS(ctx, cfg, hostname)
		if f.Status == StatusOK || (f.Hop != HopCertificate && f.Hop != HopGateway) || ctx.Err() != nil {
			return f
		}
		left := wait - waitNow().Sub(start)
		if left <= 0 {
			if said {
				f.Hints = append([]string{"Hearthgate waited " + waitSpan(wait) + " for it after the change"}, f.Hints...)
			}
			return f
		}
		if !said && onLog != nil {
			onLog(CertWaitText(cfg, hostname))
		}
		said = true
		select {
		case <-ctx.Done():
			return f
		case <-waitAfter(min(every, left)):
		}
	}
}

// CertWaitText is the progress line while WaitEndpoints waits for
// hostname's certificate from the authority cfg names.
func CertWaitText(cfg *config.Settings, hostname string) string {
	switch cfg.TLS.CA {
	case config.CALetsEncryptStaging:
		return fmt.Sprintf("Waiting for Let's Encrypt (practice) to issue %s's certificate", hostname)
	case config.CAInternal:
		return fmt.Sprintf("Waiting for Caddy to make %s's certificate", hostname)
	}
	return fmt.Sprintf("Waiting for Let's Encrypt to issue %s's certificate", hostname)
}

// waitSpan says d in whole minutes, or seconds under one.
func waitSpan(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	return fmt.Sprintf("%d min", int(d.Round(time.Minute).Minutes()))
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
// it has left at now (or whether it is valid yet). The hop is HopCertificate.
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
	notRenewing := []string{"the gateway renews certificates on its own, so something is stopping it", caddyLogs}
	switch {
	case left <= 0:
		f.Message = fmt.Sprintf("%s: certificate expired on %s", hostname, leaf.NotAfter.Format(time.DateOnly))
		f.Hints = notRenewing
	case now.Before(leaf.NotBefore):
		f.Message = fmt.Sprintf("%s: certificate is not valid until %s", hostname, leaf.NotBefore.UTC().Format(time.DateTime)+" UTC")
		f.Hints = []string{"the home machine's clock, or this one's, may be wrong", caddyLogs}
	case !verify:
		f.Status = StatusOK
		f.Message = fmt.Sprintf("%s: certificate from %q (%s CA, chain not verified), expires in %s", hostname, cleanTLSText(leaf.Issuer.CommonName, maxIssuerCNRunes), cfg.TLS.CA, CertificateLeft(left))
	case CertificateLate(leaf.NotBefore, leaf.NotAfter, now):
		f.Message = fmt.Sprintf("%s: certificate expires in %s and has not been renewed", hostname, CertificateLeft(left))
		f.Hints = notRenewing
	default:
		f.Status = StatusOK
		f.Message = fmt.Sprintf("%s: trusted certificate, expires in %s", hostname, CertificateLeft(left))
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
//
// The message says what is wrong in plain words; beyond HopEdge, Go's
// own text is the last hint (ExactErrorHint), for the details.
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
		return f // its message holds the error already
	case errors.As(err, &unknownCA), errors.As(err, &invalid), errors.As(err, &wrongHost):
		f.Hop = HopCertificate
		leaf := unverifiedLeaf(err)
		f.Hints = []string{
			fmt.Sprintf("a certificate is issued the first time a hostname is requested, and only if DNS for %s points at %s", hostname, vpsTarget(cfg, hostname)),
			"if you meant to use Let's Encrypt (practice) or self-signed certificates, choose that in Settings so the checks expect it",
			caddyLogs,
		}
		switch {
		case cfg.TLS.CA == config.CALetsEncrypt && IsStagingLeaf(leaf):
			f.Message = fmt.Sprintf(PracticeCertText, hostname)
			f.Hints = []string{
				"Caddy asks Let's Encrypt for the real one once it has loaded the new settings; it usually comes within a minute",
				"if it doesn't come, the gateway's log says why (rate limits, DNS, the path through the edge): `docker compose logs caddy`",
			}
		case errors.As(err, &wrongHost):
			f.Message = fmt.Sprintf("%s: the certificate is for a different name", hostname)
		case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
			f.Message = expiredText(hostname, invalid)
			f.Hints = []string{"the gateway renews certificates on its own, so something is stopping it", "if this machine's clock is wrong, set it right", caddyLogs}
		case errors.As(err, &invalid):
			f.Message = fmt.Sprintf("%s: the certificate can't be used for a secure connection", hostname)
		default:
			f.Message = fmt.Sprintf("%s: the certificate comes from an authority browsers don't trust", hostname)
			if leaf != nil && leaf.Issuer.CommonName != "" {
				f.Message += fmt.Sprintf(" (%q)", cleanTLSText(leaf.Issuer.CommonName, maxIssuerCNRunes))
			}
		}
	default:
		f.Hop = HopGateway
		f.Message = fmt.Sprintf("%s: the edge at %s accepted the connection, but no TLS answer came back from home", hostname, addr)
		var alert tls.AlertError
		switch {
		case errors.As(err, &alert):
			f.Message = fmt.Sprintf("%s: home refused the secure connection through %s; it may have no certificate for it yet", hostname, addr)
		case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.ECONNRESET):
			f.Message += " (the connection was closed)"
		default: // a timeout, in the words of whoever timed it
			f.Message += ": " + formatTLSError(hostname, err)
		}
		f.Hints = []string{
			"if the home stack is not running, start it: " + composeUp,
			"if the tunnel check below fails, fix that first",
			fmt.Sprintf("the gateway cannot answer for a hostname it has no certificate for; DNS for %s must point at %s", hostname, vpsTarget(cfg, hostname)),
			caddyLogs,
		}
	}
	f.Hints = append(f.Hints, ExactErrorHint+formatTLSError(hostname, err))
	return f
}

// ExactErrorHint starts the hint holding Go's own text of a TLS failure,
// always TLSFailure's last hint.
const ExactErrorHint = "the exact error: "

// PracticeCertText is TLSFailure's message, with the hostname, for a
// certificate from Let's Encrypt's staging service while tls.ca is the
// production one: Caddy still serves it until the real one arrives.
const PracticeCertText = "%s still has the practice certificate; the real one hasn't arrived yet"

// IsStagingLeaf reports whether leaf was issued by Let's Encrypt's staging
// service, whose issuers are named "(STAGING) ...".
func IsStagingLeaf(leaf *x509.Certificate) bool {
	return leaf != nil && strings.Contains(leaf.Issuer.CommonName, "(STAGING)")
}

// unverifiedLeaf is the certificate a failed verification was about, or nil.
func unverifiedLeaf(err error) *x509.Certificate {
	var verr *tls.CertificateVerificationError
	var unknownCA x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var wrongHost x509.HostnameError
	switch {
	case errors.As(err, &verr) && len(verr.UnverifiedCertificates) > 0:
		return verr.UnverifiedCertificates[0]
	case errors.As(err, &unknownCA):
		return unknownCA.Cert
	case errors.As(err, &invalid):
		return invalid.Cert
	case errors.As(err, &wrongHost):
		return wrongHost.Certificate
	}
	return nil
}

// expiredText says whether the certificate has expired or isn't valid yet:
// Go gives both the same reason, and its detail says which.
func expiredText(hostname string, invalid x509.CertificateInvalidError) string {
	if strings.Contains(invalid.Detail, "is before") {
		if invalid.Cert != nil {
			return fmt.Sprintf("%s: the certificate isn't valid until %s", hostname, invalid.Cert.NotBefore.UTC().Format(time.DateOnly))
		}
		return fmt.Sprintf("%s: the certificate isn't valid yet", hostname)
	}
	if invalid.Cert != nil {
		return fmt.Sprintf("%s: the certificate expired on %s", hostname, invalid.Cert.NotAfter.UTC().Format(time.DateOnly))
	}
	return fmt.Sprintf("%s: the certificate has expired", hostname)
}

// vpsTarget is what DNS for hostname must point at: edge.address when it is
// an IP; when it is a name, the VPS by that name's address, never hostname
// itself (edge.address may be a published hostname).
func vpsTarget(cfg *config.Settings, hostname string) string {
	a := cfg.Edge.Address
	if _, err := netip.ParseAddr(a); err == nil {
		return a
	}
	if strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(hostname, ".")) {
		return "the VPS's IP address"
	}
	return fmt.Sprintf("the VPS (%s's IP address)", a)
}

// AppFailure is the finding for hostname when the gateway completed TLS
// through addr (EdgeHTTPS) but the app behind it did not answer: status is
// Caddy's 502 (cannot reach the app) or 504 (the app timed out), or 0 when
// no HTTP answer came back at all, with err saying why. The hop is HopApp.
// The checks send no requests, so only the public probe makes it.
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
		fmt.Sprintf("check that %s is running and listening: `docker compose ps`", app),
		caddyLogs,
	}
	return f
}
