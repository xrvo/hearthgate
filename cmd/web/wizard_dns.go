// Ticket P2: the wizard's live DNS check and the certificate step (plan A
// Decisions 20 and 21 and the certificate options).
//
// The check looks the hostname up and compares it with the VPS's address
// (R2's CheckHostnameDNS). Its result drives the recommendation: Let's
// Encrypt when the hostname points straight at the VPS, otherwise self-signed
// "until DNS is ready", preselected unless the user already picked one.
package main

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

// The kinds of DNS answer the wizard tells apart.
const (
	dnsOK         = "ok"          // every address is the VPS's
	dnsElsewhere  = "elsewhere"   // some address isn't
	dnsProxied    = "proxied"     // the addresses are a CDN's proxy
	dnsMissing    = "missing"     // no record, or the lookup failed
	dnsEdgeAbsent = "edge-absent" // the VPS's own address doesn't resolve, so nothing can be compared
)

// wizDNS is the result of one check, for the address and hostname it was made
// with. A nil *wizDNS is "not checked yet".
type wizDNS struct {
	Addr, Host string
	Kind       string
	Addrs      []string // what the hostname resolves to
	Edge       []string // what the VPS's address resolves to
	Stray      []string
	At         time.Time
}

// matches reports whether d is the check of this address and hostname.
func (d *wizDNS) matches(addr, host string) bool {
	return d != nil && d.Addr == addr && strings.EqualFold(d.Host, host)
}

// recommended is the authority the result recommends.
func (d *wizDNS) recommended() string {
	if d != nil && d.Kind != dnsOK {
		return config.CAInternal
	}
	return config.CALetsEncrypt
}

// recommends is recommended for this address and hostname, Let's Encrypt
// when there is no check of them to say otherwise.
func (d *wizDNS) recommends(addr, host string) string {
	if !d.matches(addr, host) {
		return config.CALetsEncrypt
	}
	return d.recommended()
}

// checkDNS looks host up against addr (edge.address) with R2's check.
func (wz *wizard) checkDNS(ctx context.Context, addr, host, ca string) *wizDNS {
	ans, _ := project.CheckHostnameDNS(ctx, wz.lookup, addr, ca, host)
	res := &wizDNS{Addr: addr, Host: host, Addrs: ans.Addrs, Edge: ans.Edge, Stray: ans.Stray, At: wz.s.now()}
	switch {
	case len(ans.Edge) == 0:
		res.Kind = dnsEdgeAbsent
	case ans.Err != nil:
		res.Kind = dnsMissing
	case ans.AtEdge():
		res.Kind = dnsOK
	case allProxy(ans.Stray):
		res.Kind = dnsProxied
	default:
		res.Kind = dnsElsewhere
	}
	return res
}

// proxyRanges are the addresses of a CDN that proxies a hostname: Cloudflare's
// published ranges. A hostname that resolves only into them has its TLS ended
// by the CDN, which Hearthgate can't pass through.
var proxyRanges = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range strings.Fields(`173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22
		141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
		162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
		2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32`) {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

func allProxy(addrs []string) bool {
	if len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return false
		}
		in := false
		for _, p := range proxyRanges {
			if p.Contains(ip.Unmap()) {
				in = true
				break
			}
		}
		if !in {
			return false
		}
	}
	return true
}

// wizDNSView is the note under the hostname fields. Class is a .note class.
type wizDNSView struct{ Class, Title, Body string }

// view is the note for the check of addr and host; "not checked yet" when d
// is another check or none.
func (d *wizDNS) view(addr, host string) wizDNSView {
	name := host
	if name == "" {
		name = "your hostname"
	}
	if !d.matches(addr, host) {
		return wizDNSView{Title: "DNS not checked yet",
			Body: "Continue checks whether " + name + " points at your VPS. You can also check it now."}
	}
	vps := strings.Join(d.Edge, " or ")
	switch d.Kind {
	case dnsOK:
		return wizDNSView{"ok", name + " points at your VPS",
			"It resolves to " + strings.Join(d.Addrs, ", ") + ". Certificates will be issued the first time someone visits."}
	case dnsElsewhere:
		return wizDNSView{"warn", name + " points somewhere else",
			"It resolves to " + strings.Join(d.Stray, ", ") + ", not your VPS at " + vps + ". Change its A record to " + vps + ". You can carry on and fix it later."}
	case dnsProxied:
		return wizDNSView{"warn", name + " is behind a CDN proxy",
			"It resolves to a Cloudflare proxy address. Set the record to DNS only: a proxy ends TLS itself, which is what Hearthgate avoids, and certificates can’t be issued through it. You can carry on and fix it later."}
	case dnsMissing:
		return wizDNSView{"info", "No DNS record for " + name + " yet",
			"Add an A record pointing at " + vps + ". New records can take a few minutes to appear. You can carry on and check again later."}
	}
	return wizDNSView{"warn", addr + " doesn’t resolve from here",
		"Hearthgate can’t compare " + name + " with it until it does. Check the address in the first step."}
}

// notReady is the sentence on the certificate step when DNS doesn't point at
// the VPS yet.
func (d *wizDNS) notReady() string {
	what := map[string]string{
		dnsMissing:    " has no DNS record yet",
		dnsProxied:    " is behind a CDN proxy",
		dnsElsewhere:  " points somewhere other than your VPS",
		dnsEdgeAbsent: " can’t be compared with your VPS’s address",
	}[d.Kind]
	return d.Host + what + " (see the previous step). Let’s Encrypt can only issue a certificate once it points straight at your VPS, and each failed attempt counts against its rate limits. Start with self-signed certificates and switch in Settings once DNS is fixed."
}

// ---------------------------------------------------------------------------
// The certificate options (plan A Decision 20)

type wizCAView struct {
	Value, Label, Badge      string
	Summary, Needs, Tradeoff string
	On                       bool
}

func validCA(ca string) bool {
	return ca == config.CALetsEncrypt || ca == config.CALetsEncryptStaging || ca == config.CAInternal
}

// wizCAViews lists the three options, ca selected, with a "recommended" badge
// on the one the DNS result recommends.
func wizCAViews(ca, recommended string) []wizCAView {
	badge := func(key string) string {
		if key != recommended {
			return ""
		}
		if key == config.CAInternal {
			return "recommended until DNS is ready"
		}
		return "recommended"
	}
	defs := []wizCAView{
		{Value: config.CALetsEncrypt, Label: "Let’s Encrypt",
			Summary:  "Trusted by every browser and app, and renewed automatically.",
			Needs:    "each hostname’s DNS pointing straight at the VPS. Caddy proves control through the tunnel on port 443.",
			Tradeoff: "every hostname you publish is listed in public Certificate Transparency logs. Five failed attempts in an hour, such as while DNS is wrong, lock that hostname out for the rest of the hour."},
		{Value: config.CALetsEncryptStaging, Label: "Let’s Encrypt staging",
			Summary:  "A rehearsal: the same checks as Let’s Encrypt, with much looser rate limits.",
			Needs:    "the same DNS as Let’s Encrypt.",
			Tradeoff: "browsers and apps don’t trust these certificates. Switch to Let’s Encrypt once issuance works."},
		{Value: config.CAInternal, Label: "Self-signed",
			Summary:  "Made at home by Caddy’s own certificate authority. Works straight away.",
			Needs:    "nothing: no DNS, no challenge, and nothing about your hostnames is made public.",
			Tradeoff: "every browser warns until you install Caddy’s root certificate on each device, and many phone apps refuse the connection."},
	}
	for i := range defs {
		defs[i].On = defs[i].Value == ca
		defs[i].Badge = badge(defs[i].Value)
	}
	return defs
}

// ---------------------------------------------------------------------------
// Words for the watch

// span says a duration in the largest whole unit: "9 s", "3 min".
func span(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", max(0, int(d/time.Second)))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d/time.Minute))
	}
	return fmt.Sprintf("%d h", int(d/time.Hour))
}
