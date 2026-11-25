package project

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

// DNSTimeout bounds one DNS check: the edge's address and every hostname.
const DNSTimeout = 20 * time.Second

// Lookup resolves a host name to its addresses, as net.Resolver.LookupHost
// does. A nil Lookup uses net.DefaultResolver; tests pass a stub.
type Lookup func(ctx context.Context, host string) ([]string, error)

func (l Lookup) host(ctx context.Context, name string) ([]string, error) {
	if l == nil {
		return net.DefaultResolver.LookupHost(ctx, name)
	}
	return l(ctx, name)
}

// ResolveEdge returns the addresses a hostname should resolve to for
// edgeAddress (edge.address): the address itself when it is an IP address,
// and otherwise what it resolves to. They are canonical (IPv4-mapped
// addresses unmapped) and sorted, without duplicates. It returns an error
// when the name does not resolve.
func ResolveEdge(ctx context.Context, lookup Lookup, edgeAddress string) ([]string, error) {
	if ip, err := netip.ParseAddr(edgeAddress); err == nil {
		return []string{ip.String()}, nil
	}
	addrs, err := lookup.host(ctx, edgeAddress)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s has no addresses", edgeAddress)
	}
	set := map[string]bool{}
	for _, addr := range addrs {
		set[canonical(addr)] = true
	}
	edge := make([]string, 0, len(set))
	for a := range set {
		edge = append(edge, a)
	}
	sort.Strings(edge)
	return edge, nil
}

// DNSAnswer is one hostname's DNS answer compared with the edge's addresses.
type DNSAnswer struct {
	Hostname string
	// Edge is the edge's addresses, as ResolveEdge returns them; empty when
	// edge.address does not resolve, and then nothing is compared.
	Edge []string
	// Addrs is the hostname's answer, canonical, in the resolver's order;
	// nil when Err is set.
	Addrs []string
	// Stray is the addresses in Addrs that are not the edge's, in the same
	// order; nil when they all are, or when Edge is empty.
	Stray []string
	// Err is why the hostname does not resolve: the lookup's error, or one
	// saying the answer was empty. Nil when it resolves.
	Err error
}

// Resolves reports whether the hostname has at least one address.
func (a DNSAnswer) Resolves() bool { return a.Err == nil }

// AtEdge reports whether every address of the hostname is the edge's.
func (a DNSAnswer) AtEdge() bool { return a.Err == nil && len(a.Edge) > 0 && len(a.Stray) == 0 }

// LookupDNS resolves hostname and compares its addresses with edge, the
// edge's addresses from ResolveEdge.
func LookupDNS(ctx context.Context, lookup Lookup, edge []string, hostname string) DNSAnswer {
	a := DNSAnswer{Hostname: hostname, Edge: edge}
	addrs, err := lookup.host(ctx, hostname)
	if err == nil && len(addrs) == 0 {
		err = fmt.Errorf("%s has no addresses", hostname)
	}
	if err != nil {
		a.Err = err
		return a
	}
	isEdge := map[string]bool{}
	for _, e := range edge {
		isEdge[e] = true
	}
	for _, addr := range addrs {
		c := canonical(addr)
		a.Addrs = append(a.Addrs, c)
		if len(edge) > 0 && !isEdge[c] {
			a.Stray = append(a.Stray, c)
		}
	}
	return a
}

// Finding is the answer as `ctl check` reports it under "DNS". A mismatch is
// a warning, not a failure: DNS may be about to change, and tls.ca
// "internal" is there for trying things out without it. ca is tls.ca, which
// changes what a missing record means.
func (a DNSAnswer) Finding(ca string) Finding {
	f := Finding{Hop: HopDNS, Hostname: a.Hostname, Status: StatusWarn}
	switch {
	case a.Err != nil:
		certs := "a certificate cannot be issued for it until it does"
		if ca == config.CAInternal {
			certs = "visitors cannot reach it by name until it does"
		}
		f.Message = fmt.Sprintf("DNS: %s does not resolve yet; %s", a.Hostname, certs)
		f.Hints = []string{fmt.Sprintf("create a DNS record for %s pointing at %s", a.Hostname, strings.Join(a.Edge, " or "))}
	case len(a.Edge) == 0:
		f.Status = StatusSkip
		f.Message = fmt.Sprintf("DNS: %s resolves to %s; the edge's address is unknown, so they cannot be compared", a.Hostname, strings.Join(a.Addrs, ", "))
	case len(a.Stray) == 0:
		f.Status = StatusOK
		f.Message = fmt.Sprintf("DNS: %s points at the edge", a.Hostname)
	default:
		edgeHasV6, strayV6 := false, false
		for _, e := range a.Edge {
			edgeHasV6 = edgeHasV6 || strings.Contains(e, ":")
		}
		for _, s := range a.Stray {
			strayV6 = strayV6 || strings.Contains(s, ":")
		}
		f.Message = fmt.Sprintf("DNS: %s resolves to %s, which is not the edge (%s)", a.Hostname, strings.Join(a.Stray, ", "), strings.Join(a.Edge, ", "))
		f.Hints = []string{
			fmt.Sprintf("point its DNS record at %s; a change can take a while to spread", strings.Join(a.Edge, " or ")),
			"a proxying CDN in front (such as Cloudflare's orange cloud) will not work: TLS has to end at home",
		}
		if strayV6 && !edgeHasV6 {
			f.Hints = append(f.Hints, "remove its AAAA (IPv6) record: certificate authorities prefer IPv6, and that address is not the edge")
		}
	}
	return f
}

// EdgeUnresolved is the warning for an edge.address that does not resolve,
// which leaves nothing to compare the hostnames with.
func EdgeUnresolved(edgeAddress string) Finding {
	return Finding{
		Hop:     HopDNS,
		Status:  StatusWarn,
		Message: fmt.Sprintf("DNS: edge.address %s does not resolve from here, so hostnames cannot be compared with it", edgeAddress),
	}
}

// CheckHostnameDNS checks one hostname against edgeAddress (edge.address),
// without a whole configuration: P2's live DNS check and M5's probe call it.
// ca is tls.ca (config.CALetsEncrypt when unsure). The hostname is looked up
// even when the edge's address does not resolve, so the answer's Addrs are
// set; the Finding is then EdgeUnresolved.
func CheckHostnameDNS(ctx context.Context, lookup Lookup, edgeAddress, ca, hostname string) (DNSAnswer, Finding) {
	ctx, cancel := context.WithTimeout(ctx, DNSTimeout)
	defer cancel()
	edge, err := ResolveEdge(ctx, lookup, edgeAddress)
	a := LookupDNS(ctx, lookup, edge, hostname)
	if err != nil {
		return a, EdgeUnresolved(edgeAddress)
	}
	return a, a.Finding(ca)
}

// CheckDNS checks that each published hostname resolves to the edge, in the
// order of cfg.Publish. When edge.address does not resolve, it returns the
// one warning that says so. onFinding, when set, gets each Finding as it is
// made.
func CheckDNS(ctx context.Context, lookup Lookup, cfg *config.Config, onFinding func(Finding)) []Finding {
	ctx, cancel := context.WithTimeout(ctx, DNSTimeout)
	defer cancel()
	fs := &findings{onFinding: onFinding}
	edge, err := ResolveEdge(ctx, lookup, cfg.EdgeAddress)
	if err != nil {
		fs.add(EdgeUnresolved(cfg.EdgeAddress))
		return fs.list
	}
	for _, p := range cfg.Publish {
		fs.add(LookupDNS(ctx, lookup, edge, p.Hostname).Finding(cfg.TLSCA))
	}
	return fs.list
}

func canonical(addr string) string {
	if ip, err := netip.ParseAddr(addr); err == nil {
		return ip.Unmap().String()
	}
	return addr
}
