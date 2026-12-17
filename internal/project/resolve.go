package project

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

// ResolveTimeout bounds one lookup of edge.address.
const ResolveTimeout = 10 * time.Second

// ResolveEndpoint turns edge.address into the IP home's Endpoint uses (the
// VPS address is entered in the UI, never in compose): an IP literal is used as is; a name is looked up with
// lookup (net.DefaultResolver when nil; tests pass a stub, so none resolves
// for real), preferring the first usable IPv4 address, then
// the first usable IPv6 one. A name that doesn't resolve to a usable address
// is an error that says so. The result has passed config.ValidEndpointIP and
// ResolvedEdge's own check, so it is safe to render; address is kept as
// given (the settings keep the name).
func ResolveEndpoint(ctx context.Context, lookup Lookup, address string) (*config.ResolvedEdge, error) {
	if address == "" {
		return nil, errors.New("the VPS address (edge.address) is not set")
	}
	if ip, err := netip.ParseAddr(address); err == nil {
		if !config.ValidEndpointIP(ip) {
			return nil, fmt.Errorf("the VPS address %s can't be the tunnel's endpoint: "+
				"loopback, multicast, unspecified and zoned addresses are refused", address)
		}
		return checkedEdge(address, ip)
	}
	ctx, cancel := context.WithTimeout(ctx, ResolveTimeout)
	defer cancel()
	addrs, err := lookup.host(ctx, address)
	if err != nil {
		return nil, fmt.Errorf("the VPS address %s doesn't resolve (%v). Nothing was written: "+
			"check the name and this host's DNS, or enter the VPS's IP address instead", address, err)
	}
	var v6 netip.Addr
	for _, text := range addrs {
		a, err := netip.ParseAddr(text)
		a = a.Unmap()
		if err != nil || !config.ValidEndpointIP(a) {
			continue
		}
		if a.Is4() {
			return checkedEdge(address, a)
		}
		if !v6.IsValid() {
			v6 = a
		}
	}
	if v6.IsValid() {
		return checkedEdge(address, v6)
	}
	return nil, fmt.Errorf("the VPS address %s doesn't resolve to a usable IP address (got %v). Nothing was written: "+
		"check the name, or enter the VPS's IP address instead", address, addrs)
}

// checkedEdge builds the ResolvedEdge and runs its own check (the grammar of
// address, ValidEndpointIP, a literal equal to its IP) before anything
// renders the IP.
func checkedEdge(address string, ip netip.Addr) (*config.ResolvedEdge, error) {
	r := &config.ResolvedEdge{Address: address, IP: ip}
	if _, err := r.Encode(); err != nil {
		return nil, err
	}
	return r, nil
}
