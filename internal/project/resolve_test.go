package project

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestResolveEndpoint(t *testing.T) {
	answer := func(addrs ...string) Lookup {
		return func(context.Context, string) ([]string, error) { return addrs, nil }
	}
	for _, tc := range []struct {
		name, address string
		lookup        Lookup
		want, err     string // want the IP, or err in the error
	}{
		{"IPv4 literal, no lookup", "203.0.113.5", nil, "203.0.113.5", ""},
		{"IPv6 literal, no lookup", "2001:db8::5", nil, "2001:db8::5", ""},
		{"IPv4 preferred", "vps.example.com", answer("2001:db8::1", "203.0.113.9", "198.51.100.1"), "203.0.113.9", ""},
		{"IPv6 alone", "vps.example.com", answer("2001:db8::1", "2001:db8::2"), "2001:db8::1", ""},
		{"mapped IPv4 unmapped", "vps.example.com", answer("::ffff:203.0.113.9"), "203.0.113.9", ""},
		{"unusable answers skipped", "vps.example.com", answer("127.0.0.1", "garbage", "0.0.0.0", "fe80::1%eth0", "203.0.113.9"), "203.0.113.9", ""},
		{"only unusable answers", "vps.example.com", answer("127.0.0.1", "224.0.0.1"), "", "doesn't resolve to a usable IP address"},
		{"no answer", "vps.example.com", answer(), "", "doesn't resolve to a usable IP address"},
		{"lookup fails", "vps.example.com", func(context.Context, string) ([]string, error) { return nil, errors.New("no such host") }, "", "vps.example.com doesn't resolve (no such host)"},
		{"loopback literal", "127.0.0.1", nil, "", "can't be the tunnel's endpoint"},
		{"mapped loopback literal", "::ffff:127.0.0.1", nil, "", "can't be the tunnel's endpoint"},
		{"mapped unspecified literal", "::ffff:0.0.0.0", nil, "", "can't be the tunnel's endpoint"},
		{"link-local IPv4 literal", "169.254.169.254", nil, "", "can't be the tunnel's endpoint"},
		{"link-local IPv6 literal", "fe80::1", nil, "", "can't be the tunnel's endpoint"},
		{"this-network literal", "0.0.0.1", nil, "", "can't be the tunnel's endpoint"},
		{"broadcast literal", "255.255.255.255", nil, "", "can't be the tunnel's endpoint"},
		{"tunnel subnet literal", "10.210.0.1", nil, "", "can't be the tunnel's endpoint"},
		{"dmz subnet literal", "10.210.1.3", nil, "", "can't be the tunnel's endpoint"},
		{"mgmt wireguard literal", "10.210.2.2", nil, "", "can't be the tunnel's endpoint"},
		{"mgmt range literal", "10.210.2.130", nil, "", "can't be the tunnel's endpoint"},
		{"edge subnet literal", "10.211.0.1", nil, "", "can't be the tunnel's endpoint"},
		{"mapped loopback DNS skipped", "vps.example.com", answer("::ffff:127.0.0.1", "169.254.169.254", "10.210.1.3", "203.0.113.9"), "203.0.113.9", ""},
		{"unspecified literal", "::", nil, "", "can't be the tunnel's endpoint"},
		{"zoned literal", "fe80::1%eth0", nil, "", "can't be the tunnel's endpoint"},
		{"empty", "", nil, "", "not set"},
		{"bad name", "vps..example.com", answer("203.0.113.9"), "", "not a valid IP address or hostname"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lookup := tc.lookup
			if lookup == nil {
				lookup = noLookup(t)
			}
			got, err := ResolveEndpoint(context.Background(), lookup, tc.address)
			if tc.err != "" {
				if err == nil || !strings.Contains(err.Error(), tc.err) || got != nil {
					t.Fatalf("= %+v, %v; want an error with %q", got, err, tc.err)
				}
				return
			}
			if err != nil || got.IP.String() != tc.want || got.Address != tc.address {
				t.Fatalf("= %+v, %v; want %s", got, err, tc.want)
			}
		})
	}
}
