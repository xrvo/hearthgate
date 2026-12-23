// Package config loads and validates hearthgate.yml.
//
// Every value that ends up in a rendered file or remote shell command is
// validated here against a strict pattern.
package config

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Defaults for optional settings.
const (
	DefaultWireGuardPort = 51820
	DefaultSSHPort       = 22

	CALetsEncrypt        = "letsencrypt"
	CALetsEncryptStaging = "letsencrypt-staging"
	CAInternal           = "internal"
)

// Target is a container name and port on a Docker network.
type Target struct {
	Host string
	Port int
}

func (t Target) String() string { return t.Host + ":" + strconv.Itoa(t.Port) }

// Published maps a public hostname to a home container.
type Published struct {
	Hostname string
	Target   Target
}

var (
	reHostname  = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reAddress   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)
	reContainer = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	reAgentName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)
	reSSHUser   = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}$`)
	reDir       = regexp.MustCompile(`^[a-zA-Z0-9_/.-]+$`)
	reEmail     = regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)
)

func orDefault(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

// ValidAddress and ValidSSHUser are the grammars of an SSH host (as
// edge.address) and user. internal/remote checks them again before a
// value reaches x/crypto/ssh.
func ValidAddress(s string) bool { return len(s) <= MaxAddressLen && validAddress(s) }

func ValidSSHUser(s string) bool { return reSSHUser.MatchString(s) }

func validAddress(s string) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		// A zone (fe80::1%eth0) names a local interface: it makes no sense for
		// the VPS's public address, and is free text in rendered files.
		return a.Zone() == ""
	}
	return reAddress.MatchString(s) && !strings.Contains(s, "..")
}

// ValidTargetHost reports whether host is a valid single-label Docker
// container/service name (or HostTarget for agents). Dots are refused
// so IPv4 literals and external/metadata FQDNs cannot reach Caddy or edge
// nginx; integer/hex/octal IPv4 encodings, Hearthgate's own service names and
// the names a hosts file gives the machine itself (localhost, ip6-localhost, …)
// are refused too.
func ValidTargetHost(host string) bool {
	if !reContainer.MatchString(host) {
		return false
	}
	if isNumericHost(host) || isReservedTargetHost(host) {
		return false
	}
	return true
}

func isNumericHost(host string) bool {
	if _, err := strconv.ParseUint(host, 0, 64); err == nil {
		return true
	}
	allDigits := true
	for i := 0; i < len(host); i++ {
		if host[i] < '0' || host[i] > '9' {
			allDigits = false
			break
		}
	}
	return allDigits
}

var reservedTargetPrefixes = []string{
	"hearthgate-wireguard", "hearthgate_wireguard",
	"hearthgate-caddy", "hearthgate_caddy",
	"hearthgate-hearthgate", "hearthgate_hearthgate",
	"hearthgate-edge", "hearthgate_edge",
	"ip6-", // ip6-localhost, ip6-loopback, ip6-allnodes, … in /etc/hosts
}

func isReservedTargetHost(host string) bool {
	lower := strings.ToLower(host)
	switch lower {
	case "localhost", "localhost4", "localhost6", "gateway", "wireguard", "caddy", "nginx", "hearthgate":
		return true
	}
	for _, p := range reservedTargetPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

func parseTarget(s string) (Target, error) {
	host, portStr, ok := strings.Cut(s, ":")
	if !ok || !reContainer.MatchString(host) || isNumericHost(host) {
		return Target{}, fmt.Errorf("%q must look like container:port (a single container name, not an IP address or domain)", s)
	}
	if isReservedTargetHost(host) {
		return Target{}, fmt.Errorf("%q targets a reserved name: Hearthgate's own services, localhost and ip6-* names can't be targets", s)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || !validPort(port) {
		return Target{}, fmt.Errorf("%q has an invalid port", s)
	}
	return Target{Host: host, Port: port}, nil
}
