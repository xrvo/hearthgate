// Stored settings (/data/hearthgate.yml) and the fixed networks and ports.

package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Fixed networks and addresses. Compose fixes them and
// nothing in either compose file is edited, so they are not settings.
const (
	TunnelSubnet = "10.210.0.0/30"
	TunnelEdgeIP = "10.210.0.1" // edge WireGuard's wg0
	TunnelHomeIP = "10.210.0.2" // home WireGuard's wg0

	DMZNetwork = "hearthgate-dmz"
	DMZSubnet  = "10.210.1.0/24"
	DMZRange   = "10.210.1.128/25" // where Docker places apps
	DMZHomeIP  = "10.210.1.2"      // home WireGuard: the only source Caddy's PROXY wrapper trusts
	DMZCaddyIP = "10.210.1.3"

	MgmtNetwork  = "hearthgate-mgmt"
	MgmtSubnet   = "10.210.2.0/24" // the UI resets connections from an address in it
	MgmtRange    = "10.210.2.128/25"
	MgmtHomeIP   = "10.210.2.2" // home WireGuard, network alias GatewayAlias
	GatewayAlias = "gateway"    // hubs and Hearthgate's probes dial gateway:<port>

	EdgeNetwork     = "hearthgate-edge"
	EdgeSubnet      = "10.211.0.0/24"
	EdgeRange       = "10.211.0.128/25"
	EdgeHostIP      = "10.211.0.1" // the bridge gateway: the VPS host, for host:<port> agents
	EdgeWireGuardIP = "10.211.0.2"
	EdgeNginxIP     = "10.211.0.3"
)

// Fixed ports.
const (
	PublicHTTPSPort = 443  // edge nginx and Caddy
	PublicHTTPPort  = 80   // edge nginx and Caddy
	UIPort          = 8484 // the UI, published on the LAN
	// WireGuard listens on DefaultWireGuardPort inside the edge container;
	// edge.wireguard_port is only the port the VPS publishes it on.

	AgentPortFirst = 45800 // agents get a port in AgentPortFirst..AgentPortLast
	AgentPortLast  = 45898
	EdgeHashPort   = 45899 // edge nginx answers with the edge files' hash (render.EdgeAnswer)
	// Home forwards ForwardPortFirst..ForwardPortLast from MgmtHomeIP through
	// the tunnel; the edge forwards the same range to EdgeNginxIP.
	ForwardPortFirst = AgentPortFirst
	ForwardPortLast  = EdgeHashPort
)

// HostTarget as an agent target's host means the VPS host itself, reached at
// EdgeHostIP. A container named "host" can't be an agent target.
const HostTarget = "host"

// DefaultSSHDir is the edge directory on the VPS, relative to the SSH user's
// home directory.
const DefaultSSHDir = "hearthgate"

// Size caps. Every value that reaches a rendered file or an SSH command is
// checked against its pattern and these caps before anything renders.
const (
	MaxSettingsSize = 64 << 10 // bytes of hearthgate.yml
	MaxPublish      = 256
	MaxAgents       = AgentPortLast - AgentPortFirst + 1 // 99
	MaxHostnameLen  = 253
	MaxAddressLen   = 253
	MaxAgentNameLen = 32 // reAgentName
	MaxSSHUserLen   = 32 // reSSHUser
	MaxSSHDirLen    = 128
	MaxEmailLen     = 254
	MaxResolvedSize = 1 << 10 // bytes of vps-ip.json
)

// Settings are the stored settings, with defaults applied.
// Encode writes them back; ParseSettings(Encode()) gives them again.
type Settings struct {
	Edge    EdgeSettings
	Publish []Published // sorted by hostname, lowercase
	Agents  []EdgeAgent // sorted by name
	TLS     TLSSettings
}

// EdgeSettings describe the VPS.
type EdgeSettings struct {
	// Address is the VPS as the user entered it: a hostname or an IP literal
	// (no zone). It is never rendered: home's Endpoint gets the IP resolved
	// from it, kept in ResolvedEdge.
	Address string
	// WireGuardPort is the UDP port the VPS publishes edge WireGuard on, and
	// the port of home's Endpoint. Default DefaultWireGuardPort.
	WireGuardPort int
	// SSH is nil when SSH is off: the manual edge path.
	SSH *SSHSettings
}

// SSHSettings are the optional SSH connection to the VPS (step 2). The key and
// known_hosts are files in /data, not settings.
type SSHSettings struct {
	Host string // "" means Edge.Address; see Settings.SSHHost
	Port int    // default DefaultSSHPort
	User string
	Dir  string // the edge directory; default DefaultSSHDir
}

// EdgeAgent is a monitoring agent on the VPS that hubs reach at
// gateway:Port.
type EdgeAgent struct {
	Name   string // a DNS label (reAgentName)
	Target Target // a container on hearthgate-edge, or HostTarget for the VPS host
	Port   int    // AgentPortFirst..AgentPortLast, unique
}

// TLSSettings choose Caddy's certificate authority.
type TLSSettings struct {
	CA    string // CALetsEncrypt (default), CALetsEncryptStaging or CAInternal
	Email string // optional ACME contact
}

// Endpoint is the WireGuard endpoint the home gateway dials.
func (s *Settings) Endpoint() string {
	return net.JoinHostPort(s.Edge.Address, strconv.Itoa(orDefault(s.Edge.WireGuardPort, DefaultWireGuardPort)))
}

// SSHHost is the host Hearthgate connects to over SSH, or "" with SSH off.
func (s *Settings) SSHHost() string {
	switch {
	case s.Edge.SSH == nil:
		return ""
	case s.Edge.SSH.Host != "":
		return s.Edge.SSH.Host
	}
	return s.Edge.Address
}

// SSHTarget is user@host for SSH, or "" when SSH is off.
func (s *Settings) SSHTarget() string {
	if s.Edge.SSH == nil {
		return ""
	}
	return s.Edge.SSH.User + "@" + s.SSHHost()
}

// SSHPort is the SSH port (DefaultSSHPort when SSH is off or unset).
func (s *Settings) SSHPort() int {
	if s.Edge.SSH == nil {
		return DefaultSSHPort
	}
	return orDefault(s.Edge.SSH.Port, DefaultSSHPort)
}

// SSHDir is the edge directory on the VPS (DefaultSSHDir when SSH is off).
func (s *Settings) SSHDir() string {
	if s.Edge.SSH == nil {
		return DefaultSSHDir
	}
	return s.Edge.SSH.Dir
}

// Upstream is the address edge nginx relays the agent's port to:
// container:port, or EdgeHostIP:port for a HostTarget.
func (a EdgeAgent) Upstream() string {
	host := a.Target.Host
	if host == HostTarget {
		host = EdgeHostIP
	}
	return net.JoinHostPort(host, strconv.Itoa(a.Target.Port))
}

// The agent grammar, for the Agents page and the edge nginx renderer.
// ParseSettings applies the same rules to the file; these check agents held
// in memory, where Encode's map would hide a duplicate name.

// CheckAgentPort refuses a port hubs can't use: outside
// AgentPortFirst..AgentPortLast, or EdgeHashPort.
func CheckAgentPort(p int) error {
	if p == EdgeHashPort {
		return fmt.Errorf("port %d is reserved for Hearthgate's edge check; it must be in %d-%d", p, AgentPortFirst, AgentPortLast)
	}
	if p < AgentPortFirst || p > AgentPortLast {
		return fmt.Errorf("port %d must be in %d-%d", p, AgentPortFirst, AgentPortLast)
	}
	return nil
}

// ValidAgentName reports whether n is an agent name: a DNS label of at most
// MaxAgentNameLen lowercase letters, digits and '-'.
func ValidAgentName(n string) bool { return reAgentName.MatchString(n) }

// ParseAgentTarget reads an agent target as typed: container:port on
// hearthgate-edge, or HostTarget:port for the VPS host.
func ParseAgentTarget(s string) (Target, error) { return parseTarget(s) }

// CheckAgent checks one agent: its name, its target and its port.
func CheckAgent(a EdgeAgent) error {
	var errs []error
	if !reAgentName.MatchString(a.Name) {
		errs = append(errs, fmt.Errorf("name %q must be lowercase letters, digits and '-', starting and ending with a letter or digit (at most %d)", a.Name, MaxAgentNameLen))
	}
	if !ValidTargetHost(a.Target.Host) || !validPort(a.Target.Port) {
		errs = append(errs, fmt.Errorf("target %q must be container:port or %s:port", a.Target.String(), HostTarget))
	}
	if err := CheckAgentPort(a.Port); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// CheckAgents checks every agent and that no name or port is used twice.
func CheckAgents(agents []EdgeAgent) error {
	var errs []error
	if len(agents) > MaxAgents {
		errs = append(errs, fmt.Errorf("agents has %d entries; at most %d are allowed", len(agents), MaxAgents))
	}
	names, ports := map[string]bool{}, map[int]string{}
	for _, a := range agents {
		if err := CheckAgent(a); err != nil {
			errs = append(errs, fmt.Errorf("agent %q: %w", a.Name, err))
			continue
		}
		if names[a.Name] {
			errs = append(errs, fmt.Errorf("agent %q is listed twice", a.Name))
			continue
		}
		names[a.Name] = true
		if other, ok := ports[a.Port]; ok {
			errs = append(errs, fmt.Errorf("agent %q: port %d is already used by agent %q", a.Name, a.Port, other))
			continue
		}
		ports[a.Port] = a.Name
	}
	return errors.Join(errs...)
}

// NextAgentPort returns the lowest port in AgentPortFirst..AgentPortLast not
// in used, or false when every one is taken.
func NextAgentPort(used []int) (int, bool) {
	taken := map[int]bool{}
	for _, p := range used {
		taken[p] = true
	}
	for p := AgentPortFirst; p <= AgentPortLast; p++ {
		if !taken[p] {
			return p, true
		}
	}
	return 0, false
}

// rawSettings is hearthgate.yml as written. Encode leaves the removed
// sections nil, so they are never written.
type rawSettings struct {
	Edge    rawEdge                 `yaml:"edge"`
	Publish map[string]string       `yaml:"publish,omitempty"`
	Agents  map[string]rawEdgeAgent `yaml:"agents,omitempty"`
	TLS     rawTLS                  `yaml:"tls"`

	// Removed settings, kept only to refuse them with the reason.
	Networks any `yaml:"networks,omitempty"`
	Tunnel   any `yaml:"tunnel,omitempty"`
}

type rawEdge struct {
	Address       string  `yaml:"address"`
	WireGuardPort int     `yaml:"wireguard_port,omitempty"`
	SSH           *rawSSH `yaml:"ssh,omitempty"`
}

type rawSSH struct {
	Host string `yaml:"host,omitempty"`
	Port int    `yaml:"port,omitempty"`
	User string `yaml:"user"`
	Dir  string `yaml:"dir,omitempty"`
}

type rawEdgeAgent struct {
	Target string `yaml:"target"`
	Port   int    `yaml:"port"`
}

type rawTLS struct {
	CA    string `yaml:"ca,omitempty"`
	Email string `yaml:"email,omitempty"`
}

// ParseSettings validates hearthgate.yml and returns the settings with
// defaults applied. All problems found are reported together.
func ParseSettings(data []byte) (*Settings, error) {
	if len(data) > MaxSettingsSize {
		return nil, fmt.Errorf("the settings are %d bytes; at most %d are allowed", len(data), MaxSettingsSize)
	}
	var raw rawSettings
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return nil, yamlError(err)
	}
	if err := yamlEnd(dec); err != nil {
		return nil, err
	}

	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if raw.Networks != nil {
		fail("networks: the subnets are fixed (dmz %s, mgmt %s); remove the networks section", DMZSubnet, MgmtSubnet)
	}
	if raw.Tunnel != nil {
		fail("tunnel: the tunnel subnet is fixed (%s); remove the tunnel section", TunnelSubnet)
	}

	s := &Settings{
		Edge: EdgeSettings{
			Address:       raw.Edge.Address,
			WireGuardPort: orDefault(raw.Edge.WireGuardPort, DefaultWireGuardPort),
		},
		TLS: TLSSettings{CA: raw.TLS.CA, Email: raw.TLS.Email},
	}
	if s.TLS.CA == "" {
		s.TLS.CA = CALetsEncrypt
	}

	// edge
	switch {
	case s.Edge.Address == "":
		fail("edge.address is required (public IP or hostname of the VPS)")
	case len(s.Edge.Address) > MaxAddressLen || !validAddress(s.Edge.Address):
		fail("edge.address %q is not a valid IP address or hostname", s.Edge.Address)
	}
	if !validPort(s.Edge.WireGuardPort) {
		fail("edge.wireguard_port %d is not a valid port", s.Edge.WireGuardPort)
	}
	if r := raw.Edge.SSH; r != nil {
		ssh := &SSHSettings{Host: r.Host, Port: orDefault(r.Port, DefaultSSHPort), User: r.User, Dir: r.Dir}
		if ssh.Dir == "" {
			ssh.Dir = DefaultSSHDir
		}
		if ssh.Host != "" && (len(ssh.Host) > MaxAddressLen || !validAddress(ssh.Host)) {
			fail("edge.ssh.host %q is not a valid IP address or hostname", ssh.Host)
		}
		if !validPort(ssh.Port) {
			fail("edge.ssh.port %d is not a valid port", ssh.Port)
		}
		if !reSSHUser.MatchString(ssh.User) {
			fail("edge.ssh.user %q must be a user name (letters, digits, '_', '.', '-'; at most %d)", ssh.User, MaxSSHUserLen)
		}
		if !ValidSSHDir(ssh.Dir) {
			fail("edge.ssh.dir %q may only contain letters, digits, '/', '_', '.', '-', no '..', at most %d characters", ssh.Dir, MaxSSHDirLen)
		}
		s.Edge.SSH = ssh
	}

	// tls
	switch s.TLS.CA {
	case CALetsEncrypt, CALetsEncryptStaging, CAInternal:
	default:
		fail("tls.ca %q must be one of %s, %s, %s", s.TLS.CA, CALetsEncrypt, CALetsEncryptStaging, CAInternal)
	}
	if s.TLS.Email != "" && (len(s.TLS.Email) > MaxEmailLen || !reEmail.MatchString(s.TLS.Email)) {
		fail("tls.email %q is not a valid email address", s.TLS.Email)
	}

	// publish
	if len(raw.Publish) > MaxPublish {
		fail("publish has %d entries; at most %d are allowed", len(raw.Publish), MaxPublish)
	}
	seenHost := map[string]bool{}
	for host, target := range raw.Publish {
		h := strings.ToLower(host)
		if len(h) > MaxHostnameLen || !reHostname.MatchString(h) {
			fail("publish: %q is not a valid hostname (wildcards are not supported)", host)
			continue
		}
		if seenHost[h] {
			fail("publish: hostname %q is listed twice", h)
			continue
		}
		seenHost[h] = true
		t, err := parseTarget(target)
		if err != nil {
			fail("publish.%s: %v", h, err)
			continue
		}
		s.Publish = append(s.Publish, Published{Hostname: h, Target: t})
	}
	sort.Slice(s.Publish, func(i, j int) bool { return s.Publish[i].Hostname < s.Publish[j].Hostname })

	// agents
	if len(raw.Agents) > MaxAgents {
		fail("agents has %d entries; at most %d are allowed", len(raw.Agents), MaxAgents)
	}
	usedPort := map[int]string{}
	names := make([]string, 0, len(raw.Agents))
	for name := range raw.Agents {
		names = append(names, name)
	}
	sort.Strings(names) // so a duplicate port names the same agent every time
	for _, name := range names {
		ra := raw.Agents[name]
		if !reAgentName.MatchString(name) {
			fail("agents: name %q must be lowercase letters, digits and '-' (at most %d)", name, MaxAgentNameLen)
			continue
		}
		t, err := parseTarget(ra.Target)
		if err != nil {
			fail("agents.%s: target %v", name, err)
			continue
		}
		if err := CheckAgentPort(ra.Port); err != nil {
			fail("agents.%s: %v", name, err)
			continue
		}
		if other, ok := usedPort[ra.Port]; ok {
			fail("agents.%s: port %d is already used by agent %q", name, ra.Port, other)
			continue
		}
		usedPort[ra.Port] = name
		s.Agents = append(s.Agents, EdgeAgent{Name: name, Target: t, Port: ra.Port})
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return s, nil
}

// Encode returns hearthgate.yml for s, in canonical form: every default
// written out, maps sorted by key, two-space indent. It refuses settings
// ParseSettings would refuse, so nothing invalid is ever stored.
func (s *Settings) Encode() ([]byte, error) {
	raw := rawSettings{
		Edge: rawEdge{Address: s.Edge.Address, WireGuardPort: s.Edge.WireGuardPort},
		TLS:  rawTLS{CA: s.TLS.CA, Email: s.TLS.Email},
	}
	if ssh := s.Edge.SSH; ssh != nil {
		raw.Edge.SSH = &rawSSH{Host: ssh.Host, Port: ssh.Port, User: ssh.User, Dir: ssh.Dir}
	}
	if len(s.Publish) > 0 {
		raw.Publish = map[string]string{}
		for _, p := range s.Publish {
			raw.Publish[p.Hostname] = p.Target.String()
		}
	}
	if len(s.Agents) > 0 {
		raw.Agents = map[string]rawEdgeAgent{}
		for _, a := range s.Agents {
			raw.Agents[a.Name] = rawEdgeAgent{Target: a.Target.String(), Port: a.Port}
		}
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(raw); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	if _, err := ParseSettings(buf.Bytes()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ValidSSHDir reports whether d satisfies the edge.ssh.dir grammar.
func ValidSSHDir(d string) bool {
	return len(d) <= MaxSSHDirLen && reDir.MatchString(d) && !strings.Contains(d, "..") && !strings.HasPrefix(d, "-")
}

// ResolvedEdge is /data/vps-ip.json: the IP home's Endpoint uses, and the
// edge.address it was resolved from. Apply writes it; the address watch
// rewrites it when the VPS's address changes. It is stale when Address differs from
// the settings' edge.address.
type ResolvedEdge struct {
	Address string     `json:"address"`
	IP      netip.Addr `json:"ip"`
}

// ParseResolvedEdge checks vps-ip.json.
func ParseResolvedEdge(data []byte) (*ResolvedEdge, error) {
	if len(data) > MaxResolvedSize {
		return nil, errors.New("vps-ip.json is too large")
	}
	var r ResolvedEdge
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("vps-ip.json is corrupt: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("vps-ip.json is corrupt: there is more after its one JSON object")
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	return &r, nil
}

// Encode returns the contents of vps-ip.json.
func (r *ResolvedEdge) Encode() ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	data, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func (r *ResolvedEdge) check() error {
	if len(r.Address) > MaxAddressLen || !validAddress(r.Address) {
		return fmt.Errorf("vps-ip.json: address %q is not a valid IP address or hostname", r.Address)
	}
	if !ValidEndpointIP(r.IP) {
		return fmt.Errorf("vps-ip.json: ip %q is not a usable IP address", r.IP)
	}
	if lit, err := netip.ParseAddr(r.Address); err == nil && lit != r.IP {
		return fmt.Errorf("vps-ip.json: address %s is an IP literal but ip is %s", r.Address, r.IP)
	}
	return nil
}

// endpointBlockedPrefixes are IP ranges that must never be used as home
// WireGuard's Endpoint: RFC 1122 "this network", limited broadcast,
// and Hearthgate's internal subnets/addresses. On hearthgate-mgmt, the
// bridge gateway (10.210.2.1), home WireGuard (MgmtHomeIP) and the Docker
// container range (MgmtRange) are blocked while leaving the unallocated
// static space used by the e2e stand-in VPS outside MgmtRange.
var endpointBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix(TunnelSubnet),
	netip.MustParsePrefix(DMZSubnet),
	netip.MustParsePrefix("10.210.2.1/32"),
	netip.MustParsePrefix(MgmtHomeIP + "/32"),
	netip.MustParsePrefix(MgmtRange),
	netip.MustParsePrefix(EdgeSubnet),
}

// ValidEndpointIP reports whether ip may go into home's Endpoint: a valid
// IPv4 or IPv6 address (not IPv4-mapped IPv6) with no zone, not unspecified,
// loopback, multicast, link-local, 0.0.0.0/8, broadcast, or one of
// Hearthgate's internal subnets/addresses.
func ValidEndpointIP(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	if ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	for _, p := range endpointBlockedPrefixes {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
