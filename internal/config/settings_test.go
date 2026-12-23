package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// sampleSettings is a full hearthgate.yml in canonical form.
const sampleSettings = `edge:
  address: vps.example.com
  wireguard_port: 51820
  ssh:
    port: 2222
    user: hearthgate
    dir: hearthgate-edge
publish:
  app.example.com: whoami:80
  photos.example.com: immich-server:2283
agents:
  beszel:
    target: beszel-agent:45876
    port: 45800
  node:
    target: host:9100
    port: 45801
tls:
  ca: letsencrypt-staging
  email: you@example.com
`

func TestSettingsRoundTrip(t *testing.T) {
	s, err := ParseSettings([]byte(sampleSettings))
	if err != nil {
		t.Fatal(err)
	}
	want := &Settings{
		Edge: EdgeSettings{
			Address: "vps.example.com", WireGuardPort: 51820,
			SSH: &SSHSettings{Port: 2222, User: "hearthgate", Dir: "hearthgate-edge"},
		},
		Publish: []Published{
			{Hostname: "app.example.com", Target: Target{Host: "whoami", Port: 80}},
			{Hostname: "photos.example.com", Target: Target{Host: "immich-server", Port: 2283}},
		},
		Agents: []EdgeAgent{
			{Name: "beszel", Target: Target{Host: "beszel-agent", Port: 45876}, Port: 45800},
			{Name: "node", Target: Target{Host: HostTarget, Port: 9100}, Port: 45801},
		},
		TLS: TLSSettings{CA: CALetsEncryptStaging, Email: "you@example.com"},
	}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("parsed\n%+v\nwant\n%+v", s, want)
	}
	out, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != sampleSettings {
		t.Fatalf("Encode is not canonical:\n%s", out)
	}
	if got := s.SSHHost(); got != "vps.example.com" {
		t.Errorf("SSHHost = %q, want the VPS address", got)
	}
	if got := s.Agents[1].Upstream(); got != EdgeHostIP+":9100" {
		t.Errorf("host agent upstream = %q", got)
	}
	if got := s.Agents[0].Upstream(); got != "beszel-agent:45876" {
		t.Errorf("container agent upstream = %q", got)
	}
}

func TestSettingsDefaults(t *testing.T) {
	s, err := ParseSettings([]byte("edge:\n  address: 203.0.113.5\n  ssh:\n    user: ubuntu\n"))
	if err != nil {
		t.Fatal(err)
	}
	if s.Edge.WireGuardPort != DefaultWireGuardPort || s.TLS.CA != CALetsEncrypt ||
		s.Edge.SSH.Port != DefaultSSHPort || s.Edge.SSH.Dir != DefaultSSHDir {
		t.Fatalf("defaults not applied: %+v %+v", s.Edge, s.Edge.SSH)
	}
	out, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseSettings(out)
	if err != nil || !reflect.DeepEqual(again, s) {
		t.Fatalf("round trip of defaults: %v\n%s", err, out)
	}
}

func TestSettingsRefused(t *testing.T) {
	base := "edge:\n  address: vps.example.com\n"
	for name, tc := range map[string]struct{ doc, want string }{
		"networks":          {base + "networks:\n  dmz: 10.0.0.0/24\n", "subnets are fixed"},
		"tunnel":            {base + "tunnel:\n  subnet: 10.0.0.0/30\n", "tunnel subnet is fixed"},
		"old ssh string":    {"edge:\n  address: x.example\n  ssh: u@x.example\n", "expected a group"},
		"no address":        {"edge:\n  wireguard_port: 51820\n", "edge.address is required"},
		"address newline":   {"edge:\n  address: \"a.example\\nPostUp = x\"\n", "edge.address"},
		"address zone":      {"edge:\n  address: \"fe80::1%eth0\"\n", "edge.address"},
		"wg port":           {base + "  wireguard_port: 70000\n", "edge.wireguard_port"},
		"ssh user":          {base + "  ssh:\n    user: \"a;b\"\n", "edge.ssh.user"},
		"ssh dir dotdot":    {base + "  ssh:\n    user: u\n    dir: ../x\n", "edge.ssh.dir"},
		"ssh dir space":     {base + "  ssh:\n    user: u\n    dir: \"a b\"\n", "edge.ssh.dir"},
		"ssh dir dash":      {base + "  ssh:\n    user: u\n    dir: -rf\n", "edge.ssh.dir"},
		"ssh dir long":      {base + "  ssh:\n    user: u\n    dir: " + strings.Repeat("a", MaxSSHDirLen+1) + "\n", "edge.ssh.dir"},
		"ssh host":          {base + "  ssh:\n    user: u\n    host: \"a b\"\n", "edge.ssh.host"},
		"hostname":          {base + "publish:\n  \"*.example.com\": a:1\n", "not a valid hostname"},
		"publish target":    {base + "publish:\n  a.example.com: \"a;b:1\"\n", "container:port"},
		"agent port low":    {base + "agents:\n  a:\n    target: x:1\n    port: 45799\n", "must be in"},
		"agent port 45899":  {base + "agents:\n  a:\n    target: x:1\n    port: 45899\n", "must be in"},
		"agent port dup":    {base + "agents:\n  a:\n    target: x:1\n    port: 45800\n  b:\n    target: y:1\n    port: 45800\n", "already used by agent \"a\""},
		"agent no port":     {base + "agents:\n  a:\n    target: x:1\n", "must be in"},
		"agent name":        {base + "agents:\n  A_b:\n    target: x:1\n    port: 45800\n", "name"},
		"agent target":      {base + "agents:\n  a:\n    target: \"x y:1\"\n    port: 45800\n", "target"},
		"agent target port": {base + "agents:\n  a:\n    target: host:0\n    port: 45800\n", "invalid port"},
		"email":             {base + "tls:\n  email: \"a@b.c\\n\"\n", "tls.email"},
		"ca":                {base + "tls:\n  ca: zerossl\n", "tls.ca"},
		"too large":         {base + "# " + strings.Repeat("x", MaxSettingsSize) + "\n", "at most"},
	} {
		if _, err := ParseSettings([]byte(tc.doc)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
}

func TestSettingsEncodeRefusesInvalid(t *testing.T) {
	s := &Settings{Edge: EdgeSettings{Address: "a.example\nPostUp = x", WireGuardPort: 51820}, TLS: TLSSettings{CA: CALetsEncrypt}}
	if _, err := s.Encode(); err == nil {
		t.Fatal("Encode accepted an address with a newline")
	}
}

func TestResolvedEdge(t *testing.T) {
	r := &ResolvedEdge{Address: "vps.example.com", IP: netip.MustParseAddr("203.0.113.7")}
	data, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"address":"vps.example.com","ip":"203.0.113.7"}`+"\n" {
		t.Fatalf("vps-ip.json = %s", data)
	}
	back, err := ParseResolvedEdge(data)
	if err != nil || *back != *r {
		t.Fatalf("round trip: %v %+v", err, back)
	}
	for _, bad := range []string{
		`{"address":"vps.example.com","ip":""}`,
		`{"address":"vps.example.com","ip":"0.0.0.0"}`,
		`{"address":"vps.example.com","ip":"127.0.0.1"}`,
		`{"address":"vps.example.com","ip":"fe80::1%eth0"}`,
		`{"address":"203.0.113.5","ip":"203.0.113.7"}`,
		`{"address":"a b","ip":"203.0.113.7"}`,
		`{"address":"vps.example.com","ip":"203.0.113.7","x":1}`,
		`{"address":"vps.example.com","ip":"203.0.113.7"}{"address":"vps.example.com","ip":"203.0.113.8"}`,
		`{"address":"vps.example.com","ip":"203.0.113.7"} x`,
		`{"address":"vps.example.com","ip":"203.0.113.7"}}`,
	} {
		if _, err := ParseResolvedEdge([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := ParseResolvedEdge([]byte(" " + string(data) + "\r\n\t \n")); err != nil {
		t.Errorf("white space around the object: %v", err)
	}
}

// The settings are one YAML document: another one is refused, and the markers,
// comments and blank lines that may surround a single one are not.
func TestSettingsAreOneDocument(t *testing.T) {
	const doc = "edge:\n  address: vps.example.com\n"
	for name, text := range map[string]string{
		"plain":                 doc,
		"no final newline":      strings.TrimSuffix(doc, "\n"),
		"CRLF":                  strings.ReplaceAll(doc, "\n", "\r\n"),
		"leading marker":        "---\n" + doc,
		"comment, then marker":  "# mine\n\n---\n" + doc,
		"directive":             "%YAML 1.1\n---\n" + doc,
		"end marker":            doc + "...\n",
		"end marker, comment":   doc + "...\n\n# the end\n\n",
		"both markers":          "---\n" + doc + "...",
		"comments, blank lines": doc + "\n\n# the end\n  # really\n\n",
		"--- in a comment":      doc + "# ---\n# edge: x\n",
	} {
		if s, err := ParseSettings([]byte(text)); err != nil || s.Edge.Address != "vps.example.com" {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct{ text, want string }{
		"second document":       {doc + "---\n" + doc, "line 3: a second YAML document"},
		"after an end marker":   {doc + "...\n---\ntls:\n  ca: internal\n", "line 4: a second YAML document"},
		"not settings":          {doc + "--- text\n", "a second YAML document"},
		"bare marker":           {doc + "---\n", "a second YAML document"},
		"invalid second":        {doc + "---\na: [\n", "not valid YAML"},
		"stray text after end":  {doc + "...\n}{\n", "not valid YAML"},
		"agents in the second":  {"---\n" + doc + "---\nagents: {}\n", "line 4: a second YAML document"},
		"first one invalid too": {"nope: 1\n---\n" + doc, "unknown setting"},
	} {
		if _, err := ParseSettings([]byte(tc.text)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, tc.want)
		}
	}
}

// ValidEndpointIP refuses IPv4-mapped IPv6, link-local, 0.0.0.0/8,
// broadcast and Hearthgate's internal subnets/addresses while accepting
// public IPs and unallocated RFC 1918 addresses outside Hearthgate's ranges.
func TestValidEndpointIP(t *testing.T) {
	for _, bad := range []string{
		"0.0.0.0",
		"0.0.0.1",
		"0.1.2.3",
		"127.0.0.1",
		"169.254.169.254",
		"224.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"fe80::1",
		"fe80::1%eth0",
		"ff02::1",
		"::ffff:127.0.0.1",
		"::ffff:0.0.0.0",
		"::ffff:169.254.169.254",
		"::ffff:203.0.113.9",
		TunnelEdgeIP,
		TunnelHomeIP,
		"10.210.1.1",
		DMZHomeIP,
		DMZCaddyIP,
		"10.210.1.130",
		"10.210.2.1",
		MgmtHomeIP,
		"10.210.2.128",
		"10.210.2.130",
		EdgeHostIP,
		EdgeWireGuardIP,
		EdgeNginxIP,
		"10.211.0.130",
	} {
		ip := netip.MustParseAddr(bad)
		if ValidEndpointIP(ip) {
			t.Errorf("ValidEndpointIP(%s) = true, want false", bad)
		}
	}
	if ValidEndpointIP(netip.Addr{}) {
		t.Error("ValidEndpointIP(zero) = true, want false")
	}
	for _, ok := range []string{
		"203.0.113.7",
		"198.51.100.1",
		"2001:db8::7",
		"10.210.2.60", // e2e stand-in VPS outside MgmtRange
	} {
		ip := netip.MustParseAddr(ok)
		if !ValidEndpointIP(ip) {
			t.Errorf("ValidEndpointIP(%s) = false, want true", ok)
		}
	}
}

// Publish targets refuse IP literals, FQDNs, integer IPs and Hearthgate's
// own service names in ParseSettings.
func TestPublishRefusesIPFQDNAndReservedTargets(t *testing.T) {
	const base = "edge:\n  address: 203.0.113.7\npublish:\n  a.example.com: "
	for _, bad := range []string{
		"169.254.169.254:80",
		"127.0.0.1:8484",
		"10.210.1.1:8484",
		"metadata.google.internal:80",
		"host.docker.internal:8484",
		"2130706433:80",
		"0x7f000001:80",
		"localhost:80",
		"caddy:443",
		"wireguard:51820",
		"nginx:443",
		"hearthgate:8484",
		"hearthgate-caddy-1:443",
		"hearthgate-edge-nginx-1:443",
		"localhost4:80",
		"LocalHost6:80",
		"ip6-localhost:80",
		"IP6-loopback:443",
		"ip6-allnodes:80",
	} {
		doc := []byte(base + bad + "\n")
		if _, err := ParseSettings(doc); err == nil {
			t.Errorf("ParseSettings accepted publish target %s", bad)
		}
	}
	for _, ok := range []string{"ip6:80", "ip6tables-ui:80", "localhost5:80", "my-ip6-app:80"} {
		if _, err := ParseSettings([]byte(base + ok + "\n")); err != nil {
			t.Errorf("ParseSettings refused publish target %s: %v", ok, err)
		}
	}
}
