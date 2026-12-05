package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// sampleSettings is a full hearthgate.yml in canonical form (CC1).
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
	} {
		if _, err := ParseResolvedEdge([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
