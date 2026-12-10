package config

import (
	"strings"
	"testing"
)

const minimal = `
edge:
  address: 203.0.113.5
publish:
  photos.example.com: immich-server:2283
`

func TestParseSettingsDefaults(t *testing.T) {
	s, err := ParseSettings([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Endpoint(); got != "203.0.113.5:51820" {
		t.Errorf("Endpoint = %q", got)
	}
	if s.TLS.CA != CALetsEncrypt || s.Edge.WireGuardPort != DefaultWireGuardPort || s.SSHDir() != DefaultSSHDir || s.SSHPort() != DefaultSSHPort || s.SSHTarget() != "" {
		t.Errorf("unexpected defaults: %+v", s)
	}
	if len(s.Publish) != 1 || s.Publish[0].Target.String() != "immich-server:2283" {
		t.Errorf("publish = %+v", s.Publish)
	}
}

func TestParseSettingsIPv6Endpoint(t *testing.T) {
	s, err := ParseSettings([]byte("edge: {address: '2001:db8::5'}\npublish: {a.example.com: app:80}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Endpoint(); got != "[2001:db8::5]:51820" {
		t.Errorf("Endpoint = %q", got)
	}
}

func TestParseSettingsRejects(t *testing.T) {
	cases := map[string]struct{ yaml, want string }{
		"missing address":    {"publish: {a.example.com: app:80}", "edge.address is required"},
		"unknown key":        {minimal + "bogus: 1\n", `unknown setting "bogus"`},
		"wildcard host":      {"edge: {address: 1.2.3.4}\npublish: {'*.example.com': app:80}", "not a valid hostname"},
		"zone newline":       {"edge: {address: \"fe80::1%a\nPostUp = x\"}\npublish: {a.example.com: app:80}", "edge.address"},
		"zone yaml newline":  {"edge: {address: \"fe80::1%a\\nPostUp = x\"}\npublish: {a.example.com: app:80}", "edge.address"},
		"zone space":         {"edge: {address: 'fe80::1%a b'}\npublish: {a.example.com: app:80}", "edge.address"},
		"zone equals":        {"edge: {address: 'fe80::1%a=b'}\npublish: {a.example.com: app:80}", "edge.address"},
		"zone in ssh host":   {"edge: {address: 1.2.3.4, ssh: {user: root, host: 'fe80::1%eth0'}}\n", "edge.ssh.host"},
		"shell in address":   {"edge: {address: '1.2.3.4; rm -rf /'}\npublish: {a.example.com: app:80}", "edge.address"},
		"shell in target":    {"edge: {address: 1.2.3.4}\npublish: {a.example.com: 'app$(id):80'}", "container:port"},
		"newline in target":  {"edge: {address: 1.2.3.4}\npublish: {a.example.com: \"app:80\\n}\"}", "invalid port"},
		"bad port":           {"edge: {address: 1.2.3.4}\npublish: {a.example.com: app:99999}", "invalid port"},
		"bad ssh host":       {"edge: {address: 1.2.3.4, ssh: {user: root, host: 'host -oProxyCommand=x'}}\n", "edge.ssh.host"},
		"misspelled key":     {"edge: {addres: 1.2.3.4}\npublish: {a.example.com: app:80}", `line 1: unknown setting "addres" (did you mean "address"?)`},
		"text for a number":  {"edge: {address: 1.2.3.4, ssh: {user: root, port: abc}}\n", `line 1: expected a number here, found "abc"`},
		"list for a map":     {"edge: {address: 1.2.3.4}\npublish:\n  - a.example.com\n", "line 3: expected a group of `key: value` lines here, found a list"},
		"empty file":         {"", "the file is empty"},
		"broken yaml":        {"edge: {address: 1.2.3.4\npublish: x", "not valid YAML"},
		"dir traversal":      {"edge: {address: 1.2.3.4, ssh: {user: root, dir: ../etc}}\n", "edge.ssh.dir"},
		"reserved port":      {minimal + "agents: {web: {target: agent:80, port: 45899}}\n", "reserved for Hearthgate's edge check"},
		"duplicate port":     {minimal + "agents: {a: {target: one:7000, port: 45800}, b: {target: two:7000, port: 45800}}\n", "already used by agent"},
		"bad agent field":    {minimal + "agents: {a: {target: one:7000, listen: 45800}}\n", `unknown setting "listen"`},
		"bad ca":             {minimal + "tls: {ca: zerossl}\n", "tls.ca"},
		"networks":           {minimal + "networks: {dmz: 10.99.1.0/24}\n", "networks: the subnets are fixed (dmz 10.210.1.0/24, mgmt 10.210.2.0/24)"},
		"empty networks":     {minimal + "networks: {}\n", "the subnets are fixed"},
		"tunnel":             {minimal + "tunnel: {subnet: 10.9.9.0/30}\n", "tunnel: the tunnel subnet is fixed (10.210.0.0/30)"},
		"misspelled network": {minimal + "network: {dmz: 10.99.1.0/24}\n", `unknown setting "network"`},
		"legacy monitoring":  {minimal + "monitoring: {traffic: true}\n", `unknown setting "monitoring"`},
		"legacy ssh_port":    {"edge: {address: 1.2.3.4, ssh_port: 22}\n", `unknown setting "ssh_port"`},
		"legacy https_port":  {"edge: {address: 1.2.3.4, https_port: 443}\n", `unknown setting "https_port"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseSettings([]byte(tc.yaml))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

func TestParseSettingsReportsAllErrors(t *testing.T) {
	_, err := ParseSettings([]byte("edge: {address: ''}\npublish: {bad_host: app:80}\ntls: {ca: nope}\n"))
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"edge.address", "bad_host", "tls.ca"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error is missing %q:\n%v", want, err)
		}
	}
}
