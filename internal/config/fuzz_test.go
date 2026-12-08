package config

import (
	"reflect"
	"strings"
	"testing"
)

func FuzzParseSettings(f *testing.F) {
	seeds := []string{
		// Minimal valid Settings.
		"edge:\n  address: 198.51.100.7\n",
		// Full valid Settings with SSH, publish, agents, TLS.
		`edge:
  address: vps.example.com
  wireguard_port: 51820
  ssh:
    host: 198.51.100.7
    port: 2222
    user: deploy
    dir: hearthgate-edge
publish:
  app.example.com: web:8080
  blog.example.com: blog-app:3000
agents:
  host-metrics:
    target: host:9100
    port: 45800
  cadvisor:
    target: cadvisor:8080
    port: 45801
tls:
  ca: letsencrypt-staging
  email: admin@example.com
`,
		// Valid legacy Config format for Parse.
		`edge:
  address: 198.51.100.7
  ssh: deploy@198.51.100.7
  ssh_port: 22
  dir: hearthgate
publish:
  app.example.com: web:8080
agents:
  metrics: cadvisor:8080
  node:
    target: node-exporter:9100
    listen: 45800
tls:
  ca: internal
`,
		// Hostile publish targets: IMDS, external FQDN, reserved names, numeric/hex IPs, injection.
		"edge:\n  address: 198.51.100.7\npublish:\n  a.example.com: 169.254.169.254:80\n",
		"edge:\n  address: 198.51.100.7\npublish:\n  a.example.com: metadata.google.internal:80\n",
		"edge:\n  address: 198.51.100.7\npublish:\n  a.example.com: localhost:8484\n",
		"edge:\n  address: 198.51.100.7\npublish:\n  a.example.com: caddy:443\n",
		"edge:\n  address: 198.51.100.7\npublish:\n  a.example.com: wireguard:51820\n",
		"edge:\n  address: 198.51.100.7\npublish:\n  a.example.com: 0x7f000001:80\n",
		"edge:\n  address: 198.51.100.7\npublish:\n  a.example.com: 2130706433:80\n",
		"edge:\n  address: 198.51.100.7\npublish:\n  a.example.com: \"app:80;reboot\"\n",
		// Hostile agent targets and bad ports.
		"edge:\n  address: 198.51.100.7\nagents:\n  bad:\n    target: 169.254.169.254:80\n    port: 45800\n",
		"edge:\n  address: 198.51.100.7\nagents:\n  bad:\n    target: nginx:45800\n    port: 45800\n",
		"edge:\n  address: 198.51.100.7\nagents:\n  bad:\n    target: wireguard:51820\n    port: 45800\n",
		"edge:\n  address: 198.51.100.7\nagents:\n  bad:\n    target: app:80\n    port: 45899\n",
		"edge:\n  address: 198.51.100.7\nagents:\n  bad:\n    target: app:80\n    port: 22\n",
		"edge:\n  address: 198.51.100.7\n  wireguard_port: 70000\n",
		"edge:\n  address: 198.51.100.7\nnetworks:\n  dmz: 10.0.0.0/24\n",
		"",
		":::invalid:::\n\x00\xff",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		if s, err := ParseSettings(data); err == nil {
			if s == nil {
				t.Fatal("ParseSettings returned nil Settings with nil error")
			}
			if !ValidAddress(s.Edge.Address) {
				t.Fatalf("accepted invalid edge.address %q", s.Edge.Address)
			}
			if !validPort(s.Edge.WireGuardPort) {
				t.Fatalf("accepted invalid wireguard_port %d", s.Edge.WireGuardPort)
			}
			if ssh := s.Edge.SSH; ssh != nil {
				if ssh.Host != "" && !ValidAddress(ssh.Host) {
					t.Fatalf("accepted invalid ssh.host %q", ssh.Host)
				}
				if !validPort(ssh.Port) {
					t.Fatalf("accepted invalid ssh.port %d", ssh.Port)
				}
				if !ValidSSHUser(ssh.User) {
					t.Fatalf("accepted invalid ssh.user %q", ssh.User)
				}
				if !validSSHDir(ssh.Dir) {
					t.Fatalf("accepted invalid ssh.dir %q", ssh.Dir)
				}
			}
			for _, p := range s.Publish {
				if !reHostname.MatchString(p.Hostname) || len(p.Hostname) > MaxHostnameLen {
					t.Fatalf("accepted invalid publish hostname %q", p.Hostname)
				}
				if !ValidTargetHost(p.Target.Host) || !validPort(p.Target.Port) {
					t.Fatalf("accepted invalid publish target %q", p.Target.String())
				}
			}
			if err := CheckAgents(s.Agents); err != nil {
				t.Fatalf("accepted agents fail CheckAgents: %v", err)
			}
			for _, a := range s.Agents {
				if !ValidTargetHost(a.Target.Host) || !validPort(a.Target.Port) {
					t.Fatalf("accepted invalid agent target %q", a.Target.String())
				}
			}
			enc, err := s.Encode()
			if err != nil {
				// Canonical block expansion of a compact input (e.g. YAML anchors)
				// may legitimately exceed MaxSettingsSize.
				if !strings.Contains(err.Error(), "at most") {
					t.Fatalf("Encode failed on valid Settings: %v", err)
				}
			} else {
				s2, err := ParseSettings(enc)
				if err != nil {
					t.Fatalf("ParseSettings(Encode()) failed: %v", err)
				}
				if !reflect.DeepEqual(s, s2) {
					t.Fatalf("Encode round-trip mismatch:\ngot:  %#v\nwant: %#v", s2, s)
				}
			}
		}

		// Bound Parse input to MaxSettingsSize so fuzzing does not OOM on huge YAML.
		if len(data) <= MaxSettingsSize {
			if c, err := Parse(data); err == nil {
				if c == nil {
					t.Fatal("Parse returned nil Config with nil error")
				}
				if !validAddress(c.EdgeAddress) {
					t.Fatalf("Parse accepted invalid edge.address %q", c.EdgeAddress)
				}
				for _, p := range c.Publish {
					if !ValidTargetHost(p.Target.Host) || !validPort(p.Target.Port) {
						t.Fatalf("Parse accepted invalid publish target %q", p.Target.String())
					}
				}
				for _, a := range c.Agents {
					if !ValidTargetHost(a.Target.Host) || !validPort(a.Target.Port) {
						t.Fatalf("Parse accepted invalid agent target %q", a.Target.String())
					}
				}
			}
		}
	})
}
