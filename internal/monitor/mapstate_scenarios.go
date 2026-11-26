package monitor

import (
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
)

// MapScenario is one of the prototype's scenarios (Main.dc.html's
// "scenario" property) as store contents: the map's tests, the partial's
// template test and any page preview build from these, so all of them show
// the same six setups.
type MapScenario struct {
	Name    string // healthy, tunnel-down, app-down, dns-elsewhere, cert-expiring, edge-stopped
	Config  *config.Config
	Traffic bool
	// Fill records the scenario's latest samples into r, each taken a few
	// seconds before now, as a running sampler would have.
	Fill func(r Recorder, now time.Time)
}

// The scenarios' setup: three hostnames, one agent, SSH on.
const (
	scenarioEdge   = "203.0.113.5"
	scenarioDocs   = "docs.example.com"
	scenarioPhotos = "photos.example.com"
	scenarioVault  = "vault.example.com"
)

// MapScenarioConfig is the configuration every MapScenario uses.
func MapScenarioConfig() *config.Config {
	return &config.Config{
		EdgeAddress:   scenarioEdge,
		SSH:           "ubuntu@" + scenarioEdge,
		SSHPort:       22,
		EdgeDir:       "hearthgate",
		WireGuardPort: 51820,
		HTTPSPort:     443,
		HTTPPort:      80,
		Publish: []config.Published{
			{Hostname: scenarioDocs, Target: config.Target{Host: "paperless", Port: 8000}},
			{Hostname: scenarioPhotos, Target: config.Target{Host: "immich", Port: 2283}},
			{Hostname: scenarioVault, Target: config.Target{Host: "vaultwarden", Port: 80}},
		},
		Agents: []config.Agent{{Name: "beszel", Target: config.Target{Host: "beszel-agent", Port: 45876}, Listen: 45876}},
		TLSCA:  config.CALetsEncrypt,
	}
}

// MapScenarios returns the six prototype scenarios, healthy first.
func MapScenarios() []MapScenario {
	cfg := MapScenarioConfig()
	addr := net.JoinHostPort(cfg.EdgeAddress, "443")

	// Each scenario starts from the healthy one and changes what it breaks.
	type world struct {
		probes  map[string]ProbeSample
		gateway GatewaySample
		edge    EdgeSample
	}
	healthy := func(now time.Time) *world {
		w := &world{probes: map[string]ProbeSample{}}
		for i, p := range cfg.Publish {
			w.probes[p.Hostname] = ProbeSample{
				Hostname: p.Hostname, At: now.Add(-time.Duration(10+i*7) * time.Second), Up: true,
				DNS: DNSEdge, DNSAddrs: []string{scenarioEdge},
				Connect: 18 * time.Millisecond, TLS: time.Duration(38+i*3) * time.Millisecond, Request: 9 * time.Millisecond,
				HTTPStatus: 200, CertExpiry: now.Add(61 * 24 * time.Hour),
			}
		}
		w.gateway = GatewaySample{
			At: now.Add(-3 * time.Second), Written: now.Add(-4 * time.Second),
			WG0Up: true, FirewallLoaded: true, HasHandshake: true, HandshakeAge: 5 * time.Second,
			RxBytes: 1 << 30, TxBytes: 3 << 30,
			AgentsAt: now.Add(-2 * time.Minute), Agents: []AgentPort{{Port: 45876, Open: true}},
		}
		started := now.Add(-(6*24*time.Hour + 4*time.Hour + 10*time.Minute))
		w.edge = EdgeSample{
			At: now.Add(-90 * time.Second), Installed: true,
			Containers: []EdgeContainer{
				{Service: "proxy", Running: true, Started: started, Image: "nginx:1.27-alpine"},
				{Service: "tunnel", Running: true, Started: started, Image: "lscr.io/linuxserver/wireguard:latest"},
			},
			HasHandshake: true, HandshakeAge: 20 * time.Second,
			Load1: 0.08, Load5: 0.05, Load15: 0.01,
			MemTotal: 1 << 30, MemAvailable: 600 << 20, DiskTotal: 25 << 30, DiskAvailable: 18 << 30,
		}
		return w
	}
	down := func(w *world, host string, f project.Finding, status int) {
		p := w.probes[host]
		p.Up, p.Finding, p.HTTPStatus = false, &f, status
		switch f.Hop {
		case project.HopEdge:
			p.Connect, p.TLS, p.Request, p.CertExpiry = 0, 0, 0, time.Time{}
		case project.HopTunnel, project.HopGateway:
			p.TLS, p.Request, p.CertExpiry = 0, 0, time.Time{}
		}
		w.probes[host] = p
	}
	record := func(change func(w *world, now time.Time)) func(Recorder, time.Time) {
		return func(r Recorder, now time.Time) {
			w := healthy(now)
			if change != nil {
				change(w, now)
			}
			for _, p := range cfg.Publish {
				r.AddProbe(w.probes[p.Hostname])
			}
			r.AddGateway(w.gateway)
			r.AddEdge(w.edge)
			minute := now.Truncate(time.Minute)
			var traffic []TrafficSample
			for m := 1; m <= 3; m++ {
				traffic = append(traffic, TrafficSample{Hostname: scenarioPhotos, Minute: minute.Add(-time.Duration(m) * time.Minute), ByClass: [5]uint64{0, 9, 0, 0, 0}})
			}
			r.AddTraffic(now, traffic)
		}
	}
	tunnelDown := func(w *world, now time.Time) {
		w.gateway.HandshakeAge = 4*time.Minute + 12*time.Second
		w.edge.HandshakeAge = 4*time.Minute + 30*time.Second
		w.gateway.Agents = []AgentPort{{Port: 45876, Open: false}}
		for _, p := range cfg.Publish {
			down(w, p.Hostname, project.Finding{
				Hop: project.HopTunnel, Status: project.StatusFail, Hostname: p.Hostname,
				Message: p.Hostname + ": no TLS answer came back through the edge, and the tunnel to home is down: the last handshake was 4m12s ago",
				Hints:   project.TunnelHints(cfg),
			}, 0)
		}
	}
	appDown := func(w *world, now time.Time) {
		down(w, scenarioDocs, project.AppFailure(cfg, scenarioDocs, addr, 502, nil), 502)
	}
	dnsElsewhere := func(w *world, now time.Time) {
		p := w.probes[scenarioVault]
		f := project.DNSAnswer{Hostname: scenarioVault, Addrs: []string{"198.51.100.24"}, Edge: []string{scenarioEdge}, Stray: []string{"198.51.100.24"}}.Finding(cfg.TLSCA)
		p.Finding, p.DNS, p.DNSAddrs = &f, DNSElsewhere, []string{"198.51.100.24"}
		w.probes[scenarioVault] = p
	}
	certExpiring := func(w *world, now time.Time) {
		p := w.probes[scenarioVault]
		p.CertExpiry = now.Add(9*24*time.Hour + time.Hour)
		p.Finding = &project.Finding{
			Hop: project.HopCertificate, Status: project.StatusFail, Hostname: scenarioVault,
			Message: scenarioVault + ": certificate expires in 9 days and has not been renewed",
			Hints:   []string{"the gateway renews certificates on its own, so something is stopping it", "the gateway's log says more: docker compose logs caddy"},
		}
		w.probes[scenarioVault] = p
	}
	edgeStopped := func(w *world, now time.Time) {
		refused := &net.OpError{Op: "dial", Net: "tcp", Addr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr)), Err: errors.New("connect: connection refused")}
		for _, p := range cfg.Publish {
			down(w, p.Hostname, project.TLSFailure(cfg, p.Hostname, addr, refused), 0)
		}
		for i := range w.edge.Containers {
			w.edge.Containers[i].Running = false
			w.edge.Containers[i].Started = time.Time{}
		}
		w.edge.HasHandshake, w.edge.HandshakeAge = false, 0
		w.gateway.HandshakeAge = 6*time.Minute + 5*time.Second
		w.gateway.Agents = []AgentPort{{Port: 45876, Open: false}}
	}
	return []MapScenario{
		{Name: "healthy", Config: cfg, Traffic: true, Fill: record(nil)},
		{Name: "tunnel-down", Config: cfg, Traffic: true, Fill: record(tunnelDown)},
		{Name: "app-down", Config: cfg, Traffic: true, Fill: record(appDown)},
		{Name: "dns-elsewhere", Config: cfg, Traffic: true, Fill: record(dnsElsewhere)},
		{Name: "cert-expiring", Config: cfg, Traffic: true, Fill: record(certExpiring)},
		{Name: "edge-stopped", Config: cfg, Traffic: true, Fill: record(edgeStopped)},
	}
}
