package fake

import (
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
)

// MapScenario is one test scenario as store contents: the map's tests, the
// partial's template test and page previews build from these, so all of them
// show the same six setups.
type MapScenario struct {
	Name   string // healthy, tunnel-down, app-down, dns-elsewhere, cert-expiring, edge-stopped
	Config *config.Settings
	// Fill records the scenario's latest samples into r, each taken a few
	// seconds before now, as a running sampler would have.
	Fill func(r monitor.Recorder, now time.Time)
}

// The scenarios' setup: three hostnames, one agent, SSH on.
const (
	scenarioEdge   = "203.0.113.5"
	scenarioDocs   = "docs.example.com"
	scenarioPhotos = "photos.example.com"
	scenarioVault  = "vault.example.com"
)

// MapScenarioConfig is the configuration every MapScenario uses.
func MapScenarioConfig() *config.Settings {
	return &config.Settings{
		Edge: config.EdgeSettings{
			Address:       scenarioEdge,
			WireGuardPort: config.DefaultWireGuardPort,
			SSH:           &config.SSHSettings{User: "ubuntu", Port: config.DefaultSSHPort, Dir: config.DefaultSSHDir},
		},
		Publish: []config.Published{
			{Hostname: scenarioDocs, Target: config.Target{Host: "paperless", Port: 8000}},
			{Hostname: scenarioPhotos, Target: config.Target{Host: "immich", Port: 2283}},
			{Hostname: scenarioVault, Target: config.Target{Host: "vaultwarden", Port: 80}},
		},
		Agents: []config.EdgeAgent{{Name: "beszel", Target: config.Target{Host: "beszel-agent", Port: 45876}, Port: 45876}},
		TLS:    config.TLSSettings{CA: config.CALetsEncrypt},
	}
}

// MapScenarios returns the six test scenarios, healthy first.
func MapScenarios() []MapScenario {
	cfg := MapScenarioConfig()
	addr := net.JoinHostPort(cfg.Edge.Address, "443")

	// Each scenario starts from the healthy one and changes what it breaks.
	type world struct {
		probes  map[string]monitor.ProbeSample
		gateway monitor.GatewaySample
		edge    monitor.EdgeSample
	}
	healthy := func(now time.Time) *world {
		w := &world{probes: map[string]monitor.ProbeSample{}}
		for i, p := range cfg.Publish {
			w.probes[p.Hostname] = monitor.ProbeSample{
				Hostname: p.Hostname, At: now.Add(-time.Duration(10+i*7) * time.Second), Up: true,
				DNS: monitor.DNSEdge, DNSAddrs: []string{scenarioEdge},
				Connect: 18 * time.Millisecond, TLS: time.Duration(38+i*3) * time.Millisecond, Request: 9 * time.Millisecond,
				HTTPStatus: 200, CertExpiry: now.Add(61 * 24 * time.Hour), CertIssued: now.Add(-29 * 24 * time.Hour),
			}
		}
		agentAt := now.Add(-12 * time.Second)
		w.gateway = monitor.GatewaySample{
			At:       now.Add(-3 * time.Second),
			Tunnel:   monitor.PathProbe{Port: 45899, Result: monitor.PathData, At: now.Add(-3 * time.Second), Took: time.Millisecond},
			Status:   monitor.TunnelUp,
			AgentsAt: agentAt,
			Agents:   []monitor.AgentPort{{PathProbe: monitor.PathProbe{Port: 45876, Result: monitor.PathOpen, At: agentAt, Took: monitor.PathWait}, Status: monitor.AgentUp}},
		}
		started := now.Add(-(6*24*time.Hour + 4*time.Hour + 10*time.Minute))
		w.edge = monitor.EdgeSample{
			At: now.Add(-90 * time.Second), Installed: true,
			Containers: []monitor.EdgeContainer{
				{Service: "nginx", Running: true, Started: started, Image: "nginx:1.27-alpine"},
				{Service: "wireguard", Running: true, Started: started, Image: "lscr.io/linuxserver/wireguard:latest"},
			},
			HasHandshake: true, HandshakeAge: 20 * time.Second,
			HasLoad: true, Load1: 0.08, Load5: 0.05, Load15: 0.01,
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
	record := func(change func(w *world, now time.Time)) func(monitor.Recorder, time.Time) {
		return func(r monitor.Recorder, now time.Time) {
			w := healthy(now)
			if change != nil {
				change(w, now)
			}
			for _, p := range cfg.Publish {
				r.AddProbe(w.probes[p.Hostname])
			}
			r.AddGateway(w.gateway)
			r.AddEdge(w.edge)
		}
	}
	// noTunnel is the gateway sample once probes through the tunnel time out.
	noTunnel := func(w *world) {
		w.gateway.Tunnel.Result, w.gateway.Tunnel.Took, w.gateway.Status = monitor.PathTimeout, monitor.PathConnectTimeout, monitor.TunnelDown
		for i := range w.gateway.Agents {
			w.gateway.Agents[i].Result, w.gateway.Agents[i].Took, w.gateway.Agents[i].Status = monitor.PathTimeout, monitor.PathConnectTimeout, monitor.AgentNoTunnel
		}
	}
	tunnelDown := func(w *world, now time.Time) {
		noTunnel(w)
		w.edge.HandshakeAge = 4*time.Minute + 30*time.Second
		for _, p := range cfg.Publish {
			down(w, p.Hostname, project.Finding{
				Hop: project.HopTunnel, Status: project.StatusFail, Hostname: p.Hostname,
				Message: p.Hostname + ": no TLS answer came back through the edge, and the tunnel to home is down: " + monitor.TunnelWhy(monitor.TunnelDown),
				Hints:   project.TunnelHints(cfg),
			}, 0)
		}
	}
	appDown := func(w *world, now time.Time) {
		down(w, scenarioDocs, project.AppFailure(cfg, scenarioDocs, addr, 502, nil), 502)
	}
	dnsElsewhere := func(w *world, now time.Time) {
		p := w.probes[scenarioVault]
		f := project.DNSAnswer{Hostname: scenarioVault, Addrs: []string{"198.51.100.24"}, Edge: []string{scenarioEdge}, Stray: []string{"198.51.100.24"}}.Finding(cfg.TLS.CA)
		p.Finding, p.DNS, p.DNSAddrs = &f, monitor.DNSElsewhere, []string{"198.51.100.24"}
		w.probes[scenarioVault] = p
	}
	certExpiring := func(w *world, now time.Time) {
		p := w.probes[scenarioVault]
		p.CertExpiry = now.Add(9*24*time.Hour + time.Hour)
		p.CertIssued = p.CertExpiry.Add(-90 * 24 * time.Hour)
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
		noTunnel(w)
	}
	return []MapScenario{
		{Name: "healthy", Config: cfg, Fill: record(nil)},
		{Name: "tunnel-down", Config: cfg, Fill: record(tunnelDown)},
		{Name: "app-down", Config: cfg, Fill: record(appDown)},
		{Name: "dns-elsewhere", Config: cfg, Fill: record(dnsElsewhere)},
		{Name: "cert-expiring", Config: cfg, Fill: record(certExpiring)},
		{Name: "edge-stopped", Config: cfg, Fill: record(edgeStopped)},
	}
}
