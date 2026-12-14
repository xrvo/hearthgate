package monitor_test

import (
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
)

var mapNow = time.Date(2026, 11, 25, 14, 30, 20, 0, time.UTC)

func scenarioMap(t *testing.T, name string, at time.Time) monitor.MapState {
	t.Helper()
	for _, sc := range fake.MapScenarios() {
		if sc.Name == name {
			st := &fake.Store{}
			sc.Fill(st, mapNow)
			return monitor.NewMapState(st, monitor.MapInput{
				Config: sc.Config, Settings: monitor.DefaultSettings(), Now: at,
				HostnameHref: func(h string) string { return "/hostnames/" + h },
			})
		}
	}
	t.Fatalf("no scenario %q", name)
	return monitor.MapState{}
}

func app(t *testing.T, m monitor.MapState, host string) monitor.MapApp {
	t.Helper()
	for _, a := range m.Apps {
		if a.Hostname == host {
			return a
		}
	}
	t.Fatalf("no app %s", host)
	return monitor.MapApp{}
}

func TestMapScenarioNames(t *testing.T) {
	var names []string
	for _, sc := range fake.MapScenarios() {
		names = append(names, sc.Name)
	}
	if got := strings.Join(names, " "); got != "healthy tunnel-down app-down dns-elsewhere cert-expiring edge-stopped" {
		t.Errorf("scenarios %s", got)
	}
}

func TestMapHealthy(t *testing.T) {
	skipTestTiming(t)
	m := scenarioMap(t, "healthy", mapNow)
	if m.Broken != nil || m.Warning != nil || m.Stalled || m.Waiting {
		t.Fatalf("healthy: broken %+v warning %+v stalled %v waiting %v", m.Broken, m.Warning, m.Stalled, m.Waiting)
	}
	for name, s := range map[string]monitor.MapStatus{
		"edge link": m.EdgeLink.State, "edge": m.Edge.State, "tunnel": m.Tunnel.State,
		"home": m.Home.State, "app link": m.AppLink.State, "agent link": m.AgentLink.State,
	} {
		if s != monitor.MapOK {
			t.Errorf("%s: %s", name, s)
		}
	}
	for _, a := range m.Apps {
		if a.State != monitor.MapOK || a.Value.Stale || !strings.HasSuffix(a.Value.Text, " ms") || a.Href != "/hostnames/"+a.Hostname {
			t.Errorf("app %+v", a)
		}
	}
	if m.EdgeLink.Value.Text != "41 ms round trip" {
		t.Errorf("edge link %q (median TLS of 38, 41, 44 ms)", m.EdgeLink.Value.Text)
	}
	if v := m.Tunnel.Value; v.Text != "up" || v.Age != "3 s ago" || v.Stale || v.StaleAfterAttr() != 30 {
		// probed 3 s before now; stale three 10 s probes later.
		t.Errorf("tunnel value %+v (stale after %d)", v, v.StaleAfterAttr())
	}
	if m.Visitors.State != monitor.MapOff || m.Visitors.Value.Text != "" {
		t.Errorf("visitors %+v: nothing is measured there", m.Visitors)
	}
	if m.Edge.Line != "Running · up 6 d 4 h" || len(m.Edge.Chips) != 2 {
		t.Errorf("edge %+v", m.Edge)
	}
	if got := m.Home.Chips; len(got) != 1 || got[0].State != monitor.MapOK || got[0].Label != "3 certificates" {
		t.Errorf("home chips %+v", got)
	}
	if m.Caption != "Live · from home’s probes" {
		t.Errorf("caption %q", m.Caption)
	}
	if len(m.Agents) != 1 || m.Agents[0].State != monitor.MapOK || m.Agents[0].Port != 45876 {
		t.Errorf("agents %+v", m.Agents)
	}
}

func TestMapScenarios(t *testing.T) {
	skipTestTiming(t)
	cfg := fake.MapScenarioConfig()
	for _, tc := range []struct {
		name      string
		broken    project.Hop
		host      string
		hint      string // Broken's (or, with no broken hop, Warning's) hint starts so
		warning   project.Hop
		check     func(t *testing.T, m monitor.MapState)
		firstNode string
	}{
		{
			name: "tunnel-down", broken: project.HopTunnel, hint: project.TunnelHints(cfg)[0], firstNode: "tunnel",
			check: func(t *testing.T, m monitor.MapState) {
				if m.Tunnel.State != monitor.MapBad || m.Tunnel.Value.Text != "down" || m.Tunnel.Value.Age != "3 s ago" {
					t.Errorf("tunnel %+v", m.Tunnel)
				}
				if !strings.Contains(m.Broken.Message, "probe of gateway:45899 got no answer") {
					t.Errorf("message %q", m.Broken.Message)
				}
				if a := app(t, m, "photos.example.com"); a.State != monitor.MapBad || a.Value.Text != "tunnel down" || a.First {
					t.Errorf("photos %+v", a)
				}
				if m.AppLink.State != monitor.MapOff || m.AgentLink.State != monitor.MapUnknown || m.Agents[0].Value.Text != "no tunnel" {
					t.Errorf("app link %s, agent link %s", m.AppLink.State, m.AgentLink.State)
				}
				if m.Edge.State != monitor.MapOK {
					t.Errorf("edge %s: its containers run and its port answers", m.Edge.State)
				}
			},
		},
		{
			name: "app-down", broken: project.HopApp, host: "docs.example.com", hint: "check that paperless (port 8000) is running", firstNode: "app",
			check: func(t *testing.T, m monitor.MapState) {
				if a := app(t, m, "docs.example.com"); a.State != monitor.MapBad || a.Value.Text != "app not answering (502)" {
					t.Errorf("docs %+v", a)
				}
				if a := app(t, m, "photos.example.com"); a.State != monitor.MapOK {
					t.Errorf("photos %+v", a)
				}
				if m.Tunnel.State != monitor.MapOK || m.Home.State != monitor.MapOK {
					t.Errorf("tunnel %s home %s", m.Tunnel.State, m.Home.State)
				}
				if m.Broken.Where != "docs.example.com’s app" {
					t.Errorf("where %q", m.Broken.Where)
				}
			},
		},
		{
			name: "dns-elsewhere", warning: project.HopDNS, host: "vault.example.com", hint: "point its DNS record at 203.0.113.5",
			check: func(t *testing.T, m monitor.MapState) {
				if a := app(t, m, "vault.example.com"); a.State != monitor.MapWarn || a.Value.Text != "DNS points elsewhere" {
					t.Errorf("vault %+v", a)
				}
				if !strings.Contains(m.Warning.Message, "198.51.100.24") {
					t.Errorf("warning %q", m.Warning.Message)
				}
			},
		},
		{
			name: "cert-expiring", warning: project.HopCertificate, host: "vault.example.com", hint: "the gateway renews certificates on its own",
			check: func(t *testing.T, m monitor.MapState) {
				if a := app(t, m, "vault.example.com"); a.State != monitor.MapWarn || a.Value.Text != "certificate not renewing" {
					t.Errorf("vault %+v", a)
				}
				if c := m.Home.Chips[0]; c.State != monitor.MapWarn || c.Label != "1 certificate not renewing" || m.Home.State != monitor.MapWarn {
					t.Errorf("home %+v", m.Home)
				}
			},
		},
		{
			name: "edge-stopped", broken: project.HopEdge, hint: "start the edge stack", firstNode: "edge",
			check: func(t *testing.T, m monitor.MapState) {
				if m.Edge.State != monitor.MapBad || m.Edge.Line != "Containers stopped" || !m.EdgeLink.First || m.EdgeLink.Value.Text != "no connection" {
					t.Errorf("edge %+v link %+v", m.Edge, m.EdgeLink)
				}
				for _, c := range m.Edge.Chips {
					if c.State != monitor.MapBad {
						t.Errorf("chip %+v", c)
					}
				}
				if m.Tunnel.State != monitor.MapBad || m.Tunnel.First {
					t.Errorf("tunnel %+v: broken too, but not the first", m.Tunnel)
				}
				if m.Broken.Message != "The edge's containers are not running: nginx, wireguard." {
					t.Errorf("message %q", m.Broken.Message)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := scenarioMap(t, tc.name, mapNow)
			n := m.Broken
			if tc.broken == "" {
				if m.Broken != nil {
					t.Fatalf("broken %+v", m.Broken)
				}
				n = m.Warning
				if n == nil || n.Hop != tc.warning || n.State != monitor.MapWarn {
					t.Fatalf("warning %+v, want hop %s", n, tc.warning)
				}
			} else if n == nil || n.Hop != tc.broken || n.State != monitor.MapBad {
				t.Fatalf("broken %+v, want hop %s", n, tc.broken)
			}
			if tc.host != "" && n.Hostname != tc.host {
				t.Errorf("hostname %q, want %q", n.Hostname, tc.host)
			}
			if !strings.HasPrefix(n.Hint, tc.hint) {
				t.Errorf("hint %q, want %q…", n.Hint, tc.hint)
			}
			if n.Message == "" || n.Where == "" {
				t.Errorf("notice %+v", n)
			}
			first := map[string]bool{"edge": m.Edge.First, "tunnel": m.Tunnel.First, "home": m.Home.First}
			for _, a := range m.Apps {
				first["app"] = first["app"] || a.First
				if a.First && a.Hostname != tc.host {
					t.Errorf("%s marked first", a.Hostname)
				}
			}
			for k, v := range first {
				if v != (k == tc.firstNode) {
					t.Errorf("%s first = %v", k, v)
				}
			}
			if (m.Broken != nil) != strings.Contains(m.Caption, "first broken hop") {
				t.Errorf("caption %q", m.Caption)
			}
			tc.check(t, m)
		})
	}
}

// A stalled sampler must never look healthy: ten minutes without a sample
// greys every number, and nothing shows as working.
func TestMapStale(t *testing.T) {
	m := scenarioMap(t, "healthy", mapNow.Add(10*time.Minute))
	if !m.Stalled || m.Broken != nil || !strings.Contains(m.Caption, "old") {
		t.Errorf("stalled %v broken %+v caption %q", m.Stalled, m.Broken, m.Caption)
	}
	if m.Warning == nil || m.Warning.Hop != project.HopTunnel || !strings.Contains(m.Warning.Message, "last probed") {
		t.Errorf("warning %+v", m.Warning)
	}
	check := func(name string, s monitor.MapStatus, v monitor.MapValue) {
		if s == monitor.MapOK {
			t.Errorf("%s: still ok", name)
		}
		if v.HasAge() && !v.Stale {
			t.Errorf("%s: %+v not stale", name, v)
		}
	}
	check("edge link", m.EdgeLink.State, m.EdgeLink.Value)
	check("tunnel", m.Tunnel.State, m.Tunnel.Value)
	check("home", m.Home.State, m.Home.Value)
	check("visitors", m.Visitors.State, m.Visitors.Value)
	check("app link", m.AppLink.State, monitor.MapValue{})
	for _, a := range m.Apps {
		check(a.Hostname, a.State, a.Value)
		if !a.Value.HasAge() || !strings.HasSuffix(a.Value.Text, " ms") {
			t.Errorf("%s keeps its last number, greyed: %+v", a.Hostname, a.Value)
		}
	}
	for _, c := range m.Home.Chips {
		if c.State == monitor.MapOK {
			t.Errorf("home chip %+v", c)
		}
	}
	// The edge poll runs every 5 min: at 10 min it is not stale yet, but the
	// edge node takes the probe's unknown too.
	check("edge", m.Edge.State, monitor.MapValue{})

	// Just inside three cadences, the tunnel is still current.
	m = scenarioMap(t, "healthy", mapNow.Add(25*time.Second))
	if m.Tunnel.State != monitor.MapOK || m.Tunnel.Value.Stale {
		t.Errorf("tunnel at +25 s: %+v", m.Tunnel)
	}
	m = scenarioMap(t, "healthy", mapNow.Add(28*time.Second))
	if m.Tunnel.State != monitor.MapUnknown || !m.Tunnel.Value.Stale {
		t.Errorf("tunnel at +28 s (probed 31 s ago): %+v", m.Tunnel)
	}
}

func TestMapEmptyAndNoSSH(t *testing.T) {
	m := monitor.NewMapState(&fake.Store{}, monitor.MapInput{Config: &config.Settings{Edge: config.EdgeSettings{Address: "203.0.113.5"}}, Now: mapNow})
	if !m.Waiting || m.Broken != nil || m.Warning != nil || len(m.Apps) != 0 || len(m.Agents) != 0 {
		t.Errorf("empty map %+v", m)
	}
	if m.EdgeLink.State != monitor.MapOff || m.AgentLink.State != monitor.MapOff || m.Visitors.State != monitor.MapOff {
		t.Errorf("empty links: edge %s agent %s visitors %s", m.EdgeLink.State, m.AgentLink.State, m.Visitors.State)
	}
	if m.Edge.Chips[0].Label != "containers need SSH" {
		t.Errorf("edge chips %+v", m.Edge.Chips)
	}

	// Without SSH the edge node follows the public port.
	st := &fake.Store{}
	sc := fake.MapScenarios()[5] // edge-stopped
	sc.Fill(st, mapNow)
	cfg := *sc.Config
	cfg.Edge.SSH = nil
	m = monitor.NewMapState(st, monitor.MapInput{Config: &cfg, Settings: monitor.DefaultSettings(), Now: mapNow})
	if m.Edge.State != monitor.MapBad || m.Edge.Line != "Refuses connections on 443" || m.Broken == nil || m.Broken.Hop != project.HopEdge {
		t.Errorf("edge without SSH %+v, broken %+v", m.Edge, m.Broken)
	}
}

func TestMapValueAttrs(t *testing.T) {
	v := monitor.MapValue{Since: time.Date(2026, 11, 25, 14, 30, 0, 0, time.FixedZone("x", 3600)), StaleAfter: 1500 * time.Millisecond}
	if v.SinceAttr() != "2026-11-25T13:30:00Z" || v.StaleAfterAttr() != 2 || !v.HasAge() {
		t.Errorf("%s %d", v.SinceAttr(), v.StaleAfterAttr())
	}
	for s, w := range map[monitor.MapStatus]string{monitor.MapOK: "working", monitor.MapBad: "broken", monitor.MapUnknown: "no recent data"} {
		if s.Word() != w {
			t.Errorf("%s: %s", s, s.Word())
		}
	}
}

// The notice follows "<hop> is the first broken hop." so its message
// reads as a sentence of its own; names keep their case.
func TestNoticeSentence(t *testing.T) {
	for in, want := range map[string]string{
		"the tunnel between the edge and home is down: no answer": "The tunnel between the edge and home is down: no answer.",
		"the edge's containers are not running: nginx":            "The edge's containers are not running: nginx.",
		"docs.example.com: no certificate presented":              "docs.example.com: no certificate presented.",
		"ssh to vps works":                "ssh to vps works.",
		"Hearthgate can't probe gateway.": "Hearthgate can't probe gateway.",
		"":                                "",
	} {
		if got := monitor.NoticeSentence(in); got != want {
			t.Errorf("noticeSentence(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMapEdgeUpdatingNeutralisesOldFilesAndNotOnEdge(t *testing.T) {
	st := &fake.Store{}
	sc := fake.MapScenarios()[0] // healthy
	sc.Fill(st, mapNow)
	cfg := *sc.Config
	cfg.Agents = []config.EdgeAgent{
		{Name: "beszel", Target: config.Target{Host: "beszel-agent", Port: 45876}, Port: 45876},
		{Name: "exporter", Target: config.Target{Host: "node-exporter", Port: 9100}, Port: 45801},
	}
	st.AddGateway(monitor.GatewaySample{
		At:       mapNow.Add(-2 * time.Second),
		Status:   monitor.TunnelOldFiles,
		AgentsAt: mapNow.Add(-2 * time.Second),
		Agents: []monitor.AgentPort{
			{PathProbe: monitor.PathProbe{Port: 45876, At: mapNow.Add(-2 * time.Second)}, Status: monitor.AgentUp},
			{PathProbe: monitor.PathProbe{Port: 45801, At: mapNow.Add(-2 * time.Second)}, Status: monitor.AgentNotOnEdge},
		},
	})

	// Normal (not updating): both TunnelOldFiles and AgentNotOnEdge warn.
	norm := monitor.NewMapState(st, monitor.MapInput{Config: &cfg, Settings: monitor.DefaultSettings(), Now: mapNow})
	if norm.Tunnel.State != monitor.MapWarn || norm.Tunnel.Value.Text != "up, older edge files" {
		t.Errorf("normal tunnel: %+v", norm.Tunnel)
	}
	if norm.Warning == nil || norm.Warning.Hop != project.HopEdge {
		t.Errorf("normal warning: %+v", norm.Warning)
	}
	if norm.Agents[1].State != monitor.MapWarn || norm.Agents[1].Value.Text != "not on the edge" {
		t.Errorf("normal agent: %+v", norm.Agents[1])
	}
	if norm.AgentLink.State != monitor.MapWarn {
		t.Errorf("normal agent link: %+v", norm.AgentLink)
	}

	// While EdgeUpdating: TunnelOldFiles and AgentNotOnEdge become neutral "updating" with no Warning.
	upd := monitor.NewMapState(st, monitor.MapInput{Config: &cfg, Settings: monitor.DefaultSettings(), Now: mapNow, EdgeUpdating: true})
	if upd.Tunnel.State != monitor.MapUnknown || upd.Tunnel.Value.Text != "updating" {
		t.Errorf("updating tunnel: %+v", upd.Tunnel)
	}
	if upd.Warning != nil || upd.Broken != nil {
		t.Errorf("updating notices: broken=%+v warning=%+v", upd.Broken, upd.Warning)
	}
	if upd.Agents[0].State != monitor.MapOK || upd.Agents[1].State != monitor.MapUnknown || upd.Agents[1].Value.Text != "updating" {
		t.Errorf("updating agents: %+v", upd.Agents)
	}
	if upd.AgentLink.State != monitor.MapUnknown || upd.AgentLink.Value.Text != "updating" {
		t.Errorf("updating agent link: %+v", upd.AgentLink)
	}

	// An unrelated warning (certificate not renewing) still shows while EdgeUpdating.
	st.AddProbe(monitor.ProbeSample{
		Hostname: "vault.example.com", At: mapNow.Add(-5 * time.Second), Up: true, TLS: 40 * time.Millisecond,
		Finding: &project.Finding{Status: project.StatusWarn, Hop: project.HopCertificate, Hostname: "vault.example.com", Message: "certificate expires soon"},
	})
	withCert := monitor.NewMapState(st, monitor.MapInput{Config: &cfg, Settings: monitor.DefaultSettings(), Now: mapNow, EdgeUpdating: true})
	if withCert.Warning == nil || withCert.Warning.Hop != project.HopCertificate {
		t.Errorf("unrelated warning lost during EdgeUpdating: %+v", withCert.Warning)
	}

	// A real tunnel outage still shows as Broken while EdgeUpdating.
	st.AddGateway(monitor.GatewaySample{At: mapNow.Add(-1 * time.Second), Status: monitor.TunnelDown})
	down := monitor.NewMapState(st, monitor.MapInput{Config: &cfg, Settings: monitor.DefaultSettings(), Now: mapNow, EdgeUpdating: true})
	if down.Broken == nil || down.Broken.Hop != project.HopTunnel || down.Tunnel.State != monitor.MapBad {
		t.Errorf("real tunnel down suppressed during EdgeUpdating: broken=%+v tunnel=%+v", down.Broken, down.Tunnel)
	}
}
