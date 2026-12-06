// CM1: the agents' stream servers and the 45899 server in edge nginx.conf.

package render

import (
	"bytes"
	"strconv"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
)

func nginxConf(t *testing.T, in Input, hash string) string {
	t.Helper()
	files, err := RenderEdgeNginx(in, hash)
	if err != nil {
		t.Fatal(err)
	}
	return string(files[EdgeNginxConf].Content)
}

func TestEdgeNginxAgentServers(t *testing.T) {
	in := edgeTestInput(t)
	// Settings order doesn't matter: servers come in port order.
	in.Settings.Agents[0], in.Settings.Agents[1] = in.Settings.Agents[1], in.Settings.Agents[0]
	in.Settings.Agents[0].Port = 45850
	conf := nginxConf(t, in, strings.Repeat("0f", 32))
	for _, want := range []string{
		"\tresolver 127.0.0.11 valid=10s ipv6=off;\n\tresolver_timeout 1s;\n",
		"\t# Agent beszel.\n\tserver {\n\t\tlisten 45800;\n\t\tset $u beszel-agent:45876;\n\t\tproxy_pass $u;\n\t\tproxy_connect_timeout 2s;\n\t}\n",
		"\t# Agent node.\n\tserver {\n\t\tlisten 45850;\n\t\tset $u 10.211.0.1:9100;\n\t\tproxy_pass $u;\n\t\tproxy_connect_timeout 2s;\n\t}\n",
		"\tserver {\n\t\tlisten 45899;\n\t\treturn \"hearthgate-edge files=sha256:" + strings.Repeat("0f", 32) + "\";\n\t}\n}\n",
	} {
		if !strings.Contains(conf, want) {
			t.Errorf("nginx.conf lacks\n%s\n---\n%s", want, conf)
		}
	}
	if strings.Index(conf, "listen 45800;") > strings.Index(conf, "listen 45850;") {
		t.Error("agent servers aren't in port order")
	}
	// The 45899 answer with the hash is exactly what the probe compares.
	if want := `return "` + EdgeAnswer(strings.Repeat("0f", 32)) + `";`; !strings.Contains(conf, want) {
		t.Errorf("no %s", want)
	}
	if n := strings.Count(conf, "server {"); n != 5 {
		t.Errorf("%d servers, want 443, 80, two agents and 45899", n)
	}

	// No agents: no resolver and no variable upstream, and 45899 still answers.
	in.Settings.Agents = nil
	conf = nginxConf(t, in, "")
	for _, not := range []string{"resolver", "$u", "# Agent"} {
		if strings.Contains(conf, not) {
			t.Errorf("nginx.conf without agents has %q", not)
		}
	}
	if !strings.Contains(conf, "\t\tlisten 45899;\n\t\treturn \"hearthgate-edge files=sha256:\";\n") {
		t.Errorf("no 45899 server without agents:\n%s", conf)
	}
}

// An agent's name, target and port reach nginx.conf only after their
// grammar: each hostile value is refused by every edge renderer and by
// RenderAll, with no output.
func TestEdgeRenderersRefuseHostileAgents(t *testing.T) {
	agent := func(f func(a *config.EdgeAgent)) func(s *config.Settings) {
		return func(s *config.Settings) { f(&s.Agents[0]) }
	}
	name := func(v string) func(s *config.Settings) { return agent(func(a *config.EdgeAgent) { a.Name = v }) }
	host := func(v string) func(s *config.Settings) { return agent(func(a *config.EdgeAgent) { a.Target.Host = v }) }
	tport := func(v int) func(s *config.Settings) { return agent(func(a *config.EdgeAgent) { a.Target.Port = v }) }
	port := func(v int) func(s *config.Settings) { return agent(func(a *config.EdgeAgent) { a.Port = v }) }
	cases := map[string]func(s *config.Settings){
		"name with a newline":      name("beszel\n\tserver { listen 22; }"),
		"name with ;":              name("a;b"),
		"name with {":              name("a{"),
		"name with }":              name("a}"),
		"name with $":              name("a$u"),
		"name with a space":        name("a b"),
		"name with a quote":        name(`a"`),
		"name with #":              name("a#"),
		"name uppercase":           name("Beszel"),
		"name over 32":             name(strings.Repeat("a", 33)),
		"name a 63-char label":     name(strings.Repeat("a", 63)),
		"name empty":               name(""),
		"target with a newline":    host("x\n\t\tlisten 22"),
		"target with ;":            host("x;proxy_pass 1.2.3.4"),
		"target with {":            host("x{"),
		"target with }":            host("x}"),
		"target with $":            host("$remote_addr"),
		"target with a space":      host("x y"),
		"target with a quote":      host(`x"`),
		"target with ':'":          host("x:1"),
		"target with '/'":          host("unix:/run/x.sock"),
		"target over 63":           host(strings.Repeat("a", 64)),
		"target empty":             host(""),
		"target port 0":            tport(0),
		"target port 65536":        tport(65536),
		"port 0":                   port(0),
		"port 45799":               port(45799),
		"port 45899":               port(config.EdgeHashPort),
		"port 65536":               port(65536),
		"port 443":                 port(443),
		"duplicate port":           port(45801),
		"duplicate name":           name("node"),
		"duplicate name and port":  func(s *config.Settings) { s.Agents = append(s.Agents, s.Agents[0]) },
		"one agent over the limit": func(s *config.Settings) { s.Agents = manyAgents(config.MaxAgents + 1) },
	}
	for name, mutate := range cases {
		in := edgeTestInput(t)
		mutate(in.Settings)
		if files, err := RenderEdgeNginx(in, ""); err == nil || files != nil {
			t.Errorf("%s: RenderEdgeNginx rendered", name)
		}
		if files, err := RenderEdgeTunnel(in); err == nil || files != nil {
			t.Errorf("%s: RenderEdgeTunnel rendered", name)
		}
		if files, err := RenderAll(in); err == nil || files != nil {
			t.Errorf("%s: RenderAll rendered", name)
		}
	}
	in := edgeTestInput(t)
	in.Settings.Agents = manyAgents(config.MaxAgents)
	if conf := nginxConf(t, in, ""); strings.Count(conf, "proxy_pass $u;") != config.MaxAgents {
		t.Errorf("%d agents didn't each get a server", config.MaxAgents)
	}
}

func manyAgents(n int) []config.EdgeAgent {
	var out []config.EdgeAgent
	for i := range n {
		out = append(out, config.EdgeAgent{Name: "a" + strconv.Itoa(i), Target: config.Target{Host: "x", Port: 1},
			Port: config.AgentPortFirst + i%(config.AgentPortLast-config.AgentPortFirst+1)})
	}
	return out
}

// An agent change touches only nginx.conf (an nginx reload): no home file,
// no edge WireGuard file and no edge compose.yml (plan C decision 10).
func TestAgentChangeTouchesOnlyNginx(t *testing.T) {
	base, err := RenderAll(allTestInput(t))
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(s *config.Settings){
		"add an agent": func(s *config.Settings) {
			s.Agents = append(s.Agents, config.EdgeAgent{Name: "node", Target: config.Target{Host: config.HostTarget, Port: 9100}, Port: 45801})
		},
		"remove the agent":  func(s *config.Settings) { s.Agents = nil },
		"change its target": func(s *config.Settings) { s.Agents[0].Target = config.Target{Host: "beszel-agent2", Port: 45877} },
		"change its port":   func(s *config.Settings) { s.Agents[0].Port = 45898 },
		"rename it":         func(s *config.Settings) { s.Agents[0].Name = "beszel2" },
	} {
		in := allTestInput(t)
		change(in.Settings)
		files, err := RenderAll(in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Join(files.Paths(), " ") != strings.Join(base.Paths(), " ") {
			t.Fatalf("%s: keys %v, want %v", name, files.Paths(), base.Paths())
		}
		var changed []string
		for _, k := range files.Paths() {
			if !bytes.Equal(files[k].Content, base[k].Content) || files[k].Mode != base[k].Mode {
				changed = append(changed, k)
			}
		}
		if strings.Join(changed, " ") != EdgeNginxConf {
			t.Errorf("%s changed %v, want only %s", name, changed, EdgeNginxConf)
		}
		if FileAction[EdgeNginxConf] != ActionEdgeNginxReload {
			t.Errorf("nginx.conf's action is %v", FileAction[EdgeNginxConf])
		}
	}
}
