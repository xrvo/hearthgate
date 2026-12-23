// The agent grammar, on agents in memory and in hearthgate.yml.

package config

import (
	"strconv"
	"strings"
	"testing"
)

// hostileAgents are agents whose name, target or port must never reach
// nginx.conf: each would break out of a directive, a comment or a server.
var hostileAgents = map[string]EdgeAgent{
	"name with a newline":     {Name: "a\nb", Target: Target{"x", 1}, Port: 45800},
	"name with ;":             {Name: "a;b", Target: Target{"x", 1}, Port: 45800},
	"name with {":             {Name: "a{", Target: Target{"x", 1}, Port: 45800},
	"name with $":             {Name: "a$u", Target: Target{"x", 1}, Port: 45800},
	"name with a space":       {Name: "a b", Target: Target{"x", 1}, Port: 45800},
	"name with a quote":       {Name: `a"`, Target: Target{"x", 1}, Port: 45800},
	"name uppercase":          {Name: "Beszel", Target: Target{"x", 1}, Port: 45800},
	"name starting with -":    {Name: "-a", Target: Target{"x", 1}, Port: 45800},
	"name ending with -":      {Name: "a-", Target: Target{"x", 1}, Port: 45800},
	"name empty":              {Name: "", Target: Target{"x", 1}, Port: 45800},
	"name over 32":            {Name: strings.Repeat("a", 33), Target: Target{"x", 1}, Port: 45800},
	"name a 63-char label":    {Name: strings.Repeat("a", 63), Target: Target{"x", 1}, Port: 45800},
	"target with a newline":   {Name: "a", Target: Target{"x\nlisten 22", 1}, Port: 45800},
	"target with ;":           {Name: "a", Target: Target{"x;}", 1}, Port: 45800},
	"target with {":           {Name: "a", Target: Target{"x{", 1}, Port: 45800},
	"target with $":           {Name: "a", Target: Target{"$remote_addr", 1}, Port: 45800},
	"target with a space":     {Name: "a", Target: Target{"x y", 1}, Port: 45800},
	"target with a quote":     {Name: "a", Target: Target{`x"`, 1}, Port: 45800},
	"target with ':'":         {Name: "a", Target: Target{"x:2", 1}, Port: 45800},
	"target with '/'":         {Name: "a", Target: Target{"unix:/x", 1}, Port: 45800},
	"target over 63":          {Name: "a", Target: Target{strings.Repeat("a", 64), 1}, Port: 45800},
	"target starting with .":  {Name: "a", Target: Target{".x", 1}, Port: 45800},
	"target IPv4 IMDS":        {Name: "a", Target: Target{"169.254.169.254", 80}, Port: 45800},
	"target IPv4 loopback":    {Name: "a", Target: Target{"127.0.0.1", 80}, Port: 45800},
	"target IPv4 edge host":   {Name: "a", Target: Target{"10.211.0.1", 22}, Port: 45800},
	"target FQDN metadata":    {Name: "a", Target: Target{"metadata.google.internal", 80}, Port: 45800},
	"target dot container":    {Name: "a", Target: Target{"my_agent.1", 1}, Port: 45800},
	"target decimal IP":       {Name: "a", Target: Target{"2130706433", 80}, Port: 45800},
	"target hex IP":           {Name: "a", Target: Target{"0x7f000001", 80}, Port: 45800},
	"target octal IP":         {Name: "a", Target: Target{"017700000001", 80}, Port: 45800},
	"target localhost":        {Name: "a", Target: Target{"localhost", 45800}, Port: 45800},
	"target LOCALHOST":        {Name: "a", Target: Target{"LOCALHOST", 443}, Port: 45800},
	"target reserved nginx":   {Name: "a", Target: Target{"nginx", 45800}, Port: 45800},
	"target reserved NGINX":   {Name: "a", Target: Target{"NGINX", 443}, Port: 45800},
	"target reserved wg":      {Name: "a", Target: Target{"wireguard", 51820}, Port: 45800},
	"target reserved caddy":   {Name: "a", Target: Target{"caddy", 443}, Port: 45800},
	"target reserved hg":      {Name: "a", Target: Target{"hearthgate", 8484}, Port: 45800},
	"target localhost4":       {Name: "a", Target: Target{"localhost4", 80}, Port: 45800},
	"target localhost6":       {Name: "a", Target: Target{"localhost6", 80}, Port: 45800},
	"target ip6-localhost":    {Name: "a", Target: Target{"ip6-localhost", 80}, Port: 45800},
	"target IP6-LOOPBACK":     {Name: "a", Target: Target{"IP6-LOOPBACK", 80}, Port: 45800},
	"target reserved gateway": {Name: "a", Target: Target{"gateway", 45800}, Port: 45800},
	"target compose nginx":    {Name: "a", Target: Target{"hearthgate-edge-nginx-1", 443}, Port: 45800},
	"target compose wg":       {Name: "a", Target: Target{"hearthgate-wireguard-1", 443}, Port: 45800},
	"target empty":            {Name: "a", Target: Target{"", 1}, Port: 45800},
	"target port 0":           {Name: "a", Target: Target{"x", 0}, Port: 45800},
	"target port 65536":       {Name: "a", Target: Target{"x", 65536}, Port: 45800},
	"target port -1":          {Name: "a", Target: Target{"x", -1}, Port: 45800},
	"port 0":                  {Name: "a", Target: Target{"x", 1}, Port: 0},
	"port 45799":              {Name: "a", Target: Target{"x", 1}, Port: 45799},
	"port 45899":              {Name: "a", Target: Target{"x", 1}, Port: EdgeHashPort},
	"port 65536":              {Name: "a", Target: Target{"x", 1}, Port: 65536},
	"port 443":                {Name: "a", Target: Target{"x", 1}, Port: 443},
}

func TestCheckAgentRefusesHostileValues(t *testing.T) {
	for name, a := range hostileAgents {
		if err := CheckAgent(a); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if err := CheckAgents([]EdgeAgent{a}); err == nil {
			t.Errorf("%s: CheckAgents accepted", name)
		}
	}
	for _, ok := range []EdgeAgent{
		{Name: "beszel", Target: Target{"beszel-agent", 45876}, Port: AgentPortFirst},
		{Name: "n", Target: Target{HostTarget, 9100}, Port: AgentPortLast},
		{Name: strings.Repeat("a", 32), Target: Target{"A" + strings.Repeat("b", 62), 65535}, Port: 45850},
		{Name: "a-1", Target: Target{"my_agent-1", 1}, Port: 45801},
	} {
		if err := CheckAgent(ok); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
}

func TestCheckAgentsRefusesDuplicatesAndTooMany(t *testing.T) {
	a := EdgeAgent{Name: "a", Target: Target{"x", 1}, Port: 45800}
	b := EdgeAgent{Name: "b", Target: Target{"y", 1}, Port: 45801}
	for name, tc := range map[string]struct {
		agents []EdgeAgent
		want   string
	}{
		"duplicate name": {[]EdgeAgent{a, {Name: "a", Target: Target{"y", 1}, Port: 45801}}, "listed twice"},
		"duplicate port": {[]EdgeAgent{a, {Name: "b", Target: Target{"y", 1}, Port: 45800}}, `already used by agent "a"`},
	} {
		if err := CheckAgents(tc.agents); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
	if err := CheckAgents([]EdgeAgent{a, b}); err != nil {
		t.Errorf("two agents: %v", err)
	}
	var all []EdgeAgent
	for p := AgentPortFirst; p <= AgentPortLast; p++ {
		all = append(all, EdgeAgent{Name: "a" + strconv.Itoa(p), Target: Target{"x", 1}, Port: p})
	}
	if err := CheckAgents(all); err != nil {
		t.Errorf("%d agents: %v", len(all), err)
	}
	all = append(all, EdgeAgent{Name: "one-more", Target: Target{"x", 1}, Port: AgentPortFirst})
	if err := CheckAgents(all); err == nil || !strings.Contains(err.Error(), "at most 99") {
		t.Errorf("100 agents: %v", err)
	}
}

// The same values in hearthgate.yml are refused by ParseSettings.
func TestParseSettingsRefusesHostileAgents(t *testing.T) {
	const base = "edge:\n  address: vps.example.com\n"
	for name, tc := range map[string]string{
		"name with ;":           "agents:\n  \"a;b\":\n    target: x:1\n    port: 45800\n",
		"name with {":           "agents:\n  \"a{\":\n    target: x:1\n    port: 45800\n",
		"name with $":           "agents:\n  \"a$u\":\n    target: x:1\n    port: 45800\n",
		"name with a newline":   "agents:\n  \"a\\nb\":\n    target: x:1\n    port: 45800\n",
		"name with a space":     "agents:\n  \"a b\":\n    target: x:1\n    port: 45800\n",
		"name with a quote":     "agents:\n  'a\"':\n    target: x:1\n    port: 45800\n",
		"name over 32":          "agents:\n  " + strings.Repeat("a", 33) + ":\n    target: x:1\n    port: 45800\n",
		"target with ;":         "agents:\n  a:\n    target: \"x;:1\"\n    port: 45800\n",
		"target with {":         "agents:\n  a:\n    target: \"x{:1\"\n    port: 45800\n",
		"target with $":         "agents:\n  a:\n    target: \"$u:1\"\n    port: 45800\n",
		"target with a newline": "agents:\n  a:\n    target: \"x\\n:1\"\n    port: 45800\n",
		"target port newline":   "agents:\n  a:\n    target: \"x:1\\n\"\n    port: 45800\n",
		"target with a space":   "agents:\n  a:\n    target: \"x y:1\"\n    port: 45800\n",
		"target with a quote":   "agents:\n  a:\n    target: 'x\":1'\n    port: 45800\n",
		"target over 63":        "agents:\n  a:\n    target: " + strings.Repeat("a", 64) + ":1\n    port: 45800\n",
		"target port 0":         "agents:\n  a:\n    target: x:0\n    port: 45800\n",
		"target port 65536":     "agents:\n  a:\n    target: x:65536\n    port: 45800\n",
		"port 0":                "agents:\n  a:\n    target: x:1\n    port: 0\n",
		"port 45899":            "agents:\n  a:\n    target: x:1\n    port: 45899\n",
		"port 65536":            "agents:\n  a:\n    target: x:1\n    port: 65536\n",
		"port as text":          "agents:\n  a:\n    target: x:1\n    port: \"45800; listen 22\"\n",
		"duplicate port":        "agents:\n  a:\n    target: x:1\n    port: 45800\n  b:\n    target: x:1\n    port: 45800\n",
		"the short form":        "agents:\n  a: x:1\n",
		"listen, the old field": "agents:\n  a:\n    target: x:1\n    listen: 45800\n",
	} {
		if _, err := ParseSettings([]byte(base + tc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestNextAgentPort(t *testing.T) {
	if p, ok := NextAgentPort(nil); !ok || p != AgentPortFirst {
		t.Errorf("none used: %d %v", p, ok)
	}
	if p, ok := NextAgentPort([]int{45800, 45801, 45803, 45876, EdgeHashPort}); !ok || p != 45802 {
		t.Errorf("gap: %d %v", p, ok)
	}
	var all []int
	for p := AgentPortFirst; p <= AgentPortLast; p++ {
		all = append(all, p)
	}
	if p, ok := NextAgentPort(all); ok {
		t.Errorf("all used: %d", p)
	}
}
