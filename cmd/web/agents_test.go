// CM1: the Agents page (name, target, port), moved from hostnames_test.go.

package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
)

func (c *configHarness) agentList() string {
	var got []string
	for _, a := range c.cfg().Agents {
		got = append(got, a.Name+" "+a.Target.String()+" "+strconv.Itoa(a.Port))
	}
	return strings.Join(got, "|")
}

func TestAgentsAddEditRemove(t *testing.T) {
	c := p3(t)
	wantContains(t, "/agents", c.body("/agents"), "beszel", "beszel-agent:45876", `aria-current="page">Agents`,
		`<span class="mono">gateway:45876</span>`)
	// An empty port takes the next free one.
	wantRedirect(t, c.send("/agents/add", "name", "node", "target", "host:9100", "port", ""), "/agents?msg=added")
	wantRedirect(t, c.send("/agents/add", "name", "x", "target", "x-agent:1", "port", "45850"), "/agents?msg=added")
	if got := c.agentList(); got != "beszel beszel-agent:45876 45876|node host:9100 45800|x x-agent:1 45850" {
		t.Fatalf("agents = %q", got)
	}
	wantRedirect(t, c.send("/agents/edit", "name", "node", "new-name", "node2", "target", "host:9100", "port", "45810"), "/agents?msg=saved")
	// An edit with no port takes the next free one too.
	wantRedirect(t, c.send("/agents/edit", "name", "beszel", "target", "beszel-agent:45876"), "/agents?msg=saved")
	if got := c.agentList(); got != "beszel beszel-agent:45876 45800|node2 host:9100 45810|x x-agent:1 45850" {
		t.Fatalf("agents = %q", got)
	}
	wantRedirect(t, c.send("/agents/remove", "name", "node2", "back", "/agents"), "/agents")
	// The field name the coordinator fixed works too.
	wantRedirect(t, c.send("/agents/remove", "hostname", "x"), "/agents?msg=removed")
	if got := c.agentList(); got != "beszel beszel-agent:45876 45800" {
		t.Fatalf("agents = %q", got)
	}
	want := []string{"Add the agent node", "Add the agent x", "Change the agent node", "Change the agent beszel", "Remove the agent node2", "Remove the agent x"}
	if got := c.editTitles()[1:]; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("tray edits = %q", got)
	}
}

// The list shows what to paste: the agent's compose lines (joining
// hearthgate-edge), the hub's (joining hearthgate-mgmt) and gateway:<port>.
func TestAgentsPageShowsComposeLinesAndTheHub(t *testing.T) {
	c := p3(t)
	wantRedirect(t, c.send("/agents/edit", "name", "beszel", "target", "beszel-agent:45876", "port", "45800"), "/agents?msg=saved")
	wantRedirect(t, c.send("/agents/add", "name", "node", "target", "host:9100", "port", "45801"), "/agents?msg=added")
	body := c.body("/agents")
	wantContains(t, "/agents", body,
		`<span class="mono">gateway:45800</span>`, `<span class="mono">gateway:45801</span>`,
		"services:\n  beszel-agent:\n    networks: [hearthgate-edge]\nnetworks:\n  hearthgate-edge:\n    external: true\n",
		"services:\n  your-hub:\n    networks: [hearthgate-mgmt]\nnetworks:\n  hearthgate-mgmt:\n    external: true\n",
		`host <span class="mono">gateway</span> and port <span class="mono">45801</span>`,
		`<span class="mono">10.211.0.1:9100</span>`, "10.211.0.0/24")
	if strings.Contains(body, "services:\n  host:") {
		t.Error("a host agent got compose lines for a container named host")
	}
}

func TestAgentFormsOfferTheNextFreePort(t *testing.T) {
	c := p3(t)
	wantContains(t, "new", c.body("/agents/new"), `name="port"`, `value="45800"`, "45899 is Hearthgate's own")
	wantRedirect(t, c.send("/agents/add", "name", "a", "target", "a:1", "port", "45800"), "/agents?msg=added")
	wantContains(t, "new", c.body("/agents/new"), `value="45801"`)
	wantContains(t, "edit", c.body("/agents/edit?name=beszel"), `value="beszel-agent:45876"`, `name="port"`, `value="45876"`)
	wantContains(t, "edit", c.body("/agents/edit?name=a"), `value="45800"`)
}

// Hostile names, targets and ports are refused with a 422 and leave the
// file as it was; the agent's name and target reach edge nginx.conf.
func TestAgentFormsRefuseHostileValues(t *testing.T) {
	c := p3(t)
	wantRedirect(t, c.send("/agents/add", "name", "a", "target", "a:1", "port", "45800"), "/agents?msg=added")
	const nameMsg, targetMsg = "The name must be", "The target must be"
	for _, tc := range []formCase{
		{"/agents/add", []string{"name", "a\nb", "target", "x:1"}, nameMsg},
		{"/agents/add", []string{"name", "a;b", "target", "x:1"}, nameMsg},
		{"/agents/add", []string{"name", "a{", "target", "x:1"}, nameMsg},
		{"/agents/add", []string{"name", "a$u", "target", "x:1"}, nameMsg},
		{"/agents/add", []string{"name", "a b", "target", "x:1"}, nameMsg},
		{"/agents/add", []string{"name", `a"`, "target", "x:1"}, nameMsg},
		{"/agents/add", []string{"name", "Beszel", "target", "x:1"}, nameMsg},
		{"/agents/add", []string{"name", strings.Repeat("a", 33), "target", "x:1"}, nameMsg},
		{"/agents/add", []string{"name", strings.Repeat("a", 63), "target", "x:1"}, nameMsg},
		{"/agents/add", []string{"name", "z", "target", "x\n:1"}, targetMsg},
		{"/agents/add", []string{"name", "z", "target", "x:1\nlisten 22"}, targetMsg},
		{"/agents/add", []string{"name", "z", "target", "x;:1"}, targetMsg},
		{"/agents/add", []string{"name", "z", "target", "x{:1"}, targetMsg},
		{"/agents/add", []string{"name", "z", "target", "$u:1"}, targetMsg},
		{"/agents/add", []string{"name", "z", "target", "x y:1"}, targetMsg},
		{"/agents/add", []string{"name", "z", "target", `x":1`}, targetMsg},
		{"/agents/add", []string{"name", "z", "target", "nocolon"}, targetMsg},
		{"/agents/add", []string{"name", "z", "target", strings.Repeat("a", 64) + ":1"}, targetMsg},
		{"/agents/add", []string{"name", "z", "target", "x:0"}, targetMsg},
		{"/agents/add", []string{"name", "z", "target", "x:65536"}, targetMsg},
		{"/agents/add", []string{"name", "z", "target", "x:1", "port", "0"}, "must be in 45800-45898"},
		{"/agents/add", []string{"name", "z", "target", "x:1", "port", "45799"}, "must be in 45800-45898"},
		{"/agents/add", []string{"name", "z", "target", "x:1", "port", "45899"}, "reserved for Hearthgate&#39;s edge check"},
		{"/agents/add", []string{"name", "z", "target", "x:1", "port", "65536"}, "must be in 45800-45898"},
		{"/agents/add", []string{"name", "z", "target", "x:1", "port", "45800; listen 22"}, "port number"},
		{"/agents/add", []string{"name", "z", "target", "x:1", "port", "banana"}, "port number"},
		{"/agents/add", []string{"name", "z", "target", "x:1", "port", "45800"}, "already used by a"},
		{"/agents/add", []string{"name", "a", "target", "x:1"}, "already an agent"},
		{"/agents/edit", []string{"name", "gone", "target", "a:1"}, "an agent any more"},
		{"/agents/edit", []string{"name", "beszel", "target", "x:1", "port", "45800"}, "already used by a"},
		{"/agents/edit", []string{"name", "beszel", "new-name", "a", "target", "x:1"}, "already an agent"},
		{"/agents/edit", []string{"name", "a", "new-name", "a;b", "target", "x:1"}, nameMsg},
	} {
		before, err := os.ReadFile(c.path())
		if err != nil {
			t.Fatal(err)
		}
		w := c.send(tc.path, tc.kv...)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s %q: %d, want 422 with %q\n%s", tc.path, tc.kv, w.Code, tc.want, w.Body)
		}
		if after, _ := os.ReadFile(c.path()); string(after) != string(before) {
			t.Errorf("%s %q changed the file", tc.path, tc.kv)
		}
	}
	if got := c.agentList(); got != "a a:1 45800|beszel beszel-agent:45876 45876" {
		t.Errorf("agents = %q", got)
	}
}

// CM3: an edge check answering from a fixed script, counting its runs.
type agentCheckRemote struct {
	mu   sync.Mutex
	out  string
	runs []string
}

func (f *agentCheckRemote) Run(context.Context, string, io.Reader) ([]byte, error) {
	panic("the agent check runs through Compose")
}

func (f *agentCheckRemote) Compose(_ context.Context, args string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs = append(f.runs, args)
	return []byte(f.out), nil
}

func (f *agentCheckRemote) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.runs)
}

// waitChecked waits for the background check to finish its run n.
func waitChecked(t *testing.T, c *configHarness, f *agentCheckRemote, n int) {
	t.Helper()
	for range 200 {
		if _, ok := c.s.agentEdge().checker.Last(); ok && f.count() == n && !c.s.agentEdge().checker.Due(c.s.now()) {
			if c.s.opLock.TryLock() { // the goroutine has let go
				c.s.opLock.Unlock()
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the edge check ran %d times, want %d", f.count(), n)
}

// CM3: an agent shown down says why, from the edge, at most once a minute;
// a host agent that timed out shows its INPUT rule; without SSH nothing runs.
func TestAgentsDownSaysWhy(t *testing.T) {
	doc := strings.Replace(configTestDoc, "address: 198.51.100.7   # the VPS", "address: 198.51.100.7   # the VPS\n  ssh:\n    user: me", 1) +
		"  node: {target: host:9100, port: 45801}\n  ok: {target: ok-agent:1, port: 45802}\n"
	c := newConfigHarness(t, doc)
	c.adopt()
	st := &fake.Store{}
	addSample := func(now time.Time) {
		st.AddGateway(monitor.GatewaySample{At: now, AgentsAt: now, Status: monitor.TunnelUp, Agents: []monitor.AgentPort{
			{PathProbe: monitor.PathProbe{Port: 45801, At: now}, Status: monitor.AgentDown},
			{PathProbe: monitor.PathProbe{Port: 45802, At: now}, Status: monitor.AgentUp},
			{PathProbe: monitor.PathProbe{Port: 45876, At: now}, Status: monitor.AgentDown},
		}})
	}
	addSample(c.s.now())
	c.s.store = st
	f := &agentCheckRemote{out: "45876 noname\n45801 timeout\n45802 open\n"}
	c.s.agentEdge().remote = func(*config.Settings) (project.CheckRemote, func()) { return f, func() {} }

	wantContains(t, "/agents", c.body("/agents"), "Down", "Answering", "Asking the edge why")
	waitChecked(t, c, f, 1)
	body := c.body("/agents")
	wantContains(t, "/agents", body, "the edge finds no container named beszel-agent",
		"its firewall drops 10.211.0.0/24", "sudo iptables -I INPUT -s 10.211.0.0/24 -p tcp --dport 9100 -j ACCEPT",
		"sudo ufw allow from 10.211.0.0/24 to any port 9100 proto tcp")
	if strings.Contains(body, "Asking the edge why") || strings.Count(body, "iptables") != 1 {
		t.Errorf("an answered check still asks, or the rule shows twice")
	}
	// Within a minute nothing runs again; after it, one more check.
	c.advance(30 * time.Second)
	addSample(c.s.now())
	c.body("/agents")
	time.Sleep(50 * time.Millisecond)
	if n := f.count(); n != 1 {
		t.Errorf("checked %d times within a minute", n)
	}
	c.advance(31 * time.Second)
	addSample(c.s.now())
	c.body("/agents")
	waitChecked(t, c, f, 2)

	// Without SSH nothing runs, and nothing asks.
	c2 := newConfigHarness(t, configTestDoc)
	c2.adopt()
	c2.s.store = st
	st2Now := c2.s.now()
	addSample(st2Now)
	f2 := &agentCheckRemote{}
	c2.s.agentEdge().remote = func(*config.Settings) (project.CheckRemote, func()) { return f2, func() {} }
	body = c2.body("/agents")
	time.Sleep(50 * time.Millisecond)
	if f2.count() != 0 || strings.Contains(body, "Asking the edge") || !strings.Contains(body, "Down") {
		t.Errorf("without SSH: %d checks", f2.count())
	}
}

// SC4: /agents gates status on monitor.Stale (so a stalled sampler never looks
// green) and registers a live view whose agents-list region updates on
// monitor.ChangeGateway.
func TestAgentsStalenessAndLiveView(t *testing.T) {
	c := newConfigHarness(t, configTestDoc)
	c.adopt()
	c.s.views.Register(agentsLiveView())
	st := &fake.Store{}
	c.s.store = st

	// Fresh sample: Answering (d-ok) and page wires up the agents live view.
	now := c.s.now()
	st.AddGateway(monitor.GatewaySample{
		At:       now,
		AgentsAt: now,
		Status:   monitor.TunnelUp,
		Agents:   []monitor.AgentPort{{PathProbe: monitor.PathProbe{Port: 45876, At: now}, Status: monitor.AgentUp}},
	})
	body := c.body("/agents")
	wantContains(t, "/agents fresh", body,
		`data-live-view="agents"`, `<div id="agents-list" data-live>`,
		`<span class="dot d-ok" aria-hidden="true"></span> Answering`,
	)

	// Stalled sampler: status turns grey ("Last probe is old"), never green.
	c.advance(5 * time.Minute)
	staleBody := c.body("/agents")
	wantContains(t, "/agents stale", staleBody, `<span class="dot d-off" aria-hidden="true"></span> Last probe is old`)
	if strings.Contains(staleBody, "d-ok") || strings.Contains(staleBody, ">Answering") {
		t.Errorf("stale agent still renders green:\n%s", staleBody)
	}

	// Live view region subscribes to ChangeGateway and reflects updated status.
	v, ok := c.s.views.Lookup(agentsLiveName)
	if !ok {
		t.Fatal("agents live view not registered")
	}
	reg, ok := v.Region("agents-list")
	if !ok || !reg.On.Has(monitor.ChangeGateway) {
		t.Fatalf("agents-list region = %+v, want subscription to ChangeGateway", reg)
	}
	now2 := c.s.now()
	st.AddGateway(monitor.GatewaySample{
		At:       now2,
		AgentsAt: now2,
		Status:   monitor.TunnelUp,
		Agents:   []monitor.AgentPort{{PathProbe: monitor.PathProbe{Port: 45876, At: now2}, Status: monitor.AgentUp}},
	})
	frag, err := reg.Render(context.Background(), c.s, view.Input{CSRF: c.csrfToken})
	if err != nil {
		t.Fatal(err)
	}
	if p := inlineProblems(string(frag)); len(p) > 0 {
		t.Errorf("agents-list CSP: %v", p)
	}
	wantContains(t, "agents-list live", string(frag), `<span class="dot d-ok" aria-hidden="true"></span> Answering`, c.csrfToken)
}
