// CM1: the Agents page (name, target, port), moved from hostnames_test.go.

package main

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
)

func (c *configHarness) agentList() string {
	var got []string
	for _, a := range c.cfg().Agents {
		got = append(got, a.Name+" "+a.Target.String()+" "+strconv.Itoa(a.Listen))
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

// An older file's agent on a port hubs can't use (the old listen form) is
// listed with the reason, and its form offers a free port.
func TestAgentOutOfRangeFromAnOlderFile(t *testing.T) {
	c := newConfigHarness(t, configTestDoc+"  old: old-agent:9100\n")
	c.adopt()
	body := c.body("/agents")
	wantContains(t, "/agents", body, "old-agent:9100", "isn't a port hubs can use")
	if strings.Contains(body, "gateway:9100") {
		t.Error("gateway:9100 shown for a port hubs can't use")
	}
	wantContains(t, "edit", c.body("/agents/edit?name=old"), `value="old-agent:9100"`, `value="45800"`)
	wantRedirect(t, c.send("/agents/edit", "name", "old", "target", "old-agent:9100"), "/agents?msg=saved")
	if got := c.agentList(); got != "beszel beszel-agent:45876 45876|old old-agent:9100 45800" {
		t.Errorf("agents = %q", got)
	}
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
