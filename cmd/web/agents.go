// Ticket P3: the Agents page (plan A Decisions 11 and 16: agents are added by
// hand), through P0's core like the Hostnames page. CM1 (plan C decision 10):
// an agent is a name, a target on hearthgate-edge (or host:<port>, the VPS
// host) and a port in config.AgentPortFirst..AgentPortLast that hubs dial at
// gateway:<port>.
//
//	GET  /agents                 the list, with each agent's compose lines
//	GET  /agents/new             the add form
//	GET  /agents/edit?name=<n>   the edit form
//	POST /agents/add             name, target, port (empty: the next free), config-hash
//	POST /agents/edit            name (the one edited), new-name, target, port, config-hash
//	POST /agents/remove          name, config-hash, back (optional, a local page)
//
// The coordinator's shape names the field "hostname"; for an agent it is
// accepted as a fallback for "name", so one form shape serves both pages.
//
// Until the store moves to config.Settings, the port is kept in the doc's
// Listen (hearthgate.yml's agents.<name>.listen).
package main

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/xrvo/hearthgate/internal/config"
)

func init() {
	addRoute("GET", "/agents", (*server).agentsPage)
	addRoute("GET", "/agents/new", (*server).agentNew)
	addRoute("GET", "/agents/edit", (*server).agentEditPage)
	addRoute("POST", "/agents/add", (*server).agentAdd)
	addRoute("POST", "/agents/edit", (*server).agentEdit)
	addRoute("POST", "/agents/remove", (*server).agentRemove)
}

var agentMessages = map[string]string{
	"added":   "Added. Apply it from Review when you're ready: edge nginx reloads, and the tunnel stays up.",
	"saved":   "Saved. Apply it from Review when you're ready: edge nginx reloads, and the tunnel stays up.",
	"removed": "Removed. Apply it from Review when you're ready.",
}

// agentFixed are the fixed names the Agents pages show.
type agentFixed struct {
	First, Last, Reserved                                                 int
	EdgeNetwork, MgmtNetwork, Gateway, HostTarget, EdgeHostIP, EdgeSubnet string
}

var agentConsts = agentFixed{
	First: config.AgentPortFirst, Last: config.AgentPortLast, Reserved: config.EdgeHashPort,
	EdgeNetwork: config.EdgeNetwork, MgmtNetwork: config.MgmtNetwork, Gateway: config.GatewayAlias,
	HostTarget: config.HostTarget, EdgeHostIP: config.EdgeHostIP, EdgeSubnet: config.EdgeSubnet,
}

type agentsData struct {
	File    *configFile
	Agents  []agentRow
	Fixed   agentFixed
	Msg     string
	Refusal string
	Errs    []string
}

// agentRow is one agent in the list, with what to paste on each side.
type agentRow struct {
	Name, Target string
	Port         int
	InRange      bool   // Port is one hubs can use; an older file may hold another
	Host         bool   // the target is the VPS host
	TargetPort   int    // the agent's own port
	Hub          string // gateway:<port>
	AgentCompose string // for a container target: its compose lines
	HubCompose   string
}

type agentFormData struct {
	File     *configFile
	Fixed    agentFixed
	Editing  bool
	Original string
	Name     string
	Target   string
	Port     string // as typed; empty means the next free one
	Errs     fieldErrors
	Refusal  string
}

// agentName reads the agent's name from the form: "name", or "hostname".
func agentName(f *configForm, field string) string {
	if v := f.Text(field); v != "" {
		return v
	}
	if field == "name" {
		return f.Text("hostname")
	}
	return ""
}

func (s *server) agentsPage(w http.ResponseWriter, r *http.Request) {
	s.renderAgents(w, r, http.StatusOK, &agentsData{Msg: agentMessages[r.URL.Query().Get("msg")]})
}

func agentRowOf(a docAgent) agentRow {
	row := agentRow{Name: a.Name, Target: a.Target, Port: a.Listen, InRange: config.CheckAgentPort(a.Listen) == nil}
	row.Hub = config.GatewayAlias + ":" + strconv.Itoa(a.Listen)
	row.HubCompose = fmt.Sprintf("services:\n  your-hub:\n    networks: [%s]\nnetworks:\n  %s:\n    external: true\n",
		config.MgmtNetwork, config.MgmtNetwork)
	if t, err := config.ParseAgentTarget(a.Target); err == nil {
		row.TargetPort = t.Port
		if t.Host == config.HostTarget {
			row.Host = true
		} else {
			row.AgentCompose = fmt.Sprintf("services:\n  %s:\n    networks: [%s]\nnetworks:\n  %s:\n    external: true\n",
				t.Host, config.EdgeNetwork, config.EdgeNetwork)
		}
	}
	return row
}

func (s *server) renderAgents(w http.ResponseWriter, r *http.Request, status int, d *agentsData) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	d.File, d.Fixed = f, agentConsts
	d.Agents = nil
	for _, a := range f.Doc.Agents {
		d.Agents = append(d.Agents, agentRowOf(a))
	}
	s.render(w, r, status, "agents/index", page{Title: "Agents", Nav: "agents", Data: d})
}

func (s *server) renderAgentForm(w http.ResponseWriter, r *http.Request, status int, d *agentFormData) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	d.File, d.Fixed = f, agentConsts
	title := "Add an agent"
	if d.Editing {
		title = "Edit an agent"
	}
	s.render(w, r, status, "agents/form", page{Title: title, Nav: "agents", Data: d})
}

// usedAgentPorts lists the ports of d's agents other than skip.
func usedAgentPorts(d *configDoc, skip *docAgent) []int {
	var used []int
	for i := range d.Agents {
		if &d.Agents[i] != skip {
			used = append(used, d.Agents[i].Listen)
		}
	}
	return used
}

func (s *server) agentNew(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	d := &agentFormData{}
	if p, ok := config.NextAgentPort(usedAgentPorts(&f.Doc, nil)); ok {
		d.Port = strconv.Itoa(p)
	}
	s.renderAgentForm(w, r, http.StatusOK, d)
}

func (s *server) agentEditPage(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	a := f.Doc.Agent(r.URL.Query().Get("name"))
	if a == nil {
		s.message(w, r, http.StatusNotFound, "No such agent", "That agent isn't configured. It may have been removed.")
		return
	}
	d := &agentFormData{Editing: true, Original: a.Name, Name: a.Name, Target: a.Target}
	if config.CheckAgentPort(a.Listen) == nil {
		d.Port = strconv.Itoa(a.Listen)
	} else if p, ok := config.NextAgentPort(usedAgentPorts(&f.Doc, a)); ok {
		d.Port = strconv.Itoa(p) // an older file's port: offer one hubs can use
	}
	s.renderAgentForm(w, r, http.StatusOK, d)
}

func agentKey(n string) string { return "agents." + n }

// checkAgentForm checks an agent as typed against the agent grammar
// (config.CheckAgent) and the doc's other agents, and returns it as the doc
// keeps it. self is the agent being edited, or nil.
func checkAgentForm(f *configForm, d *configDoc, self *docAgent, name, target, portText string) (docAgent, bool) {
	key := agentKey(name)
	if !config.ValidAgentName(name) {
		f.Errs.add(key, fmt.Sprintf("The name must be lowercase letters, digits and '-', starting and ending with a letter or digit, at most %d characters.", config.MaxAgentNameLen))
	}
	t, err := config.ParseAgentTarget(target)
	if err != nil {
		f.Errs.add(key, fmt.Sprintf("The target must be container:port, the container on %s, or %s:port for the VPS host.", config.EdgeNetwork, config.HostTarget))
	}
	used := usedAgentPorts(d, self)
	port := 0
	if portText == "" {
		p, ok := config.NextAgentPort(used)
		if !ok {
			f.Errs.add(key, fmt.Sprintf("Every port from %d to %d is taken.", config.AgentPortFirst, config.AgentPortLast))
		}
		port = p
	} else if n, err := strconv.Atoi(portText); err != nil {
		f.Errs.add(key, "The port must be a port number.")
	} else if err := config.CheckAgentPort(n); err != nil {
		f.Errs.add(key, "The "+err.Error()+".")
	} else {
		port = n
		for i := range d.Agents {
			if &d.Agents[i] != self && d.Agents[i].Listen == n {
				f.Errs.add(key, fmt.Sprintf("Port %d is already used by %s.", n, d.Agents[i].Name))
			}
		}
	}
	if len(f.Errs) > 0 {
		return docAgent{}, false
	}
	a := config.EdgeAgent{Name: name, Target: t, Port: port}
	if err := config.CheckAgent(a); err != nil { // the same grammar the renderer applies
		f.Errs.add(key, err.Error())
		return docAgent{}, false
	}
	return docAgent{Name: name, Target: t.String(), Listen: port}, true
}

func (s *server) agentAdd(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	name, target, portText := agentName(f, "name"), f.Text("target"), f.Text("port")
	err := s.configEdit().save(f, "Add the agent "+name, func(d *configDoc) error {
		if d.Agent(name) != nil {
			f.Errs.add(agentKey(name), name+" is already an agent; edit it instead")
			return errConfigInvalid
		}
		a, ok := checkAgentForm(f, d, nil, name, target, portText)
		if !ok {
			return errConfigInvalid
		}
		d.Agents = append(d.Agents, a)
		return nil
	})
	s.finishSave(w, r, err, "/agents?msg=added", func(status int, refusal string) {
		s.renderAgentForm(w, r, status, &agentFormData{Name: name, Target: target, Port: portText, Errs: f.Errs, Refusal: refusal})
	})
}

func (s *server) agentEdit(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	orig := agentName(f, "name")
	name, target, portText := f.Text("new-name"), f.Text("target"), f.Text("port")
	if name == "" {
		name = f.Text("new-hostname")
	}
	if name == "" {
		name = orig
	}
	err := s.configEdit().save(f, "Change the agent "+orig, func(d *configDoc) error {
		a := d.Agent(orig)
		if a == nil {
			f.Errs.add(agentKey(orig), orig+" isn't an agent any more")
			return errConfigInvalid
		}
		if other := d.Agent(name); other != nil && other != a {
			f.Errs.add(agentKey(name), name+" is already an agent")
			return errConfigInvalid
		}
		na, ok := checkAgentForm(f, d, a, name, target, portText)
		if !ok {
			return errConfigInvalid
		}
		*a = na
		return nil
	})
	s.finishSave(w, r, err, "/agents?msg=saved", func(status int, refusal string) {
		s.renderAgentForm(w, r, status, &agentFormData{Editing: true, Original: orig, Name: name, Target: target, Port: portText, Errs: f.Errs, Refusal: refusal})
	})
}

func (s *server) agentRemove(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	name := agentName(f, "name")
	err := s.configEdit().save(f, "Remove the agent "+name, func(d *configDoc) error {
		if d.Agent(name) == nil {
			f.Errs.add(agentKey(name), name+" isn't an agent")
			return errConfigInvalid
		}
		var kept []docAgent
		for _, a := range d.Agents {
			if a.Name != name {
				kept = append(kept, a)
			}
		}
		d.Agents = kept
		return nil
	})
	s.finishSave(w, r, err, s.backOr(r.PostFormValue("back"), "/agents?msg=removed"), func(status int, refusal string) {
		s.renderAgents(w, r, status, &agentsData{Errs: f.Errs.Except(), Refusal: refusal})
	})
}
