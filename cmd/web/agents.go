// Ticket P3: the Agents page (plan A Decisions 11 and 16: agents are added by
// hand), through P0's core like the Hostnames page.
//
//	GET  /agents                 the list
//	GET  /agents/new             the add form
//	GET  /agents/edit?name=<n>   the edit form
//	POST /agents/add             name, target, listen, config-hash
//	POST /agents/edit            name (the one edited), new-name, target, listen, config-hash
//	POST /agents/remove          name, config-hash, back (optional, a local page)
//
// The coordinator's shape names the field "hostname"; for an agent it is
// accepted as a fallback for "name", so one form shape serves both pages.
package main

import (
	"net/http"
	"strconv"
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
	"added":   "Added. Apply it from Review when you're ready.",
	"saved":   "Saved. Apply it from Review when you're ready.",
	"removed": "Removed. Apply it from Review when you're ready.",
}

type agentsData struct {
	File    *configFile
	Agents  []docAgent
	Msg     string
	Refusal string
	Errs    []string
}

type agentFormData struct {
	File     *configFile
	Editing  bool
	Original string
	Name     string
	Target   string
	Listen   string // as typed; empty means the target's own port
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

func (s *server) renderAgents(w http.ResponseWriter, r *http.Request, status int, d *agentsData) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	d.File, d.Agents = f, f.Doc.Agents
	s.render(w, r, status, "agents/index", page{Title: "Agents", Nav: "agents", Data: d})
}

func (s *server) renderAgentForm(w http.ResponseWriter, r *http.Request, status int, d *agentFormData) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	d.File = f
	title := "Add an agent"
	if d.Editing {
		title = "Edit an agent"
	}
	s.render(w, r, status, "agents/form", page{Title: title, Nav: "agents", Data: d})
}

func (s *server) agentNew(w http.ResponseWriter, r *http.Request) {
	s.renderAgentForm(w, r, http.StatusOK, &agentFormData{})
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
	if a.Listen != 0 {
		d.Listen = strconv.Itoa(a.Listen)
	}
	s.renderAgentForm(w, r, http.StatusOK, d)
}

func agentKey(n string) string { return "agents." + n }

func (s *server) agentAdd(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	name, target, listenText := agentName(f, "name"), f.Text("target"), f.Text("listen")
	listen := f.Port("listen", agentKey(name))
	err := s.configEdit().save(f, "Add the agent "+name, func(d *configDoc) error {
		if d.Agent(name) != nil {
			f.Errs.add(agentKey(name), name+" is already an agent; edit it instead")
			return errConfigInvalid
		}
		d.Agents = append(d.Agents, docAgent{Name: name, Target: target, Listen: listen})
		return nil
	})
	s.finishSave(w, r, err, "/agents?msg=added", func(status int, refusal string) {
		s.renderAgentForm(w, r, status, &agentFormData{Name: name, Target: target, Listen: listenText, Errs: f.Errs, Refusal: refusal})
	})
}

func (s *server) agentEdit(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	orig := agentName(f, "name")
	name, target, listenText := f.Text("new-name"), f.Text("target"), f.Text("listen")
	if name == "" {
		name = f.Text("new-hostname")
	}
	if name == "" {
		name = orig
	}
	listen := f.Port("listen", agentKey(name))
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
		*a = docAgent{Name: name, Target: target, Listen: listen}
		return nil
	})
	s.finishSave(w, r, err, "/agents?msg=saved", func(status int, refusal string) {
		s.renderAgentForm(w, r, status, &agentFormData{Editing: true, Original: orig, Name: name, Target: target, Listen: listenText, Errs: f.Errs, Refusal: refusal})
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
