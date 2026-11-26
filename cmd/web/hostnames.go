// Ticket P3: the Hostnames page (plan A Decisions 11 and 16: hostnames are
// added by hand; plan B Decision "Navigation"). Adding, editing and removing
// go through P0's core, so each is a saved edit in P1's tray until applied.
//
//	GET  /hostnames                 the list; each name links to P5's /hostname?name=
//	GET  /hostnames/new             the add form
//	GET  /hostnames/edit?name=<h>   the edit form
//	POST /hostnames/add             hostname, target, config-hash
//	POST /hostnames/edit            hostname (the one edited), new-hostname, target, config-hash
//	POST /hostnames/remove          hostname, config-hash, back (optional, a local page)
package main

import (
	"net/http"
	"slices"
	"strings"

	"github.com/xrvo/hearthgate/internal/monitor"
)

func init() {
	addRoute("GET", "/hostnames", (*server).hostnamesPage)
	addRoute("GET", "/hostnames/new", (*server).hostnameNew)
	addRoute("GET", "/hostnames/edit", (*server).hostnameEditPage)
	addRoute("POST", "/hostnames/add", (*server).hostnameAdd)
	addRoute("POST", "/hostnames/edit", (*server).hostnameEdit)
	addRoute("POST", "/hostnames/remove", (*server).hostnameRemove)
}

var hostnameMessages = map[string]string{
	"added":   "Added. Apply it from Review when you're ready.",
	"saved":   "Saved. Apply it from Review when you're ready.",
	"removed": "Removed. Apply it from Review when you're ready.",
}

type hostnamesData struct {
	File    *configFile
	Hosts   []docHost
	Msg     string
	Refusal string
	Errs    []string // why a removal was refused
}

type hostFormData struct {
	File     *configFile
	Editing  bool
	Original string // the hostname being edited
	Hostname string
	Target   string
	Errs     fieldErrors
	Refusal  string
}

func (s *server) hostnamesPage(w http.ResponseWriter, r *http.Request) {
	s.renderHostnames(w, r, http.StatusOK, &hostnamesData{Msg: hostnameMessages[r.URL.Query().Get("msg")]})
}

func (s *server) renderHostnames(w http.ResponseWriter, r *http.Request, status int, d *hostnamesData) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	d.File, d.Hosts = f, f.Doc.Publish
	s.render(w, r, status, "hostnames/index", page{Title: "Hostnames", Nav: "hostnames", Data: d})
}

func (s *server) renderHostForm(w http.ResponseWriter, r *http.Request, status int, d *hostFormData) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	d.File = f
	title := "Add a hostname"
	if d.Editing {
		title = "Edit a hostname"
	}
	s.render(w, r, status, "hostnames/form", page{Title: title, Nav: "hostnames", Data: d})
}

func (s *server) hostnameNew(w http.ResponseWriter, r *http.Request) {
	s.renderHostForm(w, r, http.StatusOK, &hostFormData{})
}

func (s *server) hostnameEditPage(w http.ResponseWriter, r *http.Request) {
	f, ok := s.loadConfig(w, r)
	if !ok {
		return
	}
	h := f.Doc.Host(r.URL.Query().Get("name"))
	if h == nil {
		s.message(w, r, http.StatusNotFound, "No such hostname", "That hostname isn't published. It may have been removed.")
		return
	}
	s.renderHostForm(w, r, http.StatusOK, &hostFormData{Editing: true, Original: h.Hostname, Hostname: h.Hostname, Target: h.Target})
}

// hostKey is the field key config.Parse and the core use for a hostname.
func hostKey(h string) string { return "publish." + h }

func (s *server) hostnameAdd(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	host, target := strings.ToLower(f.Text("hostname")), f.Text("target")
	err := s.configEdit().save(f, "Publish "+host, func(d *configDoc) error {
		if d.Host(host) != nil {
			f.Errs.add(hostKey(host), host+" is already published; edit it instead")
			return errConfigInvalid
		}
		d.Publish = append(d.Publish, docHost{host, target})
		return nil
	})
	s.finishSave(w, r, err, "/hostnames?msg=added", func(status int, refusal string) {
		s.renderHostForm(w, r, status, &hostFormData{Hostname: host, Target: target, Errs: f.Errs, Refusal: refusal})
	})
}

func (s *server) hostnameEdit(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	orig := f.Text("hostname")
	host, target := strings.ToLower(f.Text("new-hostname")), f.Text("target")
	if host == "" {
		host = strings.ToLower(orig)
	}
	err := s.configEdit().save(f, "Change "+orig, func(d *configDoc) error {
		h := d.Host(orig)
		if h == nil {
			f.Errs.add(hostKey(orig), orig+" isn't published any more")
			return errConfigInvalid
		}
		if other := d.Host(host); other != nil && other != h {
			f.Errs.add(hostKey(host), host+" is already published")
			return errConfigInvalid
		}
		h.Hostname, h.Target = host, target
		return nil
	})
	if err == nil {
		s.moveHandshakeOnly(orig, host)
	}
	s.finishSave(w, r, err, "/hostnames?msg=saved", func(status int, refusal string) {
		s.renderHostForm(w, r, status, &hostFormData{Editing: true, Original: orig, Hostname: host, Target: target, Errs: f.Errs, Refusal: refusal})
	})
}

func (s *server) hostnameRemove(w http.ResponseWriter, r *http.Request) {
	f := readConfigForm(r)
	host := f.Text("hostname")
	err := s.configEdit().save(f, "Stop publishing "+host, func(d *configDoc) error {
		if d.Host(host) == nil {
			f.Errs.add(hostKey(host), host+" isn't published")
			return errConfigInvalid
		}
		var kept []docHost
		for _, p := range d.Publish {
			if !strings.EqualFold(p.Hostname, host) {
				kept = append(kept, p)
			}
		}
		d.Publish = kept
		return nil
	})
	s.finishSave(w, r, err, s.backOr(r.PostFormValue("back"), "/hostnames?msg=removed"), func(status int, refusal string) {
		s.renderHostnames(w, r, status, &hostnamesData{Errs: f.Errs.Except(), Refusal: refusal})
	})
}

// moveHandshakeOnly carries a renamed hostname's TLS-only probe choice
// (monitor.Settings.HandshakeOnly) over to its new name, so pruning the old
// entry doesn't lose it. The sampler matches lower-cased names.
func (s *server) moveHandshakeOnly(from, to string) {
	from, to = strings.ToLower(from), strings.ToLower(to)
	if s.control == nil || from == to {
		return
	}
	err := s.control.Update(func(set *monitor.Settings) error {
		if !slices.Contains(set.HandshakeOnly, from) {
			return nil
		}
		set.HandshakeOnly = slices.DeleteFunc(slices.Clone(set.HandshakeOnly), func(h string) bool { return h == from || h == to })
		set.HandshakeOnly = append(set.HandshakeOnly, to)
		return nil
	})
	if err != nil {
		s.log.Printf("probe method: %v", err)
	}
}
