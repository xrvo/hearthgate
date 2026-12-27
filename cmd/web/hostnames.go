// The Hostnames page. Adding, editing and removing go through configedit.go,
// so each is a saved edit that waits for Apply.
//
//	GET  /hostnames                 the list; each name links to /hostname?name=
//	GET  /hostnames/new             the add form
//	GET  /hostnames/edit?name=<h>   the edit form
//	POST /hostnames/add             hostname, target, config-hash
//	POST /hostnames/edit            hostname (the one edited), new-hostname, target, config-hash
//	POST /hostnames/remove          hostname, config-hash, back (optional, a local page)
package main

import (
	"context"
	"html/template"
	"net/http"
	"slices"
	"strings"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
)

const hostnamesLiveName = "hostnames"

func init() {
	views.Register(hostnamesLiveView())
	addRoute("GET", "/hostnames", (*server).hostnamesPage)
	addRoute("GET", "/hostnames/new", (*server).hostnameNew)
	addRoute("GET", "/hostnames/edit", (*server).hostnameEditPage)
	addRoute("POST", "/hostnames/add", (*server).hostnameAdd)
	addRoute("POST", "/hostnames/edit", (*server).hostnameEdit)
	addRoute("POST", "/hostnames/remove", (*server).hostnameRemove)
}

var hostnameMessages = map[string]string{
	"added":   "Added. It waits with the changes to apply, at the top of the page.",
	"saved":   "Saved. It waits with the changes to apply, at the top of the page.",
	"removed": "Removed. It waits with the changes to apply, at the top of the page.",
	"checked": "Hearthgate asked DNS again. The Certificate column shows what it says.",
}

// hostnamesLiveView keeps the list's certificate column current: DNS is
// looked up in the background, so the first answers come after the page.
func hostnamesLiveView() view.View[*server] {
	return view.View[*server]{Name: hostnamesLiveName, Regions: []view.Region[*server]{
		{ID: "hostnames-list", On: dashStore | view.TopicPending,
			Render: func(_ context.Context, s *server, in view.Input) (template.HTML, error) {
				f, err := s.configEdit().load()
				if err != nil || f.Err != nil {
					return "", nil
				}
				d := &hostnamesData{File: f, CSRF: in.CSRF}
				s.hostRows(d)
				return s.fragment("hostnames/index", "hostnames-list", d)
			}},
	}}
}

type hostnamesData struct {
	File    *configFile
	Hosts   []hostRow
	CSRF    string
	Locks   bool // show which ones are locked to home
	Check   lockCheck
	Msg     string
	Refusal string
	Errs    []string // why a removal was refused
}

// hostRow is one line of the list. Lock is what its CAA record says, or "" when
// it isn't known, for NoAnswer because DNS didn't answer.
type hostRow struct {
	docHost
	Lock     project.CAAState
	NoAnswer bool
	LockHref string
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
	d.File, d.CSRF = f, mustSession(r).csrf
	s.hostRows(d)
	s.render(w, r, status, "hostnames/index", page{Title: "Hostnames", Nav: "hostnames", Data: d, Live: s.liveOn(hostnamesLiveName, nil)})
}

// hostRows fills in the list from d.File.
func (s *server) hostRows(d *hostnamesData) {
	f := d.File
	d.Locks = f.Cfg != nil && f.Cfg.TLS.CA == config.CALetsEncrypt
	var account project.ACMEAccount
	if d.Locks {
		account = s.acmeAccount()
	}
	var names []string
	for _, h := range f.Doc.Publish {
		row := hostRow{docHost: h}
		if d.Locks {
			name := strings.ToLower(h.Hostname)
			names = append(names, name)
			row.Lock, row.LockHref, row.NoAnswer = s.hostLock(name, account), s.lockHref(name), s.caa().noAnswer(name)
		}
		d.Hosts = append(d.Hosts, row)
	}
	if d.Locks {
		d.Check = s.lockCheck(names, account, d.CSRF)
	}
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

// hostKey is the field key config.ParseSettings and the core use for a hostname.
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
