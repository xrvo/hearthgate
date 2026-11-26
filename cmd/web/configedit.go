// Ticket P0: the config editing core (plan A step 3, last bullet, and
// Decision 9; spikes/S3.md).
//
// The UI owns hearthgate.yml. A page edits it as a configDoc: it reads the
// posted form with a configForm, changes the doc in configEditor.save, and
// save checks the result with config.Parse, attaching each problem to the
// field it names, writes the canonical YAML with the "managed by" header in
// place, and records its hash in web-data (configedit_store.go).
//
// The YAML is built as a yaml.Node tree and encoded by yaml.v3, never by
// printing values into text; the bytes are then decoded again and must give
// back the same tree, so no value, however hostile, can add a key or change
// the document's shape. Only then does config.Parse see it.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/xrvo/hearthgate/internal/config"
)

// configHeader starts every hearthgate.yml the UI writes.
const configHeader = `# Managed by the Hearthgate web UI. It rewrites this file whenever a change
# is saved there, so comments and layout are not kept. You can still edit it
# by hand: the web UI notices, and asks you to adopt the file before it saves
# again. Apply a change from the web UI, or with:
#   docker compose run --rm ctl apply

`

// configDoc is hearthgate.yml as the forms edit it: the values in effect,
// defaults included (docOf). A zero port or an empty string means the
// default. Writing it drops every value that is the default, so the file
// holds only what was chosen.
type configDoc struct {
	EdgeAddress   string
	SSH           string // set only by the SSH setup (P4) or a new file (P2)
	SSHPort       int
	EdgeDir       string
	WireGuardPort int
	HTTPSPort     int
	HTTPPort      int

	Publish []docHost  // written sorted by hostname
	Agents  []docAgent // written sorted by name

	TLSCA    string
	TLSEmail string

	Traffic bool // monitoring.traffic; written only when on

	TunnelSubnet string
	DMZSubnet    string
	MgmtSubnet   string
	AgentsSubnet string
}

// docHost is one published hostname: publish.<Hostname>: <Target>.
type docHost struct{ Hostname, Target string }

// docAgent is one agent. Listen 0, or the target's own port, writes the
// short form "container:port".
type docAgent struct {
	Name, Target string
	Listen       int
}

// docOf returns the doc of a parsed config.
func docOf(c *config.Config) configDoc {
	d := configDoc{
		EdgeAddress: c.EdgeAddress, SSH: c.SSH, SSHPort: c.SSHPort, EdgeDir: c.EdgeDir,
		WireGuardPort: c.WireGuardPort, HTTPSPort: c.HTTPSPort, HTTPPort: c.HTTPPort,
		TLSCA: c.TLSCA, TLSEmail: c.TLSEmail, Traffic: c.Traffic,
		TunnelSubnet: c.TunnelSubnet.String(), DMZSubnet: c.DMZSubnet.String(),
		MgmtSubnet: c.MgmtSubnet.String(), AgentsSubnet: c.AgentsSubnet.String(),
	}
	for _, p := range c.Publish {
		d.Publish = append(d.Publish, docHost{p.Hostname, p.Target.String()})
	}
	for _, a := range c.Agents {
		d.Agents = append(d.Agents, docAgent{a.Name, a.Target.String(), a.Listen})
	}
	return d
}

// Host returns the published entry for hostname (case-insensitive), or nil.
func (d *configDoc) Host(hostname string) *docHost {
	for i := range d.Publish {
		if strings.EqualFold(d.Publish[i].Hostname, hostname) {
			return &d.Publish[i]
		}
	}
	return nil
}

// Agent returns the agent named name, or nil.
func (d *configDoc) Agent(name string) *docAgent {
	for i := range d.Agents {
		if d.Agents[i].Name == name {
			return &d.Agents[i]
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Field errors

// fieldError is one problem with a doc, by the field it names: its YAML
// path ("edge.address", "tls.email", "publish.<hostname>",
// "agents.<name>"), "publish" or "agents" for the section, or "" when it
// names none.
type fieldError struct{ Key, Text string }

// fieldErrors are a form's problems. Templates show them by field:
//
//	{{template "configedit-errors" (.Errs.For "tls.email")}}
//
// and the ones no field of the form shows at its top:
//
//	{{template "configedit-errors" (.Errs.Except "tls.ca" "tls.email")}}
type fieldErrors []fieldError

func (fe *fieldErrors) add(key, text string) {
	*fe = append(*fe, fieldError{key, text})
}

// Has reports whether key has a problem.
func (fe fieldErrors) Has(key string) bool {
	return slices.ContainsFunc(fe, func(e fieldError) bool { return e.Key == key })
}

// For returns the problems with key.
func (fe fieldErrors) For(key string) []string {
	var out []string
	for _, e := range fe {
		if e.Key == key {
			out = append(out, e.Text)
		}
	}
	return out
}

// Except returns the problems with none of keys: a form lists them at its
// top, so nothing config.Parse says is lost.
func (fe fieldErrors) Except(keys ...string) []string {
	var out []string
	for _, e := range fe {
		if !slices.Contains(keys, e.Key) {
			out = append(out, e.Text)
		}
	}
	return out
}

// parseErrors splits config.Parse's error into problems by field.
func parseErrors(err error) fieldErrors {
	var msgs []string
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range j.Unwrap() {
			msgs = append(msgs, e.Error())
		}
	} else {
		msgs = strings.Split(err.Error(), "\n")
	}
	var fe fieldErrors
	for _, m := range msgs {
		fe.add(errorKey(m), m)
	}
	return fe
}

// configKeys are the scalar fields config.Parse names at the start of its
// messages.
var configKeys = []string{
	"edge.address", "edge.ssh", "edge.ssh_port", "edge.dir", "edge.wireguard_port",
	"edge.https_port", "edge.http_port", "tls.ca", "tls.email", "monitoring.traffic",
	"tunnel.subnet", "networks.dmz", "networks.mgmt", "networks.agents",
	"publish", "agents",
}

// errorKey returns the field a message of config.Parse names. Its messages
// start with the field ("tls.email ..."), with "publish.<host>: " or
// "agents.<name>: ", or with "publish: " or "agents: " and the entry's key
// quoted.
func errorKey(msg string) string {
	for _, sec := range []string{"publish", "agents"} {
		if rest, ok := strings.CutPrefix(msg, sec+": "); ok {
			if i := strings.IndexByte(rest, '"'); i >= 0 {
				if q, err := strconv.QuotedPrefix(rest[i:]); err == nil {
					if v, err := strconv.Unquote(q); err == nil {
						return sec + "." + v
					}
				}
			}
			return sec
		}
		if strings.HasPrefix(msg, sec+".") {
			if i := strings.Index(msg, ": "); i > 0 {
				return msg[:i]
			}
		}
	}
	key, _, _ := strings.Cut(msg, " ")
	if slices.Contains(configKeys, key) {
		return key
	}
	return ""
}

// ---------------------------------------------------------------------------
// Forms

// configHashField carries the hash of the hearthgate.yml a form was made
// from ({{template "configedit-hash" .File}}). A save from any other is
// stale and refused.
const configHashField = "config-hash"

// configForm reads a posted config form. Problems with what was typed go in
// Errs, keyed like config.Parse's (fieldError); save adds Parse's own.
type configForm struct {
	r    *http.Request
	Errs fieldErrors
}

func readConfigForm(r *http.Request) *configForm { return &configForm{r: r} }

// Hash is the hash of the file the form came from.
func (f *configForm) Hash() string { return f.r.PostFormValue(configHashField) }

// Text returns the form value name, trimmed. save checks its characters.
func (f *configForm) Text(name string) string { return strings.TrimSpace(f.r.PostFormValue(name)) }

// Port returns the form value name as a port for key: 0 (the default) when
// empty. Anything but a number is a problem with key.
func (f *configForm) Port(name, key string) int {
	v := f.Text(name)
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		f.Errs.add(key, key+" must be a port number from 1 to 65535")
		return 0
	}
	return n
}

// ---------------------------------------------------------------------------
// Checking and writing a doc

// maxValueLen caps every text value in a doc.
const maxValueLen = 512

// checkDoc returns d as hearthgate.yml and the config it parses to, or its
// problems by field. err is for a failure of the encoder itself, never for
// what was typed.
func checkDoc(d configDoc) (out []byte, cfg *config.Config, fe fieldErrors, err error) {
	text := func(key, v string) {
		label := key // a hostname or agent name as typed, so possibly hostile
		if !utf8.ValidString(key) || strings.ContainsFunc(key, unicode.IsControl) || len(key) > 2*maxValueLen {
			label = strconv.QuoteToASCII(key[:min(len(key), maxValueLen)])
		}
		switch {
		case !utf8.ValidString(v):
			fe.add(key, label+" isn't valid text")
		case strings.ContainsFunc(v, unicode.IsControl):
			fe.add(key, label+" can't contain line breaks or other control characters")
		case len(v) > maxValueLen:
			fe.add(key, fmt.Sprintf("%.*s is longer than %d characters", maxValueLen, label, maxValueLen))
		}
	}
	text("edge.address", d.EdgeAddress)
	text("edge.ssh", d.SSH)
	text("edge.dir", d.EdgeDir)
	text("tls.ca", d.TLSCA)
	text("tls.email", d.TLSEmail)
	text("tunnel.subnet", d.TunnelSubnet)
	text("networks.dmz", d.DMZSubnet)
	text("networks.mgmt", d.MgmtSubnet)
	text("networks.agents", d.AgentsSubnet)
	seen := map[string]bool{}
	for _, p := range d.Publish {
		key := "publish." + p.Hostname
		text(key, p.Hostname)
		text(key, p.Target)
		if l := strings.ToLower(p.Hostname); seen[l] {
			fe.add(key, fmt.Sprintf("publish: hostname %q is listed twice", p.Hostname))
		} else {
			seen[l] = true
		}
	}
	seen = map[string]bool{}
	for _, a := range d.Agents {
		key := "agents." + a.Name
		text(key, a.Name)
		text(key, a.Target)
		if seen[a.Name] {
			fe.add(key, fmt.Sprintf("agents: name %q is listed twice", a.Name))
		} else {
			seen[a.Name] = true
		}
	}
	if len(fe) > 0 {
		return nil, nil, fe, nil
	}
	out, err = encodeDoc(d)
	if err != nil {
		return nil, nil, nil, err
	}
	cfg, perr := config.Parse(out)
	if perr != nil {
		return nil, nil, parseErrors(perr), nil
	}
	return out, cfg, nil, nil
}

// encodeDoc writes d as canonical YAML with the header, and checks that the
// bytes decode to the tree it built.
func encodeDoc(d configDoc) ([]byte, error) {
	tree := docTree(d)
	var buf bytes.Buffer
	buf.WriteString(configHeader)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(tree); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	var back yaml.Node
	if err := yaml.Unmarshal(buf.Bytes(), &back); err != nil {
		return nil, fmt.Errorf("hearthgate.yml as written doesn't decode: %w", err)
	}
	if back.Kind != yaml.DocumentNode || len(back.Content) != 1 || !sameTree(tree, back.Content[0]) {
		return nil, errors.New("hearthgate.yml as written doesn't decode to what was written")
	}
	return buf.Bytes(), nil
}

// docTree builds d's YAML, leaving out every default.
func docTree(d configDoc) *yaml.Node {
	top := ymap()
	edge := ymap()
	yadd(edge, "address", ystr(d.EdgeAddress))
	if d.SSH != "" {
		yadd(edge, "ssh", ystr(d.SSH))
	}
	port := func(m *yaml.Node, key string, v, def int) {
		if v != 0 && v != def {
			yadd(m, key, yint(v))
		}
	}
	port(edge, "ssh_port", d.SSHPort, config.DefaultSSHPort)
	if d.EdgeDir != "" && d.EdgeDir != config.DefaultEdgeDir {
		yadd(edge, "dir", ystr(d.EdgeDir))
	}
	port(edge, "wireguard_port", d.WireGuardPort, config.DefaultWireGuardPort)
	port(edge, "https_port", d.HTTPSPort, config.DefaultHTTPSPort)
	port(edge, "http_port", d.HTTPPort, config.DefaultHTTPPort)
	yadd(top, "edge", edge)

	if len(d.Publish) > 0 {
		hosts := slices.Clone(d.Publish)
		sort.SliceStable(hosts, func(i, j int) bool { return strings.ToLower(hosts[i].Hostname) < strings.ToLower(hosts[j].Hostname) })
		m := ymap()
		for _, p := range hosts {
			yadd(m, p.Hostname, ystr(p.Target))
		}
		yadd(top, "publish", m)
	}
	if len(d.Agents) > 0 {
		agents := slices.Clone(d.Agents)
		sort.SliceStable(agents, func(i, j int) bool { return agents[i].Name < agents[j].Name })
		m := ymap()
		for _, a := range agents {
			_, tport, _ := strings.Cut(a.Target, ":")
			if a.Listen == 0 || strconv.Itoa(a.Listen) == tport {
				yadd(m, a.Name, ystr(a.Target))
				continue
			}
			long := ymap()
			yadd(long, "target", ystr(a.Target))
			yadd(long, "listen", yint(a.Listen))
			yadd(m, a.Name, long)
		}
		yadd(top, "agents", m)
	}
	tls := ymap()
	if d.TLSCA != "" && d.TLSCA != config.CALetsEncrypt {
		yadd(tls, "ca", ystr(d.TLSCA))
	}
	if d.TLSEmail != "" {
		yadd(tls, "email", ystr(d.TLSEmail))
	}
	if len(tls.Content) > 0 {
		yadd(top, "tls", tls)
	}
	if d.Traffic {
		mon := ymap()
		yadd(mon, "traffic", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
		yadd(top, "monitoring", mon)
	}
	subnet := func(m *yaml.Node, key, v, def string) {
		if v != "" && v != def {
			yadd(m, key, ystr(v))
		}
	}
	tunnel := ymap()
	subnet(tunnel, "subnet", d.TunnelSubnet, config.DefaultTunnelSubnet)
	if len(tunnel.Content) > 0 {
		yadd(top, "tunnel", tunnel)
	}
	nets := ymap()
	subnet(nets, "dmz", d.DMZSubnet, config.DefaultDMZSubnet)
	subnet(nets, "mgmt", d.MgmtSubnet, config.DefaultMgmtSubnet)
	subnet(nets, "agents", d.AgentsSubnet, config.DefaultAgentsSubnet)
	if len(nets.Content) > 0 {
		yadd(top, "networks", nets)
	}
	return top
}

func ymap() *yaml.Node { return &yaml.Node{Kind: yaml.MappingNode} }

// ystr is a string scalar: the encoder quotes it whenever it would read as
// anything else.
func ystr(v string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v} }

func yint(v int) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(v)}
}

func yadd(m *yaml.Node, key string, v *yaml.Node) { m.Content = append(m.Content, ystr(key), v) }

// sameTree reports whether two trees have the same shape, tags and values.
func sameTree(a, b *yaml.Node) bool {
	if a.Kind != b.Kind || len(a.Content) != len(b.Content) {
		return false
	}
	if a.Kind == yaml.ScalarNode && (a.ShortTag() != b.ShortTag() || a.Value != b.Value) {
		return false
	}
	for i := range a.Content {
		if !sameTree(a.Content[i], b.Content[i]) {
			return false
		}
	}
	return true
}
