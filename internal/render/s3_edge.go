// CB5: the edge's tunnel, rules and nginx files of design S3. The prose spec
// is spikes/formats.md ("Rendered files") in the plan folder.

package render

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/keys"
	"github.com/xrvo/hearthgate/internal/state"
)

// EdgePostUp is edge wg0.conf's PostUp line, word for word (SR3).
const EdgePostUp = "iptables-restore --noflush " + EdgeRulesInContainer

// edgeData is what the edge templates read. Only the keys and the edge hash
// come from Input; everything else is a fixed address or port, so the rules
// file is the same for every install.
type edgeData struct {
	TunnelEdgeIP, TunnelHomeIP string
	TunnelBits                 int
	WireGuardIP, NginxIP       string
	ListenPort                 int // inside the edge WireGuard container
	HTTPSPort, HTTPPort        int
	ForwardPorts               string // iptables --dport range
	ChainPre, ChainPost        string
	RulesPath                  string

	EdgePrivate, HomePublic, Preshared string

	EdgeAnswer   string // what the EdgeHashPort server returns (CM1)
	EdgeHashPort int

	// CM1: one stream server per agent, in port order. Every field has
	// passed config.CheckAgents.
	Agents []edgeAgent
}

// edgeAgent is one agent's nginx server: Name only in a comment, Port in
// listen, Upstream in set $u.
type edgeAgent struct {
	Name     string
	Port     int
	Upstream string
}

func newEdgeData() edgeData {
	return edgeData{
		TunnelEdgeIP: config.TunnelEdgeIP,
		TunnelHomeIP: config.TunnelHomeIP,
		TunnelBits:   netip.MustParsePrefix(config.TunnelSubnet).Bits(),
		WireGuardIP:  config.EdgeWireGuardIP,
		NginxIP:      config.EdgeNginxIP,
		ListenPort:   config.DefaultWireGuardPort,
		HTTPSPort:    config.PublicHTTPSPort,
		HTTPPort:     config.PublicHTTPPort,
		ForwardPorts: fmt.Sprintf("%d:%d", config.ForwardPortFirst, config.ForwardPortLast),
		ChainPre:     ChainPre,
		ChainPost:    ChainPost,
		RulesPath:    EdgeRulesInContainer,
		EdgeHashPort: config.EdgeHashPort,
	}
}

var reEdgeHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// checkEdgeInput re-checks what the edge renderers read before any output:
// the settings against ParseSettings' grammar (Encode refuses what it would
// refuse), and the state's keys as state.Parse checks them.
func checkEdgeInput(in Input) error {
	if in.Settings == nil {
		return errors.New("render edge: no settings")
	}
	if _, err := in.Settings.Encode(); err != nil {
		return fmt.Errorf("render edge: %w", err)
	}
	// CM1: Encode keys agents by name, so it can't see a name used twice.
	if err := config.CheckAgents(in.Settings.Agents); err != nil {
		return fmt.Errorf("render edge: %w", err)
	}
	if in.State == nil {
		return errors.New("render edge: no state")
	}
	data, err := in.State.Encode()
	if err != nil {
		return fmt.Errorf("render edge: %w", err)
	}
	if _, err := state.Parse(data, "state"); err != nil {
		return fmt.Errorf("render edge: %w", err)
	}
	return nil
}

func executeEdge(files Files, key, tmpl string, d edgeData) error {
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, tmpl, d); err != nil {
		return fmt.Errorf("render %s: %w", key, err)
	}
	files[key] = File{Content: buf.Bytes(), Mode: EdgeFileMode}
	return nil
}

func renderEdgeTunnel(in Input) (Files, error) {
	if err := checkEdgeInput(in); err != nil {
		return nil, err
	}
	homePub, err := keys.Public(in.State.HomePrivate)
	if err != nil {
		return nil, fmt.Errorf("render edge: home key: %w", err)
	}
	d := newEdgeData()
	d.EdgePrivate, d.HomePublic, d.Preshared = in.State.EdgePrivate, homePub, in.State.Preshared
	files := Files{}
	if err := executeEdge(files, EdgeWireGuardConf, TmplEdgeWireGuard, d); err != nil {
		return nil, err
	}
	if err := checkEdgePostUp(files[EdgeWireGuardConf].Content); err != nil {
		return nil, err
	}
	// The rules template gets no key: it is static.
	if err := executeEdge(files, EdgeRules, TmplEdgeRules, newEdgeData()); err != nil {
		return nil, err
	}
	return files, nil
}

// checkEdgePostUp is a last guard on the rendered edge wg0.conf matching
// checkHomePostUp (SR3).
func checkEdgePostUp(conf []byte) error {
	return checkWireGuardPostUp("render edge tunnel", EdgePostUp, conf)
}

func renderEdgeNginx(in Input, edgeHash string) (Files, error) {
	if err := checkEdgeInput(in); err != nil {
		return nil, err
	}
	if edgeHash != "" && !reEdgeHash.MatchString(edgeHash) {
		return nil, errors.New("render edge: the edge hash is not 64 lowercase hex digits")
	}
	d := newEdgeData()
	d.EdgeAnswer = EdgeAnswer(edgeHash)
	for _, a := range in.Settings.Agents {
		d.Agents = append(d.Agents, edgeAgent{Name: a.Name, Port: a.Port, Upstream: a.Upstream()})
	}
	sort.Slice(d.Agents, func(i, j int) bool { return d.Agents[i].Port < d.Agents[j].Port })
	files := Files{}
	if err := executeEdge(files, EdgeNginxConf, TmplEdgeNginx, d); err != nil {
		return nil, err
	}
	return files, nil
}
