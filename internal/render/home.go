// Home WireGuard's wg0.conf and its firewall rules.

package render

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/keys"
	"github.com/xrvo/hearthgate/internal/state"
)

// HomePreUp is home wg0.conf's PreUp command, word for word. wg-quick runs
// it after it has created wg0 and before it configures it or brings it up, so
// the firewall is there before the first packet, and removes wg0 if it fails.
// It holds no value from settings: the rules file it loads is static.
const HomePreUp = "iptables-restore --noflush " + HomeRulesInContainer

// homeWireGuardData is what home-wg0.conf.tmpl reads. Endpoint is the only
// field that comes from settings (the resolved IP and the port); the keys
// come from state and pass state.Parse's grammar first.
type homeWireGuardData struct {
	HomePrivate, EdgePublic, Preshared string
	HomeAddress                        string // TunnelHomeIP with the tunnel's prefix length
	EdgeIP                             string
	Endpoint                           string // ip:port, IPv6 in [...]
	PreUp                              string
}

// homeRulesData is what home-noflush.rules.tmpl reads: config constants
// only.
type homeRulesData struct {
	Pre, Post                      string
	TunnelEdge, TunnelHome         string
	DMZHome, Caddy                 string
	Mgmt, MgmtHome                 string
	HTTPS, HTTP, FwdFirst, FwdLast int
}

// RenderHomeTunnel renders HomeWireGuardConf and HomeRules. Every value
// that reaches wg0.conf is checked before anything is rendered: the keys
// against state.Parse's grammar, in.EdgeIP against config.ValidEndpointIP (a
// hostname never gets here: the caller resolves it) and
// the WireGuard port against 1-65535. The rules file is static.
func RenderHomeTunnel(in Input) (Files, error) {
	d, err := homeWireGuardInput(in)
	if err != nil {
		return nil, err
	}
	conf, err := execHomeTemplate(TmplHomeWireGuard, d)
	if err != nil {
		return nil, err
	}
	if err := checkHomeHook(conf); err != nil {
		return nil, err
	}
	rules, err := execHomeTemplate(TmplHomeRules, homeRules())
	if err != nil {
		return nil, err
	}
	return Files{
		HomeWireGuardConf: {Content: conf, Mode: HomeFileMode},
		HomeRules:         {Content: rules, Mode: HomeFileMode},
	}, nil
}

func homeWireGuardInput(in Input) (homeWireGuardData, error) {
	var d homeWireGuardData
	if in.Settings == nil || in.State == nil {
		return d, errors.New("render home tunnel: settings and state are required")
	}
	// Re-check the keys with the state file's own grammar: canonical
	// standard base64 of 32 bytes, nothing else (no newline, '#', ';' or
	// space can get through).
	raw, err := in.State.Encode()
	if err != nil {
		return d, fmt.Errorf("render home tunnel: %w", err)
	}
	st, err := state.Parse(raw, "the key material")
	if err != nil {
		return d, fmt.Errorf("render home tunnel: %w", err)
	}
	edgePub, err := keys.Public(st.EdgePrivate)
	if err != nil {
		return d, fmt.Errorf("render home tunnel: edge key: %w", err)
	}
	if !config.ValidEndpointIP(in.EdgeIP) {
		return d, fmt.Errorf("render home tunnel: the VPS address %q has no usable IP to put in Endpoint "+
			"(it must be resolved first; loopback, multicast, unspecified and zoned addresses are refused)",
			in.Settings.Edge.Address)
	}
	port := in.Settings.Edge.WireGuardPort
	if port < 1 || port > 65535 {
		return d, fmt.Errorf("render home tunnel: edge.wireguard_port %d is not a valid port", port)
	}
	tunnel := netip.MustParsePrefix(config.TunnelSubnet)
	return homeWireGuardData{
		HomePrivate: st.HomePrivate,
		EdgePublic:  edgePub,
		Preshared:   st.Preshared,
		HomeAddress: config.TunnelHomeIP + "/" + strconv.Itoa(tunnel.Bits()),
		EdgeIP:      config.TunnelEdgeIP,
		Endpoint:    netip.AddrPortFrom(in.EdgeIP, uint16(port)).String(),
		PreUp:       HomePreUp,
	}, nil
}

func homeRules() homeRulesData {
	return homeRulesData{
		Pre: ChainPre, Post: ChainPost,
		TunnelEdge: config.TunnelEdgeIP, TunnelHome: config.TunnelHomeIP,
		DMZHome: config.DMZHomeIP, Caddy: config.DMZCaddyIP,
		Mgmt: config.MgmtSubnet, MgmtHome: config.MgmtHomeIP,
		HTTPS: config.PublicHTTPSPort, HTTP: config.PublicHTTPPort,
		FwdFirst: config.ForwardPortFirst, FwdLast: config.ForwardPortLast,
	}
}

// checkHomeHook is a last guard on the rendered wg0.conf: one PreUp line,
// exactly HomePreUp, and no other hook wg-quick would run.
func checkHomeHook(conf []byte) error {
	return checkWireGuardHook("render home tunnel", "PreUp", HomePreUp, conf)
}

// checkWireGuardPostUp is checkWireGuardHook for a wg0.conf whose one hook is
// PostUp (the edge's).
func checkWireGuardPostUp(who, wantPostUp string, conf []byte) error {
	return checkWireGuardHook(who, "PostUp", wantPostUp, conf)
}

// checkWireGuardHook verifies that a rendered wg0.conf holds exactly one hook
// for wg-quick, the line "<hook> = <command>" in that spelling, and no
// SaveConfig. wg-quick reads its keys in any case, so any other spelling of a
// hook is refused too.
func checkWireGuardHook(who, hook, command string, conf []byte) error {
	want := hook + " = " + command
	n := 0
	for _, line := range strings.Split(string(conf), "\n") {
		key, _, _ := strings.Cut(line, "=")
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "preup", "postup", "predown", "postdown", "saveconfig":
			if line != want {
				return fmt.Errorf("%s: unexpected line %q", who, line)
			}
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("%s: %d %s lines, want 1", who, n, hook)
	}
	return nil
}

func execHomeTemplate(name string, data any) ([]byte, error) {
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, name, data); err != nil {
		return nil, fmt.Errorf("render %s: %w", name, err)
	}
	return buf.Bytes(), nil
}
