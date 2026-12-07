// CB3: home WireGuard's wg0.conf and its firewall rules (design S3).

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

// HomePostUp is home wg0.conf's PostUp line, word for word. It holds no value
// from settings: the rules file it loads is static.
const HomePostUp = "iptables-restore --noflush " + HomeRulesInContainer

// homeWireGuardData is what s3-home-wg0.conf.tmpl reads. Endpoint is the only
// field that comes from settings (the resolved IP and the port); the keys
// come from state and pass state.Parse's grammar first.
type homeWireGuardData struct {
	HomePrivate, EdgePublic, Preshared string
	HomeAddress                        string // TunnelHomeIP with the tunnel's prefix length
	EdgeIP                             string
	Endpoint                           string // ip:port, IPv6 in [...]
	PostUp                             string
}

// homeRulesData is what s3-home-noflush.rules.tmpl reads: config constants
// only.
type homeRulesData struct {
	Pre, Post                      string
	TunnelEdge, TunnelHome         string
	DMZHome, Caddy                 string
	Mgmt, MgmtHome                 string
	HTTPS, HTTP, FwdFirst, FwdLast int
}

// RenderHomeTunnel renders HomeWireGuardConf and HomeRules (CB3). Every value
// that reaches wg0.conf is checked before anything is rendered: the keys
// against state.Parse's grammar, in.EdgeIP against config.ValidEndpointIP (a
// hostname never gets here: the caller resolves it, plan C decision 7) and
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
	if err := checkHomePostUp(conf); err != nil {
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
		PostUp:      HomePostUp,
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

// checkHomePostUp is a last guard on the rendered wg0.conf: one PostUp line,
// exactly HomePostUp, and no other hook wg-quick would run.
func checkHomePostUp(conf []byte) error {
	return checkWireGuardPostUp("render home tunnel", HomePostUp, conf)
}

// checkWireGuardPostUp verifies that a rendered wg0.conf contains exactly
// one PostUp line equal to wantPostUp and no other wg-quick hook (SR3).
func checkWireGuardPostUp(who, wantPostUp string, conf []byte) error {
	n := 0
	for _, line := range strings.Split(string(conf), "\n") {
		key, _, _ := strings.Cut(line, "=")
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "postup":
			n++
			if line != "PostUp = "+wantPostUp {
				return fmt.Errorf("%s: unexpected PostUp line %q", who, line)
			}
		case "preup", "predown", "postdown", "saveconfig":
			return fmt.Errorf("%s: unexpected line %q", who, line)
		}
	}
	if n != 1 {
		return fmt.Errorf("%s: %d PostUp lines, want 1", who, n)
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
