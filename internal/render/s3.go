// CC1: the rendered files of design S3 (plan C). The prose spec is
// spikes/formats.md ("Rendered files") in the plan folder.
//
// Signatures and names only: CB3, CB4, CB5, CM1 and CB7 fill the renderers
// in, each under the new template names below, so Render above keeps
// building until CB7 replaces it.

package render

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"strings"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/state"
)

// ErrNotImplemented is what the S3 renderers return until their ticket lands.
var ErrNotImplemented = errors.New("render: not implemented yet")

// Keys of the S3 Files. A home key minus HomePrefix is its path under /out
// (project.OutWireGuardDir, project.OutCaddyDir); an edge key minus
// EdgePrefix is its path under the edge directory (SSH dir) on the VPS.
const (
	HomePrefix = "home/"
	EdgePrefix = "edge/"

	HomeWireGuardConf = HomePrefix + "wireguard/wg0.conf"
	HomeRules         = HomePrefix + "wireguard/home-noflush.rules"
	HomeCaddyJSON     = HomePrefix + "caddy/caddy.json"

	EdgeCompose       = EdgePrefix + "compose.yml"
	EdgeWireGuardConf = EdgePrefix + "wireguard/wg0.conf"
	EdgeRules         = EdgePrefix + "wireguard/edge-noflush.rules"
	EdgeNginxConf     = EdgePrefix + "nginx/nginx.conf"
)

// Paths as the consuming containers see them.
const (
	HomeRulesInContainer   = "/config/wg_confs/home-noflush.rules" // home wg0.conf's PostUp loads it
	EdgeRulesInContainer   = "/config/wg_confs/edge-noflush.rules" // edge wg0.conf's PostUp loads it
	CaddyConfigInContainer = "/etc/hearthgate/caddy.json"          // caddy run --config … --watch
)

// Modes. Home files are read by root with no capabilities through group 0.
// Edge files belong to the SSH user, so edge WireGuard and nginx (root with
// no DAC capabilities) read them as "other": the edge directory itself is
// 0700 to keep other VPS users out, and the bind-mounted subdirectories and
// files are world-readable.
const (
	HomeFileMode    fs.FileMode = 0o640
	EdgeDirMode     fs.FileMode = 0o700 // the edge directory and its .incoming/
	EdgeSubdirMode  fs.FileMode = 0o755 // wireguard/, nginx/
	EdgeFileMode    fs.FileMode = 0o644 // every edge file, wg0.conf included
	EdgeIncomingDir             = ".incoming"
)

// iptables chains the rules files create and jump to from the built-in nat
// chains, loaded with iptables-restore --noflush (Docker's DNS rules stay).
const (
	ChainPre  = "HG-PRE"  // jumped to from nat PREROUTING: the DNATs
	ChainPost = "HG-POST" // jumped to from nat POSTROUTING: the SNATs
)

// Template names of the S3 files. Caddy's file has none: CB4 builds it with
// encoding/json.
const (
	TmplHomeWireGuard = "s3-home-wg0.conf.tmpl"      // CB3
	TmplHomeRules     = "s3-home-noflush.rules.tmpl" // CB3; static, no value from settings
	TmplEdgeWireGuard = "s3-edge-wg0.conf.tmpl"      // CB5
	TmplEdgeRules     = "s3-edge-noflush.rules.tmpl" // CB5; static, no value from settings
	TmplEdgeNginx     = "s3-edge-nginx.conf.tmpl"    // CB5 (443, 80), CM1 (agents, 45899)
	TmplEdgeCompose   = "s3-edge-compose.yml.tmpl"   // CB7 from the sketch, CB9 hardens it
)

// CaddyFirstStart is caddy.json as Hearthgate writes it at first start when
// there is none (plan C decision 6).
const CaddyFirstStart = "{}\n"

// EdgeAnswerPrefix starts what edge nginx returns on config.EdgeHashPort:
// EdgeAnswerPrefix + EdgeHash, no newline, then it closes.
const EdgeAnswerPrefix = "hearthgate-edge files=sha256:"

// Input is everything the S3 renderers read. The renderers check every
// value against its grammar again and refuse before writing any output.
type Input struct {
	Settings *config.Settings
	State    *state.State
	// EdgeIP is config.ResolvedEdge.IP: home's Endpoint is
	// EdgeIP:Settings.Edge.WireGuardPort. It must pass config.ValidEndpointIP.
	EdgeIP netip.Addr
	Images Images
}

// RenderHomeTunnel renders HomeWireGuardConf and HomeRules (CB3).
func RenderHomeTunnel(in Input) (Files, error) { return nil, ErrNotImplemented }

// RenderCaddy renders HomeCaddyJSON with encoding/json (CB4).
func RenderCaddy(in Input) (Files, error) { return nil, ErrNotImplemented }

// RenderEdgeTunnel renders EdgeWireGuardConf and EdgeRules (CB5).
func RenderEdgeTunnel(in Input) (Files, error) { return nil, ErrNotImplemented }

// RenderEdgeNginx renders EdgeNginxConf, whose 45899 server returns
// EdgeAnswer(edgeHash); edgeHash "" renders the form EdgeHash covers (CB5,
// CM1).
func RenderEdgeNginx(in Input, edgeHash string) (Files, error) { return nil, ErrNotImplemented }

// RenderEdgeCompose renders EdgeCompose (CB7, CB9). It holds no hash.
func RenderEdgeCompose(in Input) (Files, error) { return nil, ErrNotImplemented }

// RenderAll renders the seven S3 files (CB7): the edge files with nginx.conf
// rendered with "", EdgeHash over them, then nginx.conf again with the hash.
func RenderAll(in Input) (Files, error) { return nil, ErrNotImplemented }

// EdgeHash is the hash edge nginx returns on 45899: SHA-256, lowercase hex,
// over the files under EdgePrefix in sorted key order, each as its key minus
// EdgePrefix, NUL, its length in decimal, NUL, its content. Pass the edge
// files with EdgeNginxConf rendered with edgeHash "", so the hash can cover
// nginx.conf without covering itself. Modes are not covered.
func EdgeHash(files Files) string {
	h := sha256.New()
	for _, p := range files.Paths() {
		rest, ok := strings.CutPrefix(p, EdgePrefix)
		if !ok {
			continue
		}
		fmt.Fprintf(h, "%s\x00%d\x00", rest, len(files[p].Content))
		h.Write(files[p].Content)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// EdgeAnswer is what edge nginx returns on 45899 for hash.
func EdgeAnswer(hash string) string { return EdgeAnswerPrefix + hash }

// Action is what a changed file needs before it takes effect. When several
// edge files change, each distinct edge action runs once, in this order.
type Action int

const (
	ActionNone                 Action = iota // Caddy's --watch loads it
	ActionHomeRestartWireGuard               // shown to the user; Hearthgate can't run it
	ActionEdgeUp                             // also covers a first install
	ActionEdgeRestartWireGuard               // drops the tunnel for a few seconds
	ActionEdgeNginxReload                    // a failing nginx -t stops before the reload
)

// FileAction maps each S3 file to its action.
var FileAction = map[string]Action{
	HomeCaddyJSON:     ActionNone,
	HomeWireGuardConf: ActionHomeRestartWireGuard,
	HomeRules:         ActionHomeRestartWireGuard,
	EdgeCompose:       ActionEdgeUp,
	EdgeWireGuardConf: ActionEdgeRestartWireGuard,
	EdgeRules:         ActionEdgeRestartWireGuard,
	EdgeNginxConf:     ActionEdgeNginxReload,
}

// Commands are the action's commands, run (or shown) in the home project
// directory or the edge directory, in order. They hold no value from settings.
func (a Action) Commands() []string {
	switch a {
	case ActionHomeRestartWireGuard, ActionEdgeRestartWireGuard:
		return []string{"docker compose restart wireguard"}
	case ActionEdgeUp:
		return []string{"docker compose up -d --remove-orphans"}
	case ActionEdgeNginxReload:
		return []string{"docker compose exec -T nginx nginx -t", "docker compose exec -T nginx nginx -s reload"}
	}
	return nil
}
