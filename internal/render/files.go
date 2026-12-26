// Rendered files: home (WireGuard, iptables rules, Caddy) and
// edge (compose, WireGuard, iptables rules, nginx).

package render

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/netip"
	"strings"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/state"
)

// Keys of the rendered Files. A home key minus HomePrefix is its path under /out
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
	HomeRulesInContainer = "/config/wg_confs/home-noflush.rules" // home wg0.conf's PreUp loads it
	EdgeRulesInContainer = "/config/wg_confs/edge-noflush.rules" // edge wg0.conf's PostUp loads it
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

// Template names of the rendered files. Caddy's file has none: caddy.go builds
// it with encoding/json.
const (
	TmplHomeWireGuard = "home-wg0.conf.tmpl"
	TmplHomeRules     = "home-noflush.rules.tmpl" // static, no value from settings
	TmplEdgeWireGuard = "edge-wg0.conf.tmpl"
	TmplEdgeRules     = "edge-noflush.rules.tmpl" // static, no value from settings
	TmplEdgeNginx     = "edge-nginx.conf.tmpl"    // 443, 80, the agents and 45899
	TmplEdgeCompose   = "edge-compose.yml.tmpl"   // hardened like the home compose file
)

// CaddyFirstStart is caddy.json as Hearthgate writes it at first start when
// there is none, so Caddy can start.
const CaddyFirstStart = "{}\n"

// EdgeAnswerPrefix starts what edge nginx returns on config.EdgeHashPort:
// EdgeAnswerPrefix + EdgeHash, no newline, then it closes.
const EdgeAnswerPrefix = "hearthgate-edge files=sha256:"

// Input is everything the renderers read. The renderers check every
// value against its grammar again and refuse before writing any output.
type Input struct {
	Settings *config.Settings
	State    *state.State
	// EdgeIP is config.ResolvedEdge.IP: home's Endpoint is
	// EdgeIP:Settings.Edge.WireGuardPort. It must pass config.ValidEndpointIP.
	EdgeIP netip.Addr
	Images Images
	// caddy.json only. CaddyHold holds certificates back (srv0's
	// automatic_https.disable_certificates) while the wizard waits for the
	// path to exist. CaddyKick, when set, is the TLS policy's "@id",
	// render.CaddyKickPrefix and up to 12 digits: changing it makes Caddy
	// reload and retry at once.
	CaddyHold bool
	CaddyKick string
	// CaddyTLSLog adds the logging block that writes Caddy's tls loggers to
	// CaddyTLSLogFile. Only with the caddy-logs volume mounted: without
	// /logs in Caddy's read-only container the block fails and Caddy
	// refuses the whole caddy.json, keeping the old one.
	CaddyTLSLog bool
	// CaddyRequests logs each request to a published hostname, without who
	// asked or for what, to CaddyRequestLogFile. Only with CaddyTLSLog.
	CaddyRequests bool
}

// RenderHomeTunnel (HomeWireGuardConf and HomeRules) is in home.go.

// RenderCaddy renders HomeCaddyJSON with encoding/json (caddy.go).
func RenderCaddy(in Input) (Files, error) { return renderCaddy(in) }

// RenderEdgeTunnel renders EdgeWireGuardConf and EdgeRules.
func RenderEdgeTunnel(in Input) (Files, error) { return renderEdgeTunnel(in) }

// RenderEdgeNginx renders EdgeNginxConf, whose 45899 server returns
// EdgeAnswer(edgeHash); edgeHash "" renders the form EdgeHash covers.
func RenderEdgeNginx(in Input, edgeHash string) (Files, error) { return renderEdgeNginx(in, edgeHash) }

// RenderEdgeCompose renders EdgeCompose. It holds no hash.
func RenderEdgeCompose(in Input) (Files, error) { return renderEdgeCompose(in) }

// RenderAll renders the seven files: the edge files with nginx.conf
// rendered with "", EdgeHash over them, then nginx.conf again with the hash.
func RenderAll(in Input) (Files, error) { return renderAll(in) }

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
	ActionHomeWireGuard                      // home WireGuard's watcher applies it, restarting the container unless only keys and peer changed
	ActionEdgeUp                             // also covers a first install
	ActionEdgeRestartWireGuard               // drops the tunnel for a few seconds
	ActionEdgeNginxReload                    // a failing nginx -t stops before the reload
)

// FileAction maps each rendered file to its action.
var FileAction = map[string]Action{
	HomeCaddyJSON:     ActionNone,
	HomeWireGuardConf: ActionHomeWireGuard,
	HomeRules:         ActionHomeWireGuard,
	EdgeCompose:       ActionEdgeUp,
	EdgeWireGuardConf: ActionEdgeRestartWireGuard,
	EdgeRules:         ActionEdgeRestartWireGuard,
	EdgeNginxConf:     ActionEdgeNginxReload,
}

// Commands are the action's commands, run (or shown) in the edge directory,
// in order; the home actions need none. They hold no value from settings.
func (a Action) Commands() []string {
	switch a {
	case ActionEdgeRestartWireGuard:
		return []string{"docker compose restart wireguard"}
	case ActionEdgeUp:
		return []string{"docker compose up -d --remove-orphans"}
	case ActionEdgeNginxReload:
		return []string{"docker compose exec -T nginx nginx -t", "docker compose exec -T nginx nginx -s reload"}
	}
	return nil
}
