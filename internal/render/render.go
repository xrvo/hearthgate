// Package render turns a validated configuration and key material into the
// files both stacks run from. Rendering is pure and deterministic: the same
// inputs always produce byte-identical output.
package render

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/keys"
	"github.com/xrvo/hearthgate/internal/state"
)

// Paths of the rendered files, relative to the project directory.
const (
	HomeDir = "generated/home/"
	EdgeDir = "generated/edge/"
)

// ExampleConfig is the starting hearthgate.yml that `ctl init` writes when
// the project directory has none.
//
//go:embed templates/hearthgate.example.yml
var ExampleConfig []byte

//go:embed templates/*.tmpl
var templateFS embed.FS

var templates = template.Must(template.ParseFS(templateFS, "templates/*.tmpl"))

// File is one rendered file.
type File struct {
	Content []byte
	Mode    fs.FileMode
}

// Files maps a slash-separated path relative to the project directory to its content.
type Files map[string]File

// Paths returns the file paths in sorted order.
func (f Files) Paths() []string {
	paths := make([]string, 0, len(f))
	for p := range f {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

// WithPrefix returns the files under prefix, with the prefix removed.
func (f Files) WithPrefix(prefix string) Files {
	out := Files{}
	for p, file := range f {
		if rest, ok := strings.CutPrefix(p, prefix); ok {
			out[rest] = file
		}
	}
	return out
}

type data struct {
	*config.Config
	HomePrivate, HomePublic string
	EdgePrivate, EdgePublic string
	Preshared               string
	RedirectPort            string
	EdgeHash                string
	AgentPorts              []int // the agents' listen ports, ascending
	Images
}

// Images are the images the edge stack runs: linuxserver/wireguard for the
// tunnel, and nginx's official image for the proxy. The home stack's compose
// file names its own and passes them to ctl, so both sides match.
type Images struct {
	WireGuard string
	Nginx     string
}

// Render produces every generated file for both sides, in the layout before
// design S3 (generated/home/, generated/edge/). The web UI and ctl still use
// it; CB8 moves them to RenderAll and deletes it with its templates. There is no .env
// (plan C decision 12): the networks are fixed in compose.
//
// Each container gets a directory of its own, mounted read-only, so that the
// proxies beside a tunnel cannot read its keys.
func Render(cfg *config.Config, st *state.State, images Images) (Files, error) {
	homePub, err := keys.Public(st.HomePrivate)
	if err != nil {
		return nil, fmt.Errorf("home key: %w", err)
	}
	edgePub, err := keys.Public(st.EdgePrivate)
	if err != nil {
		return nil, fmt.Errorf("edge key: %w", err)
	}
	d := data{
		Config:      cfg,
		HomePrivate: st.HomePrivate, HomePublic: homePub,
		EdgePrivate: st.EdgePrivate, EdgePublic: edgePub,
		Preshared: st.Preshared,
		Images:    images,
	}
	for _, a := range cfg.Agents {
		d.AgentPorts = append(d.AgentPorts, a.Listen)
	}
	sort.Ints(d.AgentPorts)
	if cfg.HTTPSPort != 443 {
		d.RedirectPort = ":" + strconv.Itoa(cfg.HTTPSPort)
	}

	files := Files{}
	add := func(path, tmpl string, mode fs.FileMode) error {
		var buf bytes.Buffer
		if err := templates.ExecuteTemplate(&buf, tmpl, d); err != nil {
			return fmt.Errorf("render %s: %w", path, err)
		}
		files[path] = File{Content: buf.Bytes(), Mode: mode}
		return nil
	}

	steps := []struct {
		path, tmpl string
		mode       fs.FileMode
	}{
		// The gateway's watcher (docker-compose.yml) reads these three as
		// data and never runs a line of them: the web UI can write here.
		{HomeDir + "tunnel/wg0.conf", "home-wg0.conf.tmpl", 0o600},
		{HomeDir + "tunnel/firewall.rules", "home-firewall.rules.tmpl", 0o644},
		{HomeDir + "tunnel/agent-ports", "home-agent-ports.tmpl", 0o644},
		{HomeDir + "caddy/Caddyfile", "home-Caddyfile.tmpl", 0o644},
		{HomeDir + "stream/nginx.conf", "home-nginx.conf.tmpl", 0o644},
		{EdgeDir + "tunnel/wg0.conf", "edge-wg0.conf.tmpl", 0o600},
		{EdgeDir + "tunnel/firewall.sh", "edge-firewall.sh.tmpl", 0o644},
		{EdgeDir + "tunnel-init/90-hearthgate-boot", "edge-boot.sh.tmpl", 0o755},
		{EdgeDir + "proxy/nginx.conf", "edge-nginx.conf.tmpl", 0o644},
	}
	for _, s := range steps {
		if err := add(s.path, s.tmpl, s.mode); err != nil {
			return nil, err
		}
	}

	// The hashes change whenever a mounted file changes, which is what makes
	// `docker compose up -d` recreate the containers that read them.
	d.EdgeHash = files.WithPrefix(EdgeDir).Hash()
	if err := add(EdgeDir+"docker-compose.yml", "edge-compose.yml.tmpl", 0o644); err != nil {
		return nil, err
	}

	return files, nil
}

// Hash identifies the content of a set of files.
func (files Files) Hash() string {
	h := sha256.New()
	for _, p := range files.Paths() {
		fmt.Fprintf(h, "%s\x00%d\x00", p, len(files[p].Content))
		h.Write(files[p].Content)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// CB7: the S3 edge compose file and the whole S3 file set.

// reImage is an image reference: no space, quote, '#' or newline can reach
// the compose file.
var reImage = regexp.MustCompile(`^[a-z0-9][a-zA-Z0-9._/:@-]{0,254}$`)

type edgeComposeData struct {
	Images
	WireGuardPort, ListenPort int
	HTTPPort, HTTPSPort       int
	ForwardFirst, ForwardLast int
	WireGuardIP, NginxIP      string
	Network, Subnet, Range    string
}

func renderEdgeCompose(in Input) (Files, error) {
	if in.Settings == nil {
		return nil, errors.New("render edge compose: no settings")
	}
	if _, err := in.Settings.Encode(); err != nil {
		return nil, fmt.Errorf("render edge compose: %w", err)
	}
	port := in.Settings.Edge.WireGuardPort
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("render edge compose: edge.wireguard_port %d is not a valid port", port)
	}
	for _, image := range []string{in.Images.WireGuard, in.Images.Nginx} {
		if !reImage.MatchString(image) {
			return nil, fmt.Errorf("render edge compose: %q is not a valid image reference", image)
		}
	}
	d := edgeComposeData{
		Images:        in.Images,
		WireGuardPort: port,
		ListenPort:    config.DefaultWireGuardPort,
		HTTPPort:      config.PublicHTTPPort,
		HTTPSPort:     config.PublicHTTPSPort,
		ForwardFirst:  config.ForwardPortFirst,
		ForwardLast:   config.ForwardPortLast,
		WireGuardIP:   config.EdgeWireGuardIP,
		NginxIP:       config.EdgeNginxIP,
		Network:       config.EdgeNetwork,
		Subnet:        config.EdgeSubnet,
		Range:         config.EdgeRange,
	}
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, TmplEdgeCompose, d); err != nil {
		return nil, fmt.Errorf("render %s: %w", EdgeCompose, err)
	}
	return Files{EdgeCompose: {Content: buf.Bytes(), Mode: EdgeFileMode}}, nil
}

// renderAll renders the seven files. Each renderer checks its own inputs
// first: in.EdgeIP must already be the resolved IP (RenderHomeTunnel refuses
// anything config.ValidEndpointIP refuses).
func renderAll(in Input) (Files, error) {
	files := Files{}
	merge := func(f Files, err error) error {
		if err != nil {
			return err
		}
		for k, v := range f {
			files[k] = v
		}
		return nil
	}
	if err := merge(RenderHomeTunnel(in)); err != nil {
		return nil, err
	}
	if err := merge(RenderCaddy(in)); err != nil {
		return nil, err
	}
	if err := merge(RenderEdgeTunnel(in)); err != nil {
		return nil, err
	}
	if err := merge(RenderEdgeCompose(in)); err != nil {
		return nil, err
	}
	// nginx.conf with no hash, so the hash covers it without covering itself,
	// then again with the hash of all four edge files.
	if err := merge(RenderEdgeNginx(in, "")); err != nil {
		return nil, err
	}
	if err := merge(RenderEdgeNginx(in, EdgeHash(files))); err != nil {
		return nil, err
	}
	for k := range files {
		if _, ok := FileAction[k]; !ok {
			return nil, fmt.Errorf("render: unexpected file %s", k)
		}
	}
	if len(files) != len(FileAction) {
		return nil, fmt.Errorf("render: %d files rendered, want %d", len(files), len(FileAction))
	}
	return files, nil
}
