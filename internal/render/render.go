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
	"strings"
	"text/template"

	"github.com/xrvo/hearthgate/internal/config"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

var templates = template.Must(template.New("").Option("missingkey=error").ParseFS(templateFS, "templates/*.tmpl"))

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

// Images are the images the edge stack runs: linuxserver/wireguard for the
// tunnel, and nginx's official image for the proxy. The home stack's compose
// file names them in Hearthgate's environment, so both sides match.
type Images struct {
	WireGuard string
	Nginx     string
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

// The edge compose file and the whole file set.

// ImageRef is the image reference grammar: no space, quote, '#' or newline
// can reach the compose file. project checks the images it is given, and
// the ones the edge reports, against it too.
var ImageRef = regexp.MustCompile(`^[a-z0-9][a-zA-Z0-9._/:@-]{0,254}$`)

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
		if !ImageRef.MatchString(image) {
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
