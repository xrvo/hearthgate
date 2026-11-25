package project

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
)

// Project is a Hearthgate project directory: hearthgate.yml, the keys and the
// generated files. ctl makes one from its -dir and -config flags; the web UI
// from its mounted project directory.
type Project struct {
	// Dir is the project directory, holding generated/ and .env.
	Dir string
	// ConfigPath is the hearthgate.yml to read and write. Empty means
	// hearthgate.yml in Dir.
	ConfigPath string
}

// Config returns the path of hearthgate.yml.
func (p *Project) Config() string {
	if p.ConfigPath == "" {
		return filepath.Join(p.Dir, "hearthgate.yml")
	}
	return p.ConfigPath
}

// StatePath returns the path of the saved keys, generated/state.json.
func (p *Project) StatePath() string { return filepath.Join(p.Dir, "generated", "state.json") }

// WriteConfig stores a new hearthgate.yml, owned like the project directory.
// It does not check content: write only a document that config.Parse accepts.
func (p *Project) WriteConfig(content []byte) error {
	path := p.Config()
	if err := os.WriteFile(path, content, 0o644); err != nil {
		return err
	}
	if uid, gid, ok := DirOwner(p.Dir); ok && uid != 0 && os.Geteuid() == 0 {
		os.Chown(path, uid, gid)
	}
	return nil
}

// Answers is what a first setup asks for: enough for a working tunnel with
// one published hostname. ctl's interview and the web UI's wizard fill it in.
type Answers struct {
	Address string // the VPS's public IP address or hostname
	SSHUser string // a user, or a full user@host; empty: the edge is installed by hand
	Host    string // the first hostname to publish
	Target  string // the home container and port it reaches, as container:port
}

// SSH returns the edge.ssh value the answers make: SSHUser@Address, or
// SSHUser itself when it already names a host, or "" when it is empty.
func (w Answers) SSH() string {
	if w.SSHUser == "" || strings.Contains(w.SSHUser, "@") {
		return w.SSHUser // nothing, or a full user@host
	}
	return w.SSHUser + "@" + w.Address
}

// Problem returns what config.Parse says about these answers, limited to the
// lines that mention field ("edge.address", "edge.ssh", "publish"), or "" when
// there is nothing to say. Problem("") returns every problem. Values are
// marshalled, so an answer cannot break out of its place in the document.
func (w Answers) Problem(field string) string {
	edge := map[string]any{"address": w.Address}
	if w.SSHUser != "" {
		edge["ssh"] = w.SSH()
	}
	doc, err := yaml.Marshal(map[string]any{"edge": edge, "publish": map[string]string{w.Host: w.Target}})
	if err != nil {
		return err.Error()
	}
	_, err = config.Parse(doc)
	if err == nil {
		return ""
	}
	var lines []string
	for _, l := range strings.Split(err.Error(), "\n") {
		if strings.Contains(l, field) {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

// Document renders the answers as a hearthgate.yml, with the example's notes
// on what else can be set. The values are written as they are, so call it
// only once Problem("") is empty: config's patterns are what make them safe
// to print.
func (w Answers) Document() []byte {
	var b bytes.Buffer
	b.WriteString("# Hearthgate configuration. This file lives on your home server only;\n")
	b.WriteString("# it is never sent to the edge.\n")
	b.WriteString("# After changing it: docker compose run --rm ctl deploy && docker compose up -d\n\n")
	fmt.Fprintf(&b, "edge:\n  address: %s\n", w.Address)
	if w.SSHUser != "" {
		fmt.Fprintf(&b, "  ssh: %s\n", w.SSH())
	} else {
		fmt.Fprintf(&b, "  # ssh: user@%s   # lets ctl install, start and check the edge for you\n", w.Address)
	}
	b.WriteString("\n# Public hostname -> home container:port (the container must join hearthgate-dmz)\n")
	fmt.Fprintf(&b, "publish:\n  %s: %s\n\n", w.Host, w.Target)
	b.WriteString(`# Name -> edge container:port (the container must join hearthgate-agents).
# Home hubs on hearthgate-mgmt reach each one at gateway:<port>.
# agents:
#   beszel: beszel-agent:45876
#   # Long form, for when the port is taken (80, 443, 2019) or used by another agent:
#   exporter:
#     target: node-exporter:9100
#     listen: 19100

`)
	// The example ends with the optional settings and their defaults.
	const marker = "# Optional settings"
	if i := bytes.Index(render.ExampleConfig, []byte(marker)); i >= 0 {
		b.Write(render.ExampleConfig[i:])
	}
	return b.Bytes()
}

var reImage = regexp.MustCompile(`^[a-z0-9][a-zA-Z0-9._/:@-]{0,254}$`)

// EdgeImages returns the images the edge stack runs. The home stack's compose
// file passes its own in HEARTHGATE_WIREGUARD_IMAGE and HEARTHGATE_NGINX_IMAGE,
// so both sides always run the same versions and docker-compose.yml is the
// one place they are set.
func EdgeImages() (render.Images, error) {
	wireguard, err := imageFromEnv("HEARTHGATE_WIREGUARD_IMAGE", "WireGuard")
	if err != nil {
		return render.Images{}, err
	}
	nginx, err := imageFromEnv("HEARTHGATE_NGINX_IMAGE", "nginx")
	if err != nil {
		return render.Images{}, err
	}
	return render.Images{WireGuard: wireguard, Nginx: nginx}, nil
}

func imageFromEnv(name, what string) (string, error) {
	image := os.Getenv(name)
	if image == "" {
		return "", fmt.Errorf("%s is not set, so ctl cannot tell which %s the edge should run.\n"+
			"Run ctl through the compose file, which sets it: docker compose run --rm ctl <command>", name, what)
	}
	if !reImage.MatchString(image) {
		return "", fmt.Errorf("%s %q is not a valid image reference", name, image)
	}
	return image, nil
}
