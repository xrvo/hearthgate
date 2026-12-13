package project

import (
	"fmt"
	"os"
	"regexp"

	"github.com/xrvo/hearthgate/internal/render"
)

// Project is Hearthgate's data directory (hearthgate.yml and the keys) and
// the home volumes it writes. The web UI makes one from its mounted volumes.
// Its file access is in paths.go and volume.go.
type Project struct {
	// Dir is the data directory (DataDir in the container; CB6): it holds
	// hearthgate.yml, state.json and .lock.
	Dir string
	// CB7: Out holds the home volumes (wireguard/, caddy/) ApplyPlan writes
	// into; empty means OutDir. Resolve looks up edge.address for Prepare;
	// nil means net.DefaultResolver.
	Out     string
	Resolve Lookup
	// WizardOpen reports whether the wizard's run that generated the
	// project is still open, the only time caddy.json may hold certificates
	// back (UX14, caddyhold.go); nil reads WizardRunFile in Dir.
	WizardOpen func() bool
	// LogsDir is where the caddy-logs volume is mounted; empty means
	// CaddyLogsDir. caddy.json logs Caddy's TLS lines only when it is a
	// directory (UX14).
	LogsDir string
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
		return "", fmt.Errorf("%s is not set, so Hearthgate cannot tell which %s the edge should run: "+
			"start it with the compose file, which sets it", name, what)
	}
	if !reImage.MatchString(image) {
		return "", fmt.Errorf("%s %q is not a valid image reference", name, image)
	}
	return image, nil
}
