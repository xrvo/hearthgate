// caddy.json, built from encoding/json structs. Caddy runs `caddy run --config /etc/hearthgate/caddy.json
// --watch`: JSON that won't parse stops the watcher for good, which
// json.Marshal can't produce; a config that won't load is rolled back by
// Caddy itself.

package render

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
)

// LetsEncryptStagingDir is the ACME directory tls.ca letsencrypt-staging uses.
const LetsEncryptStagingDir = "https://acme-staging-v02.api.letsencrypt.org/directory"

const (
	// caddyProxyTimeout is how long the PROXY wrapper waits for the header.
	caddyProxyTimeout = 5 * time.Second
	// caddyReadHeaderTimeout bounds slow HTTP header reads (Slowloris).
	caddyReadHeaderTimeout = 10 * time.Second
	// caddyIdleTimeout bounds idle keep-alive connections through edge nginx.
	caddyIdleTimeout = 2 * time.Minute
)

// The grammar of spikes/formats.md, checked again here so that nothing
// rendered depends on the caller having parsed the settings. A target host
// can't hold '{', so no Caddy placeholder ({env.…}, {file.…}) reaches a dial,
// and cannot hold '.' or name a Hearthgate service.
var (
	caddyHostnameRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)
	caddyTargetRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	caddyEmailRe    = regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)
	// Input.CaddyKick, the TLS policy's "@id".
	caddyKickRe = regexp.MustCompile(`^` + CaddyKickPrefix + `[0-9]{1,12}$`)
)

// Caddy's TLS and ACME logs, the files Caddy writes that Hearthgate reads. The
// caddy-logs volume is mounted read-write at CaddyLogDir in Caddy and
// read-only in Hearthgate (project.CaddyTLSLogPath); Caddy rolls each at 1 MB,
// keeping 3.
const (
	CaddyLogDir     = "/logs"
	CaddyTLSLogFile = CaddyLogDir + "/tls.log"
	// CaddyACMELogFile says which ACME account Caddy uses
	// (project.CaddyACMELogPath).
	CaddyACMELogFile = CaddyLogDir + "/acme.log"
	// CaddyKickPrefix starts Input.CaddyKick: "hg-kick-<unix seconds>".
	CaddyKickPrefix = "hg-kick-"
)

// The parts of Caddy's JSON config that Hearthgate writes. Field order is
// the output order; the only map (servers) is sorted by encoding/json.
type caddyConfig struct {
	Admin   caddyAdmin    `json:"admin"`
	Logging *caddyLogging `json:"logging,omitempty"` // only with Input.CaddyTLSLog
	Apps    caddyApps     `json:"apps"`
}

// caddyLogging is a constant: Caddy's certificate loggers as JSON lines to
// CaddyTLSLogFile and its ACME account to CaddyACMELogFile, beside the
// default log on stderr.
type caddyLogging struct {
	Logs map[string]caddyLog `json:"logs"`
}

type caddyLog struct {
	Writer  caddyLogWriter  `json:"writer"`
	Encoder caddyLogEncoder `json:"encoder"`
	Level   string          `json:"level"`
	Include []string        `json:"include"`
	Exclude []string        `json:"exclude,omitempty"`
}

type caddyLogWriter struct {
	Output          string `json:"output"`
	Filename        string `json:"filename"`
	Mode            string `json:"mode"`
	RollSizeMB      int    `json:"roll_size_mb"`
	RollKeep        int    `json:"roll_keep"`
	RollCompression string `json:"roll_compression"`
}

type caddyLogEncoder struct {
	Format string `json:"format"`
}

// tlsLogging is the logging block caddy.json holds when Caddy has the
// caddy-logs volume (Input.CaddyTLSLog).
func tlsLogging() *caddyLogging {
	file := func(name string, include, exclude []string) caddyLog {
		return caddyLog{
			Writer: caddyLogWriter{Output: "file", Filename: name, Mode: "0644",
				RollSizeMB: 1, RollKeep: 3, RollCompression: "none"},
			Encoder: caddyLogEncoder{Format: "json"},
			Level:   "INFO",
			Include: include,
			Exclude: exclude,
		}
	}
	return &caddyLogging{Logs: map[string]caddyLog{
		"tls": file(CaddyTLSLogFile, []string{"tls.obtain", "tls.renew"}, nil),
		// Caddy names the ACME account in its http logger. Every http logger a
		// visitor can write to is left out, so requests can't roll the file. In
		// a file of its own, whatever else comes can't push tls.log's lines out.
		// Caddy refuses an include here that no exclude belongs to.
		"acme": file(CaddyACMELogFile, []string{"http", "tls.issuance.acme"}, []string{
			"http.log", "http.stdlib", "http.auto_https", "http.acme_client", "http.handlers", "tls.issuance.acme.acme_client",
		}),
	}}
}

type caddyAdmin struct {
	Disabled bool `json:"disabled"`
}

type caddyApps struct {
	HTTP caddyHTTPApp `json:"http"`
	TLS  caddyTLSApp  `json:"tls"`
}

type caddyHTTPApp struct {
	Servers map[string]caddyServer `json:"servers"`
}

type caddyServer struct {
	Listen            []string       `json:"listen"`
	AutomaticHTTPS    *caddyAutoHTTP `json:"automatic_https,omitempty"` // the hold
	ReadHeaderTimeout time.Duration  `json:"read_header_timeout,omitempty"`
	IdleTimeout       time.Duration  `json:"idle_timeout,omitempty"`
	ListenerWrappers  []caddyWrapper `json:"listener_wrappers"`
	Routes            []caddyRoute   `json:"routes,omitempty"`
}

// caddyWrapper is a listener wrapper: proxy_protocol (with the other
// fields) or tls (Wrapper alone).
// caddyAutoHTTP holds certificates back: Caddy serves the routes and
// asks no authority for a certificate.
type caddyAutoHTTP struct {
	DisableCertificates bool `json:"disable_certificates"`
}

type caddyWrapper struct {
	Wrapper        string        `json:"wrapper"`
	Timeout        time.Duration `json:"timeout,omitempty"` // Caddy reads an integer as nanoseconds
	Allow          []string      `json:"allow,omitempty"`
	FallbackPolicy string        `json:"fallback_policy,omitempty"`
}

type caddyRoute struct {
	Match    []caddyMatch   `json:"match"`
	Handle   []caddyHandler `json:"handle"`
	Terminal bool           `json:"terminal"`
}

type caddyMatch struct {
	Host []string `json:"host"`
}

type caddyHandler struct {
	Handler   string          `json:"handler"`
	Upstreams []caddyUpstream `json:"upstreams"`
}

type caddyUpstream struct {
	Dial string `json:"dial"`
}

type caddyTLSApp struct {
	Automation caddyAutomation `json:"automation"`
}

type caddyAutomation struct {
	Policies []caddyPolicy `json:"policies"`
}

// caddyPolicy has no subjects, so it covers every site, like the
// Caddyfile's global cert_issuer and local_certs did. ID is a kick:
// a changed "@id" makes Caddy reload, which cancels its certificate retries'
// backoff and tries again at once.
type caddyPolicy struct {
	ID      string        `json:"@id,omitempty"`
	Issuers []caddyIssuer `json:"issuers"`
}

type caddyIssuer struct {
	Module string `json:"module"`          // acme or internal
	CA     string `json:"ca,omitempty"`    // acme: the directory; empty is Let's Encrypt
	Email  string `json:"email,omitempty"` // acme: the contact
}

// RenderCaddy's body (s3.go declares it).
func renderCaddy(in Input) (Files, error) {
	if in.Settings == nil {
		return nil, errors.New("caddy.json: no settings")
	}
	if err := checkCaddyInput(in.Settings); err != nil {
		return nil, fmt.Errorf("caddy.json: %w", err)
	}
	if in.CaddyKick != "" && !caddyKickRe.MatchString(in.CaddyKick) {
		return nil, fmt.Errorf("caddy.json: kick %q is not %s<digits>", in.CaddyKick, CaddyKickPrefix)
	}
	c := caddyFromSettings(in.Settings)
	if in.CaddyHold {
		srv0 := c.Apps.HTTP.Servers["srv0"]
		srv0.AutomaticHTTPS = &caddyAutoHTTP{DisableCertificates: true}
		c.Apps.HTTP.Servers["srv0"] = srv0
	}
	c.Apps.TLS.Automation.Policies[0].ID = in.CaddyKick
	if in.CaddyTLSLog {
		c.Logging = tlsLogging()
	}
	out, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("caddy.json: %w", err)
	}
	return Files{HomeCaddyJSON: {Content: append(out, '\n'), Mode: HomeFileMode}}, nil
}

// checkCaddyInput refuses any value that reaches caddy.json and doesn't
// pass its grammar (spikes/formats.md), and duplicate hostnames.
func checkCaddyInput(s *config.Settings) error {
	if len(s.Publish) > config.MaxPublish {
		return fmt.Errorf("%d published hostnames; at most %d", len(s.Publish), config.MaxPublish)
	}
	seen := map[string]bool{}
	for _, p := range s.Publish {
		if len(p.Hostname) > config.MaxHostnameLen || !caddyHostnameRe.MatchString(p.Hostname) {
			return fmt.Errorf("hostname %q is not a lowercase DNS name", p.Hostname)
		}
		if seen[p.Hostname] {
			return fmt.Errorf("hostname %q is listed twice", p.Hostname)
		}
		seen[p.Hostname] = true
		if !caddyTargetRe.MatchString(p.Target.Host) || !config.ValidTargetHost(p.Target.Host) || p.Target.Port < 1 || p.Target.Port > 65535 {
			return fmt.Errorf("%s: target %q is not container:port", p.Hostname, p.Target.String())
		}
	}
	switch s.TLS.CA {
	case config.CALetsEncrypt, config.CALetsEncryptStaging, config.CAInternal:
	default:
		return fmt.Errorf("tls.ca %q is not one of %s, %s, %s", s.TLS.CA, config.CALetsEncrypt, config.CALetsEncryptStaging, config.CAInternal)
	}
	if e := s.TLS.Email; e != "" && (len(e) > config.MaxEmailLen || !caddyEmailRe.MatchString(e)) {
		return fmt.Errorf("tls.email %q is not an email address", e)
	}
	return nil
}

// caddyFromSettings maps checked settings to Caddy's config:
//   - srv0 on :443 serves the published hostnames; srv1 on :80 has no routes
//     of its own: Caddy's automatic HTTPS puts its HTTP → HTTPS redirects and
//     HTTP-01 answers there;
//   - both listeners take the client's address from a PROXY header and
//     accept connections from home WireGuard's dmz address only (the one
//     that forwards the tunnel); anyone else is refused, header or not;
//   - no admin endpoint and no access log; with Input.CaddyTLSLog the tls
//     and ACME loggers go to files as well.
func caddyFromSettings(s *config.Settings) caddyConfig {
	proxy := caddyWrapper{
		Wrapper:        "proxy_protocol",
		Timeout:        caddyProxyTimeout,
		Allow:          []string{config.DMZHomeIP + "/32"},
		FallbackPolicy: "REJECT",
	}
	routes := make([]caddyRoute, 0, len(s.Publish))
	for _, p := range s.Publish {
		routes = append(routes, caddyRoute{
			Match: []caddyMatch{{Host: []string{p.Hostname}}},
			Handle: []caddyHandler{{
				Handler:   "reverse_proxy",
				Upstreams: []caddyUpstream{{Dial: net.JoinHostPort(p.Target.Host, strconv.Itoa(p.Target.Port))}},
			}},
			Terminal: true,
		})
	}

	var issuer caddyIssuer
	switch s.TLS.CA {
	case config.CAInternal:
		issuer = caddyIssuer{Module: "internal"}
	case config.CALetsEncryptStaging:
		issuer = caddyIssuer{Module: "acme", CA: LetsEncryptStagingDir, Email: s.TLS.Email}
	default:
		issuer = caddyIssuer{Module: "acme", Email: s.TLS.Email}
	}

	return caddyConfig{
		Admin: caddyAdmin{Disabled: true},
		Apps: caddyApps{
			HTTP: caddyHTTPApp{Servers: map[string]caddyServer{
				"srv0": {
					Listen:            []string{":" + strconv.Itoa(config.PublicHTTPSPort)},
					ReadHeaderTimeout: caddyReadHeaderTimeout,
					IdleTimeout:       caddyIdleTimeout,
					ListenerWrappers:  []caddyWrapper{proxy, {Wrapper: "tls"}},
					Routes:            routes,
				},
				"srv1": {
					Listen:            []string{":" + strconv.Itoa(config.PublicHTTPPort)},
					ReadHeaderTimeout: caddyReadHeaderTimeout,
					IdleTimeout:       caddyIdleTimeout,
					ListenerWrappers:  []caddyWrapper{proxy},
				},
			}},
			TLS: caddyTLSApp{Automation: caddyAutomation{Policies: []caddyPolicy{{Issuers: []caddyIssuer{issuer}}}}},
		},
	}
}
