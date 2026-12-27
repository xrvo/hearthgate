// caddy.json, built from encoding/json structs. Caddy runs `caddy run --config /etc/hearthgate/caddy.json
// --watch`: JSON that won't parse stops the watcher for good, which
// json.Marshal can't produce; a config that won't load is rolled back by
// Caddy itself.

package render

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"regexp"
	"slices"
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
// keeping 3. The request log is there only while requests are counted.
const (
	CaddyLogDir     = "/logs"
	CaddyTLSLogFile = CaddyLogDir + "/tls.log"
	// CaddyACMELogFile says which ACME account Caddy uses
	// (project.CaddyACMELogPath).
	CaddyACMELogFile = CaddyLogDir + "/acme.log"
	// CaddyRequestLogFile has a line for each request (Input.CaddyRequests),
	// which Hearthgate counts (monitor.RequestLogPath). Caddy rolls it at
	// requestLogMB, keeping one.
	CaddyRequestLogFile = CaddyLogDir + "/requests.log"
	requestLogMB        = 10
	// CaddyRequestLogger names the access loggers of the published hostnames.
	CaddyRequestLogger = "requests"
	// CaddySkipAgent is what the User-Agent of Hearthgate's own probes looks
	// like (monitor.ProbeUserAgentPrefix); their requests aren't logged.
	CaddySkipAgent = "Hearthgate-probe/*"
	// CaddyScanKey is the field a request's line gets when its page is one of
	// scanPaths, CaddyScan, or of maybeScanPaths, CaddyMaybeScan. The page
	// itself isn't written.
	CaddyScanKey   = "scan"
	CaddyScan      = "yes"
	CaddyMaybeScan = "maybe"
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

// caddyLog without a writer goes to stderr, as Caddy's default log does.
type caddyLog struct {
	Writer  *caddyLogWriter  `json:"writer,omitempty"`
	Encoder *caddyLogEncoder `json:"encoder,omitempty"`
	Level   string           `json:"level,omitempty"`
	Include []string         `json:"include,omitempty"`
	Exclude []string         `json:"exclude,omitempty"`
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
	Format string                    `json:"format"`
	Wrap   *caddyLogEncoder          `json:"wrap,omitempty"`   // filter
	Fields map[string]caddyLogFilter `json:"fields,omitempty"` // filter
}

type caddyLogFilter struct {
	Filter string `json:"filter"`
}

// tlsLogging is the logging block caddy.json holds when Caddy has the
// caddy-logs volume (Input.CaddyTLSLog).
func tlsLogging() *caddyLogging {
	file := func(name string, include, exclude []string) caddyLog {
		return caddyLog{
			Writer: &caddyLogWriter{Output: "file", Filename: name, Mode: "0644",
				RollSizeMB: 1, RollKeep: 3, RollCompression: "none"},
			Encoder: &caddyLogEncoder{Format: "json"},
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

// requestFieldsDeleted are the fields Caddy takes out of a request's line
// before it writes it: everything that says who asked and for what. What is
// left is the time, the hostname, the status, the sizes and the duration.
var requestFieldsDeleted = []string{
	"request>remote_ip", "request>remote_port", "request>client_ip",
	"request>proto", "request>method", "request>uri", "request>headers", "request>transfer_encoding", "request>tls",
	"resp_headers", "user_id",
}

// The pages that scanners ask every site for. No app serves the first ones;
// the others belong to apps that somebody may well publish, so they count only
// when they fail (monitor's requestLine.scans). Caddy matches the decoded,
// cleaned path in any case.
var (
	scanPaths = []string{
		"/.env", "/.env.*", "/.git/*", "/.aws/*", "/.ssh/*", "/.svn/*", "/.vscode/*", "/.DS_Store", "/.htpasswd",
		"/vendor/phpunit/*", "/_ignition/*", "/boaform/*", "/GponForm/*", "/HNAP1*", "/SDK/webLanguage",
	}
	maybeScanPaths = []string{
		"/wp-login.php", "/wp-admin/*", "/wp-content/*", "/wp-includes/*", "/wordpress/*", "/xmlrpc.php",
		"/phpmyadmin/*", "/pma/*", "/phpinfo.php", "/cgi-bin/*", "/actuator/*", "/server-status",
		"/manager/html", "/solr/*", "/owa/*", "/autodiscover/*",
	}
)

// logRequests adds the request log to c, whose logging block is there. Only
// the published hostnames are logged. Caddy's default log leaves the lines
// out: it has no filter, and Docker keeps what it prints.
func logRequests(c *caddyConfig, hosts []string) {
	fields := map[string]caddyLogFilter{}
	for _, f := range requestFieldsDeleted {
		fields[f] = caddyLogFilter{Filter: "delete"}
	}
	c.Logging.Logs["default"] = caddyLog{Exclude: []string{"http.log.access"}}
	c.Logging.Logs[CaddyRequestLogger] = caddyLog{
		Writer: &caddyLogWriter{Output: "file", Filename: CaddyRequestLogFile, Mode: "0644",
			RollSizeMB: requestLogMB, RollKeep: 1, RollCompression: "none"},
		Encoder: &caddyLogEncoder{Format: "filter", Wrap: &caddyLogEncoder{Format: "json"}, Fields: fields},
		Level:   "INFO",
		Include: []string{"http.log.access." + CaddyRequestLogger},
	}

	srv0 := c.Apps.HTTP.Servers["srv0"]
	srv0.Logs = &caddyServerLogs{LoggerNames: map[string][]string{}, SkipUnmappedHosts: true}
	for _, h := range hosts {
		srv0.Logs.LoggerNames[h] = []string{CaddyRequestLogger}
	}
	srv0.Routes = append([]caddyRoute{{
		Match:  []caddyMatch{{Header: map[string][]string{"User-Agent": {CaddySkipAgent}}}},
		Handle: []caddyHandler{{Handler: "vars", LogSkip: true}},
	}, scanRoute(scanPaths, CaddyScan), scanRoute(maybeScanPaths, CaddyMaybeScan)}, srv0.Routes...)
	c.Apps.HTTP.Servers["srv0"] = srv0
}

// scanRoute marks the lines of requests for paths, and lets them go on.
func scanRoute(paths []string, mark string) caddyRoute {
	return caddyRoute{
		Match:  []caddyMatch{{Path: paths}},
		Handle: []caddyHandler{{Handler: "log_append", Key: CaddyScanKey, Value: mark}},
	}
}

// CaddyLoggedHosts are the hostnames whose requests a caddy.json has Caddy
// log, sorted; nil when it logs none or can't be read.
func CaddyLoggedHosts(caddyJSON []byte) []string {
	var c caddyConfig
	if json.Unmarshal(caddyJSON, &c) != nil {
		return nil
	}
	l := c.Apps.HTTP.Servers["srv0"].Logs
	if l == nil {
		return nil
	}
	return slices.Sorted(maps.Keys(l.LoggerNames))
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
	Listen            []string         `json:"listen"`
	AutomaticHTTPS    *caddyAutoHTTP   `json:"automatic_https,omitempty"` // the hold
	ReadHeaderTimeout time.Duration    `json:"read_header_timeout,omitempty"`
	IdleTimeout       time.Duration    `json:"idle_timeout,omitempty"`
	ListenerWrappers  []caddyWrapper   `json:"listener_wrappers"`
	Routes            []caddyRoute     `json:"routes,omitempty"`
	Logs              *caddyServerLogs `json:"logs,omitempty"` // only with Input.CaddyRequests
}

// caddyServerLogs turns access logging on for the hostnames in LoggerNames.
type caddyServerLogs struct {
	LoggerNames       map[string][]string `json:"logger_names"`
	SkipUnmappedHosts bool                `json:"skip_unmapped_hosts"`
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
	Host   []string            `json:"host,omitempty"`
	Header map[string][]string `json:"header,omitempty"`
	Path   []string            `json:"path,omitempty"`
}

type caddyHandler struct {
	Handler   string          `json:"handler"`
	Upstreams []caddyUpstream `json:"upstreams,omitempty"`
	LogSkip   bool            `json:"log_skip,omitempty"` // vars
	Key       string          `json:"key,omitempty"`      // log_append
	Value     string          `json:"value,omitempty"`    // log_append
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
	if in.CaddyRequests && !in.CaddyTLSLog {
		return nil, errors.New("caddy.json: counting requests needs the caddy-logs volume")
	}
	if in.CaddyTLSLog {
		c.Logging = tlsLogging()
	}
	if in.CaddyRequests && len(in.Settings.Publish) > 0 {
		hosts := make([]string, 0, len(in.Settings.Publish))
		for _, p := range in.Settings.Publish {
			hosts = append(hosts, p.Hostname)
		}
		logRequests(&c, hosts)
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
//   - no admin endpoint, and no access log unless Input.CaddyRequests asks
//     for the counted one; with Input.CaddyTLSLog the tls and ACME loggers go
//     to files as well.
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
