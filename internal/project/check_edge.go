package project

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/remote"
)

// CheckRemote is what the checks over ssh need from a connection to the
// edge. *remote.Client has it; tests pass a fake.
type CheckRemote interface {
	// Run runs a shell script on the VPS and returns its standard output.
	Run(ctx context.Context, script string, stdin io.Reader) ([]byte, error)
	// Compose runs one `docker compose` command in the edge's directory.
	Compose(ctx context.Context, args string) ([]byte, error)
}

// Compose releases older than this cannot read the stacks' compose files.
var minCompose = [2]int{2, 17}

// Preflight is what one query of the VPS returns before a deploy. The
// strings came from the VPS: show them only cleaned and escaped.
type Preflight struct {
	Docker    string
	Compose   string
	Running   map[string]bool
	Listening map[string]bool // "tcp:443"
	CanList   bool            // the VPS has a tool that lists listening ports
}

// ParsePreflight parses the output of PreflightEdge's script.
func ParsePreflight(out string) *Preflight {
	p := &Preflight{Running: map[string]bool{}, Listening: map[string]bool{}}
	section := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "::") {
			section = line
			p.CanList = p.CanList || section == "::listen"
			continue
		}
		if line == "" {
			continue
		}
		switch section {
		case "::docker":
			p.Docker = line
		case "::compose":
			p.Compose = line
		case "::running":
			p.Running[line] = true
		case "::listen":
			// "tcp 0.0.0.0:443", "udp [::]:51820", "tcp *:80"
			if f := strings.Fields(line); len(f) == 2 {
				if i := strings.LastIndex(f[1], ":"); i >= 0 {
					p.Listening[f[0]+":"+f[1][i+1:]] = true
				}
			}
		}
	}
	return p
}

// ComposeTooOld reports whether a `docker compose version --short` string is
// a release before the oldest the stacks support. Versions it cannot read
// are let through.
func ComposeTooOld(v string) bool {
	parts := strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3)
	if len(parts) < 2 {
		return false
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	return major < minCompose[0] || (major == minCompose[0] && minor < minCompose[1])
}

// CM3: the S3 edge's file is compose.yml, so that ::running lists its
// services and preflight can test the agents once nginx runs.
const preflightScript = `echo ::docker
docker version --format '{{.Server.Version}}' || exit $?
echo ::compose
docker compose version --short || exit $?
echo ::running
if cd %s 2>/dev/null && test -f compose.yml; then docker compose ps --services --status running 2>/dev/null; fi
if command -v ss >/dev/null 2>&1; then
	echo ::listen
	ss -H -ltn | awk '{print "tcp", $4}'
	ss -H -lun | awk '{print "udp", $4}'
elif command -v netstat >/dev/null 2>&1; then
	echo ::listen
	netstat -ltn | awk '$1 ~ /^tcp/ {print "tcp", $4}'
	netstat -lun | awk '$1 ~ /^udp/ {print "udp", $4}'
fi
exit 0`

// PreflightEdge checks, before anything is sent, that the VPS can run the
// edge: ssh works, Docker and a recent Compose answer, and nothing else
// holds the public ports. Its findings are about the VPS, not a hop of the
// path, so their hop is HopNone. onFinding, when set, gets each Finding as
// it is made.
func PreflightEdge(ctx context.Context, c CheckRemote, cfg *config.Settings, onFinding func(Finding)) []Finding {
	fs := &findings{onFinding: onFinding}
	// CH2: the directory passes the ssh.dir grammar and is quoted before it
	// reaches the shell.
	qdir, err := remote.QuoteDir(cfg.SSHDir())
	if err != nil {
		fs.add(Finding{Status: StatusFail, Message: "the edge directory can't be used", Detail: err.Error()})
		return fs.list
	}
	out, err := c.Run(ctx, fmt.Sprintf(preflightScript, qdir), nil)
	if err != nil {
		fs.add(Finding{Status: StatusFail, Message: fmt.Sprintf("the VPS is not ready (%s)", cfg.SSHTarget()), Detail: err.Error()})
		return fs.list
	}
	p := ParsePreflight(string(out))
	fs.add(Finding{Status: StatusOK, Message: fmt.Sprintf("ssh to %s works", cfg.SSHTarget())})
	docker, compose := remote.Clean(p.Docker), remote.Clean(p.Compose)
	if ComposeTooOld(p.Compose) {
		fs.add(Finding{
			Status:  StatusFail,
			Message: fmt.Sprintf("Compose %s on the VPS is too old; Hearthgate needs %d.%d or newer", compose, minCompose[0], minCompose[1]),
			Hints:   []string{"update it there: sudo apt-get update && sudo apt-get install docker-compose-plugin, or see https://docs.docker.com/compose/install/linux/"},
		})
	} else {
		fs.add(Finding{Status: StatusOK, Message: fmt.Sprintf("Docker %s and Compose %s on the VPS", docker, compose)})
	}

	// CH2: a port is free, or held by the edge service that publishes it
	// (WireGuard's UDP port by wireguard, 443 and 80 by nginx).
	want := []struct {
		proto, by string
		port      int
	}{{"tcp", "nginx", config.PublicHTTPSPort}, {"tcp", "nginx", config.PublicHTTPPort}, {"udp", "wireguard", cfg.Edge.WireGuardPort}}
	var names, busy []string
	held := 0
	for _, w := range want {
		name := fmt.Sprintf("%d/%s", w.port, w.proto)
		names = append(names, name)
		switch {
		case p.Running[w.by]:
			held++
		case p.Listening[fmt.Sprintf("%s:%d", w.proto, w.port)]:
			busy = append(busy, name)
		}
	}
	switch {
	case held == len(want):
		fs.add(Finding{Status: StatusOK, Message: "the edge is already running there and holds its ports"})
	case !p.CanList:
		fs.add(Finding{Status: StatusSkip, Message: "could not list the ports in use on the VPS (no ss or netstat there)"})
	case len(busy) > 0:
		count := "1 port"
		if len(busy) != 1 {
			count = fmt.Sprintf("%d ports", len(busy))
		}
		fs.add(Finding{
			Status:  StatusFail,
			Message: fmt.Sprintf("%s already in use on the VPS by another program: %s", count, strings.Join(busy, ", ")),
			Hints: []string{
				"find what holds it, on the VPS: sudo ss -ltnup | grep -E ':(" + portPattern(busy) + ") '",
				"it is often a web server (nginx, Apache, Caddy) or another container (docker ps); stop or move it",
			},
		})
	case held > 0:
		fs.add(Finding{Status: StatusOK, Message: fmt.Sprintf("ports %s are free on the VPS or held by the edge", strings.Join(names, ", "))})
	default:
		fs.add(Finding{Status: StatusOK, Message: fmt.Sprintf("ports %s are free on the VPS", strings.Join(names, ", "))})
	}
	// CM3: with the edge's nginx running, test each agent from it; a host
	// agent that times out gets its INPUT rule.
	if len(cfg.Agents) > 0 && p.Running["nginx"] {
		for _, f := range PreflightAgents(ctx, c, cfg, nil) {
			fs.add(f)
		}
	}
	return fs.list
}

func portPattern(busy []string) string {
	var ports []string
	for _, b := range busy {
		port, _, _ := strings.Cut(b, "/")
		ports = append(ports, port)
	}
	return strings.Join(ports, "|")
}

// ProbeHome tries, from inside the edge's wireguard container (the tunnel's
// namespace), to open ports on home's end of the tunnel. Only 443 and 80 may
// answer (Caddy behind the PROXY wrapper; CB10), which is the gateway hop
// seen from the edge (HopGateway); anything else open is a hole in the home
// firewall, a finding about the setup rather than the path (HopNone).
// onFinding, when set, gets each Finding as it is made.
//
// Nothing from the settings reaches the edge's shell as text: the address
// is config.TunnelHomeIP (a constant), and the ports are ints printed with
// %d, the agents' ones checked against 1–65535 first.
func ProbeHome(ctx context.Context, c CheckRemote, cfg *config.Settings, onFinding func(Finding)) []Finding {
	fs := &findings{onFinding: onFinding}
	open := map[int]bool{443: true, 80: true}
	// 45899 is the path probe's port at the edge (CM2), never home's.
	closed := map[int]bool{22: true, 53: true, 2019: true, config.EdgeHashPort: true}
	for _, ag := range cfg.Agents {
		if !open[ag.Port] && ag.Port >= 1 && ag.Port <= 65535 {
			closed[ag.Port] = true
		}
	}
	ports := []int{443, 80}
	for p := range closed {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	list := make([]string, len(ports))
	for i, p := range ports {
		list[i] = strconv.Itoa(p)
	}
	probe := fmt.Sprintf(`exec -T wireguard sh -c 'for p in %s; do if nc -z -w 3 %s $p >/dev/null 2>&1; then echo "$p open"; else echo "$p closed"; fi; done'`,
		strings.Join(list, " "), config.TunnelHomeIP)
	out, err := c.Compose(ctx, probe)
	if err != nil {
		fs.add(Finding{Status: StatusFail, Message: "could not probe the home gateway from the edge", Detail: err.Error()})
		return fs.list
	}
	results := ParseHomeProbe(string(out))
	for _, p := range ports {
		got, seen := results[p]
		f := Finding{Status: StatusFail}
		if open[p] {
			f.Hop = HopGateway
		}
		switch {
		case !seen:
			f.Message = fmt.Sprintf("port %d: no probe result", p)
		case open[p] && got == "open":
			f.Status, f.Message = StatusOK, fmt.Sprintf("edge reaches the home gateway on %d", p)
		case open[p]:
			f.Message = fmt.Sprintf("edge cannot reach the home gateway on %d", p)
			f.Hints = []string{"if the tunnel check above failed, fix that first", "otherwise start or restart the home stack: " + composeUp, caddyLogs}
		case got == "closed":
			f.Status, f.Message = StatusOK, fmt.Sprintf("home port %d is closed to the edge", p)
		default:
			f.Message = fmt.Sprintf("home port %d is OPEN to the edge; the home firewall is not in effect", p)
			f.Hints = []string{
				"recreate the gateway so its firewall loads again: " + composeUp + " --force-recreate",
				"if the port is still open after that, treat it as a security bug and report it privately (see SECURITY.md)",
			}
		}
		fs.add(f)
	}
	return fs.list
}

// ParseHomeProbe parses ProbeHome's output: lines of "<port> open" or
// "<port> closed". Other lines are ignored.
func ParseHomeProbe(out string) map[int]string {
	results := map[int]string{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if p, err := strconv.Atoi(fields[0]); err == nil {
			results[p] = fields[1]
		}
	}
	return results
}

// TunnelHints lists why home would not be connected to the edge, likeliest
// first: the hints under a failed tunnel hop (HopTunnel). Pages show the
// first one and fold the others.
func TunnelHints(cfg *config.Settings) []string {
	return []string{
		fmt.Sprintf("open %d/udp in the VPS firewall and in the provider's security group: home dials out to that port", cfg.Edge.WireGuardPort),
		"if the home stack is not running, start it: " + composeUp + " (`docker compose ps` shows whether the gateway is healthy)",
		fmt.Sprintf("check edge.address (%s) in hearthgate.yml: it is the address home connects to", cfg.Edge.Address),
	}
}

// ParseHandshakeAge parses the output of `wg show wg0 latest-handshakes`,
// followed by a line "now" and the edge's current Unix time. The tunnel is
// up while the age is at most MaxHandshakeAge.
func ParseHandshakeAge(out string) (time.Duration, error) {
	var last, now int64
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i, line := range lines {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 2 && i == 0:
			last, _ = strconv.ParseInt(fields[1], 10, 64)
		case len(fields) == 1 && i > 0 && lines[i-1] == "now":
			now, _ = strconv.ParseInt(fields[0], 10, 64)
		}
	}
	if now == 0 {
		return 0, fmt.Errorf("unexpected output from the edge: %q", out)
	}
	if last == 0 {
		return 0, fmt.Errorf("home has never connected")
	}
	return time.Duration(now-last) * time.Second, nil
}
