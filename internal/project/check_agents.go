package project

// The edge-side agent check (ticket CM3; S3-step3-agents.md, option A): one
// command on the shared SSH client runs a connect test from inside the edge's
// nginx container to each agent's target, so a hub's "down" can say why: the
// name isn't found, the port is closed, or the connection times out. A
// host:<port> agent that times out is the VPS firewall dropping the edge's
// bridge; preflight then shows the one INPUT rule that lets it in.
//
// The targets come from Hearthgate's config, never from the edge, and each
// passes config.CheckAgents before it is written into the command. The edge's
// answer is read as fixed tokens only; its other text is dropped, and an
// error's detail is cleaned and capped like logs.

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/remote"
)

const (
	// AgentCheckInterval is the least time between two edge agent checks.
	AgentCheckInterval = time.Minute
	// AgentCheckTimeout bounds one check. The agents are tested
	// agentCheckBatch at a time, each within agentConnectWait: 99 agents
	// take at most about 40 s.
	AgentCheckTimeout = time.Minute
	// AgentCheckMaxOutput is the most the edge may print to one check, on
	// each of standard output and standard error: set it as the client's
	// MaxOutput. A real answer is a line per agent.
	AgentCheckMaxOutput = 64 << 10
	// agentCheckBatch is how many agents are tested at once. Each test is
	// up to three processes, and edge nginx has pids_limit 64 (CB9/SR6:
	// capped at 5 to leave headroom for nginx workers on high-core VPSes).
	agentCheckBatch = 5
	// AgentCheckMaxAge is how long an agent check result stays fresh (SR6).
	AgentCheckMaxAge = 15 * time.Minute
	// agentConnectWait is the seconds each name lookup and connect may take
	// on the edge; nginx gives up on an agent after 2 s (CM1).
	agentConnectWait = 3
	// Edge text kept in an error's detail: lines, and runes per line (the
	// web UI's log line cap).
	maxDetailLines = 20
	maxDetailRunes = 400
)

// AgentReach is what the edge saw when it connected to an agent's target.
type AgentReach string

const (
	AgentUnchecked  AgentReach = ""        // no answer for this agent
	AgentReachable  AgentReach = "open"    // the target accepted the connection
	AgentNoName     AgentReach = "noname"  // the container name doesn't resolve on hearthgate-edge
	AgentPortClosed AgentReach = "closed"  // the name resolves, but nothing accepts on the port
	AgentTimedOut   AgentReach = "timeout" // no answer within agentConnectWait: dropped by a firewall
)

// AgentCheckResult is one agent's result.
type AgentCheckResult struct {
	Name  string
	Port  int    // the hubs' port, gateway:<Port>
	Host  bool   // the target is the VPS host (config.HostTarget)
	Dial  string // what the edge dialled: container:port, or config.EdgeHostIP:port
	TPort int    // the target's own port
	Reach AgentReach
}

// Why says why the agent can't be reached, or "" when it can (or wasn't
// checked).
func (r AgentCheckResult) Why() string {
	switch r.Reach {
	case AgentNoName:
		return fmt.Sprintf("the edge finds no container named %s: start it and join it to %s", strings.Split(r.Dial, ":")[0], config.EdgeNetwork)
	case AgentPortClosed:
		if r.Host {
			return fmt.Sprintf("nothing listens on port %d of the VPS host", r.TPort)
		}
		return fmt.Sprintf("the container is there, but nothing listens on port %d", r.TPort)
	case AgentTimedOut:
		if r.Host {
			return fmt.Sprintf("connecting to the VPS host on port %d timed out: its firewall drops %s", r.TPort, config.EdgeSubnet)
		}
		return fmt.Sprintf("connecting to %s timed out: a firewall drops it, or the agent doesn't answer", r.Dial)
	}
	return ""
}

// FirewallRule is the one INPUT rule that lets the edge's bridge reach a
// host:<port> agent whose test timed out, or "" for any other result.
func (r AgentCheckResult) FirewallRule() string {
	if !r.Host || r.Reach != AgentTimedOut {
		return ""
	}
	return fmt.Sprintf("sudo iptables -I INPUT -s %s -p tcp --dport %d -j ACCEPT", config.EdgeSubnet, r.TPort)
}

// UFWRule is FirewallRule for a VPS that manages its firewall with ufw.
func (r AgentCheckResult) UFWRule() string {
	if r.FirewallRule() == "" {
		return ""
	}
	return fmt.Sprintf("sudo ufw allow from %s to any port %d proto tcp", config.EdgeSubnet, r.TPort)
}

// EdgeAgents returns cfg's agents in the settings' shape.
func EdgeAgents(cfg *config.Config) []config.EdgeAgent {
	out := make([]config.EdgeAgent, 0, len(cfg.Agents))
	for _, a := range cfg.Agents {
		out = append(out, config.EdgeAgent{Name: a.Name, Target: a.Target, Port: a.Listen})
	}
	return out
}

// dial is the host and port the edge connects to for a.
func dial(a config.EdgeAgent) (host string, port int) {
	if a.Target.Host == config.HostTarget {
		return config.EdgeHostIP, a.Target.Port
	}
	return a.Target.Host, a.Target.Port
}

// agentCheckScript is the shell function each agent's test calls: $1 the
// hubs' port (the answer's key), $2 the host, $3 its port, $4 "name" when
// $2 is a container name to look up first. It prints "<port> <AgentReach>".
// busybox nc (nginx:alpine) says "timed out" only with -v; checked against
// nginx:1.30-alpine for open, closed, no name and timeout.
// nc's own message is matched here and never printed.
const agentCheckScript = `c() { if [ "$4" = name ] && ! timeout %[1]d getent hosts "$2" >/dev/null 2>&1; then echo "$1 noname"; return; fi; if e=$(nc -v -z -w %[1]d "$2" "$3" 2>&1); then echo "$1 open"; return; fi; case "$e" in *"timed out"*) echo "$1 timeout";; *) echo "$1 closed";; esac; }; `

// AgentCheckArgs returns the `docker compose` arguments that test every
// agent from the nginx container, agentCheckBatch at a time. Each agent passes
// config.CheckAgents first: a name or target outside the grammar reaches no
// command, and the whole check is refused.
func AgentCheckArgs(agents []config.EdgeAgent) (string, error) {
	if len(agents) == 0 {
		return "", fmt.Errorf("no agents to check")
	}
	if err := config.CheckAgents(agents); err != nil {
		return "", fmt.Errorf("the agents can't be checked: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, agentCheckScript, agentConnectWait)
	for i, a := range agents {
		if i > 0 && i%agentCheckBatch == 0 {
			b.WriteString("wait; ")
		}
		host, port := dial(a)
		lookup := "name"
		if a.Target.Host == config.HostTarget {
			lookup = "ip"
		}
		// host is config.EdgeHostIP or matches the container grammar
		// ([a-zA-Z0-9][a-zA-Z0-9_.-]*: no quote, space or leading '-');
		// the ports are ints.
		fmt.Fprintf(&b, "c %d %s %d %s & ", a.Port, host, port, lookup)
	}
	b.WriteString("wait")
	return "exec -T nginx sh -c '" + b.String() + "'", nil
}

// ParseAgentCheck reads the check's answer: one "<port> <reach>" line per
// agent. Only the agents' own ports and the known results count, the first
// answer for each; everything else, and anything past AgentCheckMaxOutput,
// is ignored.
func ParseAgentCheck(out string, agents []config.EdgeAgent) []AgentCheckResult {
	if len(out) > AgentCheckMaxOutput {
		out = out[:AgentCheckMaxOutput]
	}
	got := map[int]AgentReach{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		port, err := strconv.Atoi(f[0])
		if err != nil || f[0] != strconv.Itoa(port) {
			continue
		}
		switch r := AgentReach(f[1]); r {
		case AgentReachable, AgentNoName, AgentPortClosed, AgentTimedOut:
			if _, seen := got[port]; !seen {
				got[port] = r
			}
		}
	}
	res := make([]AgentCheckResult, 0, len(agents))
	for _, a := range agents {
		host, port := dial(a)
		res = append(res, AgentCheckResult{
			Name: a.Name, Port: a.Port, Host: a.Target.Host == config.HostTarget,
			Dial: host + ":" + strconv.Itoa(port), TPort: port, Reach: got[a.Port],
		})
	}
	return res
}

// CheckAgentsOnEdge runs the check for cfg's agents on the edge. Without SSH
// nothing runs. It always bounds the call with AgentCheckTimeout and, for a
// *remote.Client, caps output at AgentCheckMaxOutput so callers such as
// PreflightAgents cannot run uncapped (SR1).
func CheckAgentsOnEdge(ctx context.Context, c CheckRemote, cfg *config.Config) ([]AgentCheckResult, error) {
	if cfg.SSH == "" {
		return nil, errEdgeNoSSH
	}
	agents := EdgeAgents(cfg)
	args, err := AgentCheckArgs(agents)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, AgentCheckTimeout)
	defer cancel()
	if rc, ok := c.(*remote.Client); ok && (rc.MaxOutput <= 0 || rc.MaxOutput > AgentCheckMaxOutput) {
		limited := *rc
		limited.MaxOutput = AgentCheckMaxOutput
		c = &limited
	}
	out, err := c.Compose(ctx, args)
	if err != nil {
		return nil, err
	}
	return ParseAgentCheck(string(out), agents), nil
}

// EdgeDetail makes text from the edge, such as an error carrying its
// standard error, safe to keep: control characters gone, at most
// maxDetailLines lines of maxDetailRunes runes.
func EdgeDetail(s string) string {
	lines := strings.Split(s, "\n")
	if len(lines) > maxDetailLines {
		lines = append(lines[:maxDetailLines:maxDetailLines], "…")
	}
	for i, l := range lines {
		l = remote.Clean(l)
		if utf8.RuneCountInString(l) > maxDetailRunes {
			l = string([]rune(l)[:maxDetailRunes-1]) + "…"
		}
		lines[i] = l
	}
	return strings.Join(lines, "\n")
}

// AgentFindings turns results into findings: one per agent, with the
// firewall rule for a host agent that timed out. Unreachable agents emit
// StatusWarn so a stopped monitoring agent does not block enabling SSH (SR6).
func AgentFindings(results []AgentCheckResult) []Finding {
	var out []Finding
	for _, r := range results {
		f := Finding{Status: StatusWarn}
		switch r.Reach {
		case AgentReachable:
			f.Status, f.Message = StatusOK, fmt.Sprintf("agent %s: the edge reaches %s", r.Name, r.Dial)
		case AgentUnchecked:
			f.Status, f.Message = StatusSkip, fmt.Sprintf("agent %s: the edge gave no answer for it", r.Name)
		default:
			f.Message = fmt.Sprintf("agent %s: %s", r.Name, r.Why())
		}
		if rule := r.FirewallRule(); rule != "" {
			f.Hints = []string{
				"let the edge's bridge in on that port, on the VPS: " + rule + " (and save it with your firewall's own tool)",
				"with ufw: " + r.UFWRule(),
			}
		}
		out = append(out, f)
	}
	return out
}

// PreflightAgents runs the agent check as part of preflight: each agent's
// result as a finding, the INPUT rule under a host agent that timed out.
func PreflightAgents(ctx context.Context, c CheckRemote, cfg *config.Config, onFinding func(Finding)) []Finding {
	fs := &findings{onFinding: onFinding}
	res, err := CheckAgentsOnEdge(ctx, c, cfg)
	if err != nil {
		fs.add(Finding{Status: StatusWarn, Message: "could not test the agents from the edge", Detail: EdgeDetail(err.Error())})
		return fs.list
	}
	for _, f := range AgentFindings(res) {
		fs.add(f)
	}
	return fs.list
}

// AgentCheck is one run of the check, as AgentChecker keeps it.
type AgentCheck struct {
	At      time.Time
	Results []AgentCheckResult
	Err     string // cleaned and capped (EdgeDetail); "" when it ran
}

// FreshAt reports whether c was taken within AgentCheckMaxAge of now (SR6).
func (c AgentCheck) FreshAt(now time.Time) bool {
	if c.At.IsZero() || now.IsZero() {
		return true
	}
	d := now.Sub(c.At)
	return d >= -AgentCheckMaxAge && d <= AgentCheckMaxAge
}

// Result returns the result for the agent called name on port, if the
// check covered it.
func (c AgentCheck) Result(name string, port int) (AgentCheckResult, bool) {
	for _, r := range c.Results {
		if r.Name == name && r.Port == port {
			return r, true
		}
	}
	return AgentCheckResult{}, false
}

// ResultFor returns the result for name/port matching target ("container:port"
// or "host:port") if c is still fresh at now (SR6).
func (c AgentCheck) ResultFor(name string, port int, target string, now time.Time) (AgentCheckResult, bool) {
	if !c.FreshAt(now) {
		return AgentCheckResult{}, false
	}
	wantDial := target
	if t, err := config.ParseAgentTarget(target); err == nil {
		host, p := dial(config.EdgeAgent{Target: t})
		wantDial = host + ":" + strconv.Itoa(p)
	}
	for _, r := range c.Results {
		if r.Name == name && r.Port == port && (wantDial == "" || r.Dial == wantDial) {
			return r, true
		}
	}
	return AgentCheckResult{}, false
}

// AgentChecker runs the check at most once per AgentCheckInterval and keeps
// the last result. The zero value is ready.
type AgentChecker struct {
	mu      sync.Mutex
	started time.Time // the last run's start; zero before the first
	running bool
	last    AgentCheck
	have    bool
}

// Last returns the last finished check.
func (a *AgentChecker) Last() (AgentCheck, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.last, a.have
}

// Due reports whether a check may start at now: none is running and the
// last started at least AgentCheckInterval ago.
func (a *AgentChecker) Due(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.due(now)
}

func (a *AgentChecker) due(now time.Time) bool {
	return !a.running && (a.started.IsZero() || now.Sub(a.started) >= AgentCheckInterval || now.Before(a.started))
}

// Run checks cfg's agents on the edge if a check is due at now, and reports
// whether it ran. Without SSH nothing runs. ctx should carry the caller's
// deadline; Run adds AgentCheckTimeout.
func (a *AgentChecker) Run(ctx context.Context, c CheckRemote, cfg *config.Config, now time.Time) bool {
	if cfg == nil || cfg.SSH == "" || len(cfg.Agents) == 0 {
		return false
	}
	a.mu.Lock()
	if !a.due(now) {
		a.mu.Unlock()
		return false
	}
	a.started, a.running = now, true
	a.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, AgentCheckTimeout)
	defer cancel()
	res, err := CheckAgentsOnEdge(ctx, c, cfg)
	chk := AgentCheck{At: now, Results: res}
	if err != nil {
		chk.Err = EdgeDetail(err.Error())
	}

	a.mu.Lock()
	a.last, a.have, a.running = chk, true, false
	a.mu.Unlock()
	return true
}
