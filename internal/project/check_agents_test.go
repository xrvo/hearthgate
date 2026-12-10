package project

// CM3: the edge-side agent check.

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/remote/remotetest"
)

const agentsConfig = "edge:\n  address: 198.51.100.7\n  ssh:\n    user: me\npublish:\n  photos.example.net: app:80\n" +
	"agents:\n  beszel: {target: beszel-agent:45876, port: 45800}\n  node: {target: host:9100, port: 45801}\n"

const wantAgentArgs = `exec -T nginx sh -c '` +
	`c() { if [ "$4" = name ] && ! timeout 3 getent hosts "$2" >/dev/null 2>&1; then echo "$1 noname"; return; fi; ` +
	`if e=$(nc -v -z -w 3 "$2" "$3" 2>&1); then echo "$1 open"; return; fi; ` +
	`case "$e" in *"timed out"*) echo "$1 timeout";; *) echo "$1 closed";; esac; }; ` +
	`c 45800 beszel-agent 45876 name & c 45801 10.211.0.1 9100 ip & wait'`

func TestAgentCheckArgs(t *testing.T) {
	cfg := parse(t, agentsConfig)
	got, err := AgentCheckArgs(cfg.Agents)
	if err != nil || got != wantAgentArgs {
		t.Errorf("args (%v):\n got %s\nwant %s", err, got, wantAgentArgs)
	}
}

// Hostile or out-of-grammar agents reach no command.
func TestAgentCheckRefusesHostile(t *testing.T) {
	good := config.EdgeAgent{Name: "a", Target: config.Target{Host: "agent", Port: 80}, Port: 45800}
	for _, bad := range []config.EdgeAgent{
		{Name: "a'b", Target: good.Target, Port: 45800},
		{Name: "a", Target: config.Target{Host: "x';reboot;'", Port: 80}, Port: 45800},
		{Name: "a", Target: config.Target{Host: "-e", Port: 80}, Port: 45800},
		{Name: "a", Target: config.Target{Host: "a b", Port: 80}, Port: 45800},
		{Name: "a", Target: config.Target{Host: "agent", Port: 0}, Port: 45800},
		{Name: "a", Target: good.Target, Port: config.EdgeHashPort},
		{Name: "a", Target: good.Target, Port: 22},
	} {
		if args, err := AgentCheckArgs([]config.EdgeAgent{bad}); err == nil {
			t.Errorf("%+v accepted: %s", bad, args)
		}
	}
	dup := good
	dup.Name = "b"
	if _, err := AgentCheckArgs([]config.EdgeAgent{good, dup}); err == nil {
		t.Error("a duplicate port accepted")
	}

	cfg := &config.Settings{
		Edge:   config.EdgeSettings{Address: "198.51.100.7", SSH: &config.SSHSettings{User: "me", Dir: config.DefaultSSHDir}},
		Agents: []config.EdgeAgent{{Name: "a", Target: config.Target{Host: "x';reboot", Port: 80}, Port: 45800}},
	}
	r := &fakeRemote{}
	if _, err := CheckAgentsOnEdge(context.Background(), r, cfg); err == nil || len(r.called) != 0 {
		t.Errorf("hostile config ran %q (%v)", r.called, err)
	}
}

func TestParseAgentCheck(t *testing.T) {
	agents := parse(t, agentsConfig).Agents
	out := "45801 timeout\n45800 \x1b[2Jopen\n45800 closed\n45800 open\n45802 open\n045801 open\nnc: bad address\n45801 open\n"
	res := ParseAgentCheck(out, agents)
	if len(res) != 2 || res[0].Reach != AgentPortClosed || res[1].Reach != AgentTimedOut || !res[1].Host ||
		res[1].Dial != "10.211.0.1:9100" || res[0].Dial != "beszel-agent:45876" {
		t.Errorf("parsed %+v", res)
	}
	if res := ParseAgentCheck(strings.Repeat("x", AgentCheckMaxOutput)+"\n45800 open\n", agents); res[0].Reach != AgentUnchecked {
		t.Errorf("read past the cap: %+v", res[0])
	}
}

func TestAgentWhyAndFindings(t *testing.T) {
	agents := parse(t, agentsConfig).Agents
	res := ParseAgentCheck("45800 noname\n45801 timeout\n", agents)
	if w := res[0].Why(); !strings.Contains(w, "no container named beszel-agent") || !strings.Contains(w, "hearthgate-edge") {
		t.Errorf("noname: %s", w)
	}
	if res[0].FirewallRule() != "" {
		t.Error("a container agent got a firewall rule")
	}
	const rule = "sudo iptables -I INPUT -s 10.211.0.0/24 -p tcp --dport 9100 -j ACCEPT"
	if res[1].FirewallRule() != rule {
		t.Errorf("rule %q", res[1].FirewallRule())
	}
	got := messages(AgentFindings(res))
	for _, want := range []string{"warn agent beszel: the edge finds no container", "warn agent node: connecting to the VPS host on port 9100 timed out", rule, "sudo ufw allow from 10.211.0.0/24 to any port 9100 proto tcp"} {
		if !strings.Contains(got, want) {
			t.Errorf("findings lack %q:\n%s", want, got)
		}
	}
	for _, c := range []struct {
		out, want string
	}{
		{"45800 closed\n45801 closed\n", "nothing listens on port 45876"},
		{"45800 timeout\n45801 open\n", "connecting to beszel-agent:45876 timed out"},
	} {
		res := ParseAgentCheck(c.out, agents)
		if !strings.Contains(res[0].Why(), c.want) || res[1].FirewallRule() != "" {
			t.Errorf("%q: %s / %q", c.out, res[0].Why(), res[1].FirewallRule())
		}
	}
}

func TestPreflightRunsAgentCheck(t *testing.T) {
	cfg := parse(t, agentsConfig)
	r := &scriptRemote{run: "::docker\n29.9.3\n::compose\n2.40.1\n::running\nwireguard\nnginx\n", compose: "45800 open\n45801 timeout\n"}
	findings := PreflightEdge(context.Background(), r, cfg, nil)
	got := messages(findings)
	if len(r.called) != 2 || r.called[1] != wantAgentArgs ||
		!strings.Contains(got, "ok agent beszel") || !strings.Contains(got, "--dport 9100 -j ACCEPT") {
		t.Errorf("ran %q:\n%s", r.called, got)
	}
	// SR6: a stopped/firewalled agent emits StatusWarn, not StatusFail, so it
	// does not block turning on SSH access.
	for _, f := range findings {
		if f.Status == StatusFail {
			t.Errorf("down agent caused StatusFail in PreflightEdge: %+v", f)
		}
	}
	if !strings.Contains(r.called[0], "test -f compose.yml") {
		t.Errorf("preflight looks for the wrong compose file: %s", r.called[0])
	}
	// Without a running nginx, no agent check.
	r = &scriptRemote{run: "::docker\n29.9.3\n::compose\n2.40.1\n::running\n"}
	PreflightEdge(context.Background(), r, cfg, nil)
	if len(r.called) != 1 {
		t.Errorf("ran %q", r.called)
	}
	// A failure's detail is cleaned and capped.
	r = &scriptRemote{run: "::docker\n29.9.3\n::compose\n2.40.1\n::running\nnginx\n", err: errors.New("exit 1\x1b[31m " + strings.Repeat("y", 1000) + strings.Repeat("\nz", 50))}
	fs := PreflightEdge(context.Background(), r, cfg, nil)
	d := fs[len(fs)-1].Detail
	if strings.Contains(d, "\x1b") || len(strings.Split(d, "\n")) > maxDetailLines+1 || len(d) > 2000 {
		t.Errorf("detail not cleaned or capped: %q", d)
	}
}

// scriptRemote answers Run and Compose separately.
type scriptRemote struct {
	run, compose string
	err          error // Compose's
	called       []string
}

func (f *scriptRemote) Run(_ context.Context, script string, _ io.Reader) ([]byte, error) {
	f.called = append(f.called, script)
	return []byte(f.run), nil
}

func (f *scriptRemote) Compose(_ context.Context, args string) ([]byte, error) {
	f.called = append(f.called, args)
	return []byte(f.compose), f.err
}

func TestAgentCheckerOncePerMinute(t *testing.T) {
	cfg := parse(t, agentsConfig)
	r := &fakeRemote{out: "45800 open\n45801 closed\n"}
	var a AgentChecker
	t0 := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	if !a.Run(context.Background(), r, cfg, t0) {
		t.Fatal("first check didn't run")
	}
	for _, d := range []time.Duration{time.Second, 59 * time.Second} {
		if a.Run(context.Background(), r, cfg, t0.Add(d)) {
			t.Errorf("ran again after %v", d)
		}
	}
	if !a.Run(context.Background(), r, cfg, t0.Add(time.Minute)) || len(r.called) != 2 {
		t.Errorf("ran %d times", len(r.called))
	}
	last, ok := a.Last()
	if res, found := last.ResultFor("node", 45801, "", t0.Add(time.Minute)); !ok || !found || res.Reach != AgentPortClosed || last.Err != "" {
		t.Errorf("last = %+v", last)
	}

	// Without SSH nothing runs.
	noSSH := parse(t, "edge: {address: 198.51.100.7}\npublish: {photos.example.net: app:80}\nagents: {beszel: {target: beszel-agent:1, port: 45800}}\n")
	r = &fakeRemote{}
	var b AgentChecker
	if b.Run(context.Background(), r, noSSH, t0) || len(r.called) != 0 {
		t.Errorf("ran without SSH: %q", r.called)
	}
	if _, err := CheckAgentsOnEdge(context.Background(), r, noSSH); err == nil || len(r.called) != 0 {
		t.Error("CheckAgentsOnEdge ran without SSH")
	}
}

// Over remotetest's fake VPS: the exact command, run on the shared client.
func TestAgentCheckOverSSH(t *testing.T) {
	keys := t.TempDir()
	known := filepath.Join(keys, "known_hosts")
	remotetest.WriteClientKey(t, keys)
	srv := remotetest.New(t, func(cmd string, _ io.Reader, stdout, _ io.Writer) int {
		io.WriteString(stdout, "45800 noname\n45801 timeout\n")
		return 0
	}, remotetest.Options{})
	srv.WriteKnownHosts(t, known, nil)
	cfg := parse(t, agentsConfig)
	_, host, _ := strings.Cut(srv.Target("me"), "@")
	cfg.Edge.SSH = &config.SSHSettings{User: "me", Host: host, Port: srv.Port, Dir: "hearthgate-edge"}
	c := (&Project{Dir: t.TempDir()}).Client(cfg, KeySource{KeyDir: keys, KnownHosts: known}, nil)
	c.MaxOutput = AgentCheckMaxOutput
	t.Cleanup(c.Disconnect)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := CheckAgentsOnEdge(ctx, c, cfg)
	if err != nil || len(res) != 2 || res[0].Reach != AgentNoName || res[1].FirewallRule() == "" {
		t.Fatalf("%+v %v", res, err)
	}
	if cmds := srv.Commands(); len(cmds) != 1 || cmds[0] != `cd "hearthgate-edge" && docker compose `+wantAgentArgs {
		t.Errorf("ran %q", cmds)
	}
}

// Edge nginx has pids_limit 64: the tests run agentCheckBatch at a time.
func TestAgentCheckBatches(t *testing.T) {
	var agents []config.EdgeAgent
	for i := range 25 {
		agents = append(agents, config.EdgeAgent{Name: "a" + strconv.Itoa(i), Target: config.Target{Host: "agent", Port: 80}, Port: 45800 + i})
	}
	args, err := AgentCheckArgs(agents)
	wantWaits := (len(agents) - 1) / agentCheckBatch
	if err != nil || strings.Count(args, " & wait; c ") != wantWaits || !strings.HasSuffix(args, "& wait'") || strings.Count(args, " & ") != 25 {
		t.Errorf("args (%v): %s", err, args)
	}
}

// SR6: ResultFor checks target match (including host:<port> -> EdgeHostIP:<port>)
// and rejects stale checks older than AgentCheckMaxAge.
func TestAgentCheckResultForTargetAndAge(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	chk := AgentCheck{
		At: t0,
		Results: []AgentCheckResult{
			{Name: "beszel", Port: 45800, Dial: "beszel-agent:45876", TPort: 45876, Reach: AgentPortClosed},
			{Name: "node", Port: 45801, Host: true, Dial: config.EdgeHostIP + ":9100", TPort: 9100, Reach: AgentTimedOut},
		},
	}
	if _, ok := chk.ResultFor("beszel", 45800, "beszel-agent:45876", t0.Add(time.Minute)); !ok {
		t.Error("matching target and fresh age rejected")
	}
	if _, ok := chk.ResultFor("node", 45801, "host:9100", t0.Add(time.Minute)); !ok {
		t.Error("matching host:<port> target rejected")
	}
	if _, ok := chk.ResultFor("beszel", 45800, "other-agent:45876", t0.Add(time.Minute)); ok {
		t.Error("changed target matched stale Result")
	}
	if _, ok := chk.ResultFor("beszel", 45800, "beszel-agent:45876", t0.Add(AgentCheckMaxAge+time.Second)); ok {
		t.Error("expired check matched ResultFor")
	}
}

// SR1: CheckAgentsOnEdge caps output at AgentCheckMaxOutput even when the
// caller (such as PreflightAgents) passed a *remote.Client with MaxOutput 0,
// without mutating the caller's Client.
func TestCheckAgentsOnEdgeCapsMaxOutput(t *testing.T) {
	keys := t.TempDir()
	known := filepath.Join(keys, "known_hosts")
	remotetest.WriteClientKey(t, keys)
	srv := remotetest.New(t, func(cmd string, _ io.Reader, stdout, _ io.Writer) int {
		chunk := strings.Repeat("A", 16<<10)
		for range 16 {
			if _, err := io.WriteString(stdout, chunk); err != nil {
				return 1
			}
		}
		return 0
	}, remotetest.Options{})
	srv.WriteKnownHosts(t, known, nil)
	cfg := parse(t, agentsConfig)
	_, host, _ := strings.Cut(srv.Target("me"), "@")
	cfg.Edge.SSH = &config.SSHSettings{User: "me", Host: host, Port: srv.Port, Dir: "hearthgate-edge"}
	c := (&Project{Dir: t.TempDir()}).Client(cfg, KeySource{KeyDir: keys, KnownHosts: known}, nil)
	t.Cleanup(c.Disconnect)
	if c.MaxOutput != 0 {
		t.Fatalf("expected default MaxOutput 0, got %d", c.MaxOutput)
	}
	if _, err := CheckAgentsOnEdge(context.Background(), c, cfg); !errors.Is(err, remote.ErrTooMuchOutput) {
		t.Fatalf("err = %v, want ErrTooMuchOutput", err)
	}
	if c.MaxOutput != 0 {
		t.Errorf("caller's MaxOutput mutated to %d", c.MaxOutput)
	}
}
