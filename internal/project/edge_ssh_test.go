package project

// CH3: the edge poll, logs, controls and ProbeHome over CH1's shared client,
// against remotetest's fake VPS: the S3 stack's names, the exact commands,
// cleaned edge text, and one SSH login for all of them.

import (
	"context"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/remote/remotetest"
)

// s3PollAnswer is an S3 edge's answer to EdgePollScript.
const s3PollAnswer = "::files\n" +
	"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  compose.yml\n" +
	"::running\nwireguard\nnginx\n" +
	"::tunnel\nKEY=\t1700000000\nnow\n1700000042\n" +
	"::containers\n" +
	"wireguard true 2026-12-01T10:00:00Z 0 lscr.io/linuxserver/wireguard:1.0.20250521\n" +
	"nginx true 2026-12-01T10:00:01Z 1 nginx:1.29-alpine\n" +
	"tunnel true 2026-12-01T10:00:00Z 0 old:1\n" + // the pre-S3 name is not a service
	"::loadavg\n0.10 0.20 0.30 1/100 42\n"

func TestEdgeOpsOverSharedClient(t *testing.T) {
	keys := t.TempDir()
	known := filepath.Join(keys, "known_hosts")
	remotetest.WriteClientKey(t, keys)
	srv := remotetest.New(t, func(cmd string, _ io.Reader, stdout, _ io.Writer) int {
		switch {
		case strings.Contains(cmd, "echo ::containers"):
			io.WriteString(stdout, s3PollAnswer)
		case strings.Contains(cmd, " logs "):
			io.WriteString(stdout, "nginx-1  | plain\nnginx-1  | \x1b[31mred\x1b[0m \x1b]0;pwned\x07title\n")
		case strings.Contains(cmd, "exec -T wireguard sh -c 'for p"):
			io.WriteString(stdout, "22 closed\n53 closed\n80 open\n443 open\n2019 closed\n45899 closed\n")
		default:
			io.WriteString(stdout, " Container hearthgate-edge-nginx-1  Started\n")
		}
		return 0
	}, remotetest.Options{})
	srv.WriteKnownHosts(t, known, nil)

	_, host, _ := strings.Cut(srv.Target("me"), "@")
	cfg := &config.Settings{Edge: config.EdgeSettings{Address: host, SSH: &config.SSHSettings{User: "me", Port: srv.Port, Dir: "hearthgate-edge"}}}
	p := &Project{Dir: t.TempDir()}
	c := p.Client(cfg, KeySource{KeyDir: keys, KnownHosts: known}, nil)
	t.Cleanup(c.Disconnect)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// The poll.
	st, err := PollEdge(ctx, c, cfg, []string{"compose.yml", "nginx/nginx.conf"})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Installed || !st.Running["wireguard"] || !st.Running["nginx"] || len(st.Containers) != 2 ||
		st.Containers[0].Service != "wireguard" || st.Containers[1].Service != "nginx" || st.Containers[1].Restarts != 1 ||
		st.Containers[0].Image != "lscr.io/linuxserver/wireguard:1.0.20250521" || len(st.Files) != 1 || !st.HasLoad {
		t.Errorf("poll = %+v", st)
	}
	if age, err := st.HandshakeAge(); err != nil || age != 42*time.Second {
		t.Errorf("handshake age %v, %v", age, err)
	}

	// Start, stop, restart, logs.
	var events []Event
	rec := Progress(func(e Event) { events = append(events, e) })
	for _, op := range []func(context.Context, *config.Settings, Progress) error{
		func(ctx context.Context, cfg *config.Settings, p Progress) error { return EdgeUp(ctx, c, cfg, p) },
		func(ctx context.Context, cfg *config.Settings, p Progress) error { return EdgeDown(ctx, c, cfg, p) },
		func(ctx context.Context, cfg *config.Settings, p Progress) error { return EdgeRestart(ctx, c, cfg, p) },
		func(ctx context.Context, cfg *config.Settings, p Progress) error {
			return EdgeLogs(ctx, c, cfg, "nginx", 50, false, p)
		},
	} {
		if err := op(ctx, cfg, rec); err != nil {
			t.Fatal(err)
		}
	}
	var logs []string
	for _, e := range events {
		if e.Step == "edge-logs" && e.Kind == EventLog && e.Edge {
			logs = append(logs, e.Text)
		}
	}
	if len(logs) != 2 || strings.ContainsAny(strings.Join(logs, ""), "\x1b\x07") || !strings.Contains(logs[1], "red") {
		t.Errorf("log lines not cleaned: %q", logs)
	}

	// Hostile log arguments run nothing. (Commands forgets what it returns.)
	cmds := srv.Commands()
	for _, bad := range []struct {
		svc  string
		tail int
	}{{"tunnel", 5}, {"proxy", 5}, {"nginx; reboot", 5}, {"nginx", -1}, {"nginx", MaxLogTail + 1}} {
		if err := EdgeLogs(ctx, c, cfg, bad.svc, bad.tail, false, nil); err == nil {
			t.Errorf("logs %q %d accepted", bad.svc, bad.tail)
		}
	}
	if n := len(srv.Commands()); n != 0 {
		t.Errorf("hostile log arguments ran %d commands", n)
	}

	// ProbeHome: 443 and 80 answer, nothing else.
	for _, f := range ProbeHome(ctx, c, cfg, nil) {
		if f.Status != StatusOK {
			t.Errorf("probe: %s %s", f.Status, f.Message)
		}
	}

	const in = `cd "hearthgate-edge" && docker compose `
	want := []string{
		"", // the poll, checked below
		in + "up -d --remove-orphans 2>&1",
		in + "stop 2>&1",
		in + "restart 2>&1",
		in + "logs --no-color --tail 50 nginx 2>&1",
		in + `exec -T wireguard sh -c 'for p in 22 53 80 443 2019 45899; do if nc -z -w 3 10.210.0.2 $p >/dev/null 2>&1; then echo "$p open"; else echo "$p closed"; fi; done'`,
	}
	cmds = append(cmds, srv.Commands()...)
	if len(cmds) != len(want) {
		t.Fatalf("ran %d commands, want %d:\n%s", len(cmds), len(want), strings.Join(cmds, "\n---\n"))
	}
	if poll, _ := EdgePollScript("hearthgate-edge", []string{"compose.yml", "nginx/nginx.conf"}); cmds[0] != poll {
		t.Errorf("poll ran:\n%s", cmds[0])
	}
	for i := 1; i < len(want); i++ {
		if cmds[i] != want[i] {
			t.Errorf("command %d:\n got %s\nwant %s", i, cmds[i], want[i])
		}
	}
	// One shared connection for all of it (CH1).
	if n := srv.Logins(); n != 1 {
		t.Errorf("%d logins, want 1 shared connection", n)
	}
}
