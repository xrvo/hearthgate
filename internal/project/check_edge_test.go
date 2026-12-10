package project

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// fakeRemote answers Run and Compose with fixed output, and records what it
// was asked.
type fakeRemote struct {
	out    string
	err    error
	called []string
}

func (f *fakeRemote) Run(_ context.Context, script string, _ io.Reader) ([]byte, error) {
	f.called = append(f.called, script)
	return []byte(f.out), f.err
}

func (f *fakeRemote) Compose(_ context.Context, args string) ([]byte, error) {
	f.called = append(f.called, args)
	return []byte(f.out), f.err
}

const sshConfig = "edge:\n  address: 198.51.100.7\n  ssh:\n    user: me\npublish:\n  photos.example.net: app:80\nagents:\n  beszel:\n    target: beszel-agent:45876\n    port: 45876\n"

func messages(fs []Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(string(f.Status) + " " + f.Message + "\n")
		for _, h := range f.Hints {
			b.WriteString("  - " + h + "\n")
		}
	}
	return b.String()
}

func TestPreflightEdge(t *testing.T) {
	cfg := parse(t, sshConfig)
	run := func(out string, err error) []Finding {
		r := &fakeRemote{out: out, err: err}
		var streamed int
		fs := PreflightEdge(context.Background(), r, cfg, func(Finding) { streamed++ })
		if streamed != len(fs) || len(r.called) == 0 || !strings.Contains(r.called[0], `cd "hearthgate" `) { // CH2: nginx running adds the agent check
			t.Errorf("streamed %d of %d, ran %q", streamed, len(fs), r.called)
		}
		for _, f := range fs {
			if f.Hop != HopNone || f.Hostname != "" {
				t.Errorf("a preflight finding with a hop: %+v", f)
			}
		}
		return fs
	}

	fs := run("", errors.New("ssh: connect to host\nrefused"))
	if len(fs) != 1 || fs[0].Status != StatusFail || fs[0].Message != "the VPS is not ready (me@198.51.100.7)" || fs[0].Detail != "ssh: connect to host\nrefused" {
		t.Errorf("unreachable: %+v", fs)
	}

	fs = run("::docker\n29.9.3\n::compose\nv2.40.1\n::running\n::listen\ntcp 0.0.0.0:22\n", nil)
	if got := messages(fs); got != "ok ssh to me@198.51.100.7 works\nok Docker 29.9.3 and Compose v2.40.1 on the VPS\nok ports 443/tcp, 80/tcp, 51820/udp are free on the VPS\n" {
		t.Errorf("ready:\n%s", got)
	}

	fs = run("::docker\n29.9.3\n::compose\n2.16.0\x1b[2J\n::running\n::listen\ntcp [::]:443\nudp *:51820\n", nil)
	got := messages(fs)
	for _, want := range []string{
		"fail Compose 2.16.0[2J on the VPS is too old; Hearthgate needs 2.17 or newer",
		"fail 2 ports already in use on the VPS by another program: 443/tcp, 51820/udp",
		"grep -E ':(443|51820) '",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("old compose, busy ports lack %q:\n%s", want, got)
		}
	}

	fs = run("::docker\n29.9.3\n::compose\n2.40.1\n::running\nwireguard\nnginx\n::listen\ntcp [::]:443\nudp *:51820\n", nil)
	if got := messages(fs); !strings.Contains(got, "ok the edge is already running there") || strings.Contains(got, "fail") {
		t.Errorf("edge running:\n%s", got)
	}
	// CH2: a port is held by the edge only when the service that publishes
	// it runs.
	fs = run("::docker\n29.9.3\n::compose\n2.40.1\n::running\nwireguard\n::listen\nudp *:51820\n", nil)
	if got := messages(fs); !strings.Contains(got, "ok ports 443/tcp, 80/tcp, 51820/udp are free on the VPS or held by the edge") || strings.Contains(got, "fail") {
		t.Errorf("wireguard running:\n%s", got)
	}
	fs = run("::docker\n29.9.3\n::compose\n2.40.1\n::running\nwireguard\n::listen\ntcp [::]:443\nudp *:51820\n", nil)
	if got := messages(fs); !strings.Contains(got, "fail 1 port already in use on the VPS by another program: 443/tcp") {
		t.Errorf("443 held while nginx is stopped:\n%s", got)
	}
	fs = run("::docker\n29.9.3\n::compose\n2.40.1\n::running\n", nil)
	if f := fs[len(fs)-1]; f.Status != StatusSkip || !strings.Contains(f.Message, "no ss or netstat") {
		t.Errorf("no port listing: %+v", f)
	}
}

// CH2: an edge directory that fails the ssh.dir grammar never reaches the
// VPS's shell.
func TestPreflightEdgeRefusesABadDir(t *testing.T) {
	cfg := parse(t, sshConfig)
	for _, dir := range []string{`x"; rm -rf ~; "`, "$(id)", "../etc", "-rf", "a b", "a`b`", ""} {
		cfg.Edge.SSH.Dir = dir
		r := &fakeRemote{out: "::docker\n29.9.3\n"}
		fs := PreflightEdge(context.Background(), r, cfg, nil)
		if len(r.called) != 0 || len(fs) != 1 || fs[0].Status != StatusFail {
			t.Errorf("dir %q: ran %q, found %+v", dir, r.called, fs)
		}
	}
}

func TestParsePreflight(t *testing.T) {
	p := ParsePreflight("::docker\n29.9.3\n::compose\nv2.40.1\n::running\nwireguard\n::listen\ntcp [::]:443\nudp *:51820\n")
	if p.Docker != "29.9.3" || p.Compose != "v2.40.1" || !p.Running["wireguard"] || !p.CanList || !p.Listening["tcp:443"] || !p.Listening["udp:51820"] {
		t.Errorf("preflight = %+v", p)
	}
	if !ComposeTooOld("v2.16.9") || ComposeTooOld("2.17.0") || ComposeTooOld("dev") {
		t.Error("ComposeTooOld disagrees with 2.17")
	}
}

func TestProbeHome(t *testing.T) {
	cfg := parse(t, sshConfig)
	probe := func(out string, err error) []Finding {
		r := &fakeRemote{out: out, err: err}
		fs := ProbeHome(context.Background(), r, cfg, nil)
		if len(r.called) != 1 || !strings.HasPrefix(r.called[0], "exec -T wireguard sh -c '") ||
			!strings.Contains(r.called[0], "for p in 22 53 80 443 2019 45876 45899;") || !strings.Contains(r.called[0], " 10.210.0.2 ") {
			t.Errorf("probe command: %q", r.called)
		}
		return fs
	}

	fs := probe("", errors.New("exec failed"))
	if len(fs) != 1 || fs[0].Status != StatusFail || fs[0].Detail != "exec failed" {
		t.Errorf("failed probe: %+v", fs)
	}

	fs = probe("22 closed\n53 closed\n80 open\n443 open\n2019 closed\n45876 closed\n45899 closed\n", nil)
	if len(fs) != 7 || strings.Contains(messages(fs), "fail") {
		t.Errorf("sealed home:\n%s", messages(fs))
	}
	for _, f := range fs {
		if want := map[bool]Hop{true: HopGateway, false: HopNone}[strings.Contains(f.Message, "gateway on")]; f.Hop != want {
			t.Errorf("hop of %q = %q, want %q", f.Message, f.Hop, want)
		}
	}

	fs = probe("22 open\n53 closed\n80 closed\n443 closed\n2019 closed\n", nil)
	got := messages(fs)
	for _, want := range []string{
		"fail home port 22 is OPEN to the edge",
		"--force-recreate",
		"fail edge cannot reach the home gateway on 443",
		"fail edge cannot reach the home gateway on 80",
		"fail port 45876: no probe result",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("leaky home lacks %q:\n%s", want, got)
		}
	}
	// CB10/CE1: passes only when 443 and 80 answer and nothing else does.
	for _, tc := range []struct{ out, want string }{
		{"22 closed\n53 closed\n80 closed\n443 open\n2019 closed\n45876 closed\n45899 closed\n", "fail edge cannot reach the home gateway on 80"},
		{"22 closed\n53 closed\n80 open\n443 closed\n2019 closed\n45876 closed\n45899 closed\n", "fail edge cannot reach the home gateway on 443"},
		{"22 closed\n53 closed\n80 open\n443 open\n2019 closed\n45876 closed\n45899 open\n", "fail home port 45899 is OPEN to the edge"},
		{"22 closed\n53 closed\n80 open\n443 open\n2019 closed\n45876 open\n45899 closed\n", "fail home port 45876 is OPEN to the edge"},
	} {
		if got := messages(probe(tc.out, nil)); !strings.Contains(got, tc.want) {
			t.Errorf("%q: lacks %q:\n%s", tc.out, tc.want, got)
		}
	}

	// An agent port outside 1–65535 (config refuses it; this keeps an
	// unchecked one off the shell line) is not probed.
	bad := parse(t, sshConfig)
	bad.Agents[0].Port = -1
	bad.Agents = append(bad.Agents, bad.Agents[0])
	bad.Agents[1].Port = 70000
	r := &fakeRemote{}
	ProbeHome(context.Background(), r, bad, nil)
	if len(r.called) != 1 || !strings.Contains(r.called[0], "for p in 22 53 80 443 2019 45899;") {
		t.Errorf("probe with bad agent ports: %q", r.called)
	}

	if got := ParseHomeProbe("22 closed\nnoise line here\n443 open\n"); len(got) != 2 || got[443] != "open" {
		t.Errorf("ParseHomeProbe = %v", got)
	}
}

func TestTunnel(t *testing.T) {
	age, err := ParseHandshakeAge("abcKEY=\t1700000000\nnow\n1700000200\n")
	if err != nil || age != 200*time.Second || age <= MaxHandshakeAge {
		t.Errorf("age = %v, err = %v", age, err)
	}
	if _, err := ParseHandshakeAge("abcKEY=\t0\nnow\n1700000042\n"); err == nil || !strings.Contains(err.Error(), "never connected") {
		t.Errorf("never connected: %v", err)
	}
	hints := strings.Join(TunnelHints(parse(t, sshConfig)), "\n")
	for _, want := range []string{"docker compose up -d", "open 51820/udp", "edge.address (198.51.100.7)"} { // CB1: no rotate hint
		if !strings.Contains(hints, want) {
			t.Errorf("tunnel hints lack %q:\n%s", want, hints)
		}
	}
}
