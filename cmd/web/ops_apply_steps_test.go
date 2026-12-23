package main

import (
	"context"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/remote/remotetest"
	"golang.org/x/crypto/ssh"
)

// stepEvents collects what a step emits.
type stepEvents struct {
	mu sync.Mutex
	ev []project.Event
}

func (l *stepEvents) progress() project.Progress {
	return func(e project.Event) {
		l.mu.Lock()
		l.ev = append(l.ev, e)
		l.mu.Unlock()
	}
}

func (l *stepEvents) events() []project.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.ev)
}

// logs is the text of the log lines, in order.
func (l *stepEvents) logs() []string {
	var out []string
	for _, e := range l.events() {
		if e.Kind == project.EventLog {
			out = append(out, e.Text)
		}
	}
	return out
}

// steps is the keys of the steps started, in order.
func (l *stepEvents) steps() []string {
	var out []string
	for _, e := range l.events() {
		if e.Kind == project.EventStep {
			out = append(out, e.Step)
		}
	}
	return out
}

// findings counts the findings reported under each step.
func (l *stepEvents) findings() map[string]int {
	out := map[string]int{}
	for _, e := range l.events() {
		if e.Kind == project.EventFinding && e.Finding != nil {
			out[e.Step]++
		}
	}
	return out
}

// gatewayStore is a monitor.Reader whose newest probe round is old until
// it has been asked fresh times, and then at fresh.
type gatewayStore struct {
	monitor.Reader
	mu         sync.Mutex
	old, fresh time.Time
	freshAfter int // calls that see old; -1 for never fresh
	calls      int
}

func (s *gatewayStore) LatestGateway() (monitor.GatewaySample, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if s.freshAfter >= 0 && s.calls > s.freshAfter {
		return monitor.GatewaySample{At: s.fresh}, true
	}
	return monitor.GatewaySample{At: s.old}, true
}

func (s *gatewayStore) asked() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// shortReloadWaits sets Apply's home wait and its poll for the test.
func shortReloadWaits(t *testing.T, wait, tick time.Duration) {
	t.Helper()
	oldWait, oldTick := homeReloadWait, homeReloadTick
	homeReloadWait, homeReloadTick = wait, tick
	t.Cleanup(func() { homeReloadWait, homeReloadTick = oldWait, oldTick })
}

const (
	reloadFirst   = "Caddy loads caddy.json by itself."
	reloadProbed  = "Hearthgate has probed the path since the write."
	reloadNoProbe = "No probe has run since the write; carrying on."
)

// Without the store, Apply waits one interval and says only that Caddy
// loads its file.
func TestWaitHomeReloadWithoutStore(t *testing.T) {
	shortReloadWaits(t, 20*time.Millisecond, time.Hour)
	var l stepEvents
	start := time.Now()
	waitHomeReload(context.Background(), &opsState{s: &server{}}, start, l.progress())
	took := time.Since(start)
	if took < 20*time.Millisecond || took > 2*time.Second {
		t.Errorf("waited %v, want one interval (20ms)", took)
	}
	if got := l.logs(); !slices.Equal(got, []string{reloadFirst}) {
		t.Errorf("logged %q", got)
	}
	for _, e := range l.events() {
		if e.Step != stepHome {
			t.Errorf("event on step %q", e.Step)
		}
	}
}

// With the store, a probe round that started after the write ends the wait
// at once; rounds from before it don't.
func TestWaitHomeReloadSeesAProbeRound(t *testing.T) {
	shortReloadWaits(t, time.Hour, time.Millisecond)
	since := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	st := &gatewayStore{old: since, fresh: since.Add(time.Second), freshAfter: 3} // At == since is not after it
	var l stepEvents
	start := time.Now()
	waitHomeReload(context.Background(), &opsState{s: &server{store: st}}, since, l.progress())
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("waited %v for a round that was there", took)
	}
	if n := st.asked(); n != 4 {
		t.Errorf("asked the store %d times, want 4 (three old rounds, then the new one)", n)
	}
	if got := l.logs(); !slices.Equal(got, []string{reloadFirst, reloadProbed}) {
		t.Errorf("logged %q", got)
	}
}

// With the store and no round since the write, Apply carries on after
// three intervals.
func TestWaitHomeReloadCarriesOnWithoutARound(t *testing.T) {
	shortReloadWaits(t, 5*time.Millisecond, time.Millisecond)
	since := time.Now()
	st := &gatewayStore{old: since.Add(-time.Minute), freshAfter: -1}
	var l stepEvents
	start := time.Now()
	waitHomeReload(context.Background(), &opsState{s: &server{store: st}}, since, l.progress())
	took := time.Since(start)
	if took < 15*time.Millisecond || took > 2*time.Second {
		t.Errorf("waited %v, want three intervals (15ms)", took)
	}
	if st.asked() < 2 {
		t.Errorf("asked the store %d times: the tick doesn't poll it", st.asked())
	}
	if got := l.logs(); !slices.Equal(got, []string{reloadFirst, reloadNoProbe}) {
		t.Errorf("logged %q", got)
	}
}

// A cancelled operation stops the wait, with or without the store, and
// says nothing more.
func TestWaitHomeReloadStopsWhenCancelled(t *testing.T) {
	shortReloadWaits(t, time.Hour, time.Hour)
	for name, store := range map[string]monitor.Reader{
		"no store": nil,
		"store":    &gatewayStore{freshAfter: -1},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			go func() {
				time.Sleep(5 * time.Millisecond)
				cancel()
			}()
			defer cancel()
			var l stepEvents
			start := time.Now()
			waitHomeReload(ctx, &opsState{s: &server{store: store}}, time.Now(), l.progress())
			if took := time.Since(start); took > 2*time.Second {
				t.Errorf("took %v to stop", took)
			}
			if got := l.logs(); !slices.Equal(got, []string{reloadFirst}) {
				t.Errorf("logged %q", got)
			}
		})
	}
}

// fakeLookup replaces the checks' DNS lookup with one that answers every
// name with addr, and returns the names asked.
func fakeLookup(t *testing.T, addr string) func() []string {
	t.Helper()
	var mu sync.Mutex
	var asked []string
	old := checksLookup
	checksLookup = func(_ context.Context, host string) ([]string, error) {
		mu.Lock()
		asked = append(asked, host)
		mu.Unlock()
		return []string{addr}, nil
	}
	t.Cleanup(func() { checksLookup = old })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(asked)
	}
}

// checksConfig is the edge harness's settings with the edge at loopback,
// which CheckTLS refuses to dial: the endpoints check fails at once and
// never reaches the network.
func checksConfig(t *testing.T, e *edgeHarness) *config.Settings {
	t.Helper()
	cfg, err := readConfig(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Edge.Address = "127.0.0.1"
	return cfg
}

// Without SSH, the checks are DNS, through the lookup given, and the public
// endpoints.
func TestRunChecksWithoutSSH(t *testing.T) {
	e := newEdgeHarness(t, false)
	asked := fakeLookup(t, "127.0.0.1")
	cfg := checksConfig(t, e)
	var l stepEvents
	start := time.Now()
	runChecks(context.Background(), cfg, nil, l.progress())
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the checks took %v", took)
	}
	if got := l.steps(); !slices.Equal(got, []string{"dns", "endpoints"}) {
		t.Errorf("steps %q", got)
	}
	if got := asked(); !slices.Equal(got, []string{"photos.example.net"}) {
		t.Errorf("looked up %q", got)
	}
	if got := l.findings(); got["dns"] != 1 || got["endpoints"] != 1 || len(got) != 2 {
		t.Errorf("findings by step %v", got)
	}
}

// fakeVPS starts an SSH server standing in for the VPS, with Hearthgate's
// key authorized and its host key trusted, and points the SSH client at it.
func (e *edgeHarness) fakeVPS(t *testing.T, h remotetest.Handler) *remotetest.Server {
	t.Helper()
	return e.fakeVPSOpt(t, h, remotetest.Options{})
}

func (e *edgeHarness) fakeVPSOpt(t *testing.T, h remotetest.Handler, opt remotetest.Options) *remotetest.Server {
	t.Helper()
	k, err := e.s.readDeployKey()
	if err != nil {
		t.Fatal(err)
	}
	authorized, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Line))
	if err != nil {
		t.Fatal(err)
	}
	opt.Authorized = authorized
	srv := remotetest.New(t, h, opt)
	line := remote.HostKeyLine("198.51.100.7", 22, srv.HostKey) + "\n"
	if err := writeFileAtomic(e.s.state, fileKnownHosts, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	old := remote.DialContext
	remote.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "198.51.100.7:22" {
			t.Errorf("dialled %s", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port)))
	}
	t.Cleanup(func() {
		remote.DialContext = old
		(&remote.Client{Target: edgeTestTarget, Port: 22}).Disconnect()
	})
	return srv
}

// With SSH, the checks also probe the home firewall from the edge.
func TestRunChecksWithSSH(t *testing.T) {
	e := newEdgeHarness(t, true)
	srv := e.fakeVPS(t, func(cmd string, _ io.Reader, stdout, _ io.Writer) int {
		if strings.Contains(cmd, "nc -z") {
			io.WriteString(stdout, "22 closed\n53 closed\n80 open\n443 open\n")
		}
		return 0
	})
	fakeLookup(t, "127.0.0.1")
	sshCfg, err := readConfig(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	c := e.s.client(sshCfg)
	cfg := checksConfig(t, e)
	var l stepEvents
	start := time.Now()
	runChecks(context.Background(), cfg, c, l.progress())
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the checks took %v", took)
	}
	if got := l.steps(); !slices.Equal(got, []string{"dns", "endpoints", "home-firewall"}) {
		t.Errorf("steps %q", got)
	}
	if got := l.findings(); got["home-firewall"] == 0 {
		t.Errorf("no home-firewall findings: %v %v", got, l.events())
	}
	if cmds := srv.Commands(); len(cmds) != 1 || !strings.Contains(cmds[0], "nc -z") {
		t.Errorf("ran %q", cmds)
	}
}

// POST /edge/status asks the edge over SSH; an edge that reports a problem
// ends the operation failed, with the count.
func TestEdgeStatusPostReportsProblems(t *testing.T) {
	e := newEdgeHarness(t, true)
	srv := e.fakeVPS(t, func(cmd string, _ io.Reader, stdout, _ io.Writer) int {
		if strings.Contains(cmd, "echo ::running") {
			io.WriteString(stdout, "::absent\n")
		}
		return 0
	})
	e.s.edge().steps.query = defaultEdgeSteps().query

	r := e.postOp("/edge/status", nil)
	if r.Kind != "edge-status" {
		t.Fatalf("ran %q", r.Kind)
	}
	if r.OK || !r.Result.Failed || r.Fails < 1 {
		t.Fatalf("an edge with no bundle didn't fail: %+v %v", r.Result, r.Lines)
	}
	if want := "The edge has " + plural(r.Fails, "problem"); r.Result.FailTitle != want {
		t.Errorf("fail title %q, want %q", r.Result.FailTitle, want)
	}
	if cmds := srv.Commands(); len(cmds) != 1 || !strings.Contains(cmds[0], "echo ::running") {
		t.Errorf("ran %q", cmds)
	}
	es := e.s.edge()
	es.mu.Lock()
	st := es.status
	es.mu.Unlock()
	fails := 0
	if st != nil {
		for _, f := range st.Findings {
			if f.Status == project.StatusFail {
				fails++
			}
		}
	}
	if st == nil || fails != r.Fails {
		t.Errorf("the page keeps %+v, want %d failures", st, r.Fails)
	}
}

func TestKickAfterApplyGateway(t *testing.T) {
	ctl := &fake.Control{}
	s := &server{control: ctl}
	s.kickAfterApply(false)
	if got := ctl.Kicks(); !slices.Equal(got, []monitor.Source{monitor.SourceProbe}) {
		t.Fatalf("kickAfterApply(false) = %v, want [probe]", got)
	}
	ctl2 := &fake.Control{}
	s2 := &server{control: ctl2}
	s2.kickAfterApply(true)
	if got := ctl2.Kicks(); !slices.Equal(got, []monitor.Source{monitor.SourceProbe, monitor.SourceGateway, monitor.SourceEdge}) {
		t.Fatalf("kickAfterApply(true) = %v, want [probe gateway edge]", got)
	}
}
