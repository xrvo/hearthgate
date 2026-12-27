package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// The install step, over SSH and by hand, and the watch for the
// edge.

const wizHostKey = wizAddr + " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

// wizHostKey2 is the VPS's key after it changed.
const wizHostKey2 = wizAddr + " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6MDEyMzQ1"

// generated returns a harness that has run Generate.
func newGeneratedHarness(t *testing.T) *wizHarness {
	t.Helper()
	w := newWizHarness(t)
	w.fillTo("")
	if run := w.generate(); !run.OK {
		t.Fatalf("Generate failed: %s %v", run.Title, run.Lines)
	}
	return w
}

func (w *wizHarness) configText() string { return w.readConfigFile() }

func (w *wizHarness) testSSH(user string, extra url.Values) *opRun {
	w.t.Helper()
	form := url.Values{"user": {user}, configHashField: {w.configHash()}}
	for k, v := range extra {
		form[k] = v
	}
	r := w.post("/setup/ssh/test", form)
	wantRedirect(w.t, r, "/setup/install/connect?user="+url.QueryEscape(user))
	return w.lastOp()
}

func (w *wizHarness) configHash() string {
	w.t.Helper()
	f, err := w.s.configEdit().load()
	if err != nil {
		w.t.Fatal(err)
	}
	return f.Hash
}

func TestWizardSSHPath(t *testing.T) {
	w := newGeneratedHarness(t)
	w.hostKey = wizHostKey

	// The key was made at start: the page shows the command that authorises
	// it, for the user's target.
	p := w.page("/install/connect?user=ubuntu")
	for _, want := range []string{"authorized_keys", "ssh-ed25519 ", "ubuntu@" + wizAddr, `<button class="btn" type="submit">Verify SSH</button>`, "Fingerprint:", `name="config-hash"`,
		"Step 4: Connect (current)", `href="/setup/install/download"`, wizHost + " stays offline until you install the edge"} {
		if !strings.Contains(withoutSpans(p), want) {
			t.Errorf("no %q:\n%s", want, p)
		}
	}
	// Connect reads top to bottom: user -> authorise -> Advanced -> Verify SSH -> result.
	order := []string{`id="su"`, "Authorise Hearthgate’s key", `id="ssh-port"`, `id="setup-verify"`, `id="setup-ssh"`}
	for i := 1; i < len(order); i++ {
		a, b := strings.Index(p, order[i-1]), strings.Index(p, order[i])
		if a < 0 || b < 0 || a >= b {
			t.Errorf("Connect order wrong: %q (%d) should come before %q (%d)", order[i-1], a, order[i], b)
		}
	}
	// Nothing was connected to so far.
	if c := w.callList(); len(c) != 0 {
		t.Fatalf("calls before the test: %v", c)
	}

	// Installing or trusting before a test does nothing.
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup/install/connect?msg=test-first")
	wantRedirect(t, w.post("/setup/ssh/trust", nil), "/setup/install/connect?msg=test-first")
	if strings.Contains(w.configText(), "ssh:") {
		t.Fatal("edge.ssh was set without a test")
	}

	// Test, first contact: the test pins the host key the VPS presents,
	// shows it as information, and signs in with it; there is no trust step.
	run := w.testSSH("ubuntu", nil)
	if !run.OK {
		t.Fatalf("test: %s", run.Title)
	}
	if c := w.callList(); !slices.Equal(c, []string{"capture ubuntu@" + wizAddr, "preflight ubuntu@" + wizAddr}) {
		t.Errorf("calls %v", c)
	}
	if kh, _ := w.s.readKnownHosts(); string(kh) != wizHostKey+"\n" {
		t.Errorf("known_hosts after first contact: %q", kh)
	}
	p = w.page("/install/connect?user=ubuntu")
	// Passed: Continue is the action; Verify SSH is quiet, folded away and
	// not disabled now that the test has ended.
	// It goes on to Install by itself.
	for _, want := range []string{"Signed in as", `<a class="btn" href="/setup/install/install" data-go="/setup/install/install">Continue</a>`, "Pinned the VPS’s host key <span class=\"mono wrap\">" + htmlText(fpOf(t, wizHostKey)),
		"<summary>Change the user or check again</summary>", `<button class="btn2" type="submit">Verify SSH</button>`} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q:\n%s", want, p)
		}
	}
	for _, bad := range []string{"First connection", "It matches: trust it", "/setup/ssh/trust"} {
		if strings.Contains(p, bad) {
			t.Errorf("%q on first contact:\n%s", bad, p)
		}
	}

	// A changed host key stops the test: both keys are shown, nothing signs
	// in, and SSH can't be turned on.
	w.hostKey = wizHostKey2
	w.testSSH("ubuntu", nil)
	if c := w.callList(); c[len(c)-1] != "capture ubuntu@"+wizAddr {
		t.Errorf("signed in to a changed key: %v", c)
	}
	p = w.page("/install/connect?user=ubuntu")
	for _, want := range []string{"A different host key from <span class=\"mono\">ubuntu@" + wizAddr, htmlText(fpOf(t, wizHostKey)), htmlText(fpOf(t, wizHostKey2)),
		"ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", "It matches: trust it", "It doesn’t match"} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q:\n%s", want, p)
		}
	}
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup/install/connect?msg=test-first")
	if strings.Contains(w.configText(), "ssh:") {
		t.Fatal("edge.ssh was set before the changed host key was trusted")
	}

	// "It doesn't match": nothing is saved, and the test is forgotten.
	wantRedirect(t, w.post("/setup/ssh/cancel", nil), "/setup/install/connect?msg=mismatch")
	if p := w.page("/install/connect?msg=mismatch"); !strings.Contains(p, "Not connected, and nothing was saved") {
		t.Errorf("no warning:\n%s", p)
	}
	if kh, _ := w.s.readKnownHosts(); string(kh) != wizHostKey+"\n" {
		t.Errorf("known_hosts after a mismatch: %q", kh)
	}
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup/install/connect?msg=test-first")

	// Test again, trust it.
	w.testSSH("ubuntu", nil)
	wantRedirect(t, w.post("/setup/ssh/trust", url.Values{"test": {trustToken(t, w.page("/install/connect"))}}), "/setup/install/connect?msg=trusted")
	if kh, _ := w.s.readKnownHosts(); string(kh) != wizHostKey2+"\n" {
		t.Errorf("known_hosts: %q", kh)
	}
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup/install/connect?msg=test-first")
	if p := w.page("/install/connect?user=ubuntu"); !strings.Contains(p, "The host key is trusted.") {
		t.Errorf("no prompt to test again:\n%s", p)
	}
	// The next test signs in with it.
	w.testSSH("ubuntu", nil)
	if c := w.callList(); !slices.Equal(c[len(c)-2:], []string{"capture ubuntu@" + wizAddr, "preflight ubuntu@" + wizAddr}) {
		t.Errorf("calls %v", c)
	}
	p = w.page("/install/connect?user=ubuntu")
	if !strings.Contains(p, "Signed in as") || !strings.Contains(p, `href="/setup/install/install"`) {
		t.Errorf("not ready to install:\n%s", p)
	}
	// /setup/install now goes on with Install, which waits for a click.
	p = w.page("/install")
	for _, want := range []string{`<span class="sr">Step 5: </span>Install<span class="sr"> (current)</span>`, `<a class="witem" href="/setup/install/connect">`,
		`Signed in as <span class="mono">ubuntu@` + wizAddr + `</span>.`, `host key is <span class="mono wrap">` + htmlText(fpOf(t, wizHostKey2)) + `</span>.`, `action="/setup/ssh/deploy"`, "Install the edge</button>", "The output shows here once the install starts.", `<a class="tlink" href="/setup/install/connect">Back</a>`} {
		if !strings.Contains(p, want) {
			t.Errorf("Install lacks %q:\n%s", want, p)
		}
	}
	if c := w.callList(); slices.Contains(c, "push ubuntu@"+wizAddr) {
		t.Error("the install started before the click")
	}
	// Back on Connect, the test that passed doesn't send the user away again;
	// a new one does.
	if p := w.page("/install/connect"); strings.Contains(p, "data-go") || !strings.Contains(p, `<a class="btn" href="/setup/install/install">Continue</a>`) {
		t.Errorf("Connect goes on by itself after Install was shown:\n%s", p)
	}
	w.testSSH("ubuntu", nil)
	if p := w.page("/install/connect"); !strings.Contains(p, `data-go="/setup/install/install"`) {
		t.Errorf("Connect doesn't go on after a new test:\n%s", p)
	}

	// Install: SSH on, the files pushed, the tunnel awaited, the files marked.
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup/install/install")
	run = w.lastOp()
	if !run.OK {
		t.Fatalf("install: %s %v", run.Title, run.Lines)
	}
	if c := w.callList(); !slices.Equal(c[len(c)-2:], []string{"push ubuntu@" + wizAddr, "wait-tunnel"}) {
		t.Errorf("calls %v", c)
	}
	cfg := parseOK(t, w.configText())
	if cfg.SSHTarget() != "ubuntu@"+wizAddr {
		t.Errorf("edge.ssh %q", cfg.SSHTarget())
	}
	if f, _ := w.s.configEdit().load(); !f.Managed() {
		t.Error("turning SSH on made the file someone else's")
	}
	bundle, err := w.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}
	if stale := w.s.edgeStale(bundle); len(stale) != 0 {
		t.Errorf("files not marked after the push: %v", stale)
	}
	p = w.page("/install/install")
	for _, want := range []string{"The edge is installed and running.", `<a class="btn" href="/setup/install/golive" data-go="/setup/install/golive">Continue</a>`, `href="/ops">Full output</a>`, `<pre class="term live" data-scroll-end>`} {
		if !strings.Contains(p, want) {
			t.Errorf("Install after the install lacks %q:\n%s", want, p)
		}
	}
	if strings.Contains(p, " cur\"") || strings.Contains(p, "livedot") {
		t.Errorf("the ended install still marks a line as running:\n%s", p)
	}
	if p := w.page("/install/connect"); !strings.Contains(p, "SSH access is on") || strings.Contains(p, "Verify SSH") {
		t.Errorf("Connect after the install:\n%s", p)
	}
	// /setup/install goes on with Go live.
	wantRedirect(t, w.get("/setup/install", w.token), "/setup/install/golive")
	if p := w.page("/install/golive"); !strings.Contains(p, `<a class="tlink" href="/setup/install/install">Back</a>`) || !strings.Contains(p, `<span class="sr">Step 6: </span>Go live`) {
		t.Errorf("Go live over SSH:\n%s", p)
	}
	if p := w.page("/install/install"); strings.Contains(p, "data-go") || !strings.Contains(p, `<a class="btn" href="/setup/install/golive">Continue</a>`) {
		t.Errorf("Install goes on by itself after Go live was shown:\n%s", p)
	}
}

func TestWizardSSHTestFailsClosed(t *testing.T) {
	w := newGeneratedHarness(t)
	w.hostKey = wizHostKey
	// The key is pinned, so the test signs in and runs the preflight.
	if err := writeFileAtomic(w.s.state, fileKnownHosts, []byte(wizHostKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.preflight = func(*remote.Client) []project.Finding {
		return []project.Finding{{Status: project.StatusFail, Message: "ssh: permission denied"}}
	}
	run := w.testSSH("ubuntu", nil)
	if run.OK {
		t.Fatalf("a failed test passed: %+v", run.Result)
	}
	if p := w.page("/install/connect?user=ubuntu"); !strings.Contains(p, "Not connected, and nothing was saved") || strings.Contains(p, "It matches") {
		t.Errorf("the failure isn't shown:\n%s", p)
	}
	wantRedirect(t, w.post("/setup/ssh/trust", nil), "/setup/install/connect?msg=test-first")
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup/install/connect?msg=test-first")
	if strings.Contains(w.configText(), "ssh:") {
		t.Error("edge.ssh set after a failed test")
	}
	// A bad user never reaches ssh.
	before := len(w.callList())
	for _, user := range []string{"", "a b", "root@evil.example", "-oProxyCommand=x", "x;y"} {
		wantRedirect(t, w.post("/setup/ssh/test", url.Values{"user": {user}, configHashField: {w.configHash()}}),
			"/setup/install/connect?msg=bad-user&user="+url.QueryEscape(user))
	}
	// A bad SSH host gets a distinct message rather than blaming the user name.
	wantRedirect(t, w.post("/setup/ssh/test", url.Values{"user": {"ubuntu"}, "ssh-host": {"bad host!"}, configHashField: {w.configHash()}}),
		"/setup/install/connect?msg=bad-host&user=ubuntu")
	if body := w.page("/install/connect?msg=bad-host&user=ubuntu"); !strings.Contains(body, "SSH host") || strings.Contains(body, "only the user name") {
		t.Errorf("bad-host message:\n%s", body)
	}
	if n := len(w.callList()); n != before {
		t.Errorf("a bad user or host was connected as: %v", w.callList()[before:])
	}
}

func TestWizardAdvancedOptions(t *testing.T) {
	w := newGeneratedHarness(t)
	w.hostKey = wizHostKey
	wantRedirect(t, w.post("/setup/ssh/key", nil), "/setup/install/connect")

	// Invalid values come back on the page, and nothing is saved.
	r := w.post("/setup/ssh/test", url.Values{"user": {"ubuntu"}, "dir": {"../etc"}, "ssh-port": {"99999"}, configHashField: {w.configHash()}})
	wantStatus(t, r, http.StatusUnprocessableEntity)
	for _, want := range []string{"edge.ssh.dir", "edge.ssh.port must be a port number", "<details open>"} {
		if !strings.Contains(r.Body.String(), want) {
			t.Errorf("no %q:\n%s", want, r.Body)
		}
	}
	if strings.Contains(w.configText(), "dir:") || strings.Contains(w.configText(), "port:") {
		t.Errorf("an invalid value was saved:\n%s", w.configText())
	}
	if len(w.callList()) != 0 {
		t.Errorf("a test ran: %v", w.callList())
	}
	// Valid ones are kept for the test, and the test and deploy follow them.
	w.testSSH("ubuntu", url.Values{"dir": {"edge2"}, "ssh-port": {"2222"}})
	p := w.page("/install/connect?user=ubuntu")
	if !strings.Contains(withoutSpans(p), "ssh -p 2222 ubuntu@"+wizAddr) || !strings.Contains(p, `value="edge2"`) {
		t.Errorf("the authorising command ignores the port or dir:\n%s", p)
	}
	// A stale form is refused, like every config save.
	r = w.post("/setup/ssh/test", url.Values{"user": {"ubuntu"}, "dir": {"edge3"}, configHashField: {strings.Repeat("0", 64)}})
	wantStatus(t, r, http.StatusConflict)
	if dir, port := w.s.wizard().installOptions(parseOK(t, w.configText())); dir != "edge2" || port != 2222 {
		t.Errorf("a stale form changed options: dir=%q port=%d", dir, port)
	}
	// Changing dir or port clears any prior passed test so deploy can't reuse stale options.
	wantRedirect(t, w.post("/setup/options", url.Values{"dir": {"edge3"}, configHashField: {w.configHash()}}),
		"/setup/install/download?msg=saved")
	if w.s.edge().getTest() != nil {
		t.Error("changing dir kept a stale passed SSH test")
	}
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup/install/connect?msg=test-first")

	// Re-test with edge2 and port 2222, then deploy persists them into edge.ssh.
	w.testSSH("ubuntu", url.Values{"dir": {"edge2"}, "ssh-port": {"2222"}})
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup/install/install")
	if run := w.lastOp(); !run.OK {
		t.Fatalf("deploy: %+v", run.Result)
	}
	cfg := parseOK(t, w.configText())
	if cfg.SSHDir() != "edge2" || cfg.SSHPort() != 2222 {
		t.Errorf("deployed dir %q, ssh port %d", cfg.SSHDir(), cfg.SSHPort())
	}
}

func TestWizardManualPath(t *testing.T) {
	w := newGeneratedHarness(t)
	wantRedirect(t, w.get("/setup/install?how=manual", w.token), "/setup/install/download")
	download := w.page("/install/download")
	for _, want := range []string{`href="/edge/bundle"`, "wireguard/wg0.conf", "Hearthgate never connects to it",
		`href="/setup/install/connect"`, `<span class="sr">Step 4: </span>Copy the files<span class="sr"> (current)</span>`, `<span class="sr">Step 5: </span>Go live`,
		"mkdir -p ~/hearthgate &amp;&amp; chmod 700 ~/hearthgate &amp;&amp; tar -xpzf hearthgate-edge.tar.gz -C ~/hearthgate", "cd ~/hearthgate",
		"docker compose up -d --remove-orphans", `<a class="btn" href="/setup/install/golive">Continue</a>`} {
		if !strings.Contains(download, want) {
			t.Errorf("Download: no %q:\n%s", want, download)
		}
	}
	// The commands had a page of their own once.
	wantRedirect(t, w.get("/setup/install/run", w.token), "/setup/install/download")
	golive := w.page("/install/golive")
	for _, want := range []string{"waiting for the first probe from home", `<a class="tlink" href="/setup/install/download">Back</a>`, `<button class="btn" type="button" disabled>Open the dashboard</button>`} {
		if !strings.Contains(golive, want) {
			t.Errorf("Go live: no %q:\n%s", want, golive)
		}
	}
	p := download + golive
	// There is no "I've installed it" button, and no SSH form.
	for _, not := range []string{"I’ve installed it", "I've installed it", "I’ve copied", "Verify SSH", "ssh/test", "PUID", ".env"} {
		if strings.Contains(p, not) {
			t.Errorf("the manual path shows %q", not)
		}
	}
	// The edge's keys never reach the page.
	st, err := w.s.ops.project().LoadState()
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{st.EdgePrivate, st.HomePrivate, st.Preshared} {
		if secret != "" && strings.Contains(p, secret) {
			t.Error("a key is on the page")
		}
	}
	// The directory is an Advanced option, and the commands follow it.
	wantRedirect(t, w.post("/setup/options", url.Values{"dir": {"edge2"}, configHashField: {w.configHash()}}),
		"/setup/install/download?msg=saved")
	if p := w.page("/install/download"); !strings.Contains(p, "mkdir -p ~/edge2 &amp;&amp; chmod 700 ~/edge2") {
		t.Errorf("the commands ignore edge.ssh.dir:\n%s", p)
	}
	r := w.post("/setup/options", url.Values{"dir": {"a b"}, configHashField: {w.configHash()}})
	wantStatus(t, r, http.StatusUnprocessableEntity)
	if !strings.Contains(r.Body.String(), "edge.ssh.dir") {
		t.Errorf("no message:\n%s", r.Body)
	}
	// None of it used SSH.
	if c := w.callList(); len(c) != 0 {
		t.Errorf("the manual path connected: %v", c)
	}
	if w.s.edgeSSH() {
		t.Error("SSH is on")
	}
}

// ---------------------------------------------------------------------------
// The checklist

func TestWatchItems(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	cfg := &config.Settings{Edge: config.EdgeSettings{Address: wizAddr}, TLS: config.TLSSettings{CA: config.CALetsEncrypt}}
	up := monitor.GatewaySample{At: now.Add(-4 * time.Second), Status: monitor.TunnelUp}
	answering := monitor.ProbeSample{Hostname: wizHost, Connect: 38 * time.Millisecond, DNS: monitor.DNSEdge}
	served := answering
	served.Up, served.CertExpiry = true, now.Add(60*24*time.Hour)
	noTunnel := answering
	noTunnel.Finding = &project.Finding{Hop: project.HopTunnel, Status: project.StatusFail, Message: "tunnel down"}
	refused := project.CertLog{ErrAt: now.Add(-30 * time.Second), ErrStatus: 400, ErrType: "connection",
		ErrDetail: "read: connection reset by peer", RetryAt: now.Add(90 * time.Second)}
	limited := project.CertLog{ErrAt: now.Add(-30 * time.Second), ErrStatus: 429, ErrType: "rateLimited",
		ErrDetail: "too many failed authorizations (5)", LimitedUntil: now.Add(150 * time.Minute)}

	states := func(items []wizItem) string {
		var s []string
		for _, it := range items {
			s = append(s, it.ID+"="+it.State)
		}
		return strings.Join(s, " ")
	}
	cases := []struct {
		name string
		in   watchInput
		want string
		sub  map[string]string
	}{
		{"nothing yet, by hand", watchInput{}, "edge=run tunnel=wait cert=wait", map[string]string{"edge": "waiting for the first probe from home"}},
		{"nothing yet, by hand, probed", watchInput{HasPro: true, Probe: monitor.ProbeSample{Finding: &project.Finding{Hop: project.HopEdge, Status: project.StatusFail}}},
			"edge=run tunnel=wait cert=wait", map[string]string{"edge": "watching from home: nothing answers yet"}},
		{"nothing yet, SSH", watchInput{SSH: true}, "edge=run tunnel=wait cert=wait", map[string]string{"edge": "waiting for the first probe from home"}},
		{"edge answers", watchInput{HasPro: true, Probe: noTunnel, EdgeSince: now.Add(-20 * time.Second)}, "edge=ok tunnel=run cert=wait",
			map[string]string{"edge": "answered in 38 ms, probed from home", "tunnel": "waiting for the first probe through the tunnel"}},
		{"edge answers, the tunnel doesn't", watchInput{HasPro: true, Probe: noTunnel, HasGW: true, GW: monitor.GatewaySample{At: now, Status: monitor.TunnelDown},
			EdgeSince: now.Add(-20 * time.Second)}, "edge=ok tunnel=run cert=wait", map[string]string{"tunnel": "waiting for the tunnel to come up"}},
		{"no tunnel for long", watchInput{HasPro: true, Probe: noTunnel, HasGW: true, GW: monitor.GatewaySample{At: now, Status: monitor.TunnelDown},
			EdgeSince: now.Add(-3 * time.Minute)}, "edge=ok tunnel=fail cert=wait", map[string]string{"tunnel": "the tunnel is not up 3 min after the edge started answering"}},
		{"no tunnel interface at home", watchInput{HasPro: true, Probe: noTunnel, HasGW: true,
			GW: monitor.GatewaySample{At: now, Status: monitor.TunnelNoInterface}, EdgeSince: now.Add(-20 * time.Second)},
			"edge=ok tunnel=run cert=wait", nil},
		{"tunnel up", watchInput{HasPro: true, Probe: answering, HasGW: true, GW: up, EdgeSince: now.Add(-time.Minute), TunnelSince: now.Add(-10 * time.Second)},
			"edge=ok tunnel=ok cert=run", map[string]string{"tunnel": "the edge answered through the tunnel 4 s ago", "cert": "Asking Let’s Encrypt for " + wizHost + "’s certificate"}},
		// The hold, and Caddy's own reason from its TLS log.
		{"tunnel up, still held", watchInput{HasPro: true, Probe: answering, HasGW: true, GW: up, TunnelSince: now.Add(-time.Second), Held: true},
			"edge=ok tunnel=ok cert=run", map[string]string{"cert": "Caddy asks for it once the edge answers and the tunnel is up"}},
		{"self-signed, asking", watchInput{HasPro: true, Probe: answering, HasGW: true, GW: up, TunnelSince: now.Add(-time.Second),
			Cfg: &config.Settings{Edge: config.EdgeSettings{Address: wizAddr}, TLS: config.TLSSettings{CA: config.CAInternal}}},
			"edge=ok tunnel=ok cert=run", map[string]string{"cert": "Caddy is making " + wizHost + "’s certificate"}},
		{"Caddy's reason", watchInput{HasPro: true, Probe: answering, HasGW: true, GW: up, TunnelSince: now.Add(-time.Minute), Cert: refused},
			"edge=ok tunnel=ok cert=run", map[string]string{"cert": "Let's Encrypt couldn't reach " + wizHost + " through the edge (connection reset). Caddy will try again at 12:01 UTC."}},
		{"a reason from before the tunnel", watchInput{HasPro: true, Probe: answering, HasGW: true, GW: up, TunnelSince: now.Add(-5 * time.Second), Cert: refused},
			"edge=ok tunnel=ok cert=run", map[string]string{"cert": "Asking Let’s Encrypt for " + wizHost + "’s certificate"}},
		{"rate limited", watchInput{HasPro: true, Probe: answering, HasGW: true, GW: up, TunnelSince: now.Add(-time.Minute), Cert: limited},
			"edge=ok tunnel=ok cert=fail", map[string]string{"cert": "Let's Encrypt is refusing new tries for " + wizHost + " until 14:30 UTC (too many failed attempts)."}},
		{"Caddy's reason, for long", watchInput{HasPro: true, Probe: answering, HasGW: true, GW: up, TunnelSince: now.Add(-5 * time.Minute), Cert: refused},
			"edge=ok tunnel=ok cert=fail", map[string]string{"cert": "Let's Encrypt couldn't reach " + wizHost + " through the edge (connection reset). Caddy will try again at 12:01 UTC."}},
		{"all done", watchInput{HasPro: true, Probe: served, HasGW: true, GW: up}, "edge=ok tunnel=ok cert=ok",
			map[string]string{"cert": "issued by Let’s Encrypt, expires in 60 days"}},
		{"all done, self-signed", watchInput{HasPro: true, Probe: served, HasGW: true, GW: up, Cfg: &config.Settings{Edge: config.EdgeSettings{Address: wizAddr}, TLS: config.TLSSettings{CA: config.CAInternal}}},
			"edge=ok tunnel=ok cert=ok", map[string]string{"cert": "self-signed by Caddy’s own certificate authority, expires in 60 days"}},
		{"all done, practice", watchInput{HasPro: true, Probe: served, HasGW: true, GW: up, Cfg: &config.Settings{Edge: config.EdgeSettings{Address: wizAddr}, TLS: config.TLSSettings{CA: config.CALetsEncryptStaging}}},
			"edge=ok tunnel=ok cert=ok", map[string]string{"cert": "issued by Let’s Encrypt (practice), expires in 60 days"}},
		{"no certificate, DNS elsewhere", watchInput{HasPro: true, Probe: func() monitor.ProbeSample {
			p := answering
			p.DNS = monitor.DNSElsewhere
			p.Finding = &project.Finding{Hop: project.HopCertificate, Status: project.StatusFail, Message: "no certificate"}
			return p
		}(), HasGW: true, GW: up, TunnelSince: now.Add(-5 * time.Second)}, "edge=ok tunnel=ok cert=warn",
			map[string]string{"cert": "not yet: Let’s Encrypt needs DNS pointing at " + wizAddr}},
		{"no certificate for long", watchInput{HasPro: true, Probe: func() monitor.ProbeSample {
			p := answering
			p.Finding = &project.Finding{Hop: project.HopCertificate, Status: project.StatusFail, Message: "the certificate authority said no"}
			return p
		}(), HasGW: true, GW: up, TunnelSince: now.Add(-5 * time.Minute)}, "edge=ok tunnel=ok cert=fail",
			map[string]string{"cert": "the certificate authority said no"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := c.in
			if in.Cfg == nil {
				in.Cfg = cfg
			}
			in.Now, in.Host = now, wizHost
			items := watchItems(in)
			if got := states(items); got != c.want {
				t.Errorf("states %s, want %s", got, c.want)
			}
			for _, it := range items {
				if want, ok := c.sub[it.ID]; ok && it.Sub != want {
					t.Errorf("%s: %q, want %q", it.ID, it.Sub, want)
				}
			}
			if cert := items[2]; (cert.More != "") != (c.in.Cert.Failing() && c.sub["cert"] != "" && strings.Contains(c.sub["cert"], "Let's Encrypt")) {
				t.Errorf("cert More %q", cert.More)
			}
		})
	}
}

// The checklist follows the store, and the page moves on by itself.
func TestWizardWatchesFromTheStore(t *testing.T) {
	w := newGeneratedHarness(t)
	html := w.page("/install/golive")
	if strings.Contains(html, " is live.") {
		t.Fatal("running before anything was seen")
	}
	if !strings.Contains(html, `<noscript><meta http-equiv="refresh" content="10"></noscript>`) {
		t.Errorf("Go live lacks no-JS refresh while waiting:\n%s", html)
	}
	now := w.s.now()
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Connect: 40 * time.Millisecond, DNS: monitor.DNSEdge,
		Finding: &project.Finding{Hop: project.HopTunnel, Status: project.StatusFail, Message: "tunnel down"}})
	html = w.page("/install/golive")
	if !strings.Contains(html, "answered in 40 ms, probed from home") || strings.Contains(html, `data-go="/"`) {
		t.Errorf("edge step:\n%s", html)
	}
	w.store.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelUp})
	html = w.page("/install/golive")
	if !strings.Contains(html, "the edge answered through the tunnel 0 s ago") || !strings.Contains(html, `disabled>Open the dashboard`) {
		t.Errorf("tunnel step:\n%s", html)
	}
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Up: true, Connect: 40 * time.Millisecond, TLS: 80 * time.Millisecond,
		CertExpiry: now.Add(80 * 24 * time.Hour), DNS: monitor.DNSEdge})
	html = w.page("/install/golive")
	for _, want := range []string{wizHost + " is live.", "issued by Let’s Encrypt, expires in 80 days", `<a class="btn" href="/" data-go="/">Open the dashboard</a>`, "Visitors reach immich-server:2283 through " + wizAddr,
		`<a href="/hostname?name=` + wizHost + `#caa-t">add a DNS record</a>`} {
		if !strings.Contains(html, want) {
			t.Errorf("done: no %q:\n%s", want, html)
		}
	}
	if strings.Contains(html, `http-equiv="refresh"`) {
		t.Errorf("Go live still refreshes once done:\n%s", html)
	}
	// Rendering the all-pass state closes the wizard (POST-free) and
	// marks the manual edge files as copied.
	if w.s.wizardMarked() {
		t.Error("the wizard is still open after all-pass Go live")
	}
	bundle, err := w.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}
	if stale := w.s.edgeStale(bundle); len(stale) != 0 {
		t.Errorf("not marked after a working manual install: %v", stale)
	}
	wantRedirect(t, w.post("/setup/finish", nil), "/")
}

// When SSE renders setup-watch with all three rows passing, the server
// finishes the wizard AND subsequent SSE renders keep showing the finished
// checklist + data-go="/" (never blanking it after fileWizardRun is removed).
func TestWizardSSEKeepsWatchAfterComplete(t *testing.T) {
	w := newGeneratedHarness(t)
	now := w.s.now()
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Up: true, Connect: 40 * time.Millisecond, TLS: 80 * time.Millisecond,
		CertExpiry: now.Add(80 * 24 * time.Hour), DNS: monitor.DNSEdge})
	w.store.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelUp})

	v, _ := w.s.views.Lookup("setup")
	reg, _ := v.Region("setup-watch")
	render := func() string {
		t.Helper()
		h, err := reg.Render(context.Background(), w.s, view.Input{Params: map[string]string{"sub": subGoLive}, CSRF: w.csrfToken})
		if err != nil {
			t.Fatalf("render setup-watch: %v", err)
		}
		return string(h)
	}
	first := render()
	if !strings.Contains(first, `data-go="/"`) || !strings.Contains(first, wizHost+" is live.") {
		t.Fatalf("first setup-watch render:\n%s", first)
	}
	if w.s.wizardMarked() {
		t.Error("setup-watch didn't finish the wizard on all-pass")
	}
	// Second render after fileWizardRun is gone must NOT blank #setup-watch.
	second := render()
	if !strings.Contains(second, `data-go="/"`) || !strings.Contains(second, "Open the dashboard") {
		t.Errorf("second setup-watch render blanked after complete:\n%s", second)
	}
}

func TestWizardSkippingMarksNothing(t *testing.T) {
	w := newGeneratedHarness(t)
	wantRedirect(t, w.post("/setup/finish", nil), "/")
	bundle, _ := w.s.readEdgeFiles()
	if len(w.s.edgeStale(bundle)) == 0 {
		t.Error("skipping the install marked the files as copied")
	}
}

func TestWizardTunnelProblemOffersToKeepWatching(t *testing.T) {
	w := newGeneratedHarness(t)
	now := w.s.now()
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Connect: 40 * time.Millisecond,
		Finding: &project.Finding{Hop: project.HopTunnel, Status: project.StatusFail}})
	w.store.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelDown})
	w.page("/install/golive") // the edge is seen answering
	w.advance(3 * time.Minute)
	now = w.s.now()
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Connect: 40 * time.Millisecond,
		Finding: &project.Finding{Hop: project.HopTunnel, Status: project.StatusFail}})
	w.store.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelDown})
	html := w.page("/install/golive")
	for _, want := range []string{"Home hasn’t connected to the edge", "51820/udp", "Keep watching", `<button class="tlink" type="submit">Skip for now</button>`} {
		if !strings.Contains(html, want) {
			t.Errorf("no %q:\n%s", want, html)
		}
	}
	wantRedirect(t, w.post("/setup/watch", nil), "/setup/install/golive")
	if html := w.page("/install/golive"); strings.Contains(html, "Home hasn’t connected") {
		t.Error("Keep watching doesn't start over")
	}
}

// The watch kicks the sampler while the page is open, and stops when the run
// ends.
func TestWizardWatchKicksTheSampler(t *testing.T) {
	w := newGeneratedHarness(t)
	w.page("/install?how=manual")
	deadline := time.Now().Add(5 * time.Second)
	for {
		k := w.control.Kicks()
		if slices.Contains(k, monitor.SourceProbe) && slices.Contains(k, monitor.SourceGateway) && len(k) >= 6 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("kicks %v", k)
		}
		time.Sleep(2 * time.Millisecond)
	}
	wantRedirect(t, w.post("/setup/finish", nil), "/")
	for {
		w.s.wizard().mu.Lock()
		watching := w.s.wizard().watching
		w.s.wizard().mu.Unlock()
		if !watching {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the watch goes on after the wizard closed")
		}
		time.Sleep(2 * time.Millisecond)
	}
	n := len(w.control.Kicks())
	time.Sleep(30 * time.Millisecond)
	if m := len(w.control.Kicks()); m != n {
		t.Errorf("kicks after the end: %d more", m-n)
	}
}

func TestWizardLiveRegions(t *testing.T) {
	w := newGeneratedHarness(t)
	v, ok := w.s.views.Lookup("setup")
	if !ok {
		t.Fatal("no setup view")
	}
	render := func(id, sub string) string {
		t.Helper()
		reg, ok := v.Region(id)
		if !ok {
			t.Fatalf("no region %s", id)
		}
		h, err := reg.Render(context.Background(), w.s, view.Input{Params: map[string]string{"sub": sub}, CSRF: w.csrfToken})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if p := inlineProblems(string(h)); len(p) > 0 {
			t.Errorf("%s: %v", id, p)
		}
		return string(h)
	}
	for _, c := range []struct{ id, sub, want string }{
		{"setup-status", "", `data-go="/setup/install"`}, {"setup-watch", subGoLive, "waiting for the first probe from home"},
		{"setup-verify", subConnect, `<button class="btn" type="submit">Verify SSH</button>`},
		{"setup-run", subInstall, ""}, // Install isn't open before a test: nothing to show
		{"setup-out", subInstall, ""},
	} {
		if h := render(c.id, c.sub); !strings.Contains(h, c.want) {
			t.Errorf("%s: no %q in %q", c.id, c.want, h)
		}
	}
	// A region renders only on its own sub-step's page.
	if h := render("setup-watch", subConnect); h != "" {
		t.Errorf("setup-watch on Connect: %q", h)
	}
	// The SSH region follows the test.
	w.hostKey = wizHostKey
	w.testSSH("ubuntu", nil)
	if h := render("setup-ssh", subConnect); !strings.Contains(h, "Pinned the VPS’s host key") || !strings.Contains(h, `href="/setup/install/install"`) {
		t.Errorf("setup-ssh: %s", h)
	}
	if h := render("setup-run", subInstall); !strings.Contains(h, `value="`+w.csrfToken+`"`) || !strings.Contains(h, "Install the edge</button>") || strings.Contains(h, "disabled") {
		t.Errorf("setup-run before the install: %s", h)
	}
	// Once the wizard has closed, the regions are empty.
	wantRedirect(t, w.post("/setup/finish", nil), "/")
	for _, c := range [][2]string{{"setup-status", ""}, {"setup-ssh", subConnect}, {"setup-verify", subConnect}, {"setup-run", subInstall}, {"setup-out", subInstall}, {"setup-watch", subGoLive}} {
		if h := render(c[0], c[1]); h != "" {
			t.Errorf("%s after the wizard closed: %q", c[0], h)
		}
	}
}

// A button that waits for an operation is in a live region, so it
// comes back when the operation ends; while one runs it is disabled.
func TestWizardButtonsFollowTheOperation(t *testing.T) {
	w := newGeneratedHarness(t)
	w.hostKey = wizHostKey
	release := make(chan struct{})
	started := make(chan struct{})
	w.s.edge().steps.capture = func(ctx context.Context, c *remote.Client) (*remote.HostKey, error) {
		close(started)
		<-release
		return fakeCapture(c, w.hostKey)
	}
	r := w.post("/setup/ssh/test", url.Values{"user": {"ubuntu"}, configHashField: {w.configHash()}})
	wantRedirect(t, r, "/setup/install/connect?user=ubuntu")
	<-started
	p := w.page("/install/connect?user=ubuntu")
	for _, want := range []string{`<span id="setup-verify" aria-live="polite" data-live><button class="btn" type="submit" disabled>Verify SSH</button></span>`, "Verifying SSH as"} {
		if !strings.Contains(p, want) {
			t.Errorf("while the test runs, no %q:\n%s", want, p)
		}
	}
	close(release)
	w.lastOp()
	reg, _ := w.s.views.Lookup("setup")
	verify, _ := reg.Region("setup-verify")
	h, err := verify.Render(context.Background(), w.s, view.Input{Params: map[string]string{"sub": subConnect}, CSRF: w.csrfToken})
	if err != nil || strings.Contains(string(h), "disabled") || !strings.Contains(string(h), ">Verify SSH</button>") {
		t.Errorf("setup-verify after the test: %q %v", h, err)
	}
	if p := w.page("/install/connect?user=ubuntu"); strings.Contains(p, "disabled>Verify SSH") {
		t.Errorf("the page after the test still holds the button:\n%s", p)
	}
}

// The install's output box holds its last lines, escaped, the newest marked
// while it runs.
func TestWizardInstallOutputBox(t *testing.T) {
	w := newGeneratedHarness(t)
	w.hostKey = wizHostKey
	w.testSSH("ubuntu", nil)
	release := make(chan struct{})
	w.s.edge().steps.send = func(ctx context.Context, c *remote.Client, cfg *config.Settings, files render.Files, _ project.EdgeOwner, step string, p project.Progress) (*project.EdgeSend, error) {
		for i := range 20 {
			p.Emit(project.Event{Kind: project.EventLog, Step: step, Edge: true, Text: "line " + strconv.Itoa(i) + " <b>&amp;"})
		}
		<-release
		return &project.EdgeSend{Install: true, Sent: files.Paths(), Copied: true}, nil
	}
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup/install/install")
	deadline := time.Now().Add(5 * time.Second)
	var h string
	for {
		reg, _ := w.s.views.Lookup("setup")
		out, _ := reg.Region("setup-out")
		b, err := out.Render(context.Background(), w.s, view.Input{Params: map[string]string{"sub": subInstall}, CSRF: w.csrfToken})
		if err != nil {
			t.Fatal(err)
		}
		if h = string(b); strings.Contains(h, "line 19") || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := strings.Count(h, `<span class="ln`); n != wizOutLines {
		t.Errorf("%d lines, want %d:\n%s", n, wizOutLines, h)
	}
	for _, want := range []string{"edge | line 19 &lt;b&gt;&amp;amp;</span></pre>", `<span class="ln edge cur">edge | line 19`, "livedot", `href="/ops">Full output</a>`, "data-scroll-end"} {
		if !strings.Contains(h, want) {
			t.Errorf("no %q:\n%s", want, h)
		}
	}
	if strings.Contains(h, "line 7 ") || strings.Contains(h, "<b>") {
		t.Errorf("an old or unescaped line:\n%s", h)
	}
	p := w.page("/install/install")
	if !strings.Contains(p, "Installing…") || !strings.Contains(p, `<div id="setup-out" class="termbox" data-live>`) {
		t.Errorf("Install while it runs:\n%s", p)
	}
	close(release)
	w.lastOp()
}

// While home's files are written, the install step says so and goes on by itself
// once they are; the request that started it waits, but not for ever.
func TestWizardWaitsForGenerate(t *testing.T) {
	w := newGeneratedHarness(t)
	release := make(chan struct{})
	if _, err := w.s.ops.start(opSpec{Kind: "generate", Title: "Setting up Hearthgate", Steps: []opStep{{Key: "x", Title: "x"}},
		Run: func(context.Context, project.Progress) (opResult, error) { <-release; return opResult{}, nil }}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.s.waitGenerate(ctx) // the browser went away
	if p := w.page("/install"); !strings.Contains(p, "Setting up home …") || !strings.Contains(p, `http-equiv="refresh"`) || strings.Contains(p, "data-go") {
		t.Errorf("while it runs:\n%s", p)
	}
	wantRedirect(t, w.get("/setup/install/connect", w.token), "/setup/install")
	close(release)
	w.s.waitGenerate(context.Background())
	if w.s.ops.lastGenerate().Running {
		t.Error("waitGenerate came back while it runs")
	}
	wantRedirect(t, w.get("/setup/install", w.token), "/setup/install/connect")
}

// The sub-steps' pages and where the server sends the browser.
func TestWizardInstallSubSteps(t *testing.T) {
	w := newWizHarness(t)
	for _, sub := range wizSubKeys {
		wantRedirect(t, w.get(subPath(sub), w.token), "/setup") // before Generate
	}
	w.fillTo("")
	w.generate()
	wantRedirect(t, w.get("/setup/install", w.token), "/setup/install/connect")
	wantRedirect(t, w.get("/setup/install?how=ssh&msg=key", w.token), "/setup/install/connect?msg=key")
	wantRedirect(t, w.get("/setup/install?how=manual", w.token), "/setup/install/download")
	// Install needs a passed test; Go live over SSH an install.
	wantRedirect(t, w.get("/setup/install/install?user=x", w.token), "/setup/install/connect?user=x")
	for _, sub := range []string{subConnect, subDownload, subGoLive} {
		p := w.page("/install/" + sub)
		for _, bad := range []string{"setup-map", "The path, right now", `class="wmap`} {
			if strings.Contains(p, bad) {
				t.Errorf("%s shows the map (%s)", sub, bad)
			}
		}
		if strings.Count(p, "<ol class=\"wsteps\"") != 1 || strings.Contains(p, "subrail") || !strings.Contains(p, `<button class="tlink" type="submit">Skip for now</button>`) {
			t.Errorf("%s: not one list of steps, or no Skip link:\n%s", sub, p)
		}
	}
	// The first sub-step of each path links Back to Certificates.
	for _, sub := range []string{subConnect, subDownload} {
		if p := w.page("/install/" + sub); !strings.Contains(p, `<a class="tlink" href="/setup/certificates">Back</a>`) {
			t.Errorf("%s does not link Back to /setup/certificates:\n%s", sub, p)
		}
	}
	w.hostKey = wizHostKey
	w.testSSH("ubuntu", nil)
	wantRedirect(t, w.get("/setup/install", w.token), "/setup/install/install")
	wantStatus(t, w.get("/setup/install/golive", w.token), http.StatusOK) // Go live by hand: SSH is still off
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup/install/install")
	w.lastOp()
	wantRedirect(t, w.get("/setup/install", w.token), "/setup/install/golive")
}

func TestProxyRanges(t *testing.T) {
	for addr, want := range map[string]bool{
		"104.21.5.6": true, "172.67.1.2": true, "2606:4700::1": true, "198.51.100.24": false, "203.0.113.5": false, "": false,
	} {
		list := []string{addr}
		if addr == "" {
			list = nil
		}
		if got := allProxy(list); got != want {
			t.Errorf("allProxy(%q) = %v", addr, got)
		}
	}
	if allProxy([]string{"104.21.5.6", "203.0.113.5"}) {
		t.Error("a mix of proxy and other addresses counts as proxied")
	}
}

// ---------------------------------------------------------------------------
// Review fixes

// Once the checklist is done the wizard closes by itself: /setup and its
// actions are gone even for a user who left by the nav.
func TestWizardClosesWhenTheChecklistIsDone(t *testing.T) {
	w := newGeneratedHarness(t)
	now := w.s.now()
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Up: true, Connect: 40 * time.Millisecond, TLS: 80 * time.Millisecond,
		CertExpiry: now.Add(80 * 24 * time.Hour), DNS: monitor.DNSEdge})
	w.store.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelUp})
	w.page("/install?how=manual") // starts the watch
	deadline := time.Now().Add(5 * time.Second)
	for w.s.wizardMarked() {
		if time.Now().After(deadline) {
			t.Fatal("the wizard stays open after Done")
		}
		time.Sleep(2 * time.Millisecond)
	}
	wantRedirect(t, w.get("/setup", w.token), "/")
	wantRedirect(t, w.post("/setup/ssh/deploy", url.Values{"how": {"ssh"}}), "/")
	wantRedirect(t, w.post("/setup/options", url.Values{"dir": {"x"}, configHashField: {w.configHash()}}), "/")
	wantRedirect(t, w.post("/setup/finish", nil), "/") // the button still works
}

// An edge that already answers before Generate finished (another stack on
// the same host, reused keys) doesn't close the wizard: only samples taken
// after Generate count, as for settle.
func TestWizardStaysOpenOnSamplesFromBeforeGenerate(t *testing.T) {
	w := newGeneratedHarness(t)
	now := w.s.now()
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Up: true, Connect: 40 * time.Millisecond, TLS: 80 * time.Millisecond,
		CertExpiry: now.Add(80 * 24 * time.Hour), DNS: monitor.DNSEdge})
	w.store.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelUp})
	wz := w.s.wizard()
	wz.mu.Lock()
	wz.genEnd = now.Add(time.Second) // Generate finished after those samples
	wz.watching = true
	wz.watchUntil = now.Add(time.Minute)
	wz.mu.Unlock()
	if !wz.keepWatching() {
		t.Error("the watch stopped on samples from before Generate")
	}
	if !w.s.wizardMarked() {
		t.Error("the wizard closed on samples from before Generate")
	}
	// Opening Go live on stale pre-Generate samples must not auto-complete or emit data-go.
	html := w.page("/install/golive")
	if strings.Contains(html, `data-go="/"`) {
		t.Errorf("Go live emitted data-go on pre-Generate samples:\n%s", html)
	}
	if !w.s.wizardMarked() {
		t.Error("GET /setup/install/golive closed the wizard on pre-Generate samples")
	}
	// After a container restart mid-install (wz.genEnd is zero), watch() falls
	// back to edge-applied.json's At timestamp so samples before it are stale
	// and samples at/after it are fresh.
	wz.mu.Lock()
	wz.genEnd = time.Time{}
	wz.mu.Unlock()
	cfg := parseOK(t, w.configText())
	if watch := wz.watch(cfg, false, nil); !watch.Done || !watch.Fresh {
		t.Errorf("after restart with zero genEnd, fresh samples not recognised: Done=%v Fresh=%v", watch.Done, watch.Fresh)
	}
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now.Add(-time.Second), Up: true, Connect: 40 * time.Millisecond, TLS: 80 * time.Millisecond,
		CertExpiry: now.Add(80 * 24 * time.Hour), DNS: monitor.DNSEdge})
	if watch := wz.watch(cfg, false, nil); !watch.Done || watch.Fresh {
		t.Errorf("after restart with zero genEnd, pre-edge-applied sample counted as fresh: Done=%v Fresh=%v", watch.Done, watch.Fresh)
	}
}

// A save that lost to another writer leaves no marker behind.
func TestWizardStaleSaveDropsTheMarker(t *testing.T) {
	w := newWizHarness(t)
	w.fillTo("")
	// Another writer got in between the draft and the save: the form's
	// hash no longer matches.
	r := w.post("/setup/generate", url.Values{"step": {"certificates"}, configHashField: {"not-the-hash"}})
	wantRedirect(t, r, "/setup")
	if w.s.wizardMarked() {
		t.Error("the wizard owns a hearthgate.yml it didn't write")
	}
}

// The watch's decision to stop clears watching, so the next ensureWatch
// starts a loop instead of extending one that is gone.
func TestWizardWatchStopClearsWatching(t *testing.T) {
	w := newGeneratedHarness(t)
	wz := w.s.wizard()
	wz.mu.Lock()
	wz.watching = true
	wz.watchUntil = w.s.now().Add(-time.Second)
	wz.mu.Unlock()
	if wz.keepWatching() {
		t.Fatal("watching past the window")
	}
	wz.mu.Lock()
	still := wz.watching
	wz.mu.Unlock()
	if still {
		t.Error("watching is still set after the loop decided to stop")
	}
	wz.ensureWatch()
	wz.mu.Lock()
	again := wz.watching
	wz.mu.Unlock()
	if !again {
		t.Error("ensureWatch didn't start a new loop")
	}
}

// A live edge that answers before the new files were copied isn't taken as
// proof they were: only samples taken after Generate finished count.
func TestWizardSettleNeedsSamplesAfterGenerate(t *testing.T) {
	w := newGeneratedHarness(t)
	now := w.s.now()
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Up: true, Connect: 40 * time.Millisecond, TLS: 80 * time.Millisecond,
		CertExpiry: now.Add(80 * 24 * time.Hour), DNS: monitor.DNSEdge})
	w.store.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelUp})
	bundle, err := w.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}
	wz := w.s.wizard()
	wz.mu.Lock()
	wz.genEnd = now.Add(time.Second) // Generate finished after those samples
	wz.mu.Unlock()
	wz.settle()
	if len(w.s.edgeStale(bundle)) == 0 {
		t.Fatal("old samples marked the new files as copied")
	}
	wz.mu.Lock()
	wz.genEnd = now
	wz.mu.Unlock()
	wz.settle()
	if stale := w.s.edgeStale(bundle); len(stale) != 0 {
		t.Errorf("samples after Generate didn't mark: %v", stale)
	}
}

// timedOutInstall runs an "Install the edge" whose send passes and whose
// wait for home fails, as when home WireGuard hasn’t brought its tunnel up yet;
// pushFails makes the send fail instead.
func (w *wizHarness) timedOutInstall(pushFails bool) *opRun {
	w.t.Helper()
	spec := opSpec{Kind: "edge-push", Title: "Installing the edge files", Done: "The edge has the current files",
		Steps: []opStep{{Key: stepPush, Title: "Update the edge"}, {Key: stepWaitTunnel, Title: "Wait for home to connect"}},
		Run: func(_ context.Context, p project.Progress) (opResult, error) {
			p.Emit(project.Event{Kind: project.EventStep, Step: stepPush})
			if pushFails {
				return opResult{}, errors.New("the edge refused the files")
			}
			p.Emit(project.Event{Kind: project.EventStep, Step: stepWaitTunnel})
			return opResult{Link: "/edge"}, errors.New("home has not connected to the edge")
		}}
	if _, err := w.s.ops.start(spec); err != nil {
		w.t.Fatal(err)
	}
	run := w.lastOp()
	if run.OK {
		w.t.Fatal("the timed-out install passed")
	}
	return run
}

// An install that only timed out waiting for home ends well once a
// probe through the tunnel answers after it; a failed send, or a tunnel
// still down, keeps the failure.
func TestTimedOutInstallSettlesOnceHomeConnects(t *testing.T) {
	w := newGeneratedHarness(t)
	w.hostKey = wizHostKey
	w.testSSH("ubuntu", nil)
	cfg := parseOK(t, w.configText())
	// install is the install as the Install sub-step shows it, after the
	// watch read the store (which settles the wait when home connected).
	install := func() wizInstallState {
		t.Helper()
		w.s.wizard().watch(cfg, true, nil)
		return w.s.wizard().lastInstall()
	}

	run := w.timedOutInstall(false)
	if it := install(); it.OK || !strings.Contains(it.Text, "Home has not connected") {
		t.Fatalf("install before: %+v", it)
	}
	// A tunnel still down, or up only before the install ended, changes nothing.
	w.store.AddGateway(monitor.GatewaySample{At: w.s.now(), Status: monitor.TunnelDown})
	w.s.ops.settleTunnelWait(monitor.GatewaySample{At: run.Ended.Add(-time.Second), Status: monitor.TunnelUp})
	if it := install(); it.OK {
		t.Fatalf("install with the tunnel down: %+v", it)
	}
	if body := w.page("/install/install"); !strings.Contains(body, "Home has not connected") { // wizard ops live in the wizard's Install page
		t.Errorf("the wizard hides a real failure:\n%s", body)
	}

	// Home connects: the wizard's watch sees it and the operation ends well.
	w.store.AddGateway(monitor.GatewaySample{At: run.Ended.Add(time.Second), Status: monitor.TunnelUp})
	if it := install(); !it.OK {
		t.Errorf("install once home connected: %+v", it)
	}
	if v := w.s.ops.view("", "", false); !v.OK || v.Title != "The edge has the current files" || v.Steps[1].State != stepDone {
		t.Errorf("strip after: %+v", v)
	}
	if body := w.get("/", w.token).Body.String(); strings.Contains(body, "Home has not connected") {
		t.Errorf("the Dashboard still shows the failed install:\n%s", body)
	}

	// A failed send stays failed with the tunnel up.
	w.timedOutInstall(true)
	w.s.ops.settleTunnelWait(monitor.GatewaySample{At: w.s.now().Add(time.Minute), Status: monitor.TunnelUp})
	if v := w.s.ops.view("", "", false); v.OK {
		t.Errorf("a failed send was settled: %+v", v)
	}
}

// The server settles on gateway samples without any page open.
func TestOpSettleFollowsTheStore(t *testing.T) {
	w := newGeneratedHarness(t)
	run := w.timedOutInstall(false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { w.s.runOpSettle(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !w.s.ops.view("", "", false).OK {
		if time.Now().After(deadline) {
			t.Fatal("the install never settled")
		}
		w.store.AddGateway(monitor.GatewaySample{At: run.Ended.Add(time.Second), Status: monitor.TunnelUp})
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}
