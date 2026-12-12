package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/cmd/web/view"
	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
)

// Ticket P2: the install step, over SSH and by hand, and the watch for the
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
	wantRedirect(w.t, r, "/setup?how=ssh&step=install&user="+url.QueryEscape(user))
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
	p := w.page("?step=install&how=ssh&user=ubuntu")
	for _, want := range []string{"authorized_keys", "ssh-ed25519 ", "ubuntu@" + wizAddr, "Test connection", "Fingerprint:", `name="config-hash"`} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q:\n%s", want, p)
		}
	}
	// Nothing was connected to so far.
	if c := w.callList(); len(c) != 0 {
		t.Fatalf("calls before the test: %v", c)
	}

	// Installing or trusting before a test does nothing.
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup?how=ssh&msg=test-first&step=install")
	wantRedirect(t, w.post("/setup/ssh/trust", nil), "/setup?how=ssh&msg=test-first&step=install")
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
	p = w.page("?step=install&how=ssh&user=ubuntu")
	for _, want := range []string{"Connected as", "Install the edge</button>", "Pinned the VPS’s host key <span class=\"mono wrap\">" + htmlText(fpOf(t, wizHostKey))} {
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
	p = w.page("?step=install&how=ssh&user=ubuntu")
	for _, want := range []string{"A different host key from <span class=\"mono\">ubuntu@" + wizAddr, htmlText(fpOf(t, wizHostKey)), htmlText(fpOf(t, wizHostKey2)),
		"ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub", "It matches: trust it", "It doesn’t match"} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q:\n%s", want, p)
		}
	}
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup?how=ssh&msg=test-first&step=install")
	if strings.Contains(w.configText(), "ssh:") {
		t.Fatal("edge.ssh was set before the changed host key was trusted")
	}

	// "It doesn't match": nothing is saved, and the test is forgotten.
	wantRedirect(t, w.post("/setup/ssh/cancel", nil), "/setup?how=ssh&msg=mismatch&step=install")
	if p := w.page("?step=install&how=ssh&msg=mismatch"); !strings.Contains(p, "Not connected, and nothing was saved") {
		t.Errorf("no warning:\n%s", p)
	}
	if kh, _ := w.s.readKnownHosts(); string(kh) != wizHostKey+"\n" {
		t.Errorf("known_hosts after a mismatch: %q", kh)
	}
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup?how=ssh&msg=test-first&step=install")

	// Test again, trust it.
	w.testSSH("ubuntu", nil)
	wantRedirect(t, w.post("/setup/ssh/trust", url.Values{"test": {trustToken(t, w.page("?step=install&how=ssh"))}}), "/setup?how=ssh&msg=trusted&step=install")
	if kh, _ := w.s.readKnownHosts(); string(kh) != wizHostKey2+"\n" {
		t.Errorf("known_hosts: %q", kh)
	}
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup?how=ssh&msg=test-first&step=install")
	if p := w.page("?step=install&how=ssh&user=ubuntu"); !strings.Contains(p, "The host key is trusted.") {
		t.Errorf("no prompt to test again:\n%s", p)
	}
	// The next test signs in with it.
	w.testSSH("ubuntu", nil)
	if c := w.callList(); !slices.Equal(c[len(c)-2:], []string{"capture ubuntu@" + wizAddr, "preflight ubuntu@" + wizAddr}) {
		t.Errorf("calls %v", c)
	}
	p = w.page("?step=install&how=ssh&user=ubuntu")
	if !strings.Contains(p, "Connected as") || !strings.Contains(p, "Install the edge</button>") {
		t.Errorf("not ready to install:\n%s", p)
	}

	// Install: SSH on, the files pushed, the tunnel awaited, the files marked.
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup?how=ssh&step=install")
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
	p = w.page("?step=install&how=ssh")
	if !strings.Contains(p, "SSH access is on") || strings.Contains(p, "Test connection") || !strings.Contains(p, "wireguard and nginx containers started") {
		t.Errorf("the page after the install:\n%s", p)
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
	if p := w.page("?step=install&how=ssh&user=ubuntu"); !strings.Contains(p, "Not connected, and nothing was saved") || strings.Contains(p, "It matches") {
		t.Errorf("the failure isn't shown:\n%s", p)
	}
	wantRedirect(t, w.post("/setup/ssh/trust", nil), "/setup?how=ssh&msg=test-first&step=install")
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup?how=ssh&msg=test-first&step=install")
	if strings.Contains(w.configText(), "ssh:") {
		t.Error("edge.ssh set after a failed test")
	}
	// A bad user never reaches ssh.
	before := len(w.callList())
	for _, user := range []string{"", "a b", "root@evil.example", "-oProxyCommand=x", "x;y"} {
		wantRedirect(t, w.post("/setup/ssh/test", url.Values{"user": {user}, configHashField: {w.configHash()}}),
			"/setup?how=ssh&msg=bad-user&step=install&user="+url.QueryEscape(user))
	}
	if n := len(w.callList()); n != before {
		t.Errorf("a bad user was connected as: %v", w.callList()[before:])
	}
}

func TestWizardAdvancedOptions(t *testing.T) {
	w := newGeneratedHarness(t)
	w.hostKey = wizHostKey
	wantRedirect(t, w.post("/setup/ssh/key", nil), "/setup?how=ssh&step=install")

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
	p := w.page("?step=install&how=ssh&user=ubuntu")
	if !strings.Contains(p, "ssh -p 2222 ubuntu@"+wizAddr) || !strings.Contains(p, `value="edge2"`) {
		t.Errorf("the authorising command ignores the port or dir:\n%s", p)
	}
	// A stale form is refused, like every P0 save.
	r = w.post("/setup/ssh/test", url.Values{"user": {"ubuntu"}, "dir": {"edge3"}, configHashField: {strings.Repeat("0", 64)}})
	wantStatus(t, r, http.StatusConflict)
	if dir, port := w.s.wizard().installOptions(parseOK(t, w.configText())); dir != "edge2" || port != 2222 {
		t.Errorf("a stale form changed options: dir=%q port=%d", dir, port)
	}
	// Deploying persists dir and port into edge.ssh.
	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup?how=ssh&step=install")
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
	p := w.page("?step=install&how=manual")
	for _, want := range []string{
		"mkdir -p ~/hearthgate &amp;&amp; chmod 700 ~/hearthgate &amp;&amp; tar -xpzf hearthgate-edge.tar.gz -C ~/hearthgate", "cd ~/hearthgate",
		"docker compose up -d --remove-orphans", `href="/edge/bundle"`, "wireguard/wg0.conf",
		"Hearthgate never connects to the VPS", "Watching for the edge", "waiting for the first probe from home",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q:\n%s", want, p)
		}
	}
	// There is no "I've installed it" button, and no SSH form.
	for _, not := range []string{"I’ve installed it", "I've installed it", "I’ve copied", "Test connection", "ssh/test", "PUID", ".env"} {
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
		"/setup?how=manual&msg=saved&step=install")
	if p := w.page("?step=install&how=manual"); !strings.Contains(p, "mkdir -p ~/edge2 &amp;&amp; chmod 700 ~/edge2") {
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
		{"nothing yet, SSH", watchInput{SSH: true}, "install=wait edge=run tunnel=wait cert=wait", nil},
		{"installing", watchInput{SSH: true, Install: wizInstallState{Seen: true, Running: true}}, "install=run edge=run tunnel=wait cert=wait",
			map[string]string{"edge": "waiting for the first probe from home"}},
		{"install failed", watchInput{SSH: true, Install: wizInstallState{Seen: true, Text: "The edge didn’t take its files."}}, "install=fail edge=run tunnel=wait cert=wait",
			map[string]string{"install": "The edge didn’t take its files."}},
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
			"edge=ok tunnel=ok cert=run", map[string]string{"tunnel": "the edge answered through the tunnel 4 s ago", "cert": "the first visit: Caddy is getting one"}},
		{"all done", watchInput{HasPro: true, Probe: served, HasGW: true, GW: up}, "edge=ok tunnel=ok cert=ok",
			map[string]string{"cert": "issued by Let’s Encrypt, expires in 60 days"}},
		{"all done, self-signed", watchInput{HasPro: true, Probe: served, HasGW: true, GW: up, Cfg: &config.Settings{Edge: config.EdgeSettings{Address: wizAddr}, TLS: config.TLSSettings{CA: config.CAInternal}}},
			"edge=ok tunnel=ok cert=ok", map[string]string{"cert": "self-signed by Caddy’s own certificate authority, expires in 60 days"}},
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
		})
	}
}

// The checklist follows the store, and the page moves on by itself.
func TestWizardWatchesFromTheStore(t *testing.T) {
	w := newGeneratedHarness(t)
	html := w.page("?step=install&how=manual")
	if strings.Contains(html, "Hearthgate is running") {
		t.Fatal("running before anything was seen")
	}
	now := w.s.now()
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Connect: 40 * time.Millisecond, DNS: monitor.DNSEdge,
		Finding: &project.Finding{Hop: project.HopTunnel, Status: project.StatusFail, Message: "tunnel down"}})
	html = w.page("?step=install&how=manual")
	if !strings.Contains(html, "answered in 40 ms, probed from home") || strings.Contains(html, "Open the dashboard") {
		t.Errorf("edge step:\n%s", html)
	}
	w.store.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelUp})
	html = w.page("?step=install&how=manual")
	if !strings.Contains(html, "the edge answered through the tunnel 0 s ago") || strings.Contains(html, "Open the dashboard") {
		t.Errorf("tunnel step:\n%s", html)
	}
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Up: true, Connect: 40 * time.Millisecond, TLS: 80 * time.Millisecond,
		CertExpiry: now.Add(80 * 24 * time.Hour), DNS: monitor.DNSEdge})
	html = w.page("?step=install&how=manual")
	for _, want := range []string{"The edge is up", "Hearthgate is running", "issued by Let’s Encrypt, expires in 80 days", "Open the dashboard", wizHost + " is published through " + wizAddr} {
		if !strings.Contains(html, want) {
			t.Errorf("done: no %q:\n%s", want, html)
		}
	}
	// A manual install that is seen working marks the edge files as copied,
	// by the watch itself or at the latest when the user opens the dashboard.
	bundle, err := w.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}
	wantRedirect(t, w.post("/setup/finish", nil), "/")
	if stale := w.s.edgeStale(bundle); len(stale) != 0 {
		t.Errorf("not marked after a working manual install: %v", stale)
	}
	if w.s.wizardMarked() {
		t.Error("the wizard is still open")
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
	w.page("?step=install&how=manual") // the edge is seen answering
	w.advance(3 * time.Minute)
	now = w.s.now()
	w.store.AddProbe(monitor.ProbeSample{Hostname: wizHost, At: now, Connect: 40 * time.Millisecond,
		Finding: &project.Finding{Hop: project.HopTunnel, Status: project.StatusFail}})
	w.store.AddGateway(monitor.GatewaySample{At: now, Status: monitor.TunnelDown})
	html := w.page("?step=install&how=manual")
	for _, want := range []string{"Home hasn’t connected to the edge", "51820/udp", "Keep watching", "Skip for now"} {
		if !strings.Contains(html, want) {
			t.Errorf("no %q:\n%s", want, html)
		}
	}
	wantRedirect(t, w.post("/setup/watch", url.Values{"how": {"manual"}}), "/setup?how=manual&step=install")
	if html := w.page("?step=install&how=manual"); strings.Contains(html, "Home hasn’t connected") {
		t.Error("Keep watching doesn't start over")
	}
}

// The watch kicks the sampler while the page is open, and stops when the run
// ends.
func TestWizardWatchKicksTheSampler(t *testing.T) {
	w := newGeneratedHarness(t)
	w.page("?step=install&how=manual")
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
	in := view.Input{Params: map[string]string{"how": "manual"}, CSRF: w.csrfToken}
	for id, want := range map[string]string{
		"setup-status": "Generated.", "setup-watch": "Watching for the edge", "setup-map": "The path, right now", "setup-ssh": "",
	} {
		reg, ok := v.Region(id)
		if !ok {
			t.Fatalf("no region %s", id)
		}
		h, err := reg.Render(context.Background(), w.s, in)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if !strings.Contains(string(h), want) {
			t.Errorf("%s: no %q in %q", id, want, h)
		}
		if p := inlineProblems(string(h)); len(p) > 0 {
			t.Errorf("%s: %v", id, p)
		}
	}
	// The SSH region follows the test.
	in.Params["how"] = "ssh"
	w.hostKey = wizHostKey
	w.testSSH("ubuntu", nil)
	reg, _ := v.Region("setup-ssh")
	h, _ := reg.Render(context.Background(), w.s, in)
	if !strings.Contains(string(h), "Pinned the VPS’s host key") || !strings.Contains(string(h), `value="`+w.csrfToken+`"`) {
		t.Errorf("setup-ssh: %s", h)
	}
	// Once the wizard has closed, the regions are empty.
	wantRedirect(t, w.post("/setup/finish", nil), "/")
	for _, id := range []string{"setup-status", "setup-ssh", "setup-watch", "setup-map"} {
		reg, _ := v.Region(id)
		if h, err := reg.Render(context.Background(), w.s, in); err != nil || h != "" {
			t.Errorf("%s after the wizard closed: %q, %v", id, h, err)
		}
	}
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
	w.page("?step=install&how=manual") // starts the watch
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
}

// A save that lost to another writer leaves no marker behind.
func TestWizardStaleSaveDropsTheMarker(t *testing.T) {
	w := newWizHarness(t)
	w.fillTo("")
	// Another writer got in between the draft and the save: the form's
	// hash no longer matches.
	r := w.post("/setup/generate", url.Values{"step": {"review"}, configHashField: {"not-the-hash"}})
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

// CX6: an install that only timed out waiting for home ends well once a
// probe through the tunnel answers after it; a failed send, or a tunnel
// still down, keeps the failure.
func TestTimedOutInstallSettlesOnceHomeConnects(t *testing.T) {
	w := newGeneratedHarness(t)
	cfg := parseOK(t, w.configText())
	install := func() wizItem {
		t.Helper()
		for _, it := range w.s.wizard().watch(cfg, true).Items {
			if it.ID == "install" {
				return it
			}
		}
		t.Fatal("no install item")
		return wizItem{}
	}

	run := w.timedOutInstall(false)
	if it := install(); it.State != "fail" || !strings.Contains(it.Sub, "Home has not connected") {
		t.Fatalf("install item before: %+v", it)
	}
	// A tunnel still down, or up only before the install ended, changes nothing.
	w.store.AddGateway(monitor.GatewaySample{At: w.s.now(), Status: monitor.TunnelDown})
	w.s.ops.settleTunnelWait(monitor.GatewaySample{At: run.Ended.Add(-time.Second), Status: monitor.TunnelUp})
	if it := install(); it.State != "fail" {
		t.Fatalf("install item with the tunnel down: %+v", it)
	}
	if body := w.get("/setup", w.token).Body.String(); !strings.Contains(body, "Home has not connected") { // UX3: / is the wizard until it closes
		t.Errorf("the wizard hides a real failure:\n%s", body)
	}

	// Home connects: the wizard's watch sees it and the operation ends well.
	w.store.AddGateway(monitor.GatewaySample{At: run.Ended.Add(time.Second), Status: monitor.TunnelUp})
	if it := install(); it.State != "ok" {
		t.Errorf("install item once home connected: %+v", it)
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

// CX6: the server settles on gateway samples without any page open.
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
