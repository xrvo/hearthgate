package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// tunnelFiles are home's half of the tunnel, as on disk.
func (o *opsHarness) tunnelFiles() [2]string {
	return [2]string{o.readOut("wireguard/wg0.conf"), o.read(project.ResolvedEdgeFile)}
}

// pendingPaths are the files an Apply would change now.
func (o *opsHarness) pendingPaths() []string {
	o.t.Helper()
	pd, err := o.s.ops.compute()
	if err != nil {
		o.t.Fatal(err)
	}
	out := []string{}
	for _, c := range pd.changes {
		out = append(out, c.Path)
	}
	return out
}

// dropHostTestDoc is opsTestConfig with SSH, a hostname removed, an agent
// added and, with port, another WireGuard port.
func dropHostTestDoc(port bool) string {
	edge := "  address: 198.51.100.7\n  ssh:\n    user: deploy\n"
	if port {
		edge += "  wireguard_port: 51821\n"
	}
	doc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", edge, 1)
	return strings.Replace(doc, "publish:\n  photos.example.net: immich-server:2283\n", "publish: {}\n", 1) + opsTestAgent
}

// When the send fails before it copied anything, home's own files keep their
// new content: a removed hostname stays removed. Only the edge's change, and
// home's half of the tunnel, which goes with it, stay pending, and "Try
// again" finishes them.
func TestApplyKeepsHomeWhenSendEdgeFails(t *testing.T) {
	o := newOpsHarness(t)
	o.useSend()
	tunnelBefore := o.tunnelFiles()
	edgeBefore, err := o.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}
	o.pending.set(dropHostTestDoc(true), PendingEdit{Title: "Stop publishing photos.example.net"}, PendingEdit{Title: "Add agent exporter"})
	o.sendErr = errors.New("ssh: connection refused")

	o.apply()
	r := o.run()
	if r.OK {
		t.Fatalf("expected failure, got OK: %+v", r)
	}
	kept := "Home’s changes are in effect and stay. The VPS’s update is still to do: try again to finish it. Home keeps its previous tunnel settings until then."
	if r.Result.Rollback != kept {
		t.Errorf("rollback message = %q", r.Result.Rollback)
	}
	if strings.Contains(o.readOut("caddy/caddy.json"), "photos.example.net") {
		t.Error("the removed hostname is back in caddy.json")
	}
	if o.tunnelFiles() != tunnelBefore {
		t.Error("home's half of the tunnel doesn't match the VPS")
	}
	if after, err := o.s.readEdgeFiles(); err != nil || after.Hash() != edgeBefore.Hash() {
		t.Errorf("edge-applied.json changed: %v", err)
	}
	for _, p := range o.pendingPaths() {
		if p != render.HomeWireGuardConf && !strings.HasPrefix(p, render.EdgePrefix) {
			t.Errorf("%s is still pending", p)
		}
	}
	if len(o.pending.applied) != 0 || len(o.pending.homeApplied) != 1 {
		t.Errorf("Applied %d times, HomeApplied %d times", len(o.pending.applied), len(o.pending.homeApplied))
	}
	pd, err := o.s.ops.compute()
	if err != nil || len(pd.edge()) == 0 {
		t.Fatalf("the edge's change isn't pending: %v", err)
	}
	body := o.get("/changes", o.token).Body.String()
	for _, want := range []string{"Apply stopped", kept, `<input type="hidden" name="hash" value="` + pd.hash + `">`, "Try again", "Dismiss"} {
		if !strings.Contains(body, want) {
			t.Errorf("/changes after failed Apply lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "nothing changed for visitors") {
		t.Error("/changes says nothing changed for visitors")
	}

	o.sendErr = nil
	o.apply()
	if r2 := o.run(); !r2.OK {
		t.Fatalf("retry failed: %+v", r2.Result)
	}
	if got := o.pendingPaths(); len(got) != 0 {
		t.Errorf("still pending after the retry: %q", got)
	}
	if !strings.Contains(o.readOut("wireguard/wg0.conf"), ":51821") {
		t.Error("wg0.conf doesn't have the new port after the retry")
	}
}

// While the VPS is asked, what is on disk is what a restart then finds:
// home's own files new, everything that must match the VPS as it was, so the
// edge's change is still pending.
func TestApplyOnDiskWhileTheVPSIsAsked(t *testing.T) {
	o := newOpsHarness(t)
	tunnelBefore := o.tunnelFiles()
	o.s.ops.apply.sendEdge = func(_ context.Context, _ *opsState, pd *pending, _ project.Progress) (bool, error) {
		if strings.Contains(o.readOut("caddy/caddy.json"), "photos.example.net") {
			t.Error("the VPS is asked before the hostname is gone")
		}
		if o.tunnelFiles() != tunnelBefore {
			t.Error("home's half of the tunnel moved before the VPS's")
		}
		if !slices.Contains(o.pendingPaths(), render.EdgeNginxConf) {
			t.Error("the edge's change isn't pending")
		}
		if err := pd.edgeTook(); err != nil {
			t.Error(err)
		}
		if got := o.pendingPaths(); len(got) != 0 {
			t.Errorf("pending once the VPS has its files: %q", got)
		}
		return true, nil
	}
	o.pending.set(dropHostTestDoc(true))
	o.apply()
	if r := o.run(); !r.OK {
		t.Errorf("run: %+v", r.Result)
	}
}

// Stopped after home's files are written and before the VPS is asked: the
// same, with nothing sent.
func TestApplyStoppedBeforeTheSend(t *testing.T) {
	o := newOpsHarness(t)
	o.useSend()
	before := o.tunnelFiles()
	o.s.ops.apply.waitHome = func(context.Context, *opsState, time.Time, project.Progress) { o.s.ops.stop(o.run().ID) }
	o.pending.set(dropHostTestDoc(true))
	o.apply()
	if r := o.run(); r.Stop != stopCancelled || !strings.HasPrefix(r.Result.Rollback, "Home’s changes are in effect and stay.") {
		t.Errorf("run: %+v", r.Result)
	}
	if strings.Contains(o.readOut("caddy/caddy.json"), "photos.example.net") || o.tunnelFiles() != before {
		t.Error("home's own files went back, or its half of the tunnel moved")
	}
	wantStrings(t, "calls", o.callList(), nil)
}

// Stopped while it waits for home to connect: the VPS has its new files, and
// home's half of the tunnel is written. Both go back, or neither does.
func TestApplyStoppedWhileWaitingForTheTunnel(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(o *opsHarness)
		// answers is whether the VPS takes its previous files back.
		answers, back bool
		want          string
	}{
		{"cancelled", func(o *opsHarness) { o.s.ops.stop(o.run().ID) }, true, true,
			"Home’s changes are in effect and stay. The VPS was put back to its previous files. The VPS’s update is still to do: try again to finish it. Home keeps its previous tunnel settings until then."},
		{"cancelled, and the VPS stops answering", func(o *opsHarness) { o.s.ops.stop(o.run().ID) }, false, false,
			"The VPS couldn’t be put back (no answer), so home and the VPS both keep their new files: nothing is left to apply."},
		{"SSH turned off", func(o *opsHarness) { o.s.ops.stopSSH() }, true, false,
			"The VPS couldn’t be put back (SSH access was turned off), so home and the VPS both keep their new files: nothing is left to apply."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := newOpsHarness(t)
			before := o.tunnelFiles()
			sends := 0
			o.s.edge().steps = edgeSteps{
				send: func(ctx context.Context, _ *remote.Client, _ *config.Settings, _ render.Files, _ project.EdgeOwner, _ string, _ project.Progress) (*project.EdgeSend, error) {
					if sends++; sends > 1 && ctx.Err() != nil {
						return &project.EdgeSend{}, ctx.Err()
					}
					if sends > 1 && !tc.answers {
						return &project.EdgeSend{}, errors.New("no answer\nWhat to check")
					}
					return &project.EdgeSend{Sent: project.EdgeFilePaths, Actions: []render.Action{render.ActionEdgeUp}, Copied: true}, nil
				},
				waitTunnel: func(ctx context.Context, _ *remote.Client, _ *config.Settings, _ time.Duration, _ project.Progress) error {
					if o.tunnelFiles() == before {
						t.Error("home can't connect: its half of the tunnel isn't written")
					}
					tc.stop(o)
					<-ctx.Done()
					return ctx.Err()
				},
			}
			o.pending.set(dropHostTestDoc(true))
			o.apply()
			r := o.run()
			if r.OK || !r.Stop.cancelled() || r.Result.Rollback != tc.want {
				t.Errorf("run: %q %q", r.Title, r.Result.Rollback)
			}
			if strings.Contains(o.readOut("caddy/caddy.json"), "photos.example.net") {
				t.Error("the removed hostname is back")
			}
			if got := o.tunnelFiles() == before; got != tc.back {
				t.Errorf("home's half of the tunnel went back: %v, want %v", got, tc.back)
			}
			if got := len(o.pendingPaths()) > 0; got != tc.back {
				t.Errorf("something is pending: %v, want %v", got, tc.back)
			}
		})
	}
}

// Home's own files failing isn't the VPS's half: everything goes back.
func TestApplyRestoresHomeWhenItsOwnFilesFail(t *testing.T) {
	o := newOpsHarness(t)
	caddyBefore := o.readOut("caddy/caddy.json")
	wg := filepath.Join(o.s.out, "wireguard")
	o.s.ops.apply.sendEdge = func(context.Context, *opsState, *pending, project.Progress) (bool, error) {
		return true, os.Rename(wg, wg+".gone")
	}
	backs := 0
	o.s.ops.apply.rollbackEdge = func(context.Context, *opsState, *config.Settings, render.Files, project.Progress) error {
		backs++
		return nil
	}
	o.pending.set(dropHostTestDoc(true))
	o.apply()
	r := o.run()
	if r.OK || !strings.HasPrefix(r.Result.Text, "Writing home's tunnel settings: ") || !strings.HasPrefix(r.Result.Rollback, "The edge was put back to its previous files, but home's couldn't all be put back (") {
		t.Errorf("run: %+v", r.Result)
	}
	if o.readOut("caddy/caddy.json") != caddyBefore || backs != 1 {
		t.Errorf("caddy.json wasn't put back, or the edge was %d times", backs)
	}
}

// Without the project lock nothing is put back, and that is said.
func TestRestoreHomeReportsAFailedLock(t *testing.T) {
	o := newOpsHarness(t)
	snap, err := o.s.ops.snapshotBeforeApply()
	if err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(o.dir, ".lock")
	os.Remove(lock)
	if err := os.Mkdir(lock, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := o.s.ops.restoreHome(snap); err == nil || !strings.Contains(err.Error(), "locking the project") {
		t.Errorf("err = %v", err)
	}
}

// When SendEdge already copied files onto the edge before failing, the edge
// gets its previous files back, home's half of the tunnel stays what it was,
// and home's own files keep their new content.
func TestApplyPutsTheEdgeBackAndKeepsHome(t *testing.T) {
	o := newOpsHarness(t)

	tunnelBefore := o.tunnelFiles()
	edgeBefore, err := o.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}

	var sentBundles []render.Files
	o.s.edge().steps = edgeSteps{
		send: func(ctx context.Context, c *remote.Client, cfg *config.Settings, edge render.Files, _ project.EdgeOwner, step string, p project.Progress) (*project.EdgeSend, error) {
			sentBundles = append(sentBundles, edge)
			if len(sentBundles) == 1 {
				// First call: files were copied to the edge, then `docker compose up -d` failed.
				return &project.EdgeSend{
					Sent:    []string{"compose.yml", "nginx/nginx.conf"},
					Actions: []render.Action{render.ActionEdgeUp},
					Copied:  true,
				}, errors.New("the edge has its new files, but docker compose up -d failed: exit status 1")
			}
			// Second call: rollback sends the previous edge files back!
			if ctx.Err() != nil {
				t.Errorf("rollback send received cancelled context: %v", ctx.Err())
			}
			return &project.EdgeSend{
				Sent:    []string{"compose.yml", "nginx/nginx.conf"},
				Actions: []render.Action{render.ActionEdgeUp},
				Copied:  true,
			}, nil
		},
	}

	o.pending.set(dropHostTestDoc(true), PendingEdit{Title: "Stop publishing photos.example.net"}, PendingEdit{Title: "Add agent exporter"})
	o.apply()
	r := o.run()
	if r.OK {
		t.Fatalf("expected failure, got OK")
	}
	if len(sentBundles) != 2 {
		t.Fatalf("expected 2 SSH sends (apply + rollback), got %d", len(sentBundles))
	}
	if sentBundles[1].Hash() != edgeBefore.Hash() {
		t.Errorf("rollback did not send the previous edge files: got %s, want %s", sentBundles[1].Hash(), edgeBefore.Hash())
	}
	if strings.Contains(o.readOut("caddy/caddy.json"), "photos.example.net") {
		t.Error("the removed hostname is back in caddy.json")
	}
	if o.tunnelFiles() != tunnelBefore {
		t.Error("home's half of the tunnel doesn't match the VPS")
	}
	if after, err := o.s.readEdgeFiles(); err != nil || after.Hash() != edgeBefore.Hash() {
		t.Errorf("edge-applied.json was not restored: %v", err)
	}
	const want = "Home’s changes are in effect and stay. The VPS was put back to its previous files. The VPS’s update is still to do: try again to finish it."
	if !strings.HasPrefix(r.Result.Rollback, want) {
		t.Errorf("rollback = %q", r.Result.Rollback)
	}
	if pd, err := o.s.ops.compute(); err != nil || len(pd.changes) == 0 {
		t.Errorf("pending edits were lost after rollback: %v %v", pd, err)
	}
	if body := o.get("/ops", o.token).Body.String(); !strings.Contains(body, want) {
		t.Errorf("/ops lacks rollback message:\n%s", body)
	}
}

// When a post-send cancellation happens during checks, Apply still rolls
// back both home and edge using a fresh bounded context (context.WithoutCancel).
func TestApplyRollbackOnPostSendCancel(t *testing.T) {
	sshDoc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh:\n    user: deploy\n", 1)
	o := newOpsHarness(t)
	caddyBefore := o.readOut("caddy/caddy.json")
	edgeBefore, err := o.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}

	var rbCtxErr error
	var rbFiles render.Files
	o.s.ops.apply.sendEdge = func(ctx context.Context, _ *opsState, pd *pending, p project.Progress) (bool, error) {
		return true, nil
	}
	o.s.ops.apply.rollbackEdge = func(ctx context.Context, _ *opsState, _ *config.Settings, prev render.Files, _ project.Progress) error {
		rbCtxErr = ctx.Err()
		rbFiles = prev
		return nil
	}
	o.s.ops.apply.checks = func(ctx context.Context, _ *config.Settings, _ *remote.Client, _ project.Progress) {
		o.s.cancel() // simulate shutdown / cancellation after edge send
	}

	o.pending.set(addHost(sshDoc, "wiki.example.net: bookstack:80")+opsTestAgent, PendingEdit{Title: "Add host and agent"})
	o.apply()
	r := o.run()
	if r.OK {
		t.Fatal("expected cancelled Apply to fail")
	}
	if rbCtxErr != nil {
		t.Errorf("rollbackEdge got cancelled ctx: %v", rbCtxErr)
	}
	if rbFiles == nil || rbFiles.Hash() != edgeBefore.Hash() {
		t.Errorf("rollbackEdge did not receive previous edge files")
	}
	if got := o.readOut("caddy/caddy.json"); got != caddyBefore {
		t.Error("caddy.json was not restored on post-send cancel")
	}
	if r.Result.Rollback != "Home and the edge were put back to their previous files." {
		t.Errorf("rollback = %q", r.Result.Rollback)
	}
}

// If the edge can't be put back, the message says so, and that the tunnel can
// be down when its settings were part of the change: after the VPS's half
// failed. A cancel during the checks says the same of the edge.
func TestApplyRollbackPartialFailureHonestMessage(t *testing.T) {
	sshDoc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh:\n    user: deploy\n", 1)
	o := newOpsHarness(t)
	o.s.ops.apply.sendEdge = func(ctx context.Context, _ *opsState, pd *pending, p project.Progress) (bool, error) {
		return true, errors.New("edge command failed")
	}
	o.s.ops.apply.rollbackEdge = func(ctx context.Context, _ *opsState, _ *config.Settings, _ render.Files, _ project.Progress) error {
		return errors.New("ssh timed out")
	}
	o.pending.set(sshDoc + opsTestAgent)
	o.apply()
	r := o.run()
	if r.OK || r.Result.Rollback != "Home’s files are unchanged. The VPS couldn’t be put back (ssh timed out), so it may have some of its new files. The VPS’s update is still to do: try again to finish it." {
		t.Errorf("partial rollback = %q", r.Result.Rollback)
	}
	o.pending.set(dropHostTestDoc(true))
	o.apply()
	if r := o.run(); r.OK || !strings.HasSuffix(r.Result.Rollback, "try again to finish it. Home keeps its previous tunnel settings until then, so the tunnel may be down.") {
		t.Errorf("partial rollback with a new port = %q", r.Result.Rollback)
	}

	o = newOpsHarness(t)
	o.s.ops.apply.sendEdge = func(context.Context, *opsState, *pending, project.Progress) (bool, error) { return true, nil }
	o.s.ops.apply.rollbackEdge = func(context.Context, *opsState, *config.Settings, render.Files, project.Progress) error {
		return errors.New("ssh timed out")
	}
	o.s.ops.apply.checks = func(context.Context, *config.Settings, *remote.Client, project.Progress) { o.s.ops.stop(o.run().ID) }
	before := o.tunnelFiles()
	o.pending.set(dropHostTestDoc(false))
	o.apply()
	if r := o.run(); r.OK || r.Result.Rollback != "Home was put back to its previous files, but the edge couldn't be put back (ssh timed out): apply again, or check the Edge page." {
		t.Errorf("cancelled in the checks: %q", r.Result.Rollback)
	}
	if o.tunnelFiles() != before || len(o.pendingPaths()) == 0 {
		t.Error("cancelled in the checks: home isn't back, or nothing is pending")
	}
}

// While the setup wizard is open, the top-bar control and slide-over
// drawer are hidden, and wizard operations do not show as a red failure control
// once the wizard closes.
func TestTopBarControlHiddenDuringWizardAndIgnoresWizardOps(t *testing.T) {
	w := newGeneratedHarness(t)
	if w.s.setupDone() {
		t.Fatal("expected wizard to be open")
	}
	// Run a failing operation while the wizard is open.
	if _, err := w.s.ops.start(opSpec{Kind: "edge-push", Title: "Installing the edge files", Done: "Done",
		Run: func(context.Context, project.Progress) (opResult, error) {
			return opResult{}, errors.New("wizard ssh fail")
		}}); err != nil {
		t.Fatal(err)
	}
	w.s.ops.wg.Wait()

	wizBody := w.get("/setup/install", w.token).Body.String()
	if strings.Contains(wizBody, `class="sync `) || strings.Contains(wizBody, `id="ops-drawer"`) {
		t.Errorf("control or drawer rendered during wizard:\n%s", wizBody)
	}
	if ctrl := w.s.ops.control(); ctrl.State != "" {
		t.Errorf("control during wizard = %+v, want empty", ctrl)
	}

	// Closing the wizard onto the dashboard: the wizard's failed op does not
	// turn the top-bar control red.
	wantRedirect(t, w.post("/setup/finish", url.Values{}), "/")
	if ctrl := w.s.ops.control(); ctrl.State == "fail" {
		t.Errorf("wizard failure leaked into post-setup control: %+v", ctrl)
	}
}
