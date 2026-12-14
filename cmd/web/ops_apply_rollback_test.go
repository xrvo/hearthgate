package main

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// UX21a: when SendEdge fails before copying to the edge, Apply puts home's
// files, vps-ip.json and edge-applied.json back to their previous content and
// keeps the pending edits intact so "Try again" works.
func TestApplyRollbackHomeWhenSendEdgeFails(t *testing.T) {
	o := newOpsHarness(t)
	o.useSend()

	caddyBefore := o.readOut("caddy/caddy.json")
	wgBefore := o.readOut("wireguard/wg0.conf")
	rulesBefore := o.readOut("wireguard/home-noflush.rules")
	edgeBefore, err := o.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}

	// Edit both home (new hostname + wireguard_port) and edge (new agent).
	doc := strings.Replace(addHost(opsTestConfig, "wiki.example.net: bookstack:80")+opsTestAgent,
		"  address: 198.51.100.7\n", "  address: 198.51.100.7\n  wireguard_port: 51821\n", 1)
	o.pending.set(doc, PendingEdit{Title: "Publish wiki.example.net"}, PendingEdit{Title: "Add agent exporter"})
	o.sendErr = errors.New("ssh: connection refused")

	o.apply()
	r := o.run()
	if r.OK {
		t.Fatalf("expected failure, got OK: %+v", r)
	}
	if !strings.Contains(r.Result.Rollback, "Home kept its previous files, so nothing changed for visitors.") {
		t.Errorf("rollback message = %q", r.Result.Rollback)
	}
	if got := o.readOut("caddy/caddy.json"); got != caddyBefore {
		t.Errorf("caddy.json was not restored")
	}
	if got := o.readOut("wireguard/wg0.conf"); got != wgBefore {
		t.Errorf("wg0.conf was not restored")
	}
	if got := o.readOut("wireguard/home-noflush.rules"); got != rulesBefore {
		t.Errorf("home-noflush.rules was not restored")
	}
	edgeAfter, err := o.s.readEdgeFiles()
	if err != nil || edgeAfter.Hash() != edgeBefore.Hash() {
		t.Errorf("edge-applied.json was not restored: %v", err)
	}
	// Pending edits and changes remain intact for retry.
	if len(o.pending.applied) != 0 {
		t.Errorf("pending.Applied was called on a failed Apply")
	}
	pd, err := o.s.ops.compute()
	if err != nil || len(pd.changes) == 0 || len(pd.edits) != 2 {
		t.Fatalf("pending after rollback: edits=%d changes=%d err=%v", len(pd.edits), len(pd.changes), err)
	}
	// The panel shows "Apply stopped", the rollback sentence, "Try again" with
	// the current hash, and "Dismiss".
	body := o.get("/changes", o.token).Body.String()
	for _, want := range []string{
		"Apply stopped",
		"Home kept its previous files, so nothing changed for visitors.",
		`<input type="hidden" name="hash" value="` + pd.hash + `">`,
		"Try again",
		"Dismiss",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/changes after failed Apply lacks %q:\n%s", want, body)
		}
	}

	// Fixing SSH and retrying succeeds cleanly.
	o.sendErr = nil
	o.apply()
	if r2 := o.run(); !r2.OK {
		t.Fatalf("retry failed: %+v", r2.Result)
	}
	if !strings.Contains(o.readOut("caddy/caddy.json"), "wiki.example.net") {
		t.Error("caddy.json wasn't written on retry")
	}
	if after, err := o.s.ops.compute(); err != nil || len(after.changes) != 0 {
		t.Errorf("still pending after retry: %v %v", after, err)
	}
}

// UX21a: when SendEdge already copied files onto the edge before failing (or a
// post-send step fails/cancels), Apply restores BOTH home files AND edge files
// using the pre-Apply snapshot (with a non-cancelled context on cancellation).
func TestApplyRollbackHomeAndEdgeAfterEdgeCopied(t *testing.T) {
	sshDoc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh:\n    user: deploy\n", 1)
	o := newOpsHarness(t)

	caddyBefore := o.readOut("caddy/caddy.json")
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

	o.pending.set(addHost(sshDoc, "wiki.example.net: bookstack:80")+opsTestAgent,
		PendingEdit{Title: "Publish wiki.example.net"}, PendingEdit{Title: "Add agent exporter"})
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
	if got := o.readOut("caddy/caddy.json"); got != caddyBefore {
		t.Error("caddy.json was not restored")
	}
	if after, err := o.s.readEdgeFiles(); err != nil || after.Hash() != edgeBefore.Hash() {
		t.Errorf("edge-applied.json was not restored: %v", err)
	}
	if r.Result.Rollback != "Home and the edge were put back to their previous files, so nothing changed for visitors." {
		t.Errorf("rollback = %q", r.Result.Rollback)
	}
	if pd, err := o.s.ops.compute(); err != nil || len(pd.changes) == 0 {
		t.Errorf("pending edits were lost after rollback: %v %v", pd, err)
	}
	if body := o.get("/ops", o.token).Body.String(); !strings.Contains(body, "Home and the edge were put back to their previous files") {
		t.Errorf("/ops lacks rollback message:\n%s", body)
	}
}

// UX21a: when a post-send cancellation happens during checks, Apply still rolls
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
	if !strings.Contains(r.Result.Rollback, "Home and the edge were put back to their previous files") {
		t.Errorf("rollback = %q", r.Result.Rollback)
	}
}

// UX21a: if restoring the edge fails during rollback, the message says honestly
// that home was restored while the edge could not be put back.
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
	if r.OK || !strings.Contains(r.Result.Rollback, "Home was put back to its previous files, but the edge couldn't be put back (ssh timed out)") {
		t.Errorf("partial rollback = %q", r.Result.Rollback)
	}
}

// UX21a: while the setup wizard is open, the top-bar control and slide-over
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
