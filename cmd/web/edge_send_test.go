package main

// CH2: Apply sends the edge its files over SSH (one Apply covers home and
// edge), marks what the edge has, and waits for home only after a tunnel
// restart; the Edge page offers "Update the edge to match" when a poll finds
// the edge differs from what Hearthgate wrote.

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

func TestApplySendsTheEdgeOverSSH(t *testing.T) {
	sshDoc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh:\n    user: deploy\n", 1)
	o := newOpsHarness(t)
	var sent render.Files
	var result *project.EdgeSend
	var sendErr, waitErr error
	o.s.edge().steps = edgeSteps{
		send: func(ctx context.Context, c *remote.Client, cfg *config.Settings, edge render.Files, _ project.EdgeOwner, step string, p project.Progress) (*project.EdgeSend, error) {
			o.call("send " + step + " " + c.Target)
			sent = edge
			p.Emit(project.Event{Kind: project.EventStep, Step: step, Title: "Update the edge"})
			return result, sendErr
		},
		waitTunnel: func(context.Context, *remote.Client, *config.Settings, time.Duration, project.Progress) error {
			o.call("wait-tunnel")
			return waitErr
		},
	}
	stale := func() []string {
		bundle, err := o.s.readEdgeFiles()
		if err != nil {
			t.Fatal(err)
		}
		return o.s.edgeStale(bundle)
	}

	// An agent: nginx.conf alone, a reload, no wait for the tunnel.
	o.pending.set(sshDoc + opsTestAgent)
	if body := o.get("/review", o.token).Body.String(); !strings.Contains(body, "Apply sends the files that differ to the VPS over SSH") || strings.Contains(body, "can’t send") {
		t.Errorf("review:\n%s", body)
	}
	result = &project.EdgeSend{Same: []string{"compose.yml", "wireguard/wg0.conf", "wireguard/edge-noflush.rules"},
		Sent: []string{"nginx/nginx.conf"}, Actions: []render.Action{render.ActionEdgeNginxReload}, Copied: true}
	o.apply()
	wantStrings(t, "calls", o.callList(), []string{"send edge deploy@198.51.100.7", "checks"})
	r := o.run()
	if !r.OK || len(r.Result.EdgeNext) != 0 || len(sent) != 4 || sent["nginx/nginx.conf"].Mode != render.EdgeFileMode {
		t.Errorf("run: %+v, sent %v", r, sent.Paths())
	}
	wantStrings(t, "steps", stepStates(r), []string{"write done", "edge done", "dns done", "endpoints done"})
	wantStrings(t, "stale after the send", stale(), nil)

	// A tunnel restart waits for home; when home doesn't come back, the
	// checks say more.
	o.calls, waitErr = nil, project.ErrNotConnected
	o.pending.set(sshDoc + strings.Replace(opsTestAgent, "45801", "45802", 1))
	result = &project.EdgeSend{Sent: project.EdgeFilePaths, Actions: []render.Action{render.ActionEdgeUp}, Install: true, Copied: true}
	o.apply()
	wantStrings(t, "calls", o.callList(), []string{"send edge deploy@198.51.100.7", "wait-tunnel", "checks"})
	if r := o.run(); !r.OK {
		t.Errorf("run: %+v", r)
	}

	// nginx -t refuses: Apply fails, says so, and only what the edge has is
	// marked.
	o.calls = nil
	o.pending.set(sshDoc + strings.Replace(opsTestAgent, "45801", "45803", 1))
	result = &project.EdgeSend{Same: []string{"compose.yml"}, Sent: []string{"nginx/nginx.conf"},
		Actions: []render.Action{render.ActionEdgeNginxReload}}
	sendErr = project.ErrNginxRefused
	o.apply()
	wantStrings(t, "calls", o.callList(), []string{"send edge deploy@198.51.100.7"})
	r = o.run()
	if r.OK || !strings.Contains(r.Result.Text, "The home files are written, but nginx -t refused the new nginx.conf") || r.Result.Link != "/edge" {
		t.Errorf("run: %+v", r.Result)
	}
	wantStrings(t, "stale after a refused nginx -t", stale(), []string{"nginx/nginx.conf"})
}

func TestEdgePageOffersUpdateOnDrift(t *testing.T) {
	e := newEdgeHarness(t, true)
	if r := e.postOp("/edge/push", nil); !r.OK {
		t.Fatalf("push: %+v", r)
	}
	bundle, err := e.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}
	sums := map[string]string{}
	for p, f := range bundle {
		sums[p] = sha256Hex(f.Content)
	}
	sums["nginx/nginx.conf"] = sha256Hex([]byte("edited on the VPS"))
	e.store.edge = monitor.EdgeSample{At: e.s.now().Add(time.Minute), Installed: true, Files: sums}
	e.store.hasEdg = true
	body := e.page("")
	for _, want := range []string{"The edge differs from what Hearthgate wrote.", "This file was changed on the VPS: <span class=\"mono\">nginx/nginx.conf</span>",
		`<input type="hidden" name="update" value="1"><button class="btn" type="submit" data-busy>Update the edge to match</button>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	// A poll from before Hearthgate sent the files says nothing about them.
	e.store.edge.At = e.s.now().Add(-time.Hour)
	if body := e.page(""); strings.Contains(body, "The edge differs from what Hearthgate wrote") {
		t.Error("drift from a poll older than the send")
	}

	// Update the edge to match: the same send, as an update.
	e.store.edge.At = e.s.now().Add(time.Minute)
	e.calls = nil
	if r := e.postOp("/edge/push", url.Values{"update": {"1"}}); !r.OK || r.Kind != "edge-update" {
		t.Errorf("update: %+v", r)
	}
	if calls := e.callList(); !slices.Contains(calls, "send push "+edgeTestTarget) {
		t.Errorf("calls %q", calls)
	}
}
