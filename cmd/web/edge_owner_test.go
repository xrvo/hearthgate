// Two Hearthgates taking turns with one VPS: the pages say who has the edge,
// one click takes it over, and everything that said otherwise goes without a
// reload.

package main

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

const otherOwner = "SHA256:AAAAg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8"

// polled makes the edge's latest answer one from now: owner's edge, with this
// Hearthgate's files or others.
func (e *edgeHarness) polled(owner string, ours bool) {
	e.t.Helper()
	bundle, err := e.s.readEdgeFiles()
	if err != nil {
		e.t.Fatal(err)
	}
	files := map[string]string{}
	for p, f := range bundle {
		files[p] = sha256Hex(f.Content)
		if !ours && p != "compose.yml" {
			files[p] = sha256Hex([]byte("other " + p))
		}
	}
	e.s.store.(*fake.Store).AddEdge(monitor.EdgeSample{At: e.s.now(), Installed: true, Owner: owner, Files: files,
		Containers:   []monitor.EdgeContainer{{Service: "nginx", Running: true}, {Service: "wireguard", Running: true}},
		HasHandshake: true, HandshakeAge: 20 * time.Second})
}

func TestTakeOverTheEdge(t *testing.T) {
	e, _ := newMonHarness(t, true)
	bundle, err := e.s.readEdgeFiles()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.markEdgeCopied(bundle, bundle.Paths(), markedByPush); err != nil {
		t.Fatal(err)
	}
	const notice, status = "Another Hearthgate has the edge.", "another Hearthgate installed the edge, with files and keys of its own"
	e.advance(time.Minute)
	e.polled(otherOwner, false)

	// The notice explains and offers one button; the drift notice, whose
	// button would only fail, stays away. The live regions say the same.
	body := e.page("")
	wantAll(t, "the Edge page", body, notice, "Take over the edge", `name="takeover" value="`+otherOwner+`"`, "Not from here")
	wantNone(t, "the Edge page", body, "Update the edge to match", "Match home", "The edge differs from")
	wantAll(t, "edge-state", e.region("edge-state"), status, "not checked, since the edge has the other")
	wantAll(t, "edge-tunnel", e.region("edge-tunnel"), notice)
	wantAll(t, "the Dashboard", e.get("/", e.token).Body.String(), notice, "Take over the edge")

	// The send is told whom the page named, and nothing else passes.
	var owners []project.EdgeOwner
	e.s.edge().steps.send = func(_ context.Context, _ *remote.Client, _ *config.Settings, files render.Files, owner project.EdgeOwner, _ string, _ project.Progress) (*project.EdgeSend, error) {
		owners = append(owners, owner)
		if owner.TakeOver != otherOwner {
			return &project.EdgeSend{}, &project.EdgeDirTaken{Dir: "hearthgate", Owner: otherOwner}
		}
		return &project.EdgeSend{Sent: files.Paths(), Copied: true}, nil
	}
	r := e.postOp("/edge/push", url.Values{"update": {"1"}, "takeover": {"$(reboot)"}})
	if r.OK || r.Result.TakeOver != otherOwner || owners[0].TakeOver != "" {
		t.Fatalf("a bad ID: %+v, %+v", r.Result, owners)
	}
	body = e.page("")
	wantAll(t, "after the refusal", body, "Another Hearthgate installed the edge in ~/hearthgate", "Choose what to do")
	wantNone(t, "after the refusal", body, "Replace them and install")

	e.advance(time.Second)
	r = e.postOp("/edge/push", url.Values{"update": {"1"}, "takeover": {otherOwner}})
	if !r.OK || r.Title != "The edge is this Hearthgate’s now" {
		t.Fatalf("%q %+v", r.Title, r.Result)
	}
	// Before the next poll nothing repeats what the old one said, though the
	// files' marks are from long before it.
	e.advance(time.Second)
	for _, id := range []string{"edge-tunnel", "edge-notices", "edge-home"} {
		wantNone(t, id, e.region(id), notice, "The edge differs from", "Update the edge", "Not from here", "differ")
	}
	wantAll(t, "edge-state", e.region("edge-state"), "is asking it again")
	wantNone(t, "edge-state", e.region("edge-state"), status)

	id, err := e.s.edgeOwnerID()
	if err != nil {
		t.Fatal(err)
	}
	e.polled(id, true)
	wantAll(t, "the next poll", e.region("edge-state"), "the edge has the configuration generated at home", "last handshake 20s ago")
	wantNone(t, "the next poll", e.page(""), notice, "The edge differs from")

	// A file changed by hand is still drift, with its own button.
	e.advance(time.Minute)
	e.polled(id, false)
	wantAll(t, "drift", e.region("edge-notices"), "The edge differs from", "Update the edge to match")
	wantAll(t, "drift", e.region("edge-home"), "changed on the VPS")
	// Another ID beside exactly our files is our own edge: a new SSH key.
	e.advance(time.Minute)
	e.polled(otherOwner, true)
	wantNone(t, "our files", e.page(""), notice)
}

// An install that runs into another Hearthgate's edge no poll has seen yet
// makes the page say so at once.
func TestOtherFoundByInstall(t *testing.T) {
	e, _ := newMonHarness(t, true)
	e.s.edge().steps.send = func(context.Context, *remote.Client, *config.Settings, render.Files, project.EdgeOwner, string, project.Progress) (*project.EdgeSend, error) {
		return &project.EdgeSend{}, &project.EdgeDirTaken{Dir: "hearthgate", Owner: otherOwner}
	}
	e.postOp("/edge/push", nil)
	wantAll(t, "edge-tunnel", e.region("edge-tunnel"), "Another Hearthgate has the edge.", `value="`+otherOwner+`"`)
}

// Apply says that it takes the edge over, before and in its button, and
// tells the send.
func TestApplyTakesTheEdgeOver(t *testing.T) {
	e, _ := newMonHarness(t, true)
	e.polled(otherOwner, false)
	doc := strings.Replace(e.readFile("hearthgate.yml"), "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  wireguard_port: 51999\n", 1)
	if err := os.WriteFile(filepath.Join(e.dir, "hearthgate.yml"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	pd, err := e.s.ops.compute()
	if err != nil || len(pd.edge()) == 0 {
		t.Fatalf("%v, %d edge changes", err, len(pd.edge()))
	}
	body := e.get("/changes", e.token).Body.String()
	wantAll(t, "Changes", body, "Applying takes it over", "Take over the edge and apply", `name="takeover" value="`+otherOwner+`"`)
	var got project.EdgeOwner
	e.s.edge().steps.send = func(_ context.Context, _ *remote.Client, _ *config.Settings, files render.Files, owner project.EdgeOwner, _ string, _ project.Progress) (*project.EdgeSend, error) {
		got = owner
		return &project.EdgeSend{Sent: files.Paths(), Copied: true}, nil
	}
	e.post("/apply", url.Values{"hash": {pd.hash}, "takeover": {otherOwner}})
	e.s.ops.wg.Wait()
	if got.TakeOver != otherOwner || got.Replace {
		t.Errorf("sent as %+v", got)
	}
}
