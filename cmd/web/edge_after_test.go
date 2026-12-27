package main

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// After "Update the edge" the pages don't offer it again on the word of a
// probe from before it, nor of one that met nginx's old workers.
func TestNoSecondUpdateIsOffered(t *testing.T) {
	const old, button = "The edge runs older files.", ">Update the edge</button>"
	start := func(t *testing.T) (*edgeHarness, func(monitor.TunnelStatus), func(string, bool)) {
		e, st := newMonHarness(t, true)
		e.fillHome(st)
		e.s.control = &fake.Control{Store: st}
		probe := func(status monitor.TunnelStatus) {
			st.AddGateway(monitor.GatewaySample{At: e.s.now(), Status: status})
		}
		offered := func(when string, want bool) {
			t.Helper()
			for where, body := range map[string]string{"the Edge page": e.page(""), "its live region": e.region("edge-tunnel"),
				"the Dashboard": e.get("/", e.token).Body.String()} {
				if want {
					wantAll(t, when+", "+where, body, old, button)
				} else {
					wantNone(t, when+", "+where, body, old, button, "up, older edge files", "the edge runs older files")
				}
			}
		}
		probe(monitor.TunnelOldFiles)
		offered("before", true)
		return e, probe, offered
	}
	update := url.Values{"update": {"1"}}

	t.Run("it worked", func(t *testing.T) {
		e, probe, offered := start(t)
		send := e.s.edge().steps.send
		e.s.edge().steps.send = func(ctx context.Context, c *remote.Client, cfg *config.Settings, files render.Files, o project.EdgeOwner, step string, p project.Progress) (*project.EdgeSend, error) {
			offered("while it runs", false)
			return send(ctx, c, cfg, files, o, step, p)
		}
		if r := e.postOp("/edge/push", update); !r.OK {
			t.Fatalf("%+v", r.Result)
		}
		offered("just after", false)
		e.advance(time.Second)
		probe(monitor.TunnelOldFiles) // nginx is still reloading
		offered("a probe too soon", false)
		e.advance(time.Second)
		probe(monitor.TunnelUp)
		offered("the new files answer", false)
		if e.s.edgeUpdating() {
			t.Error("still updating after a good answer")
		}
		e.advance(5 * time.Minute)
		probe(monitor.TunnelOldFiles)
		offered("changed again later", true)
	})
	t.Run("it changed nothing", func(t *testing.T) {
		e, probe, offered := start(t)
		e.postOp("/edge/push", update)
		e.advance(edgeSettle)
		probe(monitor.TunnelOldFiles)
		offered("the edge still has old files", true)
	})
	t.Run("it failed", func(t *testing.T) {
		e, _, offered := start(t)
		e.s.edge().steps.send = func(context.Context, *remote.Client, *config.Settings, render.Files, project.EdgeOwner, string, project.Progress) (*project.EdgeSend, error) {
			return nil, errors.New("no route to host")
		}
		if r := e.postOp("/edge/push", update); r.OK {
			t.Fatal("it should fail")
		}
		offered("after a failure", true)
	})
}

// Starting the edge: the poll that found it stopped, and the probe that got no
// answer, are from before.
func TestNoSecondStartIsOffered(t *testing.T) {
	const stopped = "The edge isn&#39;t running."
	e, st := newMonHarness(t, true)
	e.fillHome(st)
	e.advance(time.Minute)
	st.AddEdge(monitor.EdgeSample{At: e.s.now(), Installed: true, Containers: []monitor.EdgeContainer{{Service: "nginx"}, {Service: "wireguard"}}})
	st.AddGateway(monitor.GatewaySample{At: e.s.now(), Status: monitor.TunnelDown})
	wantAll(t, "before", e.region("edge-tunnel"), stopped, "Start the edge")
	e.advance(time.Second)
	if r := e.postOp("/edge/up", nil); !r.OK {
		t.Fatalf("%+v", r.Result)
	}
	for _, wait := range []time.Duration{0, 5 * time.Second} { // home's WireGuard hasn't tried again yet
		e.advance(wait)
		st.AddGateway(monitor.GatewaySample{At: e.s.now(), Status: monitor.TunnelDown})
		if got := e.region("edge-tunnel"); got != "" {
			t.Errorf("%s after the start: %s", wait, got)
		}
	}
	e.advance(tunnelSettle)
	st.AddGateway(monitor.GatewaySample{At: e.s.now(), Status: monitor.TunnelDown})
	wantAll(t, "it stays down", e.region("edge-tunnel"), "No tunnel to the edge.")
	wantNone(t, "it stays down", e.region("edge-tunnel"), stopped)
}
