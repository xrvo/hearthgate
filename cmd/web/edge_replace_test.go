package main

// An install over SSH into an edge directory holding files Hearthgate didn't
// put there stops and asks, on the Edge page and in the wizard; the answer
// (confirm=replace) installs. The send is told Hearthgate's identity, its
// deploy key's fingerprint.

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// askingSend is a send that stops with the question unless owner.Replace,
// recording each owner it was given.
func askingSend(owners *[]project.EdgeOwner, call func(string)) func(context.Context, *remote.Client, *config.Settings, render.Files, project.EdgeOwner, string, project.Progress) (*project.EdgeSend, error) {
	return func(ctx context.Context, c *remote.Client, cfg *config.Settings, files render.Files, owner project.EdgeOwner, step string, p project.Progress) (*project.EdgeSend, error) {
		*owners = append(*owners, owner)
		p.Emit(project.Event{Kind: project.EventStep, Step: step, Title: "Update the edge"})
		if !owner.Replace {
			call("asked")
			return &project.EdgeSend{}, &project.EdgeDirTaken{Dir: cfg.SSHDir(), Names: []string{"notes<b>.txt", "compose.yml"}, More: 3}
		}
		call("replaced")
		return &project.EdgeSend{Install: true, Sent: files.Paths(), Actions: []render.Action{render.ActionEdgeUp}, Copied: true}, nil
	}
}

const askedText = "~/hearthgate on the VPS already has files Hearthgate didn’t put there: notes&lt;b&gt;.txt, compose.yml (and 3 more)."

func TestEdgePageAsksBeforeReplacing(t *testing.T) {
	e := newEdgeHarness(t, true)
	var owners []project.EdgeOwner
	e.s.edge().steps.send = askingSend(&owners, e.call)

	r := e.postOp("/edge/push", nil)
	if r.OK || r.Result.Replace != "/edge/push" || !strings.HasPrefix(r.Result.Text, "~/hearthgate on the VPS already has files Hearthgate didn't put there") {
		t.Fatalf("ask: %+v", r.Result)
	}
	k, err := e.s.readDeployKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(owners) != 1 || owners[0].Replace || !project.ValidEdgeOwnerID(owners[0].ID) || "ED25519 "+owners[0].ID != k.Fingerprint {
		t.Errorf("owners %+v, key %q", owners, k.Fingerprint)
	}
	if got := e.stale(); len(got) == 0 {
		t.Error("files marked as on the edge after the question")
	}
	body := e.page("")
	for _, want := range []string{askedText,
		`<form class="op-replace" method="post" action="/edge/push"><input type="hidden" name="csrf" value="` + e.csrfToken + `"><input type="hidden" name="confirm" value="replace"><button class="btn" type="submit" data-busy>Replace them and install</button></form>`,
		"leaves the others as they are"} {
		if !strings.Contains(strings.ReplaceAll(body, "&#39;", "’"), want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	// The answer installs.
	r = e.postOp("/edge/push", url.Values{"confirm": {"replace"}})
	if !r.OK || r.Result.Replace != "" || len(owners) != 2 || !owners[1].Replace || owners[1].ID != owners[0].ID {
		t.Fatalf("replace: %+v, owners %+v", r.Result, owners)
	}
	wantStrings(t, "calls", e.callList(), []string{"asked", "replaced", "wait-tunnel"})
	if body := e.page(""); strings.Contains(body, "Replace them and install") {
		t.Error("the question stayed after the install")
	}
}

func TestWizardAsksBeforeReplacing(t *testing.T) {
	w := newGeneratedHarness(t)
	w.hostKey = wizHostKey
	var owners []project.EdgeOwner
	w.s.edge().steps.send = askingSend(&owners, w.call)
	w.testSSH("ubuntu", nil)

	wantRedirect(t, w.post("/setup/ssh/deploy", nil), "/setup/install/install")
	r := w.lastOp()
	if r.OK || r.Result.Replace != "/setup/ssh/deploy" || len(owners) != 1 || owners[0].Replace {
		t.Fatalf("ask: %+v, owners %+v", r.Result, owners)
	}
	p := strings.ReplaceAll(w.page("/install/install"), "&#39;", "’")
	for _, want := range []string{askedText, `action="/setup/ssh/deploy"`, `name="confirm" value="replace"`, "Replace them and install"} {
		if !strings.Contains(p, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	wantRedirect(t, w.post("/setup/ssh/deploy", url.Values{"confirm": {"replace"}}), "/setup/install/install")
	if r := w.lastOp(); !r.OK || len(owners) != 2 || !owners[1].Replace {
		t.Fatalf("replace: %+v, owners %+v", r.Result, owners)
	}
}
