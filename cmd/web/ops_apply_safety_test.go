package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
)

// A failed Apply leaves the edge files written; the rerun has only home files
// pending but must still give the edge its files.
func TestApplyPushesWhenTheEdgeIsBehind(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "generated"), 0o755)
	o := &opsState{s: &server{dir: dir}}
	files := render.Files{
		render.EdgeDir + "proxy/nginx.conf": {Content: []byte("a")},
		render.HomeDir + "caddy/Caddyfile":  {Content: []byte("b")},
	}
	homeOnly := project.Changes{{Path: render.HomeDir + "caddy/Caddyfile"}}
	pd := &pending{cfg: &config.Config{SSH: "me@192.0.2.1"}, files: files, changes: homeOnly}

	if o.edgeNeedsFiles(pd) {
		t.Error("a home-only change pushed to an edge nobody owes a push (installed by hand)")
	}
	o.setPushPending(files) // an earlier Apply wrote the edge files, then failed
	if !o.edgeNeedsFiles(pd) {
		t.Error("the edge never got these files, but a home-only change did not push")
	}
	o.markPushed(files)
	if o.edgeNeedsFiles(pd) {
		t.Error("the edge has these files already, but a home-only change pushed")
	}
	pd.changes = project.Changes{{Path: render.EdgeDir + "proxy/nginx.conf"}}
	if !o.edgeNeedsFiles(pd) {
		t.Error("an edge change did not push")
	}
	pd.cfg, pd.changes = &config.Config{}, homeOnly
	os.Remove(filepath.Join(dir, "generated", "edge.pushed"))
	if o.edgeNeedsFiles(pd) {
		t.Error("without SSH a home-only change marked edge files to copy")
	}
}
