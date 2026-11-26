package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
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

// A rotation keeps the old keys as state.json.bak; a push that succeeds
// removes them, a failed one keeps them for the retry.
func TestMarkPushedRemovesTheKeyBackup(t *testing.T) {
	o := newOpsHarness(t)
	bak := filepath.Join(o.dir, "generated", "state.json.bak")
	os.WriteFile(bak, []byte("old keys"), 0o600)
	doc := strings.Replace(opsTestConfig, "  address: 198.51.100.7\n", "  address: 198.51.100.7\n  ssh: deploy@198.51.100.7\n", 1)

	o.pushErr = errors.New("ssh: connection refused")
	o.pending.set(doc + "  exporter: node-exporter:9100\n")
	o.apply()
	if o.run().OK {
		t.Fatal("the push should have failed")
	}
	if _, err := os.Stat(bak); err != nil {
		t.Errorf("a failed push removed state.json.bak: %v", err)
	}

	o.pushErr = nil
	o.pending.set(doc + "  exporter: node-exporter:9101\n")
	o.apply()
	o.run()
	if _, err := os.Stat(bak); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("state.json.bak after a successful push: %v", err)
	}
}
