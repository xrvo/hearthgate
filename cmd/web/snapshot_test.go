package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/monitor"
)

// TestWriteSnapshots renders every page, signed in, into HG_SNAPSHOT_DIR (with
// static/app.css and static/app.js) so the dir can be served as a web root and
// looked at in a browser. It does nothing unless HG_SNAPSHOT_DIR is set.
func TestWriteSnapshots(t *testing.T) {
	dir := os.Getenv("HG_SNAPSHOT_DIR")
	if dir == "" {
		t.Skip("HG_SNAPSHOT_DIR not set")
	}
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"app.css", "app.js"} {
		b, err := os.ReadFile(filepath.Join("static", f))
		if err != nil {
			t.Fatal(err)
		}
		write("static/"+f, string(b))
	}

	var healthy *dashHarness
	for _, sc := range monitor.MapScenarios() {
		d := newDashHarness(t, sc, sc.Traffic, true)
		if healthy == nil {
			healthy = d
		}
		for name, path := range map[string]string{
			"dashboard-" + sc.Name: "/",
			"hostname-" + sc.Name:  "/hostname?name=docs.example.com",
		} {
			w := d.get(path, d.token)
			if w.Code != 200 {
				t.Errorf("%s: %d", path, w.Code)
			}
			write(name+".html", w.Body.String())
		}
	}
	for name, path := range map[string]string{
		"hostnames": "/hostnames", "agents": "/agents", "settings": "/settings",
		"settings-monitoring": "/settings/monitoring", "activity": "/activity",
		"config": "/config", "review": "/review",
	} {
		w := healthy.get(path, healthy.token)
		if w.Code != 200 {
			t.Errorf("%s: %d %s", path, w.Code, w.Header().Get("Location"))
		}
		write(name+".html", w.Body.String())
	}

	for _, ssh := range []bool{true, false} {
		e := newEdgeHarness(t, ssh)
		name := "edge-nossh"
		if ssh {
			name = "edge-ssh"
		}
		write(name+".html", e.page(""))
	}

	wz := newWizHarness(t)
	for _, st := range wizSteps {
		wz.fillTo(st.Key)
		w := wz.get("/setup?step="+st.Key, wz.token)
		if w.Code != 200 {
			t.Logf("setup %s: %d %s", st.Key, w.Code, w.Header().Get("Location"))
		}
		write("setup-"+st.Key+".html", w.Body.String())
	}

	// The install step, which needs a generated config, over SSH and by hand.
	wz.fillTo("")
	if run := wz.generate(true); !run.OK {
		t.Fatalf("Generate failed: %s %v", run.Title, run.Lines)
	}
	write("setup-install-ssh.html", wz.page("?step=install&how=ssh"))
	write("setup-install-manual.html", wz.page("?step=install&how=manual"))

	// /claim before anyone has claimed, /login after.
	h := newHarness(t)
	write("claim.html", h.get("/claim", "").Body.String())
	h.claim()
	w := h.get("/login", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<form") {
		t.Errorf("/login: %d", w.Code)
	}
	write("login.html", w.Body.String())
}
