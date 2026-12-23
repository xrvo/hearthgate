package project

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

const applyTestYAML = "edge:\n  address: 198.51.100.7\npublish:\n  photos.example.net: immich-server:2283\n"

// noLookup fails the test if a name is looked up.
func noLookup(t *testing.T) Lookup {
	return func(_ context.Context, host string) ([]string, error) {
		t.Errorf("looked up %q", host)
		return nil, errors.New("no DNS in tests")
	}
}

// outTestProject is applyTestProject with its own empty /out (both volumes)
// and no real DNS, and settings parsed from yml.
func outTestProject(t *testing.T, yml string) (*Project, *config.Settings) {
	t.Helper()
	p, _ := applyTestProject(t)
	p.Out = t.TempDir()
	for _, d := range []string{"wireguard", "caddy"} {
		if err := os.Mkdir(filepath.Join(p.Out, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	p.Resolve = noLookup(t)
	if err := p.writeData(ConfigName, []byte(yml), DataFileMode); err != nil {
		t.Fatal(err)
	}
	s, err := config.ParseSettings([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	return p, s
}

// homePath is where a home key lands under p.Out.
func homePath(p *Project, key string) string {
	return filepath.Join(p.Out, filepath.FromSlash(strings.TrimPrefix(key, render.HomePrefix)))
}

var homeKeys = []string{render.HomeCaddyJSON, render.HomeRules, render.HomeWireGuardConf}

func mustPrepare(t *testing.T, p *Project, s *config.Settings, st *state.State) *Plan {
	t.Helper()
	plan, err := p.Prepare(context.Background(), s, st)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestSetupWritesKeysHomeFilesAndTheIP(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	progress, events := recordProgress()
	plan, err := p.Setup(context.Background(), s, progress)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := stepsOf(*events), []string{StepKeys, StepRender, StepSave, StepWrite}; !slices.Equal(got, want) {
		t.Errorf("steps = %v, want %v", got, want)
	}
	if st, err := p.LoadState(); err != nil || *st != *plan.State {
		t.Fatalf("saved keys: %v", err)
	}
	if len(plan.Files) != len(render.FileAction) {
		t.Errorf("Setup rendered %v", plan.Files.Paths())
	}
	for _, key := range homeKeys {
		data, err := os.ReadFile(homePath(p, key))
		if err != nil || !bytes.Equal(data, plan.Files[key].Content) {
			t.Errorf("%s in its volume is not the rendered one (%v)", key, err)
		}
		if info, _ := os.Stat(homePath(p, key)); info == nil || info.Mode().Perm() != render.HomeFileMode {
			t.Errorf("%s mode: %v", key, info)
		}
	}
	// An IP literal is used as is; no edge file is written at home.
	if data, err := os.ReadFile(filepath.Join(p.Dir, ResolvedEdgeFile)); err != nil || string(data) != `{"address":"198.51.100.7","ip":"198.51.100.7"}`+"\n" {
		t.Errorf("vps-ip.json = %q, %v", data, err)
	}
	if got := snapshot(t, p.Out); len(got) != len(homeKeys) {
		t.Errorf("/out holds %v", got)
	}
	if cs, err := p.Compare(plan.Files, nil); err != nil || len(cs) != 0 {
		t.Errorf("after Setup, Compare = %v, %v", cs, err)
	}
	if _, err := p.Setup(context.Background(), s, nil); !errors.Is(err, ErrInitialized) {
		t.Errorf("a second Setup = %v", err)
	}
}

func TestSetupSavesNothingWhenRenderFails(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	t.Setenv("HEARTHGATE_WIREGUARD_IMAGE", "")
	if _, err := p.Setup(context.Background(), s, nil); err == nil {
		t.Fatal("Setup without edge images succeeded")
	}
	if p.HasState() {
		t.Error("keys were saved although rendering failed")
	}
	if _, err := os.Stat(filepath.Join(p.Dir, ResolvedEdgeFile)); err == nil {
		t.Error("vps-ip.json was written")
	}
	if got := snapshot(t, p.Out); len(got) != 0 {
		t.Errorf("/out holds %v", got)
	}
}

func TestApplyPlanReportsEachFilesAction(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	if _, err := p.Setup(context.Background(), s, nil); err != nil {
		t.Fatal(err)
	}
	st, _ := p.LoadState()
	edited := *s
	edited.Publish = append(slices.Clone(s.Publish), config.Published{Hostname: "docs.example.net", Target: config.Target{Host: "paperless", Port: 8000}})
	plan := mustPrepare(t, p, &edited, st)
	progress, events := recordProgress()
	changes, err := p.ApplyPlan(plan, nil, false, progress)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Path != render.HomeCaddyJSON || changes[0].Action != render.ActionNone {
		t.Fatalf("a new hostname changed %+v, want caddy.json alone with no action", changes)
	}
	if len(changes.Actions()) != 0 {
		t.Errorf("Actions = %v", changes.Actions())
	}
	if last := (*events)[len(*events)-1]; last.Kind != EventLog || last.Text != "Wrote caddy/caddy.json: nothing to run (Caddy loads it)." {
		t.Errorf("log = %+v", last)
	}
	*events = nil
	if changes, err := p.ApplyPlan(plan, nil, false, progress); err != nil || len(changes) != 0 || len(*events) != 0 {
		t.Errorf("a second ApplyPlan = %v, %v, events %v", changes, err, *events)
	}

	// New keys: home's wg0.conf alone (the rules are static).
	fresh, _ := state.New()
	plan = mustPrepare(t, p, &edited, fresh)
	*events = nil
	changes, err = p.ApplyPlan(plan, nil, true, progress)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Path != render.HomeWireGuardConf ||
		!slices.Equal(changes.Actions(), []render.Action{render.ActionHomeWireGuard}) {
		t.Fatalf("new keys changed %+v", changes)
	}
	if last := (*events)[len(*events)-1].Text; last != "Wrote wireguard/wg0.conf: nothing to run (home WireGuard picks it up)." {
		t.Errorf("log = %q", last)
	}
	if got, _ := p.LoadState(); *got != *fresh {
		t.Error("the new keys were not saved")
	}
	other, _ := state.New()
	if _, err := p.ApplyPlan(mustPrepare(t, p, &edited, other), nil, false, nil); !errors.Is(err, ErrKeysChanged) {
		t.Errorf("ApplyPlan with keys that are not the saved ones = %v", err)
	}
}

// After an upgrade whose templates changed, the files the older version wrote
// are pending changes though the settings and keys are the same, and Apply
// writes them, the rules before the wg0.conf that loads them.
func TestApplyPlanAfterATemplateChanged(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	if _, err := p.Setup(context.Background(), s, nil); err != nil {
		t.Fatal(err)
	}
	st, _ := p.LoadState()
	plan := mustPrepare(t, p, s, st)
	older := func(key, now, then string) {
		t.Helper()
		data := plan.Files[key].Content
		if !bytes.Contains(data, []byte(now)) {
			t.Fatalf("%s lacks %q", key, now)
		}
		if err := p.volumes().WriteHome(key, bytes.Replace(data, []byte(now), []byte(then), 1)); err != nil {
			t.Fatal(err)
		}
	}
	older(render.HomeWireGuardConf, "\nPreUp = ", "\nPostUp = ")
	older(render.HomeRules, "-A FORWARD -i wg0 -p tcp --syn -m conntrack --ctdir REPLY -j DROP\n", "")

	changes, err := p.Compare(plan.Files, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 || !slices.Equal(changes.Actions(), []render.Action{render.ActionHomeWireGuard}) {
		t.Fatalf("pending after the upgrade: %+v, want the rules and wg0.conf", changes)
	}
	progress, events := recordProgress()
	if _, err := p.ApplyPlan(plan, nil, false, progress); err != nil {
		t.Fatal(err)
	}
	var wrote []string
	for _, e := range *events {
		if e.Kind == EventLog {
			wrote = append(wrote, e.Text)
		}
	}
	if len(wrote) != 2 || !strings.HasPrefix(wrote[0], "Wrote wireguard/home-noflush.rules") || !strings.HasPrefix(wrote[1], "Wrote wireguard/wg0.conf") {
		t.Errorf("log %q, want the rules, then wg0.conf", wrote)
	}
	if cs, err := p.Compare(plan.Files, nil); err != nil || len(cs) != 0 {
		t.Errorf("after Apply, Compare = %v, %v", cs, err)
	}
}

func TestApplyPlanResolvesTheNameAndKeepsIt(t *testing.T) {
	const yml = "edge:\n  address: vps.example.com\npublish:\n  photos.example.net: immich-server:2283\n"
	p, s := outTestProject(t, yml)
	var asked []string
	p.Resolve = func(_ context.Context, host string) ([]string, error) {
		asked = append(asked, host)
		return []string{"2001:db8::9", "203.0.113.9"}, nil
	}
	st, _ := state.New()
	plan := mustPrepare(t, p, s, st)
	if !slices.Equal(asked, []string{"vps.example.com"}) {
		t.Errorf("looked up %v", asked)
	}
	if plan.Edge.Address != "vps.example.com" || plan.Edge.IP.String() != "203.0.113.9" {
		t.Errorf("resolved %+v, want the IPv4 address", plan.Edge)
	}
	if _, err := p.ApplyPlan(plan, nil, true, nil); err != nil {
		t.Fatal(err)
	}
	wg, _ := os.ReadFile(homePath(p, render.HomeWireGuardConf))
	if !strings.Contains(string(wg), "\nEndpoint = 203.0.113.9:51820\n") || strings.Contains(string(wg), "vps.example.com") {
		t.Errorf("home wg0.conf:\n%s", wg)
	}
	data, err := os.ReadFile(filepath.Join(p.Dir, ResolvedEdgeFile))
	if err != nil || string(data) != `{"address":"vps.example.com","ip":"203.0.113.9"}`+"\n" {
		t.Errorf("vps-ip.json = %q, %v", data, err)
	}
	if info, err := os.Stat(filepath.Join(p.Dir, ResolvedEdgeFile)); err != nil || info.Mode().Perm() != DataFileMode {
		t.Errorf("vps-ip.json mode: %v", err)
	}
	if kept, _ := p.readData(ConfigName); string(kept) != yml {
		t.Errorf("the settings changed:\n%s", kept)
	}
}

// A name that doesn't resolve stops before anything is written.
func TestPrepareStopsWhenTheNameDoesNotResolve(t *testing.T) {
	p, s := outTestProject(t, "edge:\n  address: vps.example.com\n")
	p.Resolve = func(context.Context, string) ([]string, error) { return nil, errors.New("no such host") }
	st, _ := state.New()
	plan, err := p.Prepare(context.Background(), s, st)
	if err == nil || plan != nil || !strings.Contains(err.Error(), "vps.example.com doesn't resolve (no such host)") {
		t.Fatalf("Prepare = %v, %v", plan, err)
	}
	if _, err := p.Setup(context.Background(), s, nil); err == nil || p.HasState() {
		t.Errorf("Setup with a name that doesn't resolve = %v, keys saved %v", err, p.HasState())
	}
	if got := snapshot(t, p.Out); len(got) != 0 {
		t.Errorf("wrote %v", got)
	}
	if _, err := os.Stat(filepath.Join(p.Dir, ResolvedEdgeFile)); err == nil {
		t.Error("vps-ip.json was written")
	}
}

func TestCompareRedactsKeysAndTakesTheEdgeBaseline(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	st, _ := state.New()
	plan := mustPrepare(t, p, s, st)
	changes, err := p.Compare(plan.Files, map[string][]byte{})
	if err != nil || len(changes) != len(plan.Files) {
		t.Fatalf("on an empty project, Compare = %d changes for %d files, %v", len(changes), len(plan.Files), err)
	}
	for _, c := range changes {
		if c.Action != render.FileAction[c.Path] {
			t.Errorf("%s: action %v", c.Path, c.Action)
		}
		for _, l := range c.Lines {
			for _, k := range []string{st.HomePrivate, st.EdgePrivate, st.Preshared} {
				if strings.Contains(l, k) {
					t.Errorf("%s: a key reaches the diff: %s", c.Path, l)
				}
			}
		}
	}
	if _, err := p.ApplyPlan(plan, nil, true, nil); err != nil {
		t.Fatal(err)
	}
	has := map[string][]byte{}
	for k, f := range plan.Files.WithPrefix(render.EdgePrefix) {
		has[render.EdgePrefix+k] = f.Content
	}
	if cs, err := p.Compare(plan.Files, has); err != nil || len(cs) != 0 {
		t.Fatalf("Compare with the same edge = %v, %v", cs, err)
	}
	has[render.EdgeNginxConf] = []byte("old\n")
	cs, err := p.Compare(plan.Files, has)
	if err != nil || len(cs) != 1 || cs[0].Path != render.EdgeNginxConf || cs[0].Action != render.ActionEdgeNginxReload {
		t.Fatalf("an older nginx.conf: %+v, %v", cs, err)
	}
	// A wider mode on a home file is a change too.
	if err := os.Chmod(homePath(p, render.HomeWireGuardConf), 0o644); err != nil {
		t.Fatal(err)
	}
	cs, err = p.Compare(plan.Files, nil)
	if err != nil || len(cs) != 1 || strings.Join(cs[0].Lines, "|") != "- mode 0644|+ mode 0640" {
		t.Fatalf("a 0644 wg0.conf: %+v, %v", cs, err)
	}
}

func TestApplyPlanChecksEveryTargetBeforeWriting(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	st, _ := state.New()
	plan := mustPrepare(t, p, s, st)
	if err := os.Mkdir(homePath(p, render.HomeWireGuardConf), 0o755); err != nil {
		t.Fatal(err)
	}
	unlock, err := p.Lock(context.Background()) // the lock file is not a write
	if err != nil {
		t.Fatal(err)
	}
	unlock()
	before, beforeOut := snapshot(t, p.Dir), snapshot(t, p.Out)
	if _, err := p.ApplyPlan(plan, nil, true, nil); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("ApplyPlan = %v, want a refusal", err)
	}
	if after := snapshot(t, p.Out); !mapsEqual(beforeOut, after) {
		t.Errorf("wrote before refusing: %v", diffKeys(beforeOut, after))
	}
	if after := snapshot(t, p.Dir); !mapsEqual(before, after) {
		t.Errorf("wrote before refusing: %v", diffKeys(before, after))
	}
}

func TestApplyPlanFailureMidwayCanBeRerun(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	st, _ := state.New()
	plan := mustPrepare(t, p, s, st)
	var order []string
	beforeWrite = func(key string) error {
		order = append(order, key)
		if key == homeLast {
			return errors.New("disk full")
		}
		return nil
	}
	_, err := p.ApplyPlan(plan, nil, true, nil)
	beforeWrite = nil
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("ApplyPlan = %v", err)
	}
	if !slices.Equal(order, []string{render.HomeCaddyJSON, render.HomeRules, homeLast}) {
		t.Errorf("write order %v: home's wg0.conf must be last", order)
	}
	if cs, err := p.Compare(plan.Files, nil); err != nil || len(cs) != 1 || cs[0].Path != homeLast {
		t.Fatalf("Compare after the failure = %v, %v", cs, err)
	}
	if _, err := p.ApplyPlan(plan, nil, false, nil); err != nil {
		t.Fatal(err)
	}
	if cs, _ := p.Compare(plan.Files, nil); len(cs) != 0 {
		t.Errorf("still pending after the rerun: %v", cs)
	}
}

// Writes stay in the volumes: a link at a file is replaced, never followed,
// and a volume that is a link is refused.
func TestApplyPlanStaysInTheVolumes(t *testing.T) {
	t.Run("file link", func(t *testing.T) {
		p, s := outTestProject(t, applyTestYAML)
		st, _ := state.New()
		target := filepath.Join(t.TempDir(), "evil")
		if err := os.Symlink(target, homePath(p, render.HomeCaddyJSON)); err != nil {
			t.Fatal(err)
		}
		if _, err := p.ApplyPlan(mustPrepare(t, p, s, st), nil, true, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(target); err == nil {
			t.Error("the write followed a link out of the volume")
		}
		if info, err := os.Lstat(homePath(p, render.HomeCaddyJSON)); err != nil || !info.Mode().IsRegular() {
			t.Errorf("caddy.json is not a regular file: %v", err)
		}
	})
	t.Run("volume a link", func(t *testing.T) {
		p, s := outTestProject(t, applyTestYAML)
		st, _ := state.New()
		outside := t.TempDir()
		os.Remove(filepath.Join(p.Out, "wireguard"))
		if err := os.Symlink(outside, filepath.Join(p.Out, "wireguard")); err != nil {
			t.Fatal(err)
		}
		if _, err := p.ApplyPlan(mustPrepare(t, p, s, st), nil, true, nil); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Errorf("ApplyPlan with wireguard/ a link: %v", err)
		}
		if entries, _ := os.ReadDir(outside); len(entries) != 0 {
			t.Errorf("a write left the volume: %v", entries)
		}
		if p.HasState() || len(snapshot(t, filepath.Join(p.Out, "caddy"))) != 0 {
			t.Error("wrote before refusing")
		}
	})
}

func TestChangesActions(t *testing.T) {
	c := func(key string) Change { return Change{Path: key, Action: render.FileAction[key]} }
	for _, tc := range []struct {
		cs   Changes
		want []render.Action
	}{
		{nil, nil},
		{Changes{c(render.HomeCaddyJSON)}, nil},
		{Changes{c(render.EdgeNginxConf), c(render.EdgeRules), c(render.EdgeWireGuardConf), c(render.HomeRules), c(render.HomeWireGuardConf)},
			[]render.Action{render.ActionHomeWireGuard, render.ActionEdgeRestartWireGuard, render.ActionEdgeNginxReload}},
		{Changes{c(render.EdgeCompose), c(render.EdgeNginxConf), c(render.EdgeWireGuardConf)}, []render.Action{render.ActionEdgeUp}},
	} {
		if got := tc.cs.Actions(); !slices.Equal(got, tc.want) {
			t.Errorf("%v: Actions = %v, want %v", tc.cs, got, tc.want)
		}
	}
	for _, tc := range []struct{ key, want string }{
		{render.HomeRules, "Wrote wireguard/home-noflush.rules: nothing to run (home WireGuard picks it up)."},
		{render.EdgeCompose, "The edge's compose.yml changed: needs docker compose up -d --remove-orphans."},
		{render.EdgeNginxConf, "The edge's nginx/nginx.conf changed: needs docker compose exec -T nginx nginx -t, then docker compose exec -T nginx nginx -s reload."},
	} {
		if got := changeLine(c(tc.key)); got != tc.want {
			t.Errorf("%s: %q", tc.key, got)
		}
	}
}

// The manual path's archive holds the four edge files and their two
// directories at their modes, and nothing from home.
func TestBundleEdge(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	st, _ := state.New()
	plan := mustPrepare(t, p, s, st)
	data, err := BundleEdge(plan.Files, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := BundleEdge(plan.Files, time.Unix(1700000000, 0)); !bytes.Equal(data, again) {
		t.Error("the same files bundled twice differ")
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, fmt.Sprintf("%s:%04o", hdr.Name, hdr.Mode))
		if hdr.Typeflag == tar.TypeReg {
			body, _ := io.ReadAll(tr)
			if !bytes.Equal(body, plan.Files[render.EdgePrefix+hdr.Name].Content) {
				t.Errorf("%s holds other content", hdr.Name)
			}
		}
	}
	want := "compose.yml:0644 nginx/:0755 nginx/nginx.conf:0644 wireguard/:0755 wireguard/edge-noflush.rules:0644 wireguard/wg0.conf:0644"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("bundle holds %s, want %s", got, want)
	}
}

// Setup and applyPlanLocked must not treat non-regular entries or
// permission/I/O errors on state.json as a missing file.
func TestStateErrorsNotTreatedAsMissing(t *testing.T) {
	t.Run("Setup refuses symlink state.json", func(t *testing.T) {
		p, s := outTestProject(t, applyTestYAML)
		target := filepath.Join(t.TempDir(), "other")
		if err := os.Symlink(target, p.StatePath()); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Setup(context.Background(), s, nil); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("Setup with symlink state.json = %v, want not a regular file", err)
		}
		if _, err := os.Lstat(target); err == nil {
			t.Error("Setup followed symlink target")
		}
	})

	t.Run("Setup refuses directory state.json", func(t *testing.T) {
		p, s := outTestProject(t, applyTestYAML)
		if err := os.Mkdir(p.StatePath(), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := p.Setup(context.Background(), s, nil); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("Setup with directory state.json = %v, want not a regular file", err)
		}
	})

	t.Run("Setup refuses unreadable regular state.json as ErrInitialized", func(t *testing.T) {
		p, s := outTestProject(t, applyTestYAML)
		if err := os.WriteFile(p.StatePath(), []byte("existing"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(p.StatePath(), 0o600) })
		if _, err := p.Setup(context.Background(), s, nil); !errors.Is(err, ErrInitialized) {
			t.Fatalf("Setup with 0000 state.json = %v, want ErrInitialized", err)
		}
	})

	t.Run("ApplyPlan refuses non-regular state.json without skipping key check", func(t *testing.T) {
		p, s := outTestProject(t, applyTestYAML)
		st, _ := state.New()
		plan := mustPrepare(t, p, s, st)
		if err := os.Symlink(filepath.Join(t.TempDir(), "other"), p.StatePath()); err != nil {
			t.Fatal(err)
		}
		if _, err := p.ApplyPlan(plan, nil, false, nil); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("ApplyPlan with symlink state.json = %v, want not a regular file", err)
		}
	})

	if os.Geteuid() != 0 {
		t.Run("ApplyPlan propagates permission error on state.json", func(t *testing.T) {
			p, s := outTestProject(t, applyTestYAML)
			st, _ := state.New()
			plan := mustPrepare(t, p, s, st)
			if err := os.WriteFile(p.StatePath(), []byte("{}"), 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(p.StatePath(), 0o600) })
			if _, err := p.ApplyPlan(plan, nil, false, nil); err == nil {
				t.Fatal("ApplyPlan with unreadable state.json succeeded")
			}
		})
	}
}
