package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	proj "github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

// The checks themselves are in internal/project (check*.go), which returns
// them as proj.Findings; this file prints them.

// A handshake older than this means the tunnel is down.
const maxHandshakeAge = proj.MaxHandshakeAge

type reporter struct {
	app    *app
	failed int
	warned int
}

// finding prints one check result: its status and message, any detail
// indented under it, then its hints.
func (r *reporter) finding(f proj.Finding) {
	switch f.Status {
	case proj.StatusOK:
		fmt.Fprintf(r.app.out, "  %s    %s\n", r.app.paint(green, "ok"), f.Message)
	case proj.StatusWarn:
		r.warned++
		fmt.Fprintf(r.app.out, "  %s  %s\n", r.app.paint(yellow, "warn"), f.Message)
	case proj.StatusFail:
		r.failed++
		fmt.Fprintf(r.app.out, "  %s  %s\n", r.app.paint(red, "FAIL"), f.Message)
	default:
		fmt.Fprintf(r.app.out, "  %s  %s\n", r.app.paint(yellow, "skip"), f.Message)
	}
	if f.Detail != "" {
		r.detailText(f.Detail)
	}
	r.hint(f.Hints...)
}

func (r *reporter) status(s proj.Status, format string, args ...any) {
	r.finding(proj.Finding{Status: s, Message: fmt.Sprintf(format, args...)})
}

// warn reports something that will cause trouble but is not broken now.
func (r *reporter) warn(format string, args ...any) { r.status(proj.StatusWarn, format, args...) }

func (r *reporter) ok(format string, args ...any) { r.status(proj.StatusOK, format, args...) }

func (r *reporter) fail(format string, args ...any) { r.status(proj.StatusFail, format, args...) }

func (r *reporter) skip(format string, args ...any) { r.status(proj.StatusSkip, format, args...) }

// hint lists, under a failure, what usually causes it and how to fix it.
func (r *reporter) hint(lines ...string) {
	for _, l := range lines {
		fmt.Fprintf(r.app.out, "        %s\n", r.app.paint(dim, "- "+l))
	}
}

func (r *reporter) section(title string) {
	fmt.Fprintln(r.app.out, r.app.paint(bold, title))
}

// detail prints the explanation of a failure, indented under it.
func (r *reporter) detail(err error) { r.detailText(err.Error()) }

func (r *reporter) detailText(text string) {
	for _, l := range strings.Split(text, "\n") {
		fmt.Fprintf(r.app.out, "        %s\n", l)
	}
}

// checkConfig checks whether the generated files are in step with
// hearthgate.yml. It returns them when they are, and nil otherwise.
func (a *app) checkConfig(cfg *config.Config) ([]proj.Finding, render.Files) {
	fail := func(msg string, hints ...string) proj.Finding {
		return proj.Finding{Status: proj.StatusFail, Message: msg, Hints: hints}
	}
	out := []proj.Finding{{Status: proj.StatusOK, Message: fmt.Sprintf("%s is valid", a.cfgPath)}}
	st, err := state.Load(a.statePath())
	if err != nil {
		return append(out, fail(err.Error())), nil
	}
	files, err := a.renderAll(cfg, st)
	if err != nil {
		return append(out, fail("render: "+err.Error())), nil
	}
	changes, err := a.pending(files)
	if err != nil {
		return append(out, fail(err.Error())), nil
	}
	if len(changes) > 0 {
		return append(out, fail(fmt.Sprintf("generated files do not match hearthgate.yml (%s)", plural(len(changes), "file differs")),
			"preview and apply the difference: "+cmdApply)), nil
	}
	return append(out, proj.Finding{Status: proj.StatusOK, Message: "generated files match hearthgate.yml"}), files
}

// reportConfig prints checkConfig's findings and returns its files.
func (a *app) reportConfig(r *reporter, cfg *config.Config) render.Files {
	r.section("Configuration")
	findings, files := a.checkConfig(cfg)
	for _, f := range findings {
		r.finding(f)
	}
	return files
}

// generated is reportConfig without the report.
func (a *app) generated(cfg *config.Config) (render.Files, bool) {
	st, err := state.Load(a.statePath())
	if err != nil {
		return nil, false
	}
	files, err := a.renderAll(cfg, st)
	if err != nil {
		return nil, false
	}
	if changes, err := a.pending(files); err != nil || len(changes) > 0 {
		return nil, false
	}
	return files.WithPrefix(render.EdgeDir), true
}

func (a *app) cmdCheck(ctx context.Context) error {
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	r := &reporter{app: a}
	files := a.reportConfig(r, cfg)

	r.section("DNS")
	a.reportDNS(ctx, r, cfg)

	r.section("Public endpoints")
	proj.CheckEndpoints(ctx, cfg, r.finding)

	if cfg.SSH == "" {
		r.section("Edge")
		r.skip("edge.ssh is not set, so the edge cannot be inspected")
	} else {
		var bundle render.Files
		if files != nil {
			bundle = files.WithPrefix(render.EdgeDir)
		}
		if st := a.reportEdge(ctx, r, cfg, bundle); st != nil && st.running["tunnel"] {
			a.probeHome(ctx, r, cfg)
		}
	}

	if r.failed > 0 {
		fmt.Fprintf(a.out, "\n%s\n", a.paint(red, plural(r.failed, "check")+" failed.")+" Fix the first one and run check again: later failures often follow from it.")
		return errReported
	}
	fmt.Fprintf(a.out, "\n%s%s\n", a.paint(green, "All checks passed."), warnings(r))
	return nil
}

// tlsFailure reports a public hostname that could not be reached over TLS;
// proj.TLSFailure tells apart where it broke.
func tlsFailure(r *reporter, cfg *config.Config, hostname, addr string, err error) {
	r.finding(proj.TLSFailure(cfg, hostname, addr, err))
}

// tunnelHints lists why home would not be connected to the edge.
func tunnelHints(r *reporter, cfg *config.Config) {
	r.hint(proj.TunnelHints(cfg)...)
}

// probeHome tries, from inside the edge's tunnel namespace, to open ports on
// the home gateway. Only 443 may answer; anything else open is a hole in the
// home firewall.
func (a *app) probeHome(ctx context.Context, r *reporter, cfg *config.Config) {
	r.section("Home firewall, probed from the edge")
	c := a.client(cfg)
	defer c.Close()
	proj.ProbeHome(ctx, c, cfg, r.finding)
}

// handshakeAge parses the output of `wg show wg0 latest-handshakes`, followed
// by a line "now" and the edge's current Unix time.
func handshakeAge(out string) (time.Duration, error) { return proj.ParseHandshakeAge(out) }

func parseProbe(out string) map[int]string { return proj.ParseHomeProbe(out) }
