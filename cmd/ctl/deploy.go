package main

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	proj "github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

const cmdDeploy = "docker compose run --rm ctl deploy"

// lookupHost resolves a name. Tests replace it.
var lookupHost = net.DefaultResolver.LookupHost

// cmdDeploy brings the edge in line with hearthgate.yml in one go: it checks
// the VPS, applies pending changes, pushes, waits for home to connect and
// runs the checks. It cannot start the home gateway, which runs beside it.
func (a *app) cmdDeploy(ctx context.Context, yes bool, wait time.Duration) error {
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	if cfg.SSH == "" {
		return fmt.Errorf("deploy needs edge.ssh, and it is not set.\nSet it in hearthgate.yml, or do the steps yourself: `ctl apply`, then\n  %s", bundleCommand(cfg))
	}
	st, err := state.Load(a.statePath())
	if err != nil {
		return err
	}
	files, err := a.renderAll(cfg, st)
	if err != nil {
		return err
	}

	r := &reporter{app: a}
	r.section("Before deploying")
	a.reportDNS(ctx, r, cfg)
	a.preflightEdge(ctx, r, cfg)
	if r.failed > 0 {
		fmt.Fprintf(a.out, "\n%s Nothing was changed. Fix the above and run deploy again.\n", a.paint(red, "Deploy stopped."))
		return errReported
	}
	fmt.Fprintln(a.out)

	changes, err := a.stage(cfg, st, files, yes, false)
	if err != nil {
		return err
	}
	if len(changes) == 0 {
		fmt.Fprintln(a.out, "Generated files already match hearthgate.yml.")
	}
	if err := a.push(ctx, cfg, files); err != nil {
		if len(changes) > 0 {
			return fmt.Errorf("%w\n\n%s", err, afterFailedPush(false))
		}
		return err
	}

	if touches(changes, render.HomeDir) || touches(changes, render.EnvFile) {
		fmt.Fprintln(a.out, "\nThe edge is updated. The home gateway still runs the previous files, so the result")
		fmt.Fprintln(a.out, "cannot be verified until it restarts.")
		a.next(step{cmdUp, "restart the home gateway with the new files"}, step{cmdCheck, "verify the result"})
		return nil
	}

	fmt.Fprintf(a.out, "\nWaiting for home to connect to the edge (up to %s) ...\n", wait.Round(time.Second))
	if !a.waitForTunnel(ctx, cfg, wait) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		fmt.Fprintf(a.out, "%s The edge is installed and running, so this is about the home side or the path to it:\n", a.paint(red, "Home has not connected."))
		tunnelHints(r, cfg)
		a.next(step{cmdUp, "start the home gateway, if it is not running"}, step{cmdCheck, "verify once it is up"})
		return errReported
	}
	fmt.Fprintf(a.out, "Home is connected.\n\n")
	return a.cmdCheck(ctx)
}

// waitForTunnel polls the edge until it has a fresh handshake with home.
func (a *app) waitForTunnel(ctx context.Context, cfg *config.Config, wait time.Duration) bool {
	c := a.client(cfg)
	defer c.Close()
	deadline := time.Now().Add(wait)
	for {
		if st, err := a.edgeState(ctx, c, cfg, nil); err == nil {
			if age, err := handshakeAge(st.handshake); err == nil && age <= maxHandshakeAge {
				return true
			}
		}
		if ctx.Err() != nil || !time.Now().Add(3*time.Second).Before(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(3 * time.Second):
		}
	}
}

// reportDNS checks that each published hostname resolves to the edge. A
// mismatch is a warning, not a failure: DNS may be about to change, and
// tls.ca "internal" is there for trying things out without it.
func (a *app) reportDNS(ctx context.Context, r *reporter, cfg *config.Config) {
	proj.CheckDNS(ctx, lookupHost, cfg, r.finding)
}

// preflight is proj.Preflight under the names this package's tests use.
type preflight struct {
	docker    string
	compose   string
	running   map[string]bool
	listening map[string]bool // "tcp:443"
	canList   bool            // the VPS has a tool that lists listening ports
}

func parsePreflight(out string) *preflight {
	p := proj.ParsePreflight(out)
	return &preflight{docker: p.Docker, compose: p.Compose, running: p.Running, listening: p.Listening, canList: p.CanList}
}

func composeTooOld(v string) bool { return proj.ComposeTooOld(v) }

// preflightEdge checks, before anything is sent, that the VPS can run the
// edge: ssh works, Docker and a recent Compose answer, and nothing else
// holds the public ports.
func (a *app) preflightEdge(ctx context.Context, r *reporter, cfg *config.Config) {
	c := a.client(cfg)
	defer c.Close()
	proj.PreflightEdge(ctx, c, cfg, r.finding)
}

// stage previews pending changes to the generated files and, once confirmed,
// writes them. It returns what changed; nothing pending is not an error.
func (a *app) stage(cfg *config.Config, st *state.State, files render.Files, yes, saveState bool) ([]change, error) {
	changes, err := a.pending(files)
	if err != nil || len(changes) == 0 {
		return nil, err
	}
	a.printChanges(changes)
	for _, note := range networkNotes(changes) {
		fmt.Fprintf(a.out, "%s\n\n", note)
	}
	if !yes {
		if ok, err := a.confirmOrYes("Apply these changes?"); err != nil {
			return nil, fmt.Errorf("%w; nothing was written", err)
		} else if !ok {
			return nil, errCancelled
		}
	}
	if _, err := a.project().Apply(st, files, saveState, a.printLog); err != nil {
		return nil, err
	}
	return changes, nil
}
