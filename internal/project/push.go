package project

// This file holds installing the edge bundle over SSH and waiting for home to
// connect afterwards (ticket R3): ctl's push, apply, rotate and deploy, and
// the web UI's Apply (P1) and "Install the edge files" (P4).

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// Push installs the edge bundle on the VPS and starts or updates the edge
// stack. files are the generated files; only those under render.EdgeDir are
// sent. Recording that the edge has them (ctl's generated/edge.pushed) is
// the caller's.
func Push(ctx context.Context, c *remote.Client, cfg *config.Config, files render.Files, p Progress) error {
	if cfg.SSH == "" {
		return errEdgeNoSSH
	}
	const step = "push"
	bundle := files.WithPrefix(render.EdgeDir)
	defer edgeStderr(c, p, step)()
	p.Emit(Event{Kind: EventStep, Step: step, Title: "Update the edge"})
	p.Emit(Event{Kind: EventLog, Step: step, Text: fmt.Sprintf("Connecting to %s (port %d) ...", cfg.SSH, cfg.SSHPort)})
	return c.Push(ctx, bundle, func(line string) {
		if line == remote.MarkCopied {
			n := fmt.Sprintf("%d files", len(bundle))
			if len(bundle) == 1 {
				n = "1 file"
			}
			p.Emit(Event{Kind: EventLog, Step: step, Text: fmt.Sprintf("Copied %s to %s:%s. Starting the edge stack ...", n, cfg.SSH, cfg.EdgeDir)})
			return
		}
		p.Emit(Event{Kind: EventLog, Step: step, Text: line, Edge: true})
	})
}

// ErrNotConnected is WaitForTunnel's error when home has no fresh handshake
// with the edge by the deadline.
var ErrNotConnected = errors.New("home has not connected to the edge")

// tunnelPoll is how often WaitForTunnel asks the edge. Tests shorten it.
var tunnelPoll = 3 * time.Second

// WaitForTunnel asks the edge, every few seconds for up to wait, until it
// has a handshake with home no older than MaxHandshakeAge. It returns nil
// once it has, ErrNotConnected when wait runs out (saying why the edge could
// not be reached, if that was the problem), or ctx's error. Failing to reach
// the edge usually only means asking again; a sign-in or host-key refusal
// cannot resolve by waiting, so it is returned at once.
func WaitForTunnel(ctx context.Context, c *remote.Client, cfg *config.Config, wait time.Duration, p Progress) error {
	if cfg.SSH == "" {
		return errEdgeNoSSH
	}
	const step = "wait-tunnel"
	defer edgeStderr(c, p, step)()
	p.Emit(Event{Kind: EventStep, Step: step, Title: "Wait for home to connect"})
	return waitForTunnel(ctx, c, cfg, wait)
}

// permanentEdgeError reports whether err is one of ssh's refusals that
// waiting cannot fix: a rejected sign-in, or a host key that is unknown or
// has changed. remote words these in explain; match on that wording.
func permanentEdgeError(err error) bool {
	msg := err.Error()
	for _, s := range []string{
		"refused the sign-in as",
		"after too many keys were tried",
		"presented a different host key",
		"no saved host key for",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

func waitForTunnel(ctx context.Context, c CheckRemote, cfg *config.Config, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	var last error
	for {
		st, err := QueryEdge(ctx, c, cfg, nil)
		if err == nil {
			last = nil
			if age, err := st.HandshakeAge(); err == nil && age <= MaxHandshakeAge {
				return nil
			}
		} else if ctx.Err() == nil {
			if permanentEdgeError(err) {
				return err
			}
			last = err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !time.Now().Add(tunnelPoll).Before(deadline) {
			if last != nil {
				return fmt.Errorf("%w: the edge could not be reached (%s)", ErrNotConnected, strings.TrimSpace(last.Error()))
			}
			return ErrNotConnected
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(tunnelPoll):
		}
	}
}
