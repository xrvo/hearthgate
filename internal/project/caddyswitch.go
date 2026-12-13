// UX16: a change of certificate authority takes effect without restarting
// Caddy.
//
// Caddy's certificate cache is keyed by name and survives reloads: a reload
// evicts a cached certificate only when the new config no longer manages the
// name, or manages it with an issuer of another kind, and every ACME issuer
// is the same kind. So after Let's Encrypt (practice) -> Let's Encrypt, Caddy
// keeps serving the practice certificate until it is restarted. Apply first
// writes caddy.json with certificates held back (render.Input.CaddyHold):
// Caddy manages no name and drops the cached certificates; once it has
// (WaitCertsDropped), the final caddy.json makes it get them from the new
// authority within seconds (spikes/ux16/FINDINGS.md).

package project

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"net"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
)

// HoldCaddyCerts writes caddy.json rendered from s, with the current marks
// and certificates held back, holding the project lock. undo writes back
// the caddy.json that was in place before (a file Hearthgate rendered),
// if the held one is still there: for a caller whose final write failed.
func (p *Project) HoldCaddyCerts(ctx context.Context, s *config.Settings) (undo func() error, err error) {
	if s == nil {
		return nil, errors.New("nothing to render: the settings are missing")
	}
	unlock, err := p.Lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	m := p.caddyMarks()
	m.hold = true
	files, err := render.RenderCaddy(m.input(render.Input{Settings: s}))
	if err != nil {
		return nil, err
	}
	cur, err := p.volumes().ReadHome(render.HomeCaddyJSON)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	change := Changes{{Path: render.HomeCaddyJSON, Action: render.FileAction[render.HomeCaddyJSON]}}
	if err := p.writeHome(files, change); err != nil {
		return nil, err
	}
	held := files[render.HomeCaddyJSON]
	return func() error {
		if cur == nil {
			return nil
		}
		unlock, err := p.Lock(context.Background())
		if err != nil {
			return err
		}
		defer unlock()
		now, err := p.volumes().ReadHome(render.HomeCaddyJSON)
		if err != nil || !bytes.Equal(now, held.Content) {
			return err
		}
		return p.writeHome(render.Files{render.HomeCaddyJSON: {Content: cur, Mode: held.Mode}}, change)
	}, nil
}

// How WaitCertsDropped dials, and how long it waits.
const (
	// DropWait bounds the wait for Caddy to drop the old certificates.
	DropWait = 15 * time.Second
	// DropBlind is the wait when the path through the edge doesn't answer:
	// a few of Caddy's 1 s polls of caddy.json, and its reload.
	DropBlind = 5 * time.Second
	// DropEvery is how often the hostnames are dialled again.
	DropEvery = 500 * time.Millisecond
	// dropDialTimeout bounds one dial.
	dropDialTimeout = 3 * time.Second
)

// certServed is the dial WaitCertsDropped uses; tests replace it.
var certServed = CertServed

// CertServed dials hostname through the edge (EdgeHTTPS, with the hostname
// as SNI and no verification) and reports whether the gateway presents a
// certificate for it. known is false when the answer can't say: only a
// finished handshake (served) or a TLS alert from the gateway (Caddy has no
// certificate for the name) tell; the edge or the tunnel down doesn't.
func CertServed(ctx context.Context, cfg *config.Settings, hostname string) (served, known bool) {
	ctx, cancel := context.WithTimeout(ctx, dropDialTimeout)
	defer cancel()
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: dropDialTimeout, Control: checkTLSEndpoint},
		Config:    &tls.Config{ServerName: hostname, InsecureSkipVerify: true}, // only whether one is presented
	}
	conn, err := dialer.DialContext(ctx, "tcp", EdgeHTTPS(cfg))
	if err == nil {
		conn.Close()
		return true, true
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" {
		return false, true
	}
	return false, false
}

// WaitCertsDropped waits, after HoldCaddyCerts, until Caddy presents no
// certificate for any of cfg's published hostnames, dialling them every
// `every`, at most wait in all. Caddy's TLS log says nothing on a reload, so
// this is the signal. When a dial can't tell (the edge or the tunnel down),
// it waits blind since the call instead. It reports whether it saw the
// certificates gone; onLog gets a line when it gives up.
func WaitCertsDropped(ctx context.Context, cfg *config.Settings, wait, blind, every time.Duration, onLog func(string)) bool {
	start := waitNow()
	for {
		gone, known := true, true
		for _, p := range cfg.Publish {
			served, ok := certServed(ctx, cfg, p.Hostname)
			if !ok {
				known = false
				break
			}
			gone = gone && !served
		}
		if known && gone {
			return true
		}
		if ctx.Err() != nil {
			return false
		}
		limit := wait
		if !known {
			limit = blind
		}
		left := limit - waitNow().Sub(start)
		if left <= 0 {
			if onLog != nil {
				if known {
					onLog("Caddy still presents the old certificate; carrying on")
				} else {
					onLog("Hearthgate can't reach Caddy through the edge to see it; carrying on after " + waitSpan(blind))
				}
			}
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-waitAfter(min(every, left)):
		}
	}
}
