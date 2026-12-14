// UX14: Caddy's first certificate waits for the path, and a kick makes
// Caddy try again at once.
//
// Generate writes caddy.json before the edge exists. Asked at once, Caddy's
// first tries fail, it backs off (60 s, 120 s, ... up to 6 h) and each
// failure spends Let's Encrypt's failed-authorization limit. So while the
// wizard runs, caddy.json holds certificates back (render.Input.CaddyHold)
// until the wizard sees the edge answering and the tunnel up; then
// ReleaseCaddy writes it without the hold. A kick (KickCaddy) changes the TLS
// policy's "@id": Caddy reloads, drops its backoff and tries again within
// seconds (spikes/ux14/FINDINGS.md).
//
// Both are marks in the data directory, so every render (Prepare, Apply, a
// restore) agrees with what is in place: CaddyHoldFile holds only while the
// wizard's run is open (Project.WizardOpen), so a finished setup never
// holds; CaddyKickFile holds the unix seconds of the last kick.

package project

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
)

// Marks in DataDir.
const (
	// WizardRunFile marks the wizard's run that generated the project
	// (cmd/web's wizard owns it).
	WizardRunFile = "wizard-run"
	// CaddyHoldFile holds certificates back while WizardRunFile is there.
	CaddyHoldFile = "caddy-hold"
	// CaddyKickFile holds the unix seconds of the last kick, digits only.
	CaddyKickFile = "caddy-kick"
)

var kickDigitsRe = regexp.MustCompile(`^[0-9]{1,12}$`)

// caddyMarks is what caddy.json is rendered with besides the settings.
type caddyMarks struct {
	hold   bool
	kick   int64 // unix seconds; 0 for none
	tlsLog bool  // the caddy-logs volume is mounted (Project.LogsDir)
}

func (m caddyMarks) kickID() string {
	if m.kick <= 0 {
		return ""
	}
	return render.CaddyKickPrefix + strconv.FormatInt(m.kick, 10)
}

// dataIsFile reports whether name in Dir is a regular file.
func (p *Project) dataIsFile(name string) bool {
	root, err := p.openData(false)
	if err != nil {
		return false
	}
	defer root.Close()
	info, err := root.Lstat(name)
	return err == nil && info.Mode().IsRegular()
}

func (p *Project) removeData(name string) error {
	root, err := p.openData(false)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (p *Project) caddyMarks() caddyMarks {
	open := p.WizardOpen
	if open == nil {
		open = func() bool { return p.dataIsFile(WizardRunFile) }
	}
	m := caddyMarks{hold: p.dataIsFile(CaddyHoldFile) && open(), tlsLog: p.hasLogsDir()}
	if data, err := p.readData(CaddyKickFile); err == nil {
		if t := strings.TrimSpace(string(data)); kickDigitsRe.MatchString(t) {
			m.kick, _ = strconv.ParseInt(t, 10, 64)
		}
	}
	return m
}

// CaddyLogsDir is the caddy-logs volume in Hearthgate's container. The
// image (FROM scratch) has no such directory: it is there only when the
// compose file mounts the volume, and so gives Caddy its /logs.
const CaddyLogsDir = "/caddy-logs"

// hasLogsDir reports whether the caddy-logs volume is mounted: LogsDir
// (CaddyLogsDir when empty) is a directory.
func (p *Project) hasLogsDir() bool {
	dir := p.LogsDir
	if dir == "" {
		dir = CaddyLogsDir
	}
	info, err := os.Stat(dir)
	return err == nil && info.IsDir()
}

// input is in with the marks.
func (m caddyMarks) input(in render.Input) render.Input {
	in.CaddyHold, in.CaddyKick, in.CaddyTLSLog = m.hold, m.kickID(), m.tlsLog
	return in
}

// CaddyHeld reports whether caddy.json is rendered with certificates held
// back.
func (p *Project) CaddyHeld() bool { return p.caddyMarks().hold }

// HoldCaddy sets the hold: from now until ReleaseCaddy, and only while the
// wizard's run marker is there, caddy.json asks for no certificate. The
// wizard's Generate calls it before it writes caddy.json.
func (p *Project) HoldCaddy() error {
	return p.writeData(CaddyHoldFile, []byte("1\n"), DataFileMode)
}

// DropCaddyHold removes the hold mark without writing caddy.json, for a
// caller about to render everything anyway (a restore).
func (p *Project) DropCaddyHold() error { return p.removeData(CaddyHoldFile) }

// LastCaddyKick is when the last kick was, or zero.
func (p *Project) LastCaddyKick() time.Time {
	if k := p.caddyMarks().kick; k > 0 {
		return time.Unix(k, 0)
	}
	return time.Time{}
}

// ReleaseCaddy removes the hold and writes caddy.json without it (see
// updateCaddy). written is false when nothing needed writing or caddy.json
// has other pending changes, which the next Apply writes.
func (p *Project) ReleaseCaddy(ctx context.Context, s *config.Settings) (written bool, err error) {
	return p.updateCaddy(ctx, s, func(old caddyMarks) (caddyMarks, func() error, error) {
		next := old
		next.hold = false
		return next, func() error { return p.removeData(CaddyHoldFile) }, nil
	})
}

// KickCaddy records a kick at now (one second after the last one, if that
// is later) and writes caddy.json with it, as updateCaddy does.
func (p *Project) KickCaddy(ctx context.Context, s *config.Settings, now time.Time) (written bool, err error) {
	return p.updateCaddy(ctx, s, func(old caddyMarks) (caddyMarks, func() error, error) {
		k := max(now.Unix(), old.kick+1)
		if !kickDigitsRe.MatchString(strconv.FormatInt(k, 10)) {
			return caddyMarks{}, nil, errors.New("the clock is out of range for a kick")
		}
		next := old
		next.kick = k
		return next, func() error {
			return p.writeData(CaddyKickFile, []byte(strconv.FormatInt(k, 10)+"\n"), DataFileMode)
		}, nil
	})
}

// updateCaddy plans the new marks, writes caddy.json rendered from s with
// them, and then persists the mark change, holding the project lock. It only
// writes caddy.json when the file in place is s's apart from the hold: one
// with other pending changes (settings saved, not applied) is left for Apply,
// which renders the new marks too. If writing caddy.json fails, the mark
// files are left untouched. It reports whether it wrote caddy.json.
func (p *Project) updateCaddy(ctx context.Context, s *config.Settings, plan func(caddyMarks) (caddyMarks, func() error, error)) (bool, error) {
	if s == nil {
		return false, errors.New("nothing to render: the settings are missing")
	}
	unlock, err := p.Lock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock()
	old := p.caddyMarks()
	v := p.volumes()
	cur, err := v.ReadHome(render.HomeCaddyJSON)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	current := false
	for _, hold := range []bool{false, true} {
		f, err := render.RenderCaddy(caddyMarks{hold: hold, kick: old.kick, tlsLog: old.tlsLog}.input(render.Input{Settings: s}))
		if err != nil {
			return false, err
		}
		current = current || (cur != nil && bytes.Equal(f[render.HomeCaddyJSON].Content, cur))
	}
	next, persist, err := plan(old)
	if err != nil {
		return false, err
	}
	files, err := render.RenderCaddy(next.input(render.Input{Settings: s}))
	if err != nil {
		return false, err
	}
	if !current || bytes.Equal(files[render.HomeCaddyJSON].Content, cur) {
		if err := persist(); err != nil {
			return false, err
		}
		return false, nil
	}
	if err := p.writeHome(files, Changes{{Path: render.HomeCaddyJSON, Action: render.FileAction[render.HomeCaddyJSON]}}); err != nil {
		return false, err
	}
	if err := persist(); err != nil {
		return true, fmt.Errorf("caddy.json was written, but updating the mark failed: %w", err)
	}
	return true, nil
}
