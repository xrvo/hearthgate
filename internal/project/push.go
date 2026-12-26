package project

// This file holds installing the edge over SSH and waiting for home to
// connect afterwards: the send the web UI's Apply and Edge page use
// (SendEdge, below).

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
)

// ErrNotConnected is WaitForTunnel's error when home has no fresh handshake
// with the edge by the deadline.
var ErrNotConnected = errors.New("home has not connected to the edge")

// tunnelPoll is how often WaitForTunnel asks the edge. Tests shorten it.
var tunnelPoll = 3 * time.Second

// WaitForTunnel asks the edge, every few seconds for up to wait, until it
// has a handshake with home no older than MaxHandshakeAge. It returns nil
// once it has, ErrNotConnected when wait runs out (saying why the edge could
// not be reached, if that was the problem), or ctx's error. A question still
// unanswered when wait runs out ends with it. Failing to reach the edge
// usually only means asking again; a sign-in or host-key refusal cannot
// resolve by waiting, so it is returned at once.
func WaitForTunnel(ctx context.Context, c *remote.Client, cfg *config.Settings, wait time.Duration, p Progress) error {
	if cfg.Edge.SSH == nil {
		return errEdgeNoSSH
	}
	const step = "wait-tunnel"
	defer edgeStderr(c, p, step)()
	p.Emit(Event{Kind: EventStep, Step: step, Title: "Wait for home to connect"})
	return waitForTunnel(ctx, c, cfg, wait)
}

// permanentEdgeError reports whether err is one of ssh's refusals that
// waiting cannot fix: a rejected sign-in, or a host key that is unknown or
// has changed. remote wraps a sentinel for each.
func permanentEdgeError(err error) bool {
	return errors.Is(err, remote.ErrAuthRefused) ||
		errors.Is(err, remote.ErrHostKeyChanged) ||
		errors.Is(err, remote.ErrHostKeyUnknown)
}

func waitForTunnel(ctx context.Context, c CheckRemote, cfg *config.Settings, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	askCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var last error
	for {
		st, err := QueryEdge(askCtx, c, cfg, nil)
		if err == nil {
			last = nil
			if age, err := st.HandshakeAge(); err == nil && age <= MaxHandshakeAge {
				return nil
			}
		} else if ctx.Err() == nil {
			if permanentEdgeError(err) {
				return err
			}
			if askCtx.Err() == nil {
				last = err
			} else if last == nil {
				last = errors.New("it didn't answer in time")
			}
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

// ---------------------------------------------------------------------------
// Installing and updating the edge over SSH.
//
// What reaches the VPS's shell: the edge directory, checked by the ssh.dir
// grammar and double-quoted (remote.QuoteDir), and refused when it names no
// directory of its own; the file names of EdgeFilePaths, constants, in the
// archive and on the command lines; render.Action's constant commands; the
// owner ID once it passed ValidEdgeOwnerID (edgedir.go). The edge's answers
// (its checksums, its directory's names) only choose which of those files
// are sent and whether to ask first; no name, path or text from the edge is
// ever put on a command line.

// EdgeFilePaths are the edge files, by path in the edge directory
// (render's edge keys minus render.EdgePrefix), in the order they are sent
// and moved into place.
var EdgeFilePaths = []string{
	strings.TrimPrefix(render.EdgeCompose, render.EdgePrefix),
	strings.TrimPrefix(render.EdgeWireGuardConf, render.EdgePrefix),
	strings.TrimPrefix(render.EdgeRules, render.EdgePrefix),
	strings.TrimPrefix(render.EdgeNginxConf, render.EdgePrefix),
}

// EdgeSender is what SendEdge needs from the connection to the edge.
// *remote.Client has it; tests pass a fake.
type EdgeSender interface {
	CheckRemote
	// RunStream runs a script with stdin, handing each line of its
	// standard output to onLine as it arrives.
	RunStream(ctx context.Context, script string, stdin io.Reader, onLine func(string)) error
}

// EdgeSend is what SendEdge did.
type EdgeSend struct {
	// Install is set when the edge had no compose.yml: `up -d` alone starts
	// everything.
	Install bool
	// Same are the files the edge already had, Sent the ones sent, both in
	// EdgeFilePaths order.
	Same, Sent []string
	// Actions are what the sent files need, in render.Action order: each
	// one's Commands run after the move.
	Actions []render.Action
	// Copied is set once the sent files are in place on the edge, even when
	// an action failed after that.
	Copied bool
	// Restored is set when `nginx -t` refused the sent nginx.conf and the
	// edge's previous one was put back: the edge doesn't have the
	// sent nginx.conf.
	Restored bool
	// nginxUntested is set when SendEdge scheduled ActionEdgeNginxReload and
	// failed before `nginx -t` passed, so Has() excludes untested nginx.conf.
	nginxUntested bool
}

// Has lists the files the edge has now with the content sent: Same, and
// Sent once Copied, less nginx.conf when it was Restored or left untested
// because an earlier action failed before `nginx -t` passed.
func (r *EdgeSend) Has() []string {
	has := slices.Clone(r.Same)
	if r.Copied {
		for _, f := range r.Sent {
			if f == edgeNginxPath && (r.Restored || r.nginxUntested) {
				continue
			}
			has = append(has, f)
		}
	}
	return has
}

// RestartsTunnel reports whether the send started or restarted the edge's
// WireGuard, so home has to connect again.
func (r *EdgeSend) RestartsTunnel() bool {
	return r.Copied && (slices.Contains(r.Actions, render.ActionEdgeUp) ||
		slices.Contains(r.Actions, render.ActionEdgeRestartWireGuard))
}

// ErrNginxRefused is SendEdge's error when `nginx -t` refused the new
// nginx.conf: nginx was not reloaded and keeps its old configuration.
var ErrNginxRefused = errors.New("nginx -t refused the new nginx.conf, so nginx was not reloaded and still runs its old configuration")

// edgeNginxPath is nginx.conf's path in the edge directory.
var edgeNginxPath = strings.TrimPrefix(render.EdgeNginxConf, render.EdgePrefix)

// edgeNginxKept is where edgeSendScript keeps the edge's nginx.conf, in the
// edge directory, while the new one is tested.
const edgeNginxKept = ".nginx.conf.old"

// SendEdge installs or updates the edge: it asks the edge for the checksums
// of EdgeFilePaths, then, in one session, sends the files of edge (by path
// in the edge directory) whose checksum differs as a tar archive on
// standard input, unpacks it into .incoming/, moves each file into place
// and runs the smallest set of actions that covers them (EdgeSendActions).
// A failing `nginx -t` stops before the reload (ErrNginxRefused) and puts
// the edge's previous nginx.conf back (EdgeSend.Restored). step is
// the progress step its events go to. Recording what the edge has is the
// caller's (EdgeSend.Has). Its errors say whether the edge took the files.
//
// Before anything else it lists the edge directory (ListEdgeDir): one that
// holds files Hearthgate didn't put there (EdgeDir.Ours) stops the send with
// *EdgeDirTaken unless owner.Replace is set, or owner.TakeOver names the
// Hearthgate that installed them. Replacing writes Hearthgate's
// files over those of the same name and leaves the others. Every send writes
// owner.ID in EdgeOwnerFile; when no file differs, that file alone is
// written if it doesn't hold owner.ID.
func SendEdge(ctx context.Context, c EdgeSender, cfg *config.Settings, edge render.Files, owner EdgeOwner, step string, p Progress) (*EdgeSend, error) {
	res := &EdgeSend{}
	if cfg.Edge.SSH == nil {
		return res, errEdgeNoSSH
	}
	dir := cfg.SSHDir()
	if _, err := edgeSendDir(dir); err != nil {
		return res, err
	}
	if !ValidEdgeOwnerID(owner.ID) {
		return res, ErrEdgeOwnerID
	}
	for _, f := range EdgeFilePaths {
		if _, ok := edge[f]; !ok {
			return res, fmt.Errorf("there is no %s to send", f)
		}
	}
	if rc, ok := c.(*remote.Client); ok {
		defer edgeStderr(rc, p, step)()
	}
	log := func(text string) { p.Emit(Event{Kind: EventLog, Step: step, Text: text}) }
	p.Emit(Event{Kind: EventStep, Step: step, Title: "Update the edge"})
	log(fmt.Sprintf("Looking at what %s:%s holds ...", cfg.SSHTarget(), dir))
	ld, err := ListEdgeDir(ctx, c, dir)
	if err != nil {
		return res, fmt.Errorf("the edge didn't take its new files: %w", err)
	}
	if !owner.mayInstall(ld) {
		return res, ld.taken(dir)
	}
	switch {
	case ld.Ours(owner.ID):
	case ValidEdgeOwnerID(ld.Owner):
		log("Another Hearthgate installed this edge: taking it over, as you asked.")
	default:
		log("It holds files Hearthgate didn't put there: installing over them, as you asked. Files with other names stay as they are.")
	}
	log(fmt.Sprintf("Comparing the edge files with %s:%s ...", cfg.SSHTarget(), dir))
	st, err := QueryEdge(ctx, c, cfg, EdgeFilePaths)
	if err != nil {
		return res, fmt.Errorf("the edge didn't take its new files: %w", err)
	}
	res.Install = !st.Installed
	for _, f := range EdgeFilePaths {
		sum := sha256.Sum256(edge[f].Content)
		if st.Installed && st.Files[f] == hex.EncodeToString(sum[:]) {
			res.Same = append(res.Same, f)
		} else {
			res.Sent = append(res.Sent, f)
		}
	}
	if len(res.Sent) == 0 {
		log("The edge already has these files: nothing to send.")
		if ld.Owner == owner.ID {
			return res, nil
		}
		script, err := edgeOwnerScript(dir, owner.ID)
		if err == nil {
			_, err = c.Run(ctx, script, nil)
		}
		if err != nil {
			return res, fmt.Errorf("the edge has its files, but %s couldn't be written: %w", EdgeOwnerFile, err)
		}
		return res, nil
	}
	res.Actions = EdgeSendActions(res.Sent, res.Install)
	// If nginx is stopped on an installed edge, `docker compose exec -T nginx`
	// would fail and falsely roll back a valid nginx.conf; use `up -d` instead.
	if !res.Install && !st.Running["nginx"] && slices.Contains(res.Actions, render.ActionEdgeNginxReload) {
		res.Actions = slices.DeleteFunc(res.Actions, func(a render.Action) bool { return a == render.ActionEdgeNginxReload })
		if !slices.Contains(res.Actions, render.ActionEdgeUp) {
			res.Actions = append(res.Actions, render.ActionEdgeUp)
			slices.Sort(res.Actions)
		}
	}
	var nonceBytes [16]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return res, err
	}
	nonce := hex.EncodeToString(nonceBytes[:])
	copiedMark, restoredMark, actionPrefix := edgeMarkers(nonce)
	script, err := edgeSendScript(dir, res.Sent, res.Actions, owner.ID, nonce)
	if err != nil {
		return res, err
	}
	archive, err := EdgeArchive(edge, res.Sent, time.Now())
	if err != nil {
		return res, err
	}
	log(fmt.Sprintf("Sending %s: %s", plural(len(res.Sent), "file"), strings.Join(res.Sent, ", ")))
	nginxTestMark := actionMarkerWith(actionPrefix, render.ActionEdgeNginxReload, 0)
	nginxReloadMark := actionMarkerWith(actionPrefix, render.ActionEdgeNginxReload, 1)
	var running, marker string // the command running and its action marker line
	nginxPassed := false
	err = c.RunStream(ctx, script, bytes.NewReader(archive), func(line string) {
		if line == copiedMark {
			res.Copied = true
			log("The files are in place.")
			return
		}
		if line == restoredMark && marker == nginxTestMark {
			res.Restored = true
			log("The edge's previous nginx.conf is back in place.")
			return
		}
		if strings.HasPrefix(line, actionPrefix) {
			for _, a := range res.Actions {
				for i, cmd := range a.Commands() {
					if line == actionMarkerWith(actionPrefix, a, i) {
						if line == nginxReloadMark {
							nginxPassed = true
						}
						running, marker = cmd, line
						log(cmd + " ...")
						return
					}
				}
			}
		}
		p.Emit(Event{Kind: EventLog, Step: step, Text: remote.Clean(line), Edge: true})
	})
	if err != nil && slices.Contains(res.Actions, render.ActionEdgeNginxReload) && !nginxPassed {
		res.nginxUntested = true
	}
	switch {
	case err == nil || ctx.Err() != nil:
	case !res.Copied:
		err = fmt.Errorf("the edge didn't take its new files: %w", err)
	case marker == nginxTestMark && !errors.Is(err, remote.ErrTimeLimit):
		if res.Restored {
			err = fmt.Errorf("%w; the previous nginx.conf is back in place (%v)", ErrNginxRefused, err)
		} else {
			err = fmt.Errorf("%w (%v)", ErrNginxRefused, err)
		}
	case running != "":
		err = fmt.Errorf("the edge has its new files, but %s failed: %w", running, err)
	}
	return res, err
}

// edgeMarkers returns the copied, restored and action-prefix markers for a
// send run. Each marker embeds the per-run 128-bit nonce so untrusted
// container stdout/stderr cannot spoof it.
func edgeMarkers(nonce string) (copied, restored, actionPrefix string) {
	p := "hearthgate:" + nonce + ":"
	return p + "copied", p + "restored", p + "action "
}

// actionMarkerWith formats the line edgeSendScript prints before the i-th
// command of a.
func actionMarkerWith(prefix string, a render.Action, i int) string {
	return fmt.Sprintf("%s%d.%d", prefix, int(a), i)
}

// EdgeSendActions is what the sent files need, each action once, in
// render.Action order. On a first install `up -d` alone covers them all.
func EdgeSendActions(sent []string, install bool) []render.Action {
	if install {
		return []render.Action{render.ActionEdgeUp}
	}
	var out []render.Action
	for _, f := range sent {
		if a, ok := render.FileAction[render.EdgePrefix+f]; ok && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return out
}

// edgeSendDir is the edge directory, quoted for the shell: it must pass the
// ssh.dir grammar (remote.QuoteDir) and name a directory of its own, since
// SendEdge makes it 0700.
func edgeSendDir(dir string) (string, error) {
	q, err := remote.QuoteDir(dir)
	if err != nil {
		return "", err
	}
	if c := path.Clean(dir); c == "." || c == "/" {
		return "", fmt.Errorf("edge directory %q is not a directory of its own", dir)
	}
	return q, nil
}

// edgeSendScript is the script SendEdge runs, with the archive of sent on
// its standard input. dir must pass edgeSendDir and each of sent be one of
// EdgeFilePaths; otherwise no script is made. Each command of actions is
// announced by its action marker line carrying nonce. When nginx.conf is sent
// to be tested (ActionEdgeNginxReload), the edge's old one is kept aside
// first: a refused `nginx -t` puts it back, prints the restored marker and
// fails; a passing one removes it. Once the files are in place it writes
// owner, which must pass ValidEdgeOwnerID, in EdgeOwnerFile. Every path in
// the script is a constant.
func edgeSendScript(dir string, sent []string, actions []render.Action, owner, nonce string) (string, error) {
	qdir, err := edgeSendDir(dir)
	if err != nil {
		return "", err
	}
	ownerLines, err := edgeOwnerLines(owner)
	if err != nil {
		return "", err
	}
	if len(sent) == 0 {
		return "", errors.New("no edge file to send")
	}
	for _, p := range sent {
		if !slices.Contains(EdgeFilePaths, p) {
			return "", fmt.Errorf("%q is not an edge file", p)
		}
	}
	copiedMark, restoredMark, actionPrefix := edgeMarkers(nonce)
	in := render.EdgeIncomingDir
	var b strings.Builder
	// Umask 077 eliminates the brief 0755 window on new edge dirs and
	// `[ ! -L ]` refuses a symlinked edge directory.
	fmt.Fprintf(&b, "set -eu\nexec 2>&1\numask 077\n[ ! -L %[1]s ]\nmkdir -p %[1]s\nchmod %#o %[1]s\ncd %[1]s\n", qdir, render.EdgeDirMode)
	fmt.Fprintf(&b, "rm -rf %[1]s\nmkdir -m %#o %[1]s\ntar -x -f - -C %[1]s\n", in, render.EdgeDirMode)
	var dirs []string
	for _, p := range sent {
		if d, _, ok := strings.Cut(p, "/"); ok && !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
		}
	}
	if len(dirs) > 0 {
		for _, d := range dirs {
			fmt.Fprintf(&b, "[ ! -L %[1]s ]\n[ ! -e %[1]s ] || [ -d %[1]s ]\n", d)
		}
		fmt.Fprintf(&b, "mkdir -p %s\nchmod %#o %s\n", strings.Join(dirs, " "), render.EdgeSubdirMode, strings.Join(dirs, " "))
	}
	keep := slices.Contains(sent, edgeNginxPath) && slices.Contains(actions, render.ActionEdgeNginxReload)
	for _, p := range sent {
		if keep && p == edgeNginxPath {
			fmt.Fprintf(&b, "rm -f %[1]s\nif [ -f %[2]s ] && [ ! -L %[2]s ]; then cp -p %[2]s %[1]s; fi\n", edgeNginxKept, p)
		}
		fmt.Fprintf(&b, "[ ! -d %[3]s ]\nchmod %#[1]o %[2]s/%[3]s\nmv -f %[2]s/%[3]s %[3]s\n", render.EdgeFileMode, in, p)
	}
	fmt.Fprintf(&b, "rm -rf %s\n%secho %s\n", in, ownerLines, copiedMark)
	for _, a := range actions {
		for i, cmd := range a.Commands() {
			if keep && a == render.ActionEdgeNginxReload && i == 0 {
				fmt.Fprintf(&b, "echo %[1]s\nif ! %[2]s; then\n  if [ -f %[3]s ]; then mv -f %[3]s %[4]s; echo %[5]s; fi\n  exit 1\nfi\nrm -f %[3]s\n",
					actionMarkerWith(actionPrefix, a, i), cmd, edgeNginxKept, edgeNginxPath, restoredMark)
				continue
			}
			fmt.Fprintf(&b, "echo %s\n%s\n", actionMarkerWith(actionPrefix, a, i), cmd)
		}
	}
	return b.String(), nil
}

// EdgeArchive packs the files of edge named by sent (each one of
// EdgeFilePaths, which is where every name in the archive comes from) as an
// uncompressed tar archive, with their directories, at the edge's modes.
func EdgeArchive(edge render.Files, sent []string, modTime time.Time) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	var dirs []string
	for _, p := range sent {
		if !slices.Contains(EdgeFilePaths, p) {
			return nil, fmt.Errorf("%q is not an edge file", p)
		}
		f, ok := edge[p]
		if !ok {
			return nil, fmt.Errorf("there is no %s to send", p)
		}
		if d, _, ok := strings.Cut(p, "/"); ok && !slices.Contains(dirs, d) {
			dirs = append(dirs, d)
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: d + "/",
				Mode: int64(render.EdgeSubdirMode), ModTime: modTime}); err != nil {
				return nil, err
			}
		}
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: p, Mode: int64(render.EdgeFileMode),
			Size: int64(len(f.Content)), ModTime: modTime}); err != nil {
			return nil, err
		}
		if _, err := tw.Write(f.Content); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
