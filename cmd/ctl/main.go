// Command ctl generates and deploys Hearthgate's configuration.
//
// It runs one-shot on the home server, normally through
// `docker compose run --rm ctl <command>`, and never listens on the network.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	proj "github.com/xrvo/hearthgate/internal/project"
	"github.com/xrvo/hearthgate/internal/remote"
	"github.com/xrvo/hearthgate/internal/render"
	"github.com/xrvo/hearthgate/internal/state"
)

var version = "dev"

const usage = `Hearthgate ctl: generate and deploy the tunnel configuration.

Usage: ctl <command> [flags]

Commands:
  init     Set up a new project: ask for the VPS and a first hostname, write
           hearthgate.yml, generate keys and render both stacks
  deploy   Bring the edge in line with hearthgate.yml: check the VPS, apply
           changes, push, wait for the tunnel and verify
  apply    Re-render after editing hearthgate.yml, preview the diff, update the edge
  push     Copy the edge bundle to the VPS over SSH and start it
  bundle   Write the edge bundle to standard output, to install it with your own ssh
  status   Show whether both sides are in step and the tunnel is connected
  check    Verify the tunnel, certificates and firewall
  edge     Start, stop or inspect the edge: edge <up|down|restart|status|logs>
  rotate   Replace the WireGuard keys on both sides
  version  Print the version

Common flags:
  -dir string      project directory (default ".")
  -config string   config file (default "<dir>/hearthgate.yml")

Run "ctl <command> -h" for the flags of one command.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

type app struct {
	dir     string
	cfgPath string // the -config path, or the top-level hearthgate.yml for messages
	cfgSet  bool   // -config was given: read and write cfgPath as is
	in      *bufio.Reader
	out     io.Writer
	errw    io.Writer
	color   bool
	tty     bool            // standard input is a terminal
	ctx     context.Context // cancelled by Ctrl-C
}

func run(ctx context.Context, args []string, in io.Reader, out, errw io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(out, usage)
		return 0
	}
	a := &app{in: bufio.NewReader(in), out: out, errw: errw, color: useColor(out), tty: isTerminal(in), ctx: ctx}
	name, rest := args[0], args[1:]

	fs := flag.NewFlagSet("ctl "+name, flag.ContinueOnError)
	fs.SetOutput(errw)
	fs.StringVar(&a.dir, "dir", ".", "project directory")
	fs.StringVar(&a.cfgPath, "config", "", "config file (default <dir>/hearthgate.yml)")
	yes := false
	noPush := false
	wait := 60
	var edge edgeOpts

	var cmd func(context.Context) error
	switch name {
	case "init":
		cmd = a.cmdInit
	case "apply":
		fs.BoolVar(&yes, "yes", false, "apply without asking")
		fs.BoolVar(&noPush, "no-push", false, "do not update the edge over SSH")
		cmd = func(ctx context.Context) error { return a.cmdApply(ctx, yes, noPush) }
	case "deploy":
		fs.BoolVar(&yes, "yes", false, "apply pending changes without asking")
		fs.IntVar(&wait, "wait", 60, "seconds to wait for home to connect")
		cmd = func(ctx context.Context) error { return a.cmdDeploy(ctx, yes, time.Duration(wait)*time.Second) }
	case "push":
		cmd = a.cmdPush
	case "bundle":
		cmd = a.cmdBundle
	case "check":
		cmd = a.cmdCheck
	case "status":
		cmd = a.cmdStatus
	case "edge":
		fs.Usage = func() { fmt.Fprint(errw, edgeUsage) }
		fs.BoolVar(&edge.yes, "yes", false, "stop the edge without asking")
		fs.BoolVar(&edge.follow, "f", false, "keep showing new log lines")
		fs.IntVar(&edge.tail, "tail", 50, "how many log lines to show")
		cmd = func(ctx context.Context) error { return a.cmdEdge(ctx, edge) }
	case "rotate":
		fs.BoolVar(&yes, "yes", false, "rotate without asking")
		fs.BoolVar(&noPush, "no-push", false, "do not update the edge over SSH")
		cmd = func(ctx context.Context) error { return a.cmdRotate(ctx, yes, noPush) }
	case "version":
		fmt.Fprintln(out, version)
		return 0
	default:
		fmt.Fprintf(errw, "unknown command %q\n\n%s", name, usage)
		return 2
	}
	if err := fs.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if name == "edge" {
		// The subcommand comes first, then its flags, then for logs a service.
		edge.sub = fs.Arg(0)
		if fs.NArg() > 0 {
			if err := fs.Parse(fs.Args()[1:]); err != nil {
				if errors.Is(err, flag.ErrHelp) {
					return 0
				}
				return 2
			}
		}
		edge.service = fs.Arg(0)
		if err := edge.validate(); err != nil || fs.NArg() > 1 {
			if err == nil {
				err = fmt.Errorf("unexpected argument %q", fs.Arg(1))
			}
			fmt.Fprintf(errw, "%v\n\n%s", err, edgeUsage)
			return 2
		}
	} else if fs.NArg() > 0 {
		fmt.Fprintf(errw, "unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	a.cfgSet = a.cfgPath != ""
	if !a.cfgSet {
		a.cfgPath = filepath.Join(a.dir, proj.ConfigName)
	}
	// Put hearthgate.yml in its place, and refuse files the web UI could
	// have turned into links out of generated/ (spike S3).
	p := a.project()
	for _, check := range []func() error{p.SettleConfig, p.CheckKnownHosts} {
		if err := check(); err != nil {
			fmt.Fprintf(errw, "error: %v\n", withPermissionHelp(err))
			return 1
		}
	}

	if err := cmd(ctx); err != nil {
		if errors.Is(err, errCancelled) {
			fmt.Fprintln(out, "Cancelled; nothing was written.")
			return 1
		}
		if !errors.Is(err, errReported) {
			fmt.Fprintf(errw, "error: %v\n", withPermissionHelp(err))
		}
		return 1
	}
	return 0
}

// errReported marks a failure whose details were already printed.
var errReported = errors.New("failed")

func (a *app) statePath() string { return a.project().StatePath() }

func (a *app) loadConfig() (*config.Config, error) {
	data, err := a.project().ReadConfig()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%s not found: run `ctl init` to create one, then edit it", a.cfgPath)
	}
	if err != nil {
		return nil, err
	}
	cfg, err := config.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s:\n%w", a.cfgPath, err)
	}
	if lines := placeholders(data); len(lines) > 0 {
		return nil, fmt.Errorf("%s still has values from the example:\n  %s\nReplace them with your VPS's address and your own hostname, then run this command again",
			a.cfgPath, strings.Join(lines, "\n  "))
	}
	return cfg, nil
}

// edgeImages are the images the edge stack runs: see project.EdgeImages.
func edgeImages() (render.Images, error) { return proj.EdgeImages() }

// project is the project directory ctl works in, from -dir and -config.
func (a *app) project() *proj.Project {
	p := &proj.Project{Dir: a.dir}
	if a.cfgSet {
		p.ConfigPath = a.cfgPath
	}
	return p
}

func (a *app) renderAll(cfg *config.Config, st *state.State) (render.Files, error) {
	return a.project().Render(cfg, st)
}

type change struct {
	path  string
	lines []string
}

// pending compares rendered files with what is on disk. Secrets are redacted
// before comparing, so the result is safe to print.
func (a *app) pending(files render.Files) ([]change, error) {
	changes, err := a.project().Pending(files)
	if err != nil {
		return nil, err
	}
	var out []change
	for _, c := range changes {
		out = append(out, change{path: c.Path, lines: c.Lines})
	}
	return out, nil
}

func touches(changes []change, prefix string) bool {
	for _, c := range changes {
		if strings.HasPrefix(c.path, prefix) {
			return true
		}
	}
	return false
}

// printLog is the progress printer for init and apply: it prints their log
// lines, such as "Wrote 3 files under generated/.", and no step headings.
func (a *app) printLog(e proj.Event) {
	if e.Kind == proj.EventLog {
		fmt.Fprintln(a.out, e.Text)
	}
}

// errNoAnswer means a question could not be asked: standard input is closed,
// as it is under cron, in a pipe, or with `docker compose run -T`.
var errNoAnswer = errors.New("this needs a yes or no, and there is no terminal to ask on")

// ask prints a prompt and returns the trimmed answer. Ctrl-C while it waits
// cancels the command instead of being ignored until Enter.
func (a *app) ask(prompt string) (string, error) {
	fmt.Fprint(a.out, prompt)
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := a.in.ReadString('\n')
		ch <- result{line, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil && strings.TrimSpace(r.line) == "" {
			fmt.Fprintln(a.out)
			return "", errNoAnswer
		}
		return strings.TrimSpace(r.line), nil
	case <-a.ctx.Done():
		fmt.Fprintln(a.out)
		return "", errCancelled
	}
}

func (a *app) confirm(question string) (bool, error) {
	line, err := a.ask(question + " [y/N] ")
	if err != nil {
		return false, err
	}
	switch strings.ToLower(line) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

// confirmOrYes asks a question that the -yes flag would have answered.
func (a *app) confirmOrYes(question string) (bool, error) {
	ok, err := a.confirm(question)
	if errors.Is(err, errNoAnswer) {
		return false, fmt.Errorf("%w.\nTo go ahead without being asked, add -yes to the command", err)
	}
	return ok, err
}

func (a *app) client(cfg *config.Config) *remote.Client {
	// In the container the keys are mounted at /ssh, and compose passes the
	// folder's real path so messages can name it.
	keyDir := os.Getenv("HEARTHGATE_SSH_DIR")
	if keyDir == "" {
		keyDir = "/ssh"
	}
	return a.project().Client(cfg, proj.KeySource{
		KeyDir:     keyDir,
		KeyDirName: os.Getenv("HEARTHGATE_SSH_DIR_HOST"),
		AgentSock:  os.Getenv("SSH_AUTH_SOCK"),
	}, a.errw)
}

func (a *app) push(ctx context.Context, cfg *config.Config, files render.Files) error {
	c := a.client(cfg)
	defer c.Close()
	if err := proj.Push(ctx, c, cfg, files, a.printEdge); err != nil {
		return fmt.Errorf("the edge was not updated.\n\n%w\n\nTo install the edge with your own ssh setup instead (it may use ~/.ssh/config, jump hosts or a password):\n  %s", err, bundleCommand(cfg))
	}
	a.markPushed(files)
	fmt.Fprintln(a.out, a.paint(green, "The edge is running this configuration."))
	return nil
}

// bundleCommand is the one-line manual install: it pipes the bundle through
// the user's own ssh client on the home server.
func bundleCommand(cfg *config.Config) string {
	target := cfg.SSH
	if target == "" {
		target = "<user>@" + cfg.EdgeAddress
	}
	if cfg.SSHPort != config.DefaultSSHPort {
		target = fmt.Sprintf("-p %d %s", cfg.SSHPort, target)
	}
	return fmt.Sprintf("docker compose run --rm -T ctl bundle | ssh %s '%s'", target, remote.InstallScript(cfg.EdgeDir))
}

// manualStep is the edge install for setups ctl does not push to.
func manualStep(cfg *config.Config) step {
	return step{bundleCommand(cfg), "install the edge bundle on the VPS and start it, with your own ssh"}
}

// scaffold is the first run in a new project directory: it writes a config
// for the user to edit, and generates nothing until they have.
func (a *app) scaffold() error {
	if err := a.writeConfig(render.ExampleConfig); err != nil {
		return err
	}
	name := filepath.Base(a.cfgPath)
	fmt.Fprintf(a.out, "Wrote a starting %s. Nothing else was generated yet.\n", name)
	a.next(
		step{"edit " + name, "set your VPS address and the hostnames to publish"},
		step{"docker compose run --rm ctl init", "generate keys and both stacks' files"},
	)
	return nil
}

func (a *app) cmdInit(ctx context.Context) error {
	if !a.project().HasConfig() {
		if !a.tty {
			return a.scaffold()
		}
		fmt.Fprintf(a.out, "There is no %s yet. Set up Hearthgate in the web UI instead:\n", filepath.Base(a.cfgPath))
		fmt.Fprintln(a.out, "  open https://<this server>:8484 (or the port set by HEARTHGATE_WEB_PORT)")
		fmt.Fprintln(a.out, "  `docker compose logs hearthgate` shows the certificate fingerprint and the one-time code")
		return nil
	}
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	if a.project().HasState() {
		return a.initStatus(cfg)
	}
	files, err := a.project().Init(cfg, nil)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.out, "Generated the tunnel keys and %s:\n", plural(len(files), "file"))
	fmt.Fprintf(a.out, "  generated/state.json  the keys; keep this file private and backed up\n")
	fmt.Fprintf(a.out, "  generated/home/       what the home gateway runs from\n")
	fmt.Fprintf(a.out, "  generated/edge/       the bundle for the VPS\n")
	fmt.Fprintf(a.out, "  .env                  settings `docker compose` reads for the home stack\n")
	if cfg.SSH == "" {
		a.next(manualStep(cfg), step{cmdUp, "start the home gateway"}, step{cmdCheck, "verify the certificates"})
		return nil
	}
	a.next(step{cmdUp, "start the home gateway; it keeps trying until the edge is there"},
		step{cmdDeploy, "install the edge on " + cfg.SSH + ", wait for the tunnel and verify"})
	return nil
}

// initStatus is `init` on a project that is already set up. It changes
// nothing and says what the user probably wanted instead.
func (a *app) initStatus(cfg *config.Config) error {
	st, err := a.project().LoadState()
	if err != nil {
		return err
	}
	files, err := a.renderAll(cfg, st)
	if err != nil {
		return err
	}
	changes, err := a.pending(files)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.out, "Already set up: the keys and generated files are in place, so init changed nothing.")
	switch {
	case len(changes) > 0:
		fmt.Fprintf(a.out, "hearthgate.yml has changed since they were generated (%s).\n", filesDiffer(len(changes)))
		a.next(step{cmdApply, "preview and apply the change"})
	case a.edgeBehind(cfg, files):
		fmt.Fprintln(a.out, "ctl has not pushed this configuration to the edge yet.")
		a.next(step{cmdUp, "start the home gateway, if it is not running"}, step{cmdDeploy, "install the edge on " + cfg.SSH + ", wait for the tunnel and verify"})
	default:
		a.next(step{cmdUp, "start the home gateway, if it is not running"}, step{cmdCheck, "verify the tunnel, certificates and firewall"})
	}
	fmt.Fprintln(a.out, "\nTo change the configuration, edit hearthgate.yml and run `ctl apply`. To replace the keys, run `ctl rotate`.")
	return nil
}

func (a *app) cmdApply(ctx context.Context, yes, noPush bool) error {
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	st, err := a.project().LoadState()
	if err != nil {
		return err
	}
	return a.applyState(ctx, cfg, st, yes, noPush, false)
}

func (a *app) cmdRotate(ctx context.Context, yes, noPush bool) error {
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	if _, err := a.project().LoadState(); err != nil {
		return err
	}
	fmt.Fprintln(a.out, "This replaces the WireGuard keys on both sides. The tunnel is down from the")
	fmt.Fprintln(a.out, "moment the edge restarts until it has received the new keys (ctl push does that).")
	if !yes {
		if ok, err := a.confirmOrYes("Rotate keys?"); err != nil {
			return err
		} else if !ok {
			return errCancelled
		}
	}
	return proj.Rotate(ctx, a.statePath(), func(ctx context.Context, st *state.State) error {
		return a.applyState(ctx, cfg, st, true, noPush, true)
	}, a.printLog)
}

func (a *app) applyState(ctx context.Context, cfg *config.Config, st *state.State, yes, noPush, saveState bool) error {
	files, err := a.renderAll(cfg, st)
	if err != nil {
		return err
	}
	changes, err := a.stage(cfg, st, files, yes, saveState)
	if err != nil {
		return err
	}
	if len(changes) == 0 {
		fmt.Fprintln(a.out, "Nothing to change: generated files already match hearthgate.yml.")
		if a.edgeBehind(cfg, files) && !noPush {
			fmt.Fprintln(a.out, "ctl has not pushed this configuration to the edge, though.")
			a.next(step{pushCommand, "unless you installed it on the VPS yourself"})
		}
		return nil
	}

	// Push when the edge bundle changed now, or when an earlier apply wrote it
	// and then failed before the edge got it (edge.pushed names another bundle):
	// what the edge has decides, not only what this run changed.
	var steps []step
	if touches(changes, render.EdgeDir) || (cfg.SSH != "" && !noPush && a.edgeBehind(cfg, files)) {
		switch {
		case cfg.SSH != "" && !noPush:
			if err := a.push(ctx, cfg, files); err != nil {
				return fmt.Errorf("%w\n\n%s", err, afterFailedPush(saveState))
			}
		default:
			fmt.Fprintln(a.out, "The edge bundle changed, and the edge does not have it yet.")
			steps = append(steps, manualStep(cfg))
		}
	}
	switch {
	case touches(changes, render.EnvFile):
		// Compose reads .env only on up -d; the generated files reload by themselves.
		steps = append(steps, step{cmdUp, "restart the home gateway with the new .env"})
	case touches(changes, render.HomeDir):
		fmt.Fprintln(a.out, "Home reloads its new files by itself within a few seconds.")
	default:
		fmt.Fprintln(a.out, "Nothing changed for the home gateway.")
	}
	a.next(append(steps, step{cmdCheck, "verify the result"})...)
	return nil
}

func (a *app) cmdPush(ctx context.Context) error {
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	if cfg.SSH == "" {
		return fmt.Errorf("edge.ssh is not set, so there is nowhere to push to.\nSet it in hearthgate.yml, or install the edge with your own ssh:\n  %s", bundleCommand(cfg))
	}
	st, err := a.project().LoadState()
	if err != nil {
		return err
	}
	files, err := a.renderAll(cfg, st)
	if err != nil {
		return err
	}
	changes, err := a.pending(files)
	if err != nil {
		return err
	}
	if len(changes) > 0 {
		return errors.New("generated files do not match hearthgate.yml; run `ctl apply` first")
	}
	if err := a.push(ctx, cfg, files); err != nil {
		return err
	}
	a.next(step{cmdUp, "start the home gateway, or restart it after a change"}, step{cmdCheck, "verify the tunnel, certificates and firewall"})
	return nil
}

// cmdBundle writes the edge bundle as a gzipped tarball to standard output.
// Everything else it has to say goes to standard error.
func (a *app) cmdBundle(ctx context.Context) error {
	cfg, err := a.loadConfig()
	if err != nil {
		return err
	}
	st, err := a.project().LoadState()
	if err != nil {
		return err
	}
	files, err := a.renderAll(cfg, st)
	if err != nil {
		return err
	}
	changes, err := a.pending(files)
	if err != nil {
		return err
	}
	if len(changes) > 0 {
		return errors.New("generated files do not match hearthgate.yml; run `ctl apply` first")
	}
	if isTerminal(a.out) {
		return fmt.Errorf("the bundle is a binary archive, and a terminal would corrupt it.\nPipe it to the VPS (note the -T):\n  %s", bundleCommand(cfg))
	}
	archive, err := proj.Bundle(files, time.Now())
	if err != nil {
		return err
	}
	_, err = a.out.Write(archive)
	return err
}

// isTerminal reports whether f, a reader or writer, is a terminal.
// `docker compose run` gives the container one unless it is passed -T.
func isTerminal(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
