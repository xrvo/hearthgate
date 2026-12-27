// Command web is Hearthgate's web UI: a long-running HTTPS server for setting
// up and running a project, the only program in its image, and
// started by default (the hearthgate service in docker-compose.yml).
//
// It runs as the user compose starts it as: it changes no file's owner and
// reads no PUID or PGID. It makes or loads its own
// certificate, prints the
// certificate's fingerprint and, while nobody has chosen a password, a
// single-use setup code, and serves the UI on port 8484. With
// HEARTHGATE_HTTP_PORT set it also serves it over plain HTTP on that port, for
// a reverse proxy on a Docker network of its own (httpport.go).
//
// At every start it writes "{}" as Caddy's caddy.json when there is none, so
// Caddy (which waits on Hearthgate's health) can start; it never rewrites a
// file that is there.
//
//	hearthgate                  serve the UI
//	hearthgate health           the healthcheck: exit 0 once caddy.json exists and
//	                            the UI answers on 127.0.0.1:8484
//	hearthgate reset-password   forget the password and print a fresh setup code
//	                            (docker compose exec hearthgate hearthgate reset-password)
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/project"
)

var version = "dev"

// Where things are inside the hearthgate container: the project's settings,
// keys and UI state share Hearthgate's data volume, /data, each under its
// own name.
const (
	projectDir = project.DataDir
	stateDir   = project.DataDir
	listenAddr = ":8484"
	// healthTimeout bounds health's connect to the UI.
	healthTimeout = 2 * time.Second
	// sweepLockWait bounds the wait for the project lock at start-up.
	sweepLockWait = 2 * time.Second
)

// Startup is what the process hands the server core (server.go) once it
// holds its certificate.
type Startup struct {
	// Context ends when the process starts shutting down (SIGTERM). Background
	// work and long-lived responses (/live) stop when it does.
	Context context.Context
	// Dir is Hearthgate's data directory (/data): hearthgate.yml and state.json.
	Dir string
	// Out holds the home volumes (wireguard/, caddy/) Apply writes into;
	// empty means project.OutDir.
	Out string
	// State is the same volume, opened as a root so no name escapes it.
	// The password hash lives in it as filePassword.
	State *os.Root
	// Code is the setup code that opens the claim. Claim with Code.Use.
	Code *SetupCode
	// OwnCert is set when the certificate is the user's own, not the
	// self-signed one the UI makes. Only then is HSTS sent: a browser that
	// trusted the self-signed one couldn't click past its renewal.
	OwnCert bool
	Version string
	// Route is the notice shown when Hearthgate's default route is wrong; nil when
	// it's fine or can't be read.
	Route *routeView
	// Log is where the server writes its log lines (docker compose logs).
	Log io.Writer
}

// UI is the server core: the route table behind its auth middleware.
type UI interface {
	http.Handler
	// Close stops the UI's background work and saves what it keeps. It is
	// called once, after the HTTP server has stopped.
	Close() error
}

// newUI builds the server core (monitoring.go). Tests override options.newUI.
var newUI func(Startup) (UI, error) = newMonitoredServer

// usage is printed when hearthgate gets unknown arguments, so a mistyped
// command never starts the UI by accident.
const usage = `usage:
  hearthgate                  serve the web UI on port 8484
  hearthgate health           exit 0 once caddy.json exists and the UI answers (the healthcheck)
  hearthgate reset-password   forget the password and print a fresh setup code`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], defaultOptions()))
}

// options holds what tests replace: the paths and the address.
type options struct {
	dir, state, addr string
	// vol is where the home files go (/out), beside the data volume.
	vol       project.Volumes
	out, errw io.Writer
	newUI     func(Startup) (UI, error)
	// httpPort is HEARTHGATE_HTTP_PORT as set, "" for no plain HTTP port.
	httpPort string
	// ready, when set, is told the address the server listens on.
	ready func(net.Addr)
}

func defaultOptions() options {
	return options{
		dir: projectDir, state: stateDir, addr: listenAddr,
		vol: project.DefaultVolumes,
		out: os.Stdout, errw: os.Stderr,
		newUI: newUI, httpPort: os.Getenv(httpPortEnv),
	}
}

func run(ctx context.Context, args []string, o options) int {
	switch {
	case len(args) == 0:
		return serve(ctx, o)
	case len(args) == 1 && args[0] == "reset-password":
		return resetPassword(o)
	case len(args) == 1 && args[0] == "health":
		return health(o)
	}
	fmt.Fprintf(o.errw, "hearthgate: unknown arguments %q\n%s\n", strings.Join(args, " "), usage)
	return 2
}

// health is the container's healthcheck: exit 0 when caddy.json is a regular
// file and a TCP connect to the UI succeeds within healthTimeout, otherwise
// exit 1 with one line on stderr. It doesn't wait for the wizard: first start
// writes caddy.json, and Caddy's own start waits on this.
func health(o options) int {
	if err := o.vol.CaddyReady(); err != nil {
		fmt.Fprintln(o.errw, "unhealthy: no caddy.json yet:", err)
		return 1
	}
	addr := healthAddr(o.addr)
	c, err := net.DialTimeout("tcp", addr, healthTimeout)
	if err != nil {
		fmt.Fprintf(o.errw, "unhealthy: the UI doesn't answer on %s: %v\n", addr, err)
		return 1
	}
	c.Close()
	return 0
}

// healthAddr is where health finds the UI that listens on listen: loopback
// for an empty or unspecified host.
func healthAddr(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// firstStart writes Caddy's first config when there is none, so Caddy can start.
func firstStart(o options) error {
	wrote, err := o.vol.FirstStart()
	if err != nil {
		return fmt.Errorf("writing Caddy's first config: %w", err)
	}
	if wrote {
		fmt.Fprintln(o.out, "Wrote an empty caddy.json so Caddy can start; Apply writes the real one.")
	}
	return nil
}

// sweepTemp removes the temporary files a killed Hearthgate left in its
// volumes. Only serve calls it: reset-password and health run beside a server
// that may be writing. A failure is logged and the start goes on.
func sweepTemp(ctx context.Context, o options) {
	ctx, cancel := context.WithTimeout(ctx, sweepLockWait)
	defer cancel()
	n, err := o.vol.SweepTemp(ctx, metricsDir)
	if n > 0 {
		fmt.Fprintf(o.out, "Removed unfinished temporary files from an earlier run: %d.\n", n)
	}
	if err != nil {
		fmt.Fprintln(o.errw, "hearthgate: looking for unfinished temporary files:", err)
	}
}

// openState opens Hearthgate's data volume via project.OpenDir (refusing symlinks).
func openState(o options) (*os.Root, error) {
	state, err := project.OpenDir(o.state)
	if err != nil {
		return nil, fmt.Errorf("Hearthgate's data volume (%s): %w", o.state, err)
	}
	// It holds the password hash and the TLS key. Best effort: a mounted
	// directory may not be ours to change.
	state.Chmod(".", 0o700)
	return state, nil
}

func serve(ctx context.Context, o options) int {
	fail := func(err error) int {
		fmt.Fprintln(o.errw, "hearthgate:", err)
		return 1
	}
	httpAddr, err := httpListenAddr(o.httpPort, o.addr)
	if err != nil {
		return fail(err)
	}
	state, err := openState(o)
	if err != nil {
		return fail(err)
	}
	defer state.Close()
	sweepTemp(ctx, o) // before anything below writes
	if err := firstStart(o); err != nil {
		return fail(err)
	}

	cert, made, err := loadOrCreateCert(state, time.Now())
	if err != nil {
		return fail(err)
	}
	fp := certFingerprint(cert.Leaf)
	code := &SetupCode{state: state, log: o.out}
	codeText, err := code.atStart()
	if err != nil {
		return fail(err)
	}

	route := ownRoute()
	if route != nil {
		fmt.Fprintln(o.out, route.message())
	}

	stopping, stopUI := context.WithCancel(ctx)
	defer stopUI()
	build := o.newUI
	if build == nil {
		build = newUI
	}
	ui, err := build(Startup{
		Context: stopping, Dir: o.dir, Out: o.vol.Out, State: state, Code: code,
		OwnCert: !madeByWeb(cert.Leaf), Version: version, Log: o.errw, Route: route,
	})
	if err != nil {
		return fail(err)
	}

	ln, err := net.Listen("tcp", o.addr)
	if err != nil {
		ui.Close()
		return fail(err)
	}
	ln = refuseMgmt(ln)        // peers on mgmt, dmz or link-local are reset before TLS
	ln = redirectPlainHTTP(ln) // plain HTTP on this port gets a redirect to https://
	srv := newHTTPServer(ui, cert, o.errw)
	var plainLn net.Listener
	if httpAddr != "" {
		if plainLn, err = net.Listen("tcp", httpAddr); err != nil {
			ln.Close()
			ui.Close()
			return fail(fmt.Errorf("%s: %w", httpPortEnv, err))
		}
		plainLn = refuseMgmt(plainLn) // the same peers are reset here
	}

	fmt.Fprintf(o.out, "Hearthgate web UI %s%s: listening for HTTPS on port %s\n", version, monitor.TimingNote(), portOf(ln.Addr()))
	if plainLn != nil {
		fmt.Fprintf(o.out, "Also listening for plain HTTP on port %s, for a reverse proxy that serves the UI over HTTPS (%s). Don't publish this port.\n", portOf(plainLn.Addr()), httpPortEnv)
	}
	if made {
		fmt.Fprintln(o.out, "Made a new self-signed certificate for the web UI.")
	}
	fmt.Fprintf(o.out, "Certificate SHA-256 fingerprint: %s\n", fp)
	fmt.Fprintf(o.out, "Public key pin (curl --pinnedpubkey): %s\n", publicKeyPin(cert.Leaf))
	if codeText != "" {
		printCode(o.out, codeText)
	} else {
		fmt.Fprintln(o.out, "Forgot the password? Run: docker compose exec hearthgate hearthgate reset-password")
	}
	if o.ready != nil {
		o.ready(ln.Addr())
	}

	servers := []*http.Server{srv}
	served := make(chan error, 2)
	go func() { served <- srv.ServeTLS(ln, "", "") }()
	if plainLn != nil {
		plain := newPlainServer(ui, o.errw)
		servers = append(servers, plain)
		go func() { served <- plain.Serve(plainLn) }()
	}
	select {
	case err = <-served: // one of them failed: the other stops with it
		stopUI()
		for _, s := range servers {
			s.Close()
		}
	case <-ctx.Done():
		stopUI()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		for _, s := range servers {
			err = errors.Join(err, s.Shutdown(shut))
		}
		cancel()
	}
	if cerr := ui.Close(); cerr != nil {
		fmt.Fprintln(o.errw, "hearthgate:", cerr)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fail(err)
	}
	return 0
}

// newHTTPServer sets conservative timeouts and TLS 1.2 minimum. HTTP/2
// stays on: ServeTLS offers h2 by itself.
func newHTTPServer(h http.Handler, cert tls.Certificate, log io.Writer) *http.Server {
	return &http.Server{
		Handler: h,
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          newErrorLog(log),
	}
}

func printCode(w io.Writer, code string) {
	fmt.Fprintf(w, "Setup code: %s\n", code)
	// The port is fixed in the compose file; no HEARTHGATE_WEB_PORT any more.
	fmt.Fprintln(w, "Open https://<this server>:8484, check that the browser shows the fingerprint above, and enter the code to choose a password. The code works once.")
}

func resetPassword(o options) int {
	state, err := openState(o)
	if err != nil {
		fmt.Fprintln(o.errw, "hearthgate:", err)
		return 1
	}
	defer state.Close()
	code := &SetupCode{state: state, log: o.out}
	text, err := code.reset()
	if err != nil {
		fmt.Fprintln(o.errw, "hearthgate:", err)
		return 1
	}
	fmt.Fprintln(o.out, "The password is removed: it no longer signs anyone in.")
	if cert, err := loadCert(state); err == nil {
		fmt.Fprintf(o.out, "Certificate SHA-256 fingerprint: %s\n", certFingerprint(cert.Leaf))
	}
	printCode(o.out, text)
	return 0
}

func portOf(a net.Addr) string {
	if t, ok := a.(*net.TCPAddr); ok {
		return fmt.Sprint(t.Port)
	}
	return a.String()
}

func newErrorLog(w io.Writer) *log.Logger { return log.New(errorLog{w}, "hearthgate: ", 0) }

// errorLog drops the TLS handshake errors every browser causes until the
// self-signed certificate is accepted, and anything scanning the LAN.
type errorLog struct{ w io.Writer }

func (e errorLog) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "TLS handshake error") {
		return len(p), nil
	}
	return e.w.Write(p)
}
