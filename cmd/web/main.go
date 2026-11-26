// Command web is Hearthgate's web UI: a long-running HTTPS server for setting
// up and running a project, installed beside ctl in the same image and
// started by default (the hearthgate service in docker-compose.yml).
//
// It starts as root, hands generated/ (which Docker may have created as root)
// to the owner of the project, drops to that user and never runs as root
// afterwards. Then it makes or loads its own certificate, prints the
// certificate's fingerprint and, while nobody has chosen a password, a
// single-use setup code, and serves the UI on port 8484.
//
//	web                  serve the UI
//	web reset-password   forget the password and print a fresh setup code
//	                     (docker compose exec hearthgate web reset-password)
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
)

var version = "dev"

// Where things are inside the hearthgate container (plan A step 5).
const (
	projectDir = "/work"                   // the project, read-only except generated/
	stateDir   = "/var/lib/hearthgate-web" // the web-data volume
	listenAddr = ":8484"
)

// Startup is what the process hands the server core (server.go) once it runs
// as the project owner and holds its certificate.
type Startup struct {
	// Context ends when the process starts shutting down (SIGTERM). Background
	// work and long-lived responses (/live) stop when it does.
	Context context.Context
	// Dir is the project directory: read-only, except Dir/generated.
	Dir string
	// State is the web-data volume, opened as a root so no name escapes it.
	// The password hash lives in it as filePassword.
	State *os.Root
	// Code is the setup code that opens the claim. Claim with Code.Use.
	Code *SetupCode
	// Fingerprint is the SHA-256 fingerprint of the UI's certificate, as
	// printed in the log (colon-separated hex), for display.
	Fingerprint string
	// OwnCert is set when the certificate is the user's own, not the
	// self-signed one the UI makes. Only then is HSTS sent: a browser that
	// trusted the self-signed one couldn't click past its renewal.
	OwnCert bool
	Version string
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

// newUI builds the server core. server.go sets it from an init function:
//
//	func init() { newUI = func(s Startup) (UI, error) { return newServer(s) } }
//
// Until then the process serves a page that says the UI is missing.
var newUI func(Startup) (UI, error)

// guardHint is printed when web gets arguments it doesn't know. Someone who
// moves only the image tag in an old compose file, whose ctl service has no
// entrypoint, would otherwise start the web UI from `docker compose run --rm
// ctl apply`.
const guardHint = "This image starts the Hearthgate web UI by default. Run ctl through the compose file's ctl service (replace docker-compose.yml with this release's), or with --entrypoint ctl."

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], defaultOptions()))
}

// options holds what tests replace: the paths, the address and the steps
// that need root.
type options struct {
	dir, state, addr string
	out, errw        io.Writer
	// owner makes the process the project owner (becomeOwner): the first-
	// start chown and the privilege drop.
	owner func(dir, state string, log io.Writer) error
	newUI func(Startup) (UI, error)
	// ready, when set, is told the address the server listens on.
	ready func(net.Addr)
}

func defaultOptions() options {
	return options{
		dir: projectDir, state: stateDir, addr: listenAddr,
		out: os.Stdout, errw: os.Stderr,
		owner: becomeOwner,
		newUI: newUI,
	}
}

func run(ctx context.Context, args []string, o options) int {
	switch {
	case len(args) == 0:
		return serve(ctx, o)
	case len(args) == 1 && args[0] == "reset-password":
		return resetPassword(o)
	}
	fmt.Fprintf(o.errw, "web: unknown arguments %q\n%s\n", strings.Join(args, " "), guardHint)
	return 2
}

// openState becomes the project owner and opens web-data.
func openState(o options) (*os.Root, error) {
	if err := o.owner(o.dir, o.state, o.errw); err != nil {
		return nil, err
	}
	state, err := os.OpenRoot(o.state)
	if err != nil {
		return nil, fmt.Errorf("the web-data volume: %w", err)
	}
	// It holds the password hash and the TLS key. Best effort: a mounted
	// directory may not be ours to change.
	state.Chmod(".", 0o700)
	return state, nil
}

func serve(ctx context.Context, o options) int {
	fail := func(err error) int {
		fmt.Fprintln(o.errw, "web:", err)
		return 1
	}
	state, err := openState(o)
	if err != nil {
		return fail(err)
	}
	defer state.Close()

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

	stopping, stopUI := context.WithCancel(ctx)
	defer stopUI()
	build := o.newUI
	if build == nil {
		build = func(Startup) (UI, error) { return missingUI{}, nil }
	}
	ui, err := build(Startup{
		Context: stopping, Dir: o.dir, State: state, Code: code,
		Fingerprint: fp, OwnCert: !madeByWeb(cert.Leaf), Version: version, Log: o.errw,
	})
	if err != nil {
		return fail(err)
	}

	ln, err := net.Listen("tcp", o.addr)
	if err != nil {
		ui.Close()
		return fail(err)
	}
	srv := newHTTPServer(ui, cert, o.errw)

	fmt.Fprintf(o.out, "Hearthgate web UI %s%s: listening for HTTPS on port %s\n", version, monitor.TimingNote(), portOf(ln.Addr()))
	if made {
		fmt.Fprintln(o.out, "Made a new self-signed certificate for the web UI.")
	}
	fmt.Fprintf(o.out, "Certificate SHA-256 fingerprint: %s\n", fp)
	fmt.Fprintf(o.out, "Public key pin (curl --pinnedpubkey): %s\n", publicKeyPin(cert.Leaf))
	if codeText != "" {
		printCode(o.out, codeText)
	} else {
		fmt.Fprintln(o.out, "Forgot the password? Run: docker compose exec hearthgate web reset-password")
	}
	if o.ready != nil {
		o.ready(ln.Addr())
	}

	served := make(chan error, 1)
	go func() { served <- srv.ServeTLS(ln, "", "") }()
	select {
	case err = <-served:
	case <-ctx.Done():
		stopUI()
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = srv.Shutdown(shut)
		cancel()
	}
	if cerr := ui.Close(); cerr != nil {
		fmt.Fprintln(o.errw, "web:", cerr)
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fail(err)
	}
	return 0
}

// newHTTPServer sets the timeouts from plan B step 2 (spike S5). HTTP/2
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
	fmt.Fprintln(w, "Open https://<this server>:8484 (or the port set by HEARTHGATE_WEB_PORT), check that the browser shows the fingerprint above, and enter the code to choose a password. The code works once.")
}

func resetPassword(o options) int {
	state, err := openState(o)
	if err != nil {
		fmt.Fprintln(o.errw, "web:", err)
		return 1
	}
	defer state.Close()
	code := &SetupCode{state: state, log: o.out}
	text, err := code.reset()
	if err != nil {
		fmt.Fprintln(o.errw, "web:", err)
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

// missingUI stands in for the server core in a build without it.
type missingUI struct{}

func (missingUI) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "This build of web has no user interface.", http.StatusServiceUnavailable)
}

func (missingUI) Close() error { return nil }

func newErrorLog(w io.Writer) *log.Logger { return log.New(errorLog{w}, "web: ", 0) }

// errorLog drops the TLS handshake errors every browser causes until the
// self-signed certificate is accepted, and anything scanning the LAN.
type errorLog struct{ w io.Writer }

func (e errorLog) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "TLS handshake error") {
		return len(p), nil
	}
	return e.w.Write(p)
}
