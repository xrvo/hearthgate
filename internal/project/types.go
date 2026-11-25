// Package project holds what ctl and the web UI share: the config model, init
// and apply, the checks, and the edge operations (plan B step 1, tickets
// R1–R3).
//
// This file is the contract those tickets and their consumers build against
// (ticket C0). Operations report progress by calling a Progress with Events;
// checks report Findings. ctl prints both exactly as it prints today; the web
// UI shows them on its progress strip (P1) and the sampler stores them (M5).
package project

import "time"

// Hop is a link on the path from a visitor to a home app. The dashboard's map
// (B11) draws one node per hop, and a failing check names the hop it failed
// at, so the map can mark the first broken one.
//
// The zero value, HopNone, is a finding that is not about the path: the
// configuration, or a preflight of the VPS.
type Hop string

// The hops, in path order from the visitor. Produced by R2's checks and M5's
// probe; consumed by M2 (events), V2 (MapState) and the pages.
const (
	HopNone        Hop = ""
	HopDNS         Hop = "dns"         // the hostname resolves to the edge
	HopEdge        Hop = "edge"        // the edge's public port accepts a connection
	HopTunnel      Hop = "tunnel"      // the WireGuard tunnel between edge and home is up
	HopGateway     Hop = "gateway"     // the home gateway (Caddy) answers TLS through the tunnel
	HopCertificate Hop = "certificate" // the certificate it presents is valid for the hostname
	HopApp         Hop = "app"         // the app behind Caddy answers (not 502 or 504)
)

// Hops returns the hops in path order, HopNone excluded, in a new slice.
func Hops() []Hop {
	return []Hop{HopDNS, HopEdge, HopTunnel, HopGateway, HopCertificate, HopApp}
}

// Status is the outcome of one check. The words match what ctl prints in
// front of each check line ("ok", "warn", "FAIL" for StatusFail, "skip").
// The zero value is not a valid status.
type Status string

const (
	StatusOK   Status = "ok"   // the check passed
	StatusWarn Status = "warn" // it will cause trouble but is not broken now (DNS elsewhere, say)
	StatusFail Status = "fail" // broken now; counts towards ctl's "N checks failed"
	StatusSkip Status = "skip" // could not be checked, and why is in Message
)

// Finding is the result of one check, as one line of `ctl check` prints it.
//
// Produced by R2 (check, status, deploy's preflight), and by M5 for the
// probe's failing hop. Consumed by ctl's printer, P1 (progress strip, Review),
// P4 (Edge page checks), P5 (the hostname page's hop checklist), V2 (the map
// names the first broken hop with Hints[0]) and M2 (events carry the hop).
//
// A Finding is a plain value; copy it freely. Message, Detail and Hints may
// hold text that came from the edge or from ssh, so consumers show them only
// as escaped text (html/template does) and never parse them.
type Finding struct {
	Hop    Hop
	Status Status
	// Hostname is the published hostname the finding is about, or "" when it
	// is about the whole setup (configuration, tunnel, edge containers).
	Hostname string
	// Message is one line without a trailing newline: what ctl prints after
	// the status word, e.g. "app.example.com: trusted certificate, expires in
	// 61 days".
	Message string
	// Detail is an optional explanation, usually an error's text, that may
	// run over several lines separated by "\n". ctl prints it indented under
	// Message. Empty when there is none.
	Detail string
	// Hints are what usually causes a warning or failure and how to fix it,
	// in the order ctl prints them ("- " is added by the printer, not stored
	// here). Empty for StatusOK.
	Hints []string
}

// EventKind says what an Event reports.
type EventKind string

const (
	// EventStep starts a step: Step and Title are set. A step ends when the
	// next one starts or the operation returns. For checks, steps are the
	// sections ctl prints in bold ("DNS", "Public endpoints", ...).
	EventStep EventKind = "step"
	// EventFinding carries one check result in Finding.
	EventFinding EventKind = "finding"
	// EventLog carries one line of output in Text: a message from the
	// operation itself, or (with Edge set) a line from the edge or ssh.
	EventLog EventKind = "log"
)

// Event is one progress report from an operation in this package: init,
// apply, push, deploy, check, rotate, the edge operations (R1–R3).
//
// Consumed by ctl, which prints it, and by P1's runner, which turns it into
// the progress strip (steps across the top, log lines "on demand" below).
type Event struct {
	Kind EventKind
	// Step is a short, stable identifier for the step this event belongs to,
	// such as "dns", "push" or "wait-tunnel", set on every event once the
	// first EventStep has been sent. P1 keys the strip on it; it is never
	// shown.
	Step string
	// Title is the step's label for people, set on EventStep only: what ctl
	// prints as a section heading, e.g. "Edge (deploy@203.0.113.5)".
	Title string
	// Text is one line without a trailing newline, set on EventLog only.
	Text string
	// Edge is set on EventLog when Text came from the edge or ssh. Such text
	// is attacker-controlled: producers pass it through remote.Clean, and
	// consumers still show it only escaped and length-capped, never parse it.
	Edge bool
	// Finding is set on EventFinding only.
	Finding *Finding
}

// Progress receives an operation's Events. Operations call it synchronously
// from the goroutine they run on, in order, and never concurrently, so an
// implementation needs no locking of its own for one operation; it should
// return quickly, because the operation waits for it. Operations accept a nil
// Progress and send nothing to it: call through Emit rather than directly.
type Progress func(Event)

// Emit sends e to p, doing nothing when p is nil.
func (p Progress) Emit(e Event) {
	if p != nil {
		p(e)
	}
}

// MaxHandshakeAge is the oldest a WireGuard handshake can be while the tunnel
// counts as up: WireGuard renews every two minutes while the 25 second
// keepalive flows. R2 replaces cmd/ctl's private maxHandshakeAge with this;
// M2, M3, V2 and M6 judge the tunnel hop by it.
const MaxHandshakeAge = 3 * time.Minute

// CertificateRenewalWarning is how close to expiry a trusted certificate must
// be for `ctl check` to fail it as "not renewed" (14 days). R2 uses it in
// place of the literal in check.go; M2 raises "certificate not renewing" at
// the same point (B7).
const CertificateRenewalWarning = 14 * 24 * time.Hour
