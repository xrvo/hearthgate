// Package project holds what the web UI runs: setup and apply, the checks,
// and the edge operations.
//
// Operations report progress by calling a Progress with Events; checks report
// Findings. The web UI shows them on its progress strip and the sampler stores
// them.
package project

import (
	"fmt"
	"time"
)

// Hop is a link on the path from a visitor to a home app. The dashboard's map
// draws one node per hop, and a failing check names the hop it failed at, so
// the map can mark the first broken one.
//
// The zero value, HopNone, is a finding that is not about the path: the
// configuration, or a preflight of the VPS.
type Hop string

// The hops, in path order from the visitor. Produced by the checks and the
// path probe; consumed by the monitor and the pages.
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

// Status is the outcome of one check. The words match what was printed in
// front of each check line ("ok", "warn", "FAIL" for StatusFail, "skip").
// The zero value is not a valid status.
type Status string

const (
	StatusOK   Status = "ok"   // the check passed
	StatusWarn Status = "warn" // it will cause trouble but is not broken now (DNS elsewhere, say)
	StatusFail Status = "fail" // broken now; counts towards "N checks failed"
	StatusSkip Status = "skip" // could not be checked, and why is in Message
)

// Finding is the result of one check.
//
// Produced by the checks, preflight, and the path probe; consumed by the web
// UI (progress strip, Edge page checks, hostname hop checklist, dashboard map)
// and monitor events.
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
	// Message is one line without a trailing newline: what is shown after
	// the status word, e.g. "app.example.com: trusted certificate, expires in
	// 61 days".
	Message string
	// Detail is an optional explanation, usually an error's text, that may
	// run over several lines separated by "\n". It is shown indented under
	// Message. Empty when there is none.
	Detail string
	// Hints are what usually causes a warning or failure and how to fix it,
	// in the order they are shown ("- " is added by the printer, not stored
	// here). Empty for StatusOK.
	Hints []string
}

// EventKind says what an Event reports.
type EventKind string

const (
	// EventStep starts a step: Step and Title are set. A step ends when the
	// next one starts or the operation returns. For checks, steps are the
	// sections shown in bold ("DNS", "Public endpoints", ...).
	EventStep EventKind = "step"
	// EventFinding carries one check result in Finding.
	EventFinding EventKind = "finding"
	// EventLog carries one line of output in Text: a message from the
	// operation itself, or (with Edge set) a line from the edge or ssh.
	EventLog EventKind = "log"
)

// Event is one progress report from an operation in this package: setup,
// apply, edge send, checks, and edge control operations.
//
// Consumed by the web UI's runner, which turns it into the progress strip
// (steps across the top, log lines below).
type Event struct {
	Kind EventKind
	// Step is a short, stable identifier for the step this event belongs to,
	// such as "dns", "push" or "wait-tunnel", set on every event once the
	// first EventStep has been sent. The UI keys the strip on it; it is never
	// shown.
	Step string
	// Title is the step's label for people, set on EventStep only: shown
	// as a section heading, e.g. "Edge (deploy@203.0.113.5)".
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
// keepalive flows.
const MaxHandshakeAge = 3 * time.Minute

// CertificateRenewalWarning is CertificateLate's fallback when a
// certificate's start is unknown: 14 days left.
const CertificateRenewalWarning = 14 * 24 * time.Hour

// CertificateLate reports whether a certificate valid from notBefore to
// notAfter is overdue for renewal at now. Caddy renews with a third of the
// lifetime left, so less than a sixth left means renewal has been failing for
// half of that window (a stopped Caddy, a failed challenge, a rate limit). The
// rule fits any lifetime: Let's Encrypt's 90 (15 days left) or 6 days, Caddy's
// own 12 hours (2 hours left). An expired certificate is late. Without a
// usable notBefore it falls back to CertificateRenewalWarning.
func CertificateLate(notBefore, notAfter, now time.Time) bool {
	left, life := notAfter.Sub(now), notAfter.Sub(notBefore)
	if notBefore.IsZero() || life <= 0 {
		return left < CertificateRenewalWarning
	}
	return left < life/6
}

// CertificateLeft is a certificate's remaining time in words, rounded down:
// days, or hours under two days (Caddy's own certificates last 12 hours).
func CertificateLeft(left time.Duration) string {
	n, unit := int(left.Hours()/24), "day"
	if left < 48*time.Hour {
		n, unit = int(left.Hours()), "hour"
	}
	switch {
	case left <= 0:
		return "no time"
	case n == 0:
		return "less than an hour"
	case n == 1:
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}
