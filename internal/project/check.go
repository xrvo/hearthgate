package project

// The check*.go files hold the checks of `ctl check` and deploy's preflight
// (ticket R2), as functions that return Findings instead of printing them:
//
//   - check_dns.go: does each hostname resolve to the edge (CheckDNS, and
//     CheckHostnameDNS for one hostname);
//   - check_tls.go: does each hostname answer through the edge with a valid
//     certificate (CheckEndpoints, CheckTLS, and the classification
//     TLSFailure and CertificateFinding that M5's probe reuses, and
//     AppFailure, which only the probe makes);
//   - check_edge.go: the checks run over ssh (PreflightEdge, ProbeHome) and
//     the tunnel's handshake age and hints.
//
// The functions that check a whole configuration also pass each Finding, as
// it is made, to an optional onFinding callback, so ctl can print a line as
// soon as its check is done; FindingsTo turns a Progress into one.

// Commands and pointers the hints name. cmd/ctl prints the same ones in its
// own messages (cmdUp in ui.go, pushCommand in guard.go).
const (
	composeUp = "docker compose up -d"
	ctlPush   = "docker compose run --rm ctl push"
	caddyLogs = "the gateway's log says more: docker compose logs caddy"
)

// FindingsTo returns an onFinding callback that sends each Finding to p as
// an EventFinding of the given step. p may be nil.
func FindingsTo(p Progress, step string) func(Finding) {
	return func(f Finding) {
		p.Emit(Event{Kind: EventFinding, Step: step, Finding: &f})
	}
}

// findings collects the Findings of one check and passes each to onFinding,
// when it is set, as it is added.
type findings struct {
	list      []Finding
	onFinding func(Finding)
}

func (fs *findings) add(f Finding) {
	fs.list = append(fs.list, f)
	if fs.onFinding != nil {
		fs.onFinding(f)
	}
}
