package monitor_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/monitor"
	"github.com/xrvo/hearthgate/internal/monitor/fake"
	"github.com/xrvo/hearthgate/internal/project"
)

const evHost = "app.example.com"

var (
	leCfg       = &config.Settings{TLS: config.TLSSettings{CA: config.CALetsEncrypt}}
	internalCfg = &config.Settings{TLS: config.TLSSettings{CA: config.CAInternal}}
	evExpiry    = t0.Add(60 * 24 * time.Hour)
)

func newDetector() (*monitor.EventDetector, *fake.Store) {
	st := &fake.Store{}
	return monitor.NewEventDetector(st), st
}

func allEvents(st monitor.Reader) []monitor.Event {
	return st.Events(time.Time{}, t0.Add(10000*time.Hour))
}

func kinds(ev []monitor.Event) string {
	var out []string
	for _, e := range ev {
		out = append(out, string(e.Kind))
	}
	return fmt.Sprint(out)
}

var gatewayFail = &project.Finding{
	Hop: project.HopGateway, Status: project.StatusFail, Hostname: evHost,
	Message: evHost + ": no TLS answer came back through the edge",
}

// probe is sample i (one a minute) of evHost: up or down, with the usual
// certificate and DNS answer.
func probe(i int, up bool) monitor.ProbeSample {
	s := monitor.ProbeSample{
		Hostname: evHost, At: t0.Add(time.Duration(i) * time.Minute), Up: up,
		DNS: monitor.DNSEdge, DNSAddrs: []string{"203.0.113.10"}, CertExpiry: evExpiry,
	}
	if !up {
		s.Finding = gatewayFail
		s.CertExpiry = time.Time{}
	}
	return s
}

func feed(d *monitor.EventDetector, cfg *config.Settings, ups ...bool) {
	for i, up := range ups {
		d.Probe(cfg, probe(i, up))
	}
}

func TestEventsOneFailedProbeMakesNoIncident(t *testing.T) {
	d, st := newDetector()
	feed(d, leCfg, true, true, false, true, true, false, true)
	if ev := allEvents(st); len(ev) != 0 {
		t.Fatalf("events %s, want none", kinds(ev))
	}
}

func TestEventsDownAndUp(t *testing.T) {
	d, st := newDetector()
	feed(d, leCfg, true, true, false, false, false, true, false, true, true)
	ev := allEvents(st)
	if got := kinds(ev); got != "[hostname.down hostname.up]" {
		t.Fatalf("events %s", got)
	}
	down := ev[0]
	if !down.At.Equal(t0.Add(2*time.Minute)) || down.Hostname != evHost || down.Hop != project.HopGateway || down.Message != gatewayFail.Message {
		t.Errorf("down event %+v", down)
	}
	if !ev[1].At.Equal(t0.Add(7 * time.Minute)) {
		t.Errorf("up event at %v, want the first of the two good samples", ev[1].At)
	}
}

func TestEventsFlappingMakesNoStorm(t *testing.T) {
	d, st := newDetector()
	ups := []bool{true, true}
	for i := range 60 {
		ups = append(ups, i%2 == 0)
	}
	feed(d, leCfg, ups...)
	if ev := allEvents(st); len(ev) != 0 {
		t.Fatalf("flapping made %d events: %s", len(ev), kinds(ev))
	}

	// Tunnel: alternating up and down probes.
	for i := range 40 {
		g := monitor.GatewaySample{At: t0.Add(time.Duration(i) * 15 * time.Second), Status: monitor.TunnelUp}
		if i%2 == 1 && i > 2 {
			g.Status = monitor.TunnelDown
		}
		d.Gateway(g)
	}
	if ev := allEvents(st); len(ev) != 0 {
		t.Fatalf("a flapping tunnel made %d events: %s", len(ev), kinds(ev))
	}
}

func TestEventsDownAtStart(t *testing.T) {
	d, st := newDetector()
	feed(d, leCfg, false, false, false)
	if got := kinds(allEvents(st)); got != "[hostname.down]" {
		t.Fatalf("events %s, want one hostname.down", got)
	}
}

func TestEventsResumeAvoidsRepeats(t *testing.T) {
	d, st := newDetector()
	d.Resume([]monitor.Event{
		{At: t0.Add(-time.Hour), Kind: monitor.EventHostnameDown, Hostname: evHost},
		{At: t0.Add(-time.Hour), Kind: monitor.EventTunnelDown},
	})
	feed(d, leCfg, false, false, false, true, true)
	for i := range 3 {
		d.Gateway(monitor.GatewaySample{At: t0.Add(time.Duration(i) * time.Minute), Status: monitor.TunnelDown})
	}
	if got := kinds(allEvents(st)); got != "[hostname.up]" {
		t.Fatalf("events %s, want only hostname.up", got)
	}
}

func TestEventsTunnel(t *testing.T) {
	d, st := newDetector()
	gw := func(i int, st monitor.TunnelStatus) monitor.GatewaySample {
		return monitor.GatewaySample{At: t0.Add(time.Duration(i) * 15 * time.Second), Status: st}
	}
	up, old, down, none := monitor.TunnelUp, monitor.TunnelOldFiles, monitor.TunnelDown, monitor.TunnelNoInterface
	for i, st := range []monitor.TunnelStatus{up, old, down, up, down, none, down, old, up} {
		d.Gateway(gw(i, st))
	}
	ev := allEvents(st)
	if got := kinds(ev); got != "[tunnel.down tunnel.up]" {
		t.Fatalf("events %s", got)
	}
	if !ev[0].At.Equal(gw(4, down).At) {
		t.Errorf("tunnel.down at %v, want %v", ev[0].At, gw(4, down).At)
	}
}

func TestEventsCertificateRenewed(t *testing.T) {
	d, st := newDetector()
	renewed := evExpiry.Add(60 * 24 * time.Hour)
	at := func(i int, expiry time.Time, f *project.Finding) monitor.ProbeSample {
		s := probe(i, true)
		s.CertExpiry, s.Finding = expiry, f
		return s
	}
	wrongCert := &project.Finding{Hop: project.HopCertificate, Status: project.StatusFail, Hostname: evHost}
	for _, s := range []monitor.ProbeSample{
		at(0, evExpiry, nil),
		at(1, evExpiry, nil),
		at(2, renewed, nil), // one sample: not yet
		at(3, evExpiry, nil),
		at(4, t0.Add(500*24*time.Hour), wrongCert), // someone else's certificate
		at(5, t0.Add(500*24*time.Hour), wrongCert),
		at(6, renewed, nil),
		at(7, renewed, nil),
		at(8, renewed, nil),
	} {
		d.Probe(leCfg, s)
	}
	ev := allEvents(st)
	if got := kinds(ev); got != "[certificate.renewed]" {
		t.Fatalf("events %s, want one certificate.renewed", got)
	}
	if e := ev[0]; !e.Expiry.Equal(renewed) || e.Hostname != evHost || !e.At.Equal(t0.Add(6*time.Minute)) {
		t.Errorf("renewed event %+v", e)
	}

	// tls.ca internal renews short-lived certificates all the time.
	d, st = newDetector()
	for i, e := range []time.Time{t0.Add(12 * time.Hour), t0.Add(12 * time.Hour), t0.Add(20 * time.Hour), t0.Add(20 * time.Hour)} {
		d.Probe(internalCfg, at(i, e, nil))
	}
	if ev := allEvents(st); len(ev) != 0 {
		t.Errorf("internal CA made events %s", kinds(ev))
	}
}

func TestEventsCertificateNotRenewing(t *testing.T) {
	d, st := newDetector()
	soon := t0.Add(10 * 24 * time.Hour)
	for i := range 10 {
		s := probe(i, true)
		s.CertExpiry = soon
		d.Probe(leCfg, s)
	}
	ev := allEvents(st)
	if got := kinds(ev); got != "[certificate.not_renewing]" {
		t.Fatalf("events %s, want one certificate.not_renewing", got)
	}
	if !ev[0].Expiry.Equal(soon) {
		t.Errorf("expiry %v, want %v", ev[0].Expiry, soon)
	}

	// After a restart, Resume keeps it from being reported again.
	d2, st2 := newDetector()
	d2.Resume(ev)
	for i := range 3 {
		s := probe(i, true)
		s.CertExpiry = soon
		d2.Probe(leCfg, s)
	}
	if ev := allEvents(st2); len(ev) != 0 {
		t.Errorf("after Resume: events %s", kinds(ev))
	}

	// Certificate checks don't warn for staging or internal certificates.
	for _, cfg := range []*config.Settings{internalCfg, {TLS: config.TLSSettings{CA: config.CALetsEncryptStaging}}} {
		d, st := newDetector()
		for i := range 3 {
			s := probe(i, true)
			s.CertExpiry = soon
			d.Probe(cfg, s)
		}
		if ev := allEvents(st); len(ev) != 0 {
			t.Errorf("%s: events %s", cfg.TLS.CA, kinds(ev))
		}
	}
}

func TestEventsDNSChanged(t *testing.T) {
	d, st := newDetector()
	dns := func(i int, r monitor.DNSResult, addrs ...string) monitor.ProbeSample {
		s := probe(i, true)
		s.DNS, s.DNSAddrs = r, addrs
		return s
	}
	for _, s := range []monitor.ProbeSample{
		dns(0, monitor.DNSEdge, "203.0.113.10"),
		dns(1, monitor.DNSEdge, "203.0.113.10"),
		dns(2, monitor.DNSMissing), // one failed lookup
		dns(3, monitor.DNSUnknown), // not looked up
		dns(4, monitor.DNSEdge, "203.0.113.10"),
		dns(5, monitor.DNSElsewhere, "198.51.100.7"),
		dns(6, monitor.DNSElsewhere, "198.51.100.7"),
		dns(7, monitor.DNSMissing),
		dns(8, monitor.DNSMissing),
	} {
		d.Probe(leCfg, s)
	}
	ev := allEvents(st)
	if got := kinds(ev); got != "[dns.changed dns.changed]" {
		t.Fatalf("events %s", got)
	}
	if !slices.Equal(ev[0].Addrs, []string{"198.51.100.7"}) || ev[1].Addrs != nil {
		t.Errorf("addrs %v then %v", ev[0].Addrs, ev[1].Addrs)
	}
}

func TestEventsIgnoreOldAndUnusableSamples(t *testing.T) {
	d, st := newDetector()
	feed(d, leCfg, true, true)
	old := probe(-5, false)
	d.Probe(leCfg, old)
	d.Probe(leCfg, old)
	d.Probe(leCfg, monitor.ProbeSample{At: t0.Add(time.Hour)}) // no hostname
	d.Probe(leCfg, monitor.ProbeSample{At: t0.Add(time.Hour)})
	if ev := allEvents(st); len(ev) != 0 {
		t.Fatalf("events %s", kinds(ev))
	}

	// Retain forgets a hostname: published again, it starts over.
	d.Retain(nil)
	d.Probe(leCfg, probe(10, true))
	d.Probe(leCfg, probe(11, false))
	if ev := allEvents(st); len(ev) != 0 {
		t.Fatalf("after Retain: events %s", kinds(ev))
	}
}

func TestEventsPersistWithStore(t *testing.T) {
	dir := t.TempDir()
	clk := fake.NewClock(t0.Add(time.Hour))
	s, _ := newStore(t, dir, clk)
	d := monitor.NewEventDetector(s)
	feed(d, leCfg, true, true, false, false)
	d.Gateway(monitor.GatewaySample{At: t0, Status: monitor.TunnelDown})
	d.Gateway(monitor.GatewaySample{At: t0.Add(time.Minute), Status: monitor.TunnelDown})
	want := s.Events(time.Time{}, t0.Add(2*time.Hour))
	if got := kinds(want); got != "[tunnel.down hostname.down]" {
		t.Fatalf("events %s", got)
	}
	if err := s.Save(); err != nil {
		t.Fatal(err)
	}
	back, l := newStore(t, dir, clk)
	if err := back.LoadError(); err != nil {
		t.Fatalf("load: %v (log: %s)", err, l)
	}
	got := back.Events(time.Time{}, t0.Add(2*time.Hour))
	if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
		t.Fatalf("after reload:\n%+v\nwant\n%+v", got, want)
	}

	// A detector resumed from the reloaded events repeats none of them.
	d2 := monitor.NewEventDetector(back)
	d2.Resume(got)
	for i := 4; i < 7; i++ {
		d2.Probe(leCfg, probe(i, false))
	}
	if n := len(back.Events(time.Time{}, t0.Add(2*time.Hour))); n != len(want) {
		t.Errorf("resumed detector added %d events", n-len(want))
	}
}

func TestEventsResetReemitsOngoingIncidents(t *testing.T) {
	d, st := newDetector()
	soon := t0.Add(10 * 24 * time.Hour)

	// Put hostname down, tunnel down, and notify a late certificate on another host.
	feed(d, leCfg, false, false)
	d.Gateway(monitor.GatewaySample{At: t0, Status: monitor.TunnelDown})
	d.Gateway(monitor.GatewaySample{At: t0.Add(time.Minute), Status: monitor.TunnelDown})
	for i := range 2 {
		s := probe(i, true)
		s.Hostname = "cert.example.com"
		s.CertExpiry = soon
		d.Probe(leCfg, s)
	}
	if got := kinds(allEvents(st)); got != "[hostname.down tunnel.down certificate.not_renewing]" {
		t.Fatalf("before reset: %s", got)
	}

	// Clearing the store and resetting the detector causes ongoing incidents
	// (even with fresh or earlier timestamps) to be emitted into the new history.
	st.Reset()
	d.Reset()

	d.Probe(leCfg, probe(2, false))
	d.Probe(leCfg, probe(3, false))
	d.Gateway(monitor.GatewaySample{At: t0.Add(2 * time.Minute), Status: monitor.TunnelDown})
	d.Gateway(monitor.GatewaySample{At: t0.Add(3 * time.Minute), Status: monitor.TunnelDown})
	for i := 2; i < 4; i++ {
		s := probe(i, true)
		s.Hostname = "cert.example.com"
		s.CertExpiry = soon
		d.Probe(leCfg, s)
	}
	if got := kinds(allEvents(st)); got != "[hostname.down tunnel.down certificate.not_renewing]" {
		t.Fatalf("after reset: %s", got)
	}
}
