package project

import "testing"

func TestProgressEmit(t *testing.T) {
	var nothing Progress
	nothing.Emit(Event{Kind: EventLog, Text: "dropped"}) // must not panic

	var got []Event
	p := Progress(func(e Event) { got = append(got, e) })
	p.Emit(Event{Kind: EventStep, Step: "dns", Title: "DNS"})
	p.Emit(Event{Kind: EventFinding, Step: "dns", Finding: &Finding{Hop: HopDNS, Status: StatusWarn}})
	if len(got) != 2 || got[1].Finding.Hop != HopDNS {
		t.Fatalf("got %+v", got)
	}
}

func TestHopsInPathOrder(t *testing.T) {
	h := Hops()
	want := []Hop{HopDNS, HopEdge, HopTunnel, HopGateway, HopCertificate, HopApp}
	if len(h) != len(want) {
		t.Fatalf("Hops = %v", h)
	}
	for i := range want {
		if h[i] != want[i] {
			t.Fatalf("Hops = %v, want %v", h, want)
		}
	}
	h[0] = HopApp
	if Hops()[0] != HopDNS {
		t.Fatal("Hops shares its slice")
	}
}
