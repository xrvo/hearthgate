package project

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/xrvo/hearthgate/internal/config"
)

// stubLookup answers from records and fails for any other name.
func stubLookup(records map[string][]string) Lookup {
	return func(_ context.Context, host string) ([]string, error) {
		if addrs, ok := records[host]; ok {
			return addrs, nil
		}
		return nil, errors.New("no such host")
	}
}

func parse(t *testing.T, text string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestCheckHostnameDNS(t *testing.T) {
	lookup := stubLookup(map[string][]string{
		"a.example.net":   {"198.51.100.7"},
		"b.example.net":   {"198.51.100.99", "198.51.100.7"},
		"c.example.net":   {"::ffff:198.51.100.7", "2001:db8::1"},
		"vps.example.net": {"198.51.100.7", "2001:db8::7", "198.51.100.7"},
		"e.example.net":   {},
	})
	ctx := context.Background()

	a, f := CheckHostnameDNS(ctx, lookup, "198.51.100.7", config.CALetsEncrypt, "a.example.net")
	if !a.AtEdge() || f.Status != StatusOK || f.Hop != HopDNS || f.Hostname != "a.example.net" || len(f.Hints) != 0 ||
		f.Message != "DNS: a.example.net points at the edge" {
		t.Errorf("at the edge: %+v, %+v", a, f)
	}

	a, f = CheckHostnameDNS(ctx, lookup, "198.51.100.7", config.CALetsEncrypt, "b.example.net")
	if a.AtEdge() || !a.Resolves() || strings.Join(a.Stray, ",") != "198.51.100.99" || f.Status != StatusWarn ||
		f.Message != "DNS: b.example.net resolves to 198.51.100.99, which is not the edge (198.51.100.7)" || len(f.Hints) != 2 {
		t.Errorf("elsewhere: %+v, %+v", a, f)
	}

	a, f = CheckHostnameDNS(ctx, lookup, "198.51.100.7", config.CALetsEncrypt, "c.example.net")
	if strings.Join(a.Addrs, ",") != "198.51.100.7,2001:db8::1" || strings.Join(a.Stray, ",") != "2001:db8::1" ||
		len(f.Hints) != 3 || !strings.Contains(f.Hints[2], "remove its AAAA (IPv6) record") {
		t.Errorf("stray IPv6, addresses unmapped: %+v, %+v", a, f)
	}

	// An edge with IPv6 of its own: a stray IPv6 address is just elsewhere.
	a, f = CheckHostnameDNS(ctx, lookup, "vps.example.net", config.CALetsEncrypt, "c.example.net")
	if strings.Join(a.Edge, ",") != "198.51.100.7,2001:db8::7" || len(f.Hints) != 2 {
		t.Errorf("edge by name: %+v, %+v", a, f)
	}

	for _, host := range []string{"d.example.net", "e.example.net"} {
		a, f = CheckHostnameDNS(ctx, lookup, "198.51.100.7", config.CALetsEncrypt, host)
		if a.Resolves() || a.Err == nil || a.Addrs != nil || f.Status != StatusWarn ||
			f.Message != "DNS: "+host+" does not resolve yet; a certificate cannot be issued for it until it does" ||
			f.Hints[0] != "create a DNS record for "+host+" pointing at 198.51.100.7" {
			t.Errorf("missing %s: %+v, %+v", host, a, f)
		}
	}
	_, f = CheckHostnameDNS(ctx, lookup, "198.51.100.7", config.CAInternal, "d.example.net")
	if !strings.HasSuffix(f.Message, "visitors cannot reach it by name until it does") {
		t.Errorf("missing, internal CA: %s", f.Message)
	}

	// An edge that does not resolve: the hostname's answer is still there.
	a, f = CheckHostnameDNS(ctx, lookup, "gone.example.net", config.CALetsEncrypt, "a.example.net")
	if strings.Join(a.Addrs, ",") != "198.51.100.7" || a.Edge != nil || a.AtEdge() || f.Status != StatusWarn ||
		f.Hostname != "" || !strings.Contains(f.Message, "edge.address gone.example.net does not resolve") {
		t.Errorf("unresolvable edge: %+v, %+v", a, f)
	}
	if f := a.Finding(config.CALetsEncrypt); f.Status != StatusSkip {
		t.Errorf("an answer with no edge to compare with: %+v", f)
	}
}

func TestCheckDNS(t *testing.T) {
	cfg := parse(t, "edge: {address: vps.example.net}\npublish: {a.example.net: app:80, b.example.net: app:80}\n")
	lookup := stubLookup(map[string][]string{
		"vps.example.net": {"198.51.100.7"},
		"a.example.net":   {"198.51.100.7"},
	})
	var streamed []Finding
	got := CheckDNS(context.Background(), lookup, cfg, func(f Finding) { streamed = append(streamed, f) })
	if len(got) != 2 || len(streamed) != 2 || got[0].Hostname != "a.example.net" || got[0].Status != StatusOK ||
		got[1].Hostname != "b.example.net" || got[1].Status != StatusWarn || streamed[1].Message != got[1].Message {
		t.Errorf("findings = %+v, streamed = %+v", got, streamed)
	}

	got = CheckDNS(context.Background(), stubLookup(nil), cfg, nil)
	if len(got) != 1 || got[0].Status != StatusWarn || got[0].Hop != HopDNS || !strings.Contains(got[0].Message, "edge.address vps.example.net does not resolve") {
		t.Errorf("unresolvable edge: %+v", got)
	}
}

func TestFindingsTo(t *testing.T) {
	var got []Event
	on := FindingsTo(func(e Event) { got = append(got, e) }, "dns")
	on(Finding{Hop: HopDNS, Status: StatusOK, Message: "one"})
	on(Finding{Hop: HopDNS, Status: StatusWarn, Message: "two"})
	if len(got) != 2 || got[0].Kind != EventFinding || got[0].Step != "dns" || got[0].Finding.Message != "one" || got[1].Finding.Message != "two" {
		t.Errorf("events = %+v", got)
	}
	FindingsTo(nil, "dns")(Finding{}) // a nil Progress drops it
}
