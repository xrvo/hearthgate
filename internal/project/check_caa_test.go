package project

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const testAccount = "https://acme-v02.api.letsencrypt.org/acme/acct/1234567890"

func TestJudgeCAA(t *testing.T) {
	le := "letsencrypt.org; accounturi="
	i := func(v string) CAARecord { return CAARecord{0, "issue", v} }
	for _, c := range []struct {
		name string
		want CAAState
		recs []CAARecord
	}{
		{"none", CAAMissing, nil},
		{"iodef only", CAAMissing, []CAARecord{{0, "iodef", "mailto:a@b"}}},
		{"issuewild only", CAAMissing, []CAARecord{{0, "issuewild", ";"}}},
		{"right", CAARight, []CAARecord{i(le + testAccount)}},
		{"right, critical", CAARight, []CAARecord{{128, "issue", le + testAccount}}},
		{"right, no space", CAARight, []CAARecord{i("letsencrypt.org;accounturi=" + testAccount)}},
		{"right, methods", CAARight, []CAARecord{i(le + testAccount + "; validationmethods=http-01,tls-alpn-01")}},
		{"dns-01 only", CAAUnusable, []CAARecord{i(le + testAccount + "; validationmethods=dns-01")}},
		{"methods twice", CAAUnusable, []CAARecord{i(le + testAccount + "; validationmethods=http-01; validationmethods=http-01")}},
		{"empty methods", CAAUnusable, []CAARecord{i(le + testAccount + "; validationmethods=")}},
		{"plain LE", CAALoose, []CAARecord{i("letsencrypt.org")}},
		{"right and plain", CAALoose, []CAARecord{i(le + testAccount), i("letsencrypt.org")}},
		{"right and other CA", CAALoose, []CAARecord{i(le + testAccount), i("digicert.com")}},
		{"right and other account", CAALoose, []CAARecord{i(le + testAccount), i(le + testAccount + "1")}},
		{"right and nobody", CAARight, []CAARecord{i(le + testAccount), i(";")}},
		{"other account", CAAOtherAccount, []CAARecord{i(le + testAccount + "1")}},
		{"staging account", CAAOtherAccount, []CAARecord{i(le + "https://acme-staging-v02.api.letsencrypt.org/acme/testAccount/1234567890")}},
		{"other CA", CAAOtherAuthority, []CAARecord{i("digicert.com")}},
		{"nobody", CAAOtherAuthority, []CAARecord{i(";")}},
		{"two accounturi", CAAUnusable, []CAARecord{i(le + testAccount + "; accounturi=" + testAccount)}},
		{"comma for semicolon", CAAUnusable, []CAARecord{i("letsencrypt.org; accounturi")}},
		{"space in value", CAAUnusable, []CAARecord{i(le + testAccount + " x")}},
		{"unknown critical", CAAUnusable, []CAARecord{i(le + testAccount), {128, "tbs", "x"}}},
		{"unknown not critical", CAARight, []CAARecord{i(le + testAccount), {0, "tbs", "x"}}},
	} {
		if got, _ := JudgeCAA(c.recs, testAccount); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	if got, _ := JudgeCAA([]CAARecord{i(le + testAccount)}, ""); got != CAAAccountUnknown {
		t.Error(got)
	}
	_, named := JudgeCAA([]CAARecord{i(le + testAccount + "1"), i("digicert.com")}, testAccount)
	if len(named) != 1 || named[0] != testAccount+"1" {
		t.Errorf("named %v", named)
	}
	// What a page shows is cleaned and capped.
	text := CAAText(slices.Repeat([]CAARecord{i("a\x1b[31m\u202e" + strings.Repeat("x", 900))}, 9))
	if len(text) != maxCAAShown+1 || text[maxCAAShown] != "and 3 more" || strings.ContainsAny(text[0], "\x1b\u202e") || len(text[0]) > 3*maxCAAShownRune {
		t.Errorf("text = %q", text)
	}
}

// caaMsg is an answer to app.example.com's CAA question with the records in tail.
func caaMsg(count int, tail ...byte) []byte {
	q, _ := caaQuery(7, "app.example.com", dnsTypeCAA)
	q[2], q[3] = 0x81, 0x80
	q[7] = byte(count)
	return append(q, tail...)
}

func caaRR(owner []byte, typ uint16, data []byte) []byte {
	b := binary.BigEndian.AppendUint16(append([]byte{}, owner...), typ)
	b = append(b, 0, 1, 0, 0, 0, 5)
	return append(binary.BigEndian.AppendUint16(b, uint16(len(data))), data...)
}

func TestParseCAAAnswer(t *testing.T) {
	ptr := []byte{0xc0, 12}
	caa := append([]byte{0, 5}, "issueletsencrypt.org"...)
	recs, end, _, err := parseCAAAnswer(caaMsg(1, caaRR(ptr, dnsTypeCAA, caa)...), 7, "app.example.com")
	if err != nil || end != "app.example.com" || len(recs) != 1 || recs[0].Value != "letsencrypt.org" {
		t.Fatal(recs, end, err)
	}
	// An alias to example.com, by pointer into the question, with its record.
	two := append(caaRR(ptr, dnsTypeCNAME, []byte{0xc0, 16}), caaRR([]byte{0xc0, 16}, dnsTypeCAA, caa)...)
	recs, end, _, err = parseCAAAnswer(caaMsg(2, two...), 7, "app.example.com")
	if err != nil || end != "example.com" || len(recs) != 1 {
		t.Fatal(recs, end, err)
	}
	// A record of a name nobody asked about is ignored.
	recs, _, _, err = parseCAAAnswer(caaMsg(1, caaRR([]byte{0xc0, 16}, dnsTypeCAA, caa)...), 7, "app.example.com")
	if err != nil || len(recs) != 0 {
		t.Fatal(recs, err)
	}
	self := byte(len(caaMsg(0)))
	for name, bad := range map[string][]byte{
		"pointer to itself": caaMsg(1, caaRR([]byte{0xc0, self}, dnsTypeCAA, caa)...),
		"pointer forward":   caaMsg(1, caaRR([]byte{0xc0, self + 4}, dnsTypeCAA, caa)...),
		"loop":              caaMsg(1, append([]byte{1, 'a', 0xc0, self}, caaRR(nil, dnsTypeCAA, caa)...)...),
		"cut":               caaMsg(1, caaRR(ptr, dnsTypeCAA, caa)[:20]...),
		"count too high":    caaMsg(9, caaRR(ptr, dnsTypeCAA, caa)...),
		"tag too long":      caaMsg(1, caaRR(ptr, dnsTypeCAA, []byte{0, 99, 'i'})...),
		"alias loop":        caaMsg(2, append(caaRR(ptr, dnsTypeCNAME, []byte{0xc0, 16}), caaRR([]byte{0xc0, 16}, dnsTypeCNAME, ptr)...)...),
		"empty":             {},
	} {
		if r, _, _, err := parseCAAAnswer(bad, 7, "app.example.com"); err == nil {
			t.Errorf("%s: accepted, %v", name, r)
		}
	}
	if _, _, _, err := parseCAAAnswer(caaMsg(0), 8, "app.example.com"); err == nil {
		t.Error("wrong id accepted")
	}
	if _, _, _, err := parseCAAAnswer(caaMsg(0), 7, "other.example.com"); err == nil {
		t.Error("wrong question accepted")
	}
}

// caaServer answers CAA questions from zone over UDP and TCP: a name's
// records, "CNAME <name>", "SERVFAIL" or "WRONG" (first an answer with
// another ID, then the right one). Over 512 bytes UDP is truncated.
func caaServer(t *testing.T, zone map[string][]string) (server netip.AddrPort, asked func() []string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Skip(err) // the port is taken for TCP
	}
	var mu sync.Mutex
	var log []string
	done := make(chan struct{}, 2)
	answer := func(q []byte, udp bool) []byte {
		mu.Lock()
		defer mu.Unlock()
		name, off, err := readDNSName(q, 12)
		if err != nil {
			t.Error(err)
			return nil
		}
		log = append(log, name)
		out := slices.Clone(q[:off+4])
		out[2], out[3] = 0x81, 0x80
		n := 0
		for _, v := range zone[name] {
			switch to, isAlias := strings.CutPrefix(v, "CNAME "); {
			case v == "SERVFAIL":
				out[3] |= 2
			case v == "WRONG":
			case isAlias:
				q, _ := caaQuery(0, to, dnsTypeCAA)
				out, n = append(out, caaRR([]byte{0xc0, 12}, dnsTypeCNAME, q[12:len(q)-4])...), n+1
			default:
				out, n = append(out, caaRR([]byte{0xc0, 12}, dnsTypeCAA, append([]byte("\x00\x05issue"), v...))...), n+1
			}
		}
		if len(zone[name]) == 0 {
			out[3] |= 3
		}
		if udp && len(out) > 512 {
			out, n = out[:off+4], 0
			out[2] |= 2
		}
		out[7] = byte(n)
		return out
	}
	go func() {
		defer func() { done <- struct{}{} }()
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			a := answer(buf[:n], true)
			if name, _, _ := readDNSName(buf[:n], 12); slices.Contains(zone[name], "WRONG") {
				w := slices.Clone(a)
				w[0]++
				pc.WriteTo(w, from)
				pc.WriteTo([]byte("x"), from)
			}
			pc.WriteTo(a, from)
		}
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var n [2]byte
			io.ReadFull(c, n[:])
			q := make([]byte, binary.BigEndian.Uint16(n[:]))
			io.ReadFull(c, q)
			a := answer(q, false)
			c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
			c.Close()
		}
	}()
	stop := func() { pc.Close(); l.Close() }
	t.Cleanup(stop)
	return netip.MustParseAddrPort(pc.LocalAddr().String()), func() []string {
		stop()
		<-done
		<-done
		return log
	}
}

// How long an answer may be repeated: its records' time to live, or the SOA's
// limit for "no record".
func TestAnswerKeep(t *testing.T) {
	ptr := []byte{0xc0, 12}
	rr := func(typ uint16, ttl uint32, data []byte) []byte {
		b := caaRR(ptr, typ, data)
		binary.BigEndian.PutUint32(b[6:], ttl)
		return b
	}
	caa := rr(dnsTypeCAA, 300, append([]byte{0, 5}, "issueletsencrypt.org"...))
	soa := func(ttl, minimum uint32) []byte {
		return rr(dnsTypeSOA, ttl, binary.BigEndian.AppendUint32(append([]byte{0xc0, 16, 0xc0, 16}, make([]byte, 16)...), minimum))
	}
	authority := func(tail []byte) []byte {
		m := caaMsg(0, tail...)
		m[9] = 1
		return m
	}
	for name, c := range map[string]struct {
		msg  []byte
		want time.Duration
	}{
		"a record":            {caaMsg(1, caa...), 5 * time.Minute},
		"an alias and one":    {caaMsg(2, append(rr(dnsTypeCNAME, 600, []byte{0xc0, 16}), caa...)...), 10 * time.Minute},
		"none, cached before": {authority(soa(1200, 1800)), 20 * time.Minute},
		"none, new":           {authority(soa(3600, 1800)), 30 * time.Minute},
		"a week":              {authority(soa(604800, 604800)), caaMaxKeep},
		"not a time":          {authority(soa(1<<31, 1<<31)), 0},
		"cut SOA":             {authority(soa(3600, 1800)[:30]), 0},
		"short SOA":           {authority(rr(dnsTypeSOA, 3600, []byte{1, 2, 3})), 0},
		"nothing":             {caaMsg(0), 0},
		"empty":               {nil, 0},
	} {
		if got := answerKeep(c.msg); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestLookupCAA(t *testing.T) {
	right := CAAValue(testAccount)
	big := make([]string, 6)
	for i := range big {
		big[i] = "ca.example; pad=" + strings.Repeat("a", 120)
	}
	server, asked := caaServer(t, map[string][]string{
		"app.example.com":    {right},
		"example.com":        {"digicert.com"},
		"alias.example.com":  {"CNAME app.example.com"},
		"bare.example.com":   {"CNAME nothing.example.net"},
		"loop.example.com":   {"CNAME loop2.example.com"},
		"loop2.example.com":  {"CNAME loop.example.com"},
		"broken.example.com": {"SERVFAIL"},
		"big.example.com":    big,
		"wrong.example.com":  {"WRONG", right},
	})
	servers := []netip.AddrPort{server}
	for _, c := range []struct {
		host            string
		name, alias     string // of the records
		hostAlias, fail string
		n               int
	}{
		{host: "app.example.com", name: "app.example.com", n: 1},
		{host: "APP.example.com.", name: "app.example.com", n: 1},
		{host: "a.b.example.com", name: "example.com", n: 1},
		{host: "alias.example.com", name: "alias.example.com", alias: "app.example.com", hostAlias: "app.example.com", n: 1},
		// An alias without records: the hostname's own parent counts, not the alias's.
		{host: "bare.example.com", name: "example.com", hostAlias: "nothing.example.net", n: 1},
		{host: "none.example.org"},
		{host: "big.example.com", name: "big.example.com", n: 6}, // over TCP
		{host: "wrong.example.com", name: "wrong.example.com", n: 1},
		{host: "loop.example.com", fail: "too many CNAMEs"},
		{host: "broken.example.com", fail: "SERVFAIL"}, // not "missing", and not the parent's
	} {
		f, err := lookupCAA(context.Background(), servers, c.host)
		if c.fail != "" {
			if err == nil || !strings.Contains(err.Error(), c.fail) {
				t.Errorf("%s: %v, %v; want %q", c.host, f, err, c.fail)
			}
			continue
		}
		if err != nil || f.Name != c.name || f.Alias != c.alias || f.HostAlias != c.hostAlias || len(f.Records) != c.n || (f.Keep > 0) != (c.n > 0) {
			t.Errorf("%s: %+v, %v", c.host, f, err)
		}
	}
	if log := asked(); slices.Contains(log, "net") || !slices.Contains(log, "org") {
		t.Errorf("asked for %v", log)
	}
	// Nothing answers now: an error in plain words, without addresses.
	if _, err := lookupCAA(context.Background(), servers, "app.example.com"); err == nil || err.Error() != "app.example.com: no answer from the DNS server" {
		t.Errorf("a stopped server: %v", err)
	}
	// The caller's deadline ends it.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := lookupCAA(ctx, servers, "app.example.com"); err == nil {
		t.Error("answered after its deadline")
	}
}

// The longest tags a record can hold are read, not wrapped around: 2 plus the
// length byte must not be computed in a byte.
func TestReadCAALongTag(t *testing.T) {
	for _, n := range []int{1, 253, 254, 255} {
		tag := strings.Repeat("a", n)
		got, err := readCAA(append([]byte{0, byte(n)}, tag+"v"...))
		if err != nil || got.Tag != tag || got.Value != "v" {
			t.Errorf("a tag of %d bytes: got %d bytes, value %q, %v", n, len(got.Tag), got.Value, err)
		}
		if _, err := readCAA(append([]byte{0, byte(n)}, tag[1:]...)); err == nil {
			t.Errorf("a tag cut short of %d bytes was accepted", n)
		}
	}
}
