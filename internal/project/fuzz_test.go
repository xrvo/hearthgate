package project

import (
	"bytes"
	"math"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/xrvo/hearthgate/internal/config"
)

func FuzzParseAgentCheck(f *testing.F) {
	agents := []config.EdgeAgent{
		{Name: "node", Target: config.Target{Host: config.HostTarget, Port: 9100}, Port: 45800},
		{Name: "cadvisor", Target: config.Target{Host: "cadvisor", Port: 8080}, Port: 45801},
		{Name: "metrics", Target: config.Target{Host: "app-metrics", Port: 9090}, Port: 45802},
	}

	f.Add("45800 open\n45801 timeout\n45802 closed\n")
	f.Add("45800 noname\n45801 open\n")
	f.Add("45800 open\n45800 closed\n")
	f.Add("45800 hacked\n99999 open\n045800 open\n+45800 open\n45800 open extra\n")
	f.Add("\x1b[31m45800 open\x1b[0m\r\n\x0045801 closed\n")
	f.Add(strings.Repeat("x\n", AgentCheckMaxOutput/2+10) + "45800 open\n")
	f.Add("")

	f.Fuzz(func(t *testing.T, out string) {
		res := ParseAgentCheck(out, agents)
		if len(res) != len(agents) {
			t.Fatalf("ParseAgentCheck returned %d results, want %d", len(res), len(agents))
		}
		for i, r := range res {
			if r.Name != agents[i].Name || r.Port != agents[i].Port {
				t.Fatalf("result[%d] = (%q, %d), want (%q, %d)", i, r.Name, r.Port, agents[i].Name, agents[i].Port)
			}
			switch r.Reach {
			case AgentUnchecked, AgentReachable, AgentNoName, AgentPortClosed, AgentTimedOut:
			default:
				t.Fatalf("invalid AgentReach %q", r.Reach)
			}
			_ = r.Why()
			_ = r.FirewallRule()
			_ = r.UFWRule()
		}
		if fs := AgentFindings(res); len(fs) != len(agents) {
			t.Fatalf("AgentFindings returned %d findings, want %d", len(fs), len(agents))
		}
		if empty := ParseAgentCheck(out, nil); len(empty) != 0 {
			t.Fatalf("ParseAgentCheck(nil) returned %d results", len(empty))
		}
		detail := EdgeDetail(out)
		if lines := strings.Split(detail, "\n"); len(lines) > maxDetailLines+1 {
			t.Fatalf("EdgeDetail returned %d lines, cap %d+1", len(lines), maxDetailLines)
		}
		for _, r := range detail {
			if r != '\n' && r != '\t' && (r < 0x20 || r == 0x7f) {
				t.Fatalf("EdgeDetail kept control char %U", r)
			}
		}
	})
}

func FuzzParseEdgeQuery(f *testing.F) {
	f.Add(`::files
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  compose.yml
::running
wireguard
nginx
::tunnel
abc123=	1700000000
now
1700000010
::containers
wireguard true 2026-12-06T10:00:00Z 0 lscr.io/linuxserver/wireguard:1.0.20250521
nginx true 2026-12-06T10:00:01Z 2 nginx:1.30-alpine
::loadavg
0.12 0.34 0.56 1/234 5678
::meminfo
MemTotal:        2048000 kB
MemAvailable:    1024000 kB
::df
Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/vda1         20971520   5242880  15728640      25% /
`)
	f.Add("::absent\n")
	f.Add(`::docker
27.5.1
::compose
2.32.4
::running
wireguard
nginx
::listen
tcp 0.0.0.0:443
tcp [::]:80
udp 0.0.0.0:51820
`)
	f.Add("443 open\n80 open\n22 closed\n45899 closed\n")
	f.Add(`::files
ZZZZ not-hex
::running
evil-service
::containers
evil true 2026-12-06T10:00:00Z 0 img:1
nginx maybe 0001-01-01T00:00:00Z -5 <script>
wireguard true 2026-12-06T10:00:00Z 99999999999 nginx;rm
::loadavg
NaN Inf -1.0
::meminfo
MemTotal: 99999999999999999999999 kB
MemAvailable: 99999999999999999999999 kB
::df
Filesystem 1024-blocks Used Available Capacity Mounted
/dev/vda1 100 50 200 50% /
`)
	f.Add("\x1b[31m::tunnel\x1b[0m\r\n\x00now\n-9223372036854775808\n")
	f.Add("")

	f.Fuzz(func(t *testing.T, out string) {
		st := ParseEdgeState(out)
		if st == nil || st.Files == nil || st.Running == nil {
			t.Fatal("ParseEdgeState returned nil state or map")
		}
		if !st.Installed {
			if len(st.Files) != 0 || len(st.Running) != 0 || len(st.Containers) != 0 || st.HasLoad || st.HasMem || st.HasDisk {
				t.Fatalf("absent EdgeState carries data: %+v", st)
			}
		}
		for svc := range st.Running {
			if !slices.Contains(EdgeServices, svc) {
				t.Fatalf("ParseEdgeState accepted unknown running service %q", svc)
			}
		}
		for path, sum := range st.Files {
			if !isHex(sum) {
				t.Fatalf("ParseEdgeState accepted non-hex checksum %q for %q", sum, path)
			}
		}
		if len(st.Containers) > len(EdgeServices) {
			t.Fatalf("ParseEdgeState returned %d containers, max %d", len(st.Containers), len(EdgeServices))
		}
		seenSvc := map[string]bool{}
		for _, c := range st.Containers {
			if !slices.Contains(EdgeServices, c.Service) {
				t.Fatalf("ParseEdgeState accepted unknown container service %q", c.Service)
			}
			if seenSvc[c.Service] {
				t.Fatalf("ParseEdgeState duplicated container service %q", c.Service)
			}
			seenSvc[c.Service] = true
			if c.Restarts < 0 || c.Restarts > MaxRestarts {
				t.Fatalf("ParseEdgeState accepted out-of-range restarts %d", c.Restarts)
			}
			if c.Image != "" && !reImage.MatchString(c.Image) {
				t.Fatalf("ParseEdgeState accepted invalid image %q", c.Image)
			}
		}
		if st.HasLoad {
			for i, v := range st.Load {
				if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > MaxLoad {
					t.Fatalf("ParseEdgeState accepted out-of-range load[%d] = %v", i, v)
				}
			}
		}
		if st.HasMem && st.MemAvailable > st.MemTotal {
			t.Fatalf("ParseEdgeState accepted MemAvailable %d > MemTotal %d", st.MemAvailable, st.MemTotal)
		}
		if st.HasDisk && st.DiskAvailable > st.DiskTotal {
			t.Fatalf("ParseEdgeState accepted DiskAvailable %d > DiskTotal %d", st.DiskAvailable, st.DiskTotal)
		}
		_, _ = st.HandshakeAge()

		pf := ParsePreflight(out)
		if pf == nil || pf.Running == nil || pf.Listening == nil {
			t.Fatal("ParsePreflight returned nil state or map")
		}
		_ = ComposeTooOld(pf.Compose)

		hp := ParseHomeProbe(out)
		if hp == nil {
			t.Fatal("ParseHomeProbe returned nil map")
		}
	})
}

// Caddy's TLS log is written by a process that serves the internet: whatever
// it holds, the parser keeps only configured names, and what it keeps is
// cleaned and capped.
func FuzzParseCaddyTLSLog(f *testing.F) {
	for _, s := range []string{
		`{"level":"error","ts":1797162907.5,"logger":"tls.obtain","msg":"could not get certificate from issuer","identifier":"a.hgspike.test","error":"HTTP 429 urn:ietf:params:acme:error:rateLimited - too many certificates, retry after 2026-12-18 10:00:00 UTC"}`,
		`{"level":"info","ts":1797163400,"logger":"tls.obtain","msg":"certificate obtained successfully","identifier":"a.hgspike.test","issuer":"x"}`,
		`{"logger":"tls.obtain","msg":"will retry","ts":1797162908,"error":"[b.hgspike.test] Obtain: HTTP 400 urn:ietf:params:acme:error:connection - x (ca=https://acme)","retrying_in":60}`,
		"{\"logger\":\"tls.obtain\",\"msg\":\"could not get certificate from issuer\",\"ts\":1797162907,\"identifier\":\"a.hgspike.test\",\"error\":\"\\u001b[31m\\u202e\\tbad\"}\nnot json\n",
		`{"logger":"tls.obtain","msg":"will retry","ts":1e300,"error":"[a.hgspike.test] x","retrying_in":-1}`,
	} {
		f.Add([]byte(s))
	}
	hosts := []string{"a.hgspike.test", "b.hgspike.test"}
	acmeType := regexp.MustCompile(`^[A-Za-z]{0,40}$`)
	f.Fuzz(func(t *testing.T, data []byte) {
		for h, c := range ParseCaddyTLSLog(data, hosts) {
			if !slices.Contains(hosts, h) {
				t.Fatalf("kept an unconfigured name %q", h)
			}
			if !utf8.ValidString(c.ErrDetail) || utf8.RuneCountInString(c.ErrDetail) > maxACMEDetailRune {
				t.Fatalf("detail not cleaned or capped: %q", c.ErrDetail)
			}
			if strings.ContainsAny(c.ErrDetail, "\x00\x1b\n\r\t") {
				t.Fatalf("detail holds control characters: %q", c.ErrDetail)
			}
			if !acmeType.MatchString(c.ErrType) || c.ErrStatus < 0 || c.ErrStatus > 999 {
				t.Fatalf("bad ACME problem: %d %q", c.ErrStatus, c.ErrType)
			}
		}
	})
}

// DNS answers are unauthenticated: parsing one must not panic, loop or keep
// more than its caps.
func FuzzParseCAAAnswer(f *testing.F) {
	caa := append([]byte("\x00\x05issue"), CAAValue(testAccount)...)
	f.Add(caaMsg(1, caaRR([]byte{0xc0, 12}, dnsTypeCAA, caa)...))
	f.Add(caaMsg(2, append(caaRR([]byte{0xc0, 12}, dnsTypeCNAME, []byte{0xc0, 16}), caaRR([]byte{0xc0, 16}, dnsTypeCAA, caa)...)...))
	f.Add(caaMsg(1, caaRR([]byte{1, 'a', 0xc0, 33}, dnsTypeCAA, caa)...))
	f.Fuzz(func(t *testing.T, data []byte) {
		if k := answerKeep(data); k < 0 || k > caaMaxKeep {
			t.Fatalf("keep %v", k)
		}
		recs, end, _, err := parseCAAAnswer(data, 7, "app.example.com")
		if err != nil {
			if len(recs) > 0 {
				t.Fatal("records with an error")
			}
			return
		}
		if len(recs) > caaMaxRecords || len(end) > 253 {
			t.Fatalf("%d records at %q", len(recs), end)
		}
		JudgeCAA(recs, testAccount)
		for _, line := range CAAText(recs) {
			if strings.ContainsAny(line, "\x00\x1b\n\r\t") {
				t.Fatalf("control characters: %q", line)
			}
		}
	})
}

// Caddy's ACME log is untrusted: whatever it holds, only an address in Let's
// Encrypt's own form comes out, and it survives being saved and read.
func FuzzParseCaddyACMELog(f *testing.F) {
	f.Add([]byte(acmeLine(1797162907.5, testAccount, "mailto:a@example.com")))
	f.Add([]byte(acmeLine(1797162907, "https://acme-staging-v02.api.letsencrypt.org/acme/acct/5", "")))
	f.Add([]byte(`{"logger":"http","msg":"using ACME account","ts":1e300,"account_id":"` + testAccount + `","account_contact":[1]}` + "\nnot json"))
	f.Fuzz(func(t *testing.T, data []byte) {
		a := ParseCaddyACMELog(data)
		if a == (ACMEAccount{}) {
			return
		}
		if !ValidACMEAccount(a.URI) || a.Source != ACMEFromLog || (a.Contact != "" && !validContact(a.Contact)) {
			t.Fatalf("kept %+v", a)
		}
		if a.valid() != a {
			t.Fatalf("%+v wouldn't survive a save", a)
		}
	})
}

// The saved account is read as strictly as the log.
func FuzzParseACMEAccounts(f *testing.F) {
	f.Add([]byte(`{"letsencrypt":{"uri":"` + testAccount + `","contact":"a@example.com","seen":"2026-12-23T00:00:00Z","source":"log","previous":"` + testAccount + `1"}}`))
	f.Add([]byte(`{"letsencrypt":{"uri":"x"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := parseACMEAccounts(data)
		if a.Known() && (err != nil || !ValidACMEAccount(a.URI) || (a.Previous != "" && !ValidACMEAccount(a.Previous))) {
			t.Fatalf("kept %+v, %v", a, err)
		}
	})
}

// The edge's directory listing comes back over SSH from a machine that may
// be someone else's: parseEdgeDir must not panic and keeps at most
// edgeListMax non-empty names.
func FuzzParseEdgeDir(f *testing.F) {
	for _, s := range []string{
		"name:wg0.conf\x00name:Caddyfile\x00total:2\x00owner:SHA256:abc+/\x00",
		"total:-1\x00name:\x00owner:\x00",
		"total:99999999999999999999\x00garbage\x00name:a\x00",
		strings.Repeat("name:x\x00", 30) + "total:3\x00",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, out []byte) {
		d := parseEdgeDir(out)
		if len(d.Names) > edgeListMax || d.Total < len(d.Names) {
			t.Fatalf("names %d, total %d", len(d.Names), d.Total)
		}
		for _, n := range d.Names {
			if n == "" || strings.Contains(n, "\x00") {
				t.Fatalf("bad name %q", n)
			}
		}
		if !d.HasOwner && d.Owner != "" || !d.HasOwner && bytes.Contains(out, []byte("\x00owner:")) {
			t.Fatalf("owner %q without HasOwner", d.Owner)
		}
	})
}
