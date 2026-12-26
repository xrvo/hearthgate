// Caddy's TLS log, the hold and the kick.

package project

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xrvo/hearthgate/internal/config"
	"github.com/xrvo/hearthgate/internal/render"
)

var fixtureHosts = []string{"a.hgspike.test", "b.hgspike.test"}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "caddylog", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func unixF(f float64) time.Time { t, _ := logTime(f); return t }

// The spike's run 1: three failed attempts each, then both certificates.
func TestParseCaddyTLSLogObtain(t *testing.T) {
	data := fixture(t, "obtain.jsonl")
	// Up to the third attempt's failure: a is failing, Caddy retries in 120 s.
	cut := data[:bytes.Index(data, []byte(`{"level":"info","ts":1797163025.5360978`))]
	logs := ParseCaddyTLSLog(cut, fixtureHosts)
	a := logs["a.hgspike.test"]
	if !a.Failing() || a.ErrStatus != 400 || a.ErrType != "connection" || !strings.HasSuffix(a.ErrDetail, "read: connection reset by peer") {
		t.Errorf("a = %+v", a)
	}
	if !a.ErrAt.Equal(unixF(1797162907.0019886)) || !a.RetryAt.Equal(unixF(1797162907.002021).Add(120*time.Second)) {
		t.Errorf("a at %v, retry %v", a.ErrAt, a.RetryAt)
	}
	if a.RateLimited(a.ErrAt) || !a.LimitedUntil.IsZero() {
		t.Errorf("a is rate limited: %+v", a)
	}
	now := a.ErrAt.Add(10 * time.Second).UTC()
	text, raw, ok := CertCause(a, "a.hgspike.test", config.CALetsEncrypt, now)
	want := "Let's Encrypt couldn't reach a.hgspike.test through the edge (connection reset). Caddy will try again at 11:57 UTC."
	if !ok || text != want {
		t.Errorf("cause = %q, %v; want %q", text, ok, want)
	}
	if !strings.HasPrefix(raw, "Let's Encrypt's answer, 11:55 UTC: HTTP 400 urn:ietf:params:acme:error:connection - Get ") {
		t.Errorf("raw = %q", raw)
	}
	// After the retry time, no promise about it.
	if text, _, _ := CertCause(a, "a.hgspike.test", config.CALetsEncrypt, a.RetryAt.Add(time.Second)); strings.Contains(text, "try again") {
		t.Errorf("late cause = %q", text)
	}

	// The first attempt's unauthorized "Failed to connect" also says the path.
	first := data[:bytes.Index(data, []byte(`{"level":"info","ts":1797162767.003349`))]
	b := ParseCaddyTLSLog(first, fixtureHosts)["b.hgspike.test"]
	if text, _, _ := CertCause(b, "b.hgspike.test", config.CALetsEncryptStaging, b.ErrAt.UTC()); text != "Let's Encrypt (practice) couldn't reach b.hgspike.test through the edge (couldn't connect). Caddy will try again at 11:52 UTC." {
		t.Errorf("unauthorized cause = %q (%+v)", text, b)
	}

	// The whole run: both obtained, nothing failing.
	logs = ParseCaddyTLSLog(data, fixtureHosts)
	for _, h := range fixtureHosts {
		if c := logs[h]; c.Failing() || c.OKAt.IsZero() || !c.RetryAt.IsZero() {
			t.Errorf("%s = %+v", h, c)
		}
		if _, _, ok := CertCause(logs[h], h, config.CALetsEncrypt, time.Now()); ok {
			t.Errorf("%s has a cause once obtained", h)
		}
	}
	// A hostname that isn't configured is never kept.
	if logs := ParseCaddyTLSLog(data, []string{"a.hgspike.test"}); len(logs) != 1 {
		t.Errorf("kept %v", logs)
	}
}

// The spike's run 5: Let's Encrypt's rate limit, with its retry-after time.
func TestParseCaddyTLSLogRateLimit(t *testing.T) {
	logs := ParseCaddyTLSLog(fixture(t, "ratelimit.jsonl"), fixtureHosts)
	a := logs["a.hgspike.test"]
	until := time.Date(2026, 12, 13, 14, 30, 0, 0, time.UTC)
	if a.ErrType != "rateLimited" || a.ErrStatus != 429 || !a.LimitedUntil.Equal(until) {
		t.Fatalf("a = %+v", a)
	}
	now := a.ErrAt.UTC()
	if !a.RateLimited(now) || a.RateLimited(until) {
		t.Errorf("RateLimited before/after = %v/%v", a.RateLimited(now), a.RateLimited(until))
	}
	if h, u, ok := logs.RateLimited([]string{"x.example", "b.hgspike.test", "a.hgspike.test"}, now); !ok || h != "b.hgspike.test" || !u.Equal(until) {
		t.Errorf("logs.RateLimited = %s %v %v", h, u, ok)
	}
	text, _, ok := CertCause(a, "a.hgspike.test", config.CALetsEncrypt, now)
	if want := "Let's Encrypt is refusing new tries for a.hgspike.test until 14:30 UTC (too many failed attempts)."; !ok || text != want {
		t.Errorf("cause = %q; want %q", text, want)
	}
	// Past the limit, the same failure no longer reads as a refusal.
	if text, _, _ := CertCause(a, "a.hgspike.test", config.CALetsEncrypt, until.Add(time.Minute)); text != "Let's Encrypt refused a try for a.hgspike.test (a rate limit)." {
		t.Errorf("after the limit: %q", text)
	}
	// Then a success: nothing is limited any more.
	ok2 := `{"level":"info","ts":1797163400,"logger":"tls.obtain","msg":"certificate obtained successfully","identifier":"a.hgspike.test","issuer":"x"}`
	logs = ParseCaddyTLSLog(append(fixture(t, "ratelimit.jsonl"), ok2...), fixtureHosts)
	if logs["a.hgspike.test"].RateLimited(now) {
		t.Error("still rate limited after a success")
	}
}

// The log is untrusted: what isn't a tls.obtain line for a configured name,
// in range and under the line cap, is skipped; text is cleaned and capped.
func TestParseCaddyTLSLogHostile(t *testing.T) {
	host := []string{"a.example.com"}
	lines := []string{
		`not json`,
		`{"logger":"tls.obtain","msg":"could not get certificate from issuer","ts":1797162907,"identifier":"evil.example.com","error":"HTTP 400 urn:ietf:params:acme:error:connection - x"}`,
		`{"logger":"tls","msg":"could not get certificate from issuer","ts":1797162907,"identifier":"a.example.com","error":"HTTP 400 urn:ietf:params:acme:error:connection - x"}`,
		`{"logger":"tls.obtain","msg":"could not get certificate from issuer","ts":-5,"identifier":"a.example.com","error":"HTTP 400 urn:ietf:params:acme:error:connection - x"}`,
		`{"logger":"tls.obtain","msg":"could not get certificate from issuer","ts":1797162907,"identifier":"a.example.com","error":"context canceled"}`,
		`{"logger":"tls.obtain","msg":"will retry","ts":1797162907,"error":"[evil.example.com] Obtain: boom","retrying_in":60}`,
		`{"logger":"tls.obtain","msg":"could not get certificate from issuer","ts":1797162908,"identifier":"a.example.com","error":"HTTP 400 urn:ietf:params:acme:error:connection - ` + strings.Repeat("x", caddyLogLineMax) + `"}`,
	}
	if logs := ParseCaddyTLSLog([]byte(strings.Join(lines, "\n")), host); len(logs) != 0 {
		t.Errorf("kept %+v", logs)
	}
	evil := `{"logger":"tls.obtain","msg":"could not get certificate from issuer","ts":1797162909,"identifier":"a.example.com","error":"HTTP 403 urn:ietf:params:acme:error:unauthorized - \u001b[31mred\u0007 ` + strings.Repeat("é", 400) + `"}`
	big := `{"logger":"tls.obtain","msg":"will retry","ts":1797162909,"error":"[a.example.com] Obtain: no ACME problem here","retrying_in":1e30}`
	c := ParseCaddyTLSLog([]byte(strings.Join(append(lines, evil, big), "\n")), host)["a.example.com"]
	if c.ErrType != "unauthorized" || strings.ContainsAny(c.ErrDetail, "\x1b\x07") || len([]rune(c.ErrDetail)) > maxACMEDetailRune || !c.RetryAt.IsZero() {
		t.Errorf("hostile line kept as %+v", c)
	}
	// "will retry" alone (no failure line of its own) still says the failure.
	alone := `{"logger":"tls.obtain","msg":"will retry","ts":1797163000,"error":"[a.example.com] Obtain: dial tcp: lookup acme-v02.api.letsencrypt.org: no such host (ca=https://x/dir)","retrying_in":60}`
	c = ParseCaddyTLSLog([]byte(alone), host)["a.example.com"]
	if !c.Failing() || c.ErrType != "" || c.ErrDetail != "[a.example.com] Obtain: dial tcp: lookup acme-v02.api.letsencrypt.org: no such host" {
		t.Errorf("will retry alone = %+v", c)
	}
	if text, raw, _ := CertCause(c, "a.example.com", config.CALetsEncrypt, c.ErrAt.UTC()); text != "Caddy couldn't get a certificate for a.example.com from Let's Encrypt. Caddy will try again at 11:57 UTC." || !strings.HasPrefix(raw, "Caddy's log, 11:56 UTC: [a.example.com]") {
		t.Errorf("cause %q, raw %q", text, raw)
	}
}

// TLSLog reads the tail of the file only, refuses what isn't a regular
// file, and reads again only when the file changes.
func TestTLSLogReadsTheTail(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tls.log")
	l := &TLSLog{Path: path}
	if logs, err := l.Logs(fixtureHosts); err != nil || len(logs) != 0 {
		t.Errorf("missing log: %v, %v", logs, err)
	}
	filler := bytes.Repeat([]byte(`{"logger":"tls.obtain","msg":"could not get certificate from issuer","ts":1797162000,"identifier":"a.hgspike.test","error":"HTTP 400 urn:ietf:params:acme:error:dns - old"}`+"\n"), 2000)
	data := append(filler, fixture(t, "ratelimit.jsonl")...)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	logs, err := l.Logs(fixtureHosts)
	if err != nil || logs["a.hgspike.test"].ErrType != "rateLimited" {
		t.Fatalf("logs = %+v, %v", logs, err)
	}
	if got, _ := l.read(); len(got) > caddyLogTail {
		t.Errorf("read %d bytes", len(got))
	}
	// Unchanged: the same bytes, not read again.
	first, _ := l.read()
	again, _ := l.read()
	if &first[0] != &again[0] {
		t.Error("read again though nothing changed")
	}
	if err := os.WriteFile(path, fixture(t, "obtain.jsonl"), 0o644); err != nil {
		t.Fatal(err)
	}
	if logs, _ := l.Logs(fixtureHosts); logs["a.hgspike.test"].Failing() {
		t.Error("a changed log wasn't read again")
	}
	// A link in its place is refused.
	os.Remove(path)
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), path); err != nil {
		t.Skip(err)
	}
	os.WriteFile(filepath.Join(dir, "elsewhere"), fixture(t, "ratelimit.jsonl"), 0o644)
	if _, err := l.Logs(fixtureHosts); err == nil {
		t.Error("a symlink was read")
	}
}

// The hold: only while the wizard's run marker is there; ReleaseCaddy
// writes caddy.json without it when nothing else is pending in it.
func TestCaddyHoldAndRelease(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	ctx := context.Background()
	held := func() bool {
		data, err := os.ReadFile(homePath(p, render.HomeCaddyJSON))
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Contains(data, []byte(`"disable_certificates": true`))
	}
	if err := p.HoldCaddy(); err != nil {
		t.Fatal(err)
	}
	if p.CaddyHeld() {
		t.Error("held without the wizard's run marker")
	}
	if err := p.writeData(WizardRunFile, []byte("1\n"), DataFileMode); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Setup(ctx, s, nil); err != nil {
		t.Fatal(err)
	}
	if !held() {
		t.Fatal("Generate's caddy.json isn't held")
	}
	if w, err := p.ReleaseCaddy(ctx, s); err != nil || !w {
		t.Fatalf("ReleaseCaddy = %v, %v", w, err)
	}
	if held() || p.CaddyHeld() || p.dataIsFile(CaddyHoldFile) {
		t.Error("still held after the release")
	}
	if w, err := p.ReleaseCaddy(ctx, s); err != nil || w {
		t.Errorf("a second release wrote: %v, %v", w, err)
	}
	st, _ := p.LoadState()
	if cs, _ := p.Compare(mustPrepare(t, p, s, st).Files, nil); len(cs) != 0 {
		t.Errorf("pending after the release: %v", cs)
	}

	// A stale hold mark after the wizard closed holds nothing.
	p.HoldCaddy()
	os.Remove(filepath.Join(p.Dir, WizardRunFile))
	if p.CaddyHeld() || bytes.Contains(mustPrepare(t, p, s, st).Files[render.HomeCaddyJSON].Content, []byte("disable_certificates")) {
		t.Error("a finished setup holds")
	}
	// Held again, with another hostname saved and not applied: the release
	// drops the mark but leaves caddy.json to Apply, which renders no hold.
	p.writeData(WizardRunFile, []byte("1\n"), DataFileMode)
	if _, err := p.ApplyPlan(mustPrepare(t, p, s, st), nil, false, nil); err != nil || !held() {
		t.Fatalf("re-held: %v %v", err, held())
	}
	s2, _ := config.ParseSettings([]byte(applyTestYAML + "  other.example.net: app:80\n"))
	if w, err := p.ReleaseCaddy(ctx, s2); err != nil || w || !held() || p.CaddyHeld() {
		t.Errorf("release with a pending change: wrote %v, %v, held file %v", w, err, held())
	}
	if _, err := p.ApplyPlan(mustPrepare(t, p, s2, st), nil, false, nil); err != nil || held() {
		t.Errorf("Apply after the release: %v, held %v", err, held())
	}
}

// The kick changes the policy's @id, never goes backwards, and survives
// every later render.
func TestCaddyKick(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	ctx := context.Background()
	if _, err := p.Setup(ctx, s, nil); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1797162699, 0)
	if w, err := p.KickCaddy(ctx, s, at); err != nil || !w {
		t.Fatalf("KickCaddy = %v, %v", w, err)
	}
	data, _ := os.ReadFile(homePath(p, render.HomeCaddyJSON))
	if !bytes.Contains(data, []byte(`"@id": "hg-kick-1797162699"`)) || !p.LastCaddyKick().Equal(at) {
		t.Errorf("after the kick: %s", data)
	}
	// The same second again: one later, so the file still changes.
	if w, _ := p.KickCaddy(ctx, s, at); !w || !p.LastCaddyKick().Equal(at.Add(time.Second)) {
		t.Errorf("second kick: %v, last %v", w, p.LastCaddyKick())
	}
	st, _ := p.LoadState()
	if cs, _ := p.Compare(mustPrepare(t, p, s, st).Files, nil); len(cs) != 0 {
		t.Errorf("pending after the kick: %v", cs)
	}
	// A kick mark that isn't digits is ignored.
	p.writeData(CaddyKickFile, []byte("hg-kick-1\"}\n"), DataFileMode)
	if !p.LastCaddyKick().IsZero() || bytes.Contains(mustPrepare(t, p, s, st).Files[render.HomeCaddyJSON].Content, []byte("@id")) {
		t.Error("a bad kick mark rendered")
	}
}

// caddy.json logs Caddy's TLS lines only when the caddy-logs volume is
// mounted in Hearthgate: with an older compose file Caddy has no /logs, and
// the block would make it refuse every caddy.json.
func TestCaddyTLSLogOnlyWithTheVolume(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	ctx := context.Background()
	p.LogsDir = filepath.Join(t.TempDir(), "caddy-logs") // not there yet
	if _, err := p.Setup(ctx, s, nil); err != nil {
		t.Fatal(err)
	}
	caddy := func() []byte {
		data, err := os.ReadFile(homePath(p, render.HomeCaddyJSON))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if bytes.Contains(caddy(), []byte(`"logging"`)) {
		t.Errorf("logging without the volume:\n%s", caddy())
	}
	// A file in its place isn't the volume.
	if err := os.WriteFile(p.LogsDir, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	st, _ := p.LoadState()
	if bytes.Contains(mustPrepare(t, p, s, st).Files[render.HomeCaddyJSON].Content, []byte(`"logging"`)) {
		t.Error("logging with a file for the volume")
	}
	os.Remove(p.LogsDir)
	if err := os.Mkdir(p.LogsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	plan := mustPrepare(t, p, s, st)
	if !bytes.Contains(plan.Files[render.HomeCaddyJSON].Content, []byte(`"filename": "/logs/tls.log"`)) {
		t.Error("no logging with the volume")
	}
	// A kick keeps it, as the next Apply would render it.
	if _, err := p.ApplyPlan(plan, nil, false, nil); err != nil {
		t.Fatal(err)
	}
	if w, err := p.KickCaddy(ctx, s, time.Unix(1797162699, 0)); err != nil || !w || !bytes.Contains(caddy(), []byte(`"/logs/tls.log"`)) {
		t.Errorf("kick: %v %v\n%s", w, err, caddy())
	}
}

// updateCaddy writes caddy.json before mutating mark files, so a write
// failure leaves caddy-hold and caddy-kick untouched and retries stay clean.
func TestUpdateCaddyKeepsMarksWhenWriteFails(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	ctx := context.Background()
	if err := p.HoldCaddy(); err != nil {
		t.Fatal(err)
	}
	if err := p.writeData(WizardRunFile, []byte("1\n"), DataFileMode); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Setup(ctx, s, nil); err != nil {
		t.Fatal(err)
	}
	caddy := func() []byte {
		data, err := os.ReadFile(homePath(p, render.HomeCaddyJSON))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	origBefore := beforeWrite
	t.Cleanup(func() { beforeWrite = origBefore })
	beforeWrite = func(string) error { return errors.New("injected write error") }

	// ReleaseCaddy fails to write caddy.json: caddy-hold must remain intact.
	if w, err := p.ReleaseCaddy(ctx, s); err == nil || w {
		t.Fatalf("ReleaseCaddy with failing write = %v, %v; want false, error", w, err)
	}
	if !p.CaddyHeld() || !p.dataIsFile(CaddyHoldFile) || !bytes.Contains(caddy(), []byte(`"disable_certificates": true`)) {
		t.Error("failed ReleaseCaddy mutated caddy-hold or caddy.json")
	}

	// Retry once writes work: succeeds cleanly.
	beforeWrite = nil
	if w, err := p.ReleaseCaddy(ctx, s); err != nil || !w {
		t.Fatalf("ReleaseCaddy retry = %v, %v", w, err)
	}
	if p.CaddyHeld() || p.dataIsFile(CaddyHoldFile) || bytes.Contains(caddy(), []byte(`"disable_certificates": true`)) {
		t.Error("ReleaseCaddy retry didn't clear hold")
	}

	// KickCaddy fails to write caddy.json: caddy-kick must not be written.
	beforeWrite = func(string) error { return errors.New("injected write error") }
	at := time.Unix(1797162699, 0)
	if w, err := p.KickCaddy(ctx, s, at); err == nil || w {
		t.Fatalf("KickCaddy with failing write = %v, %v; want false, error", w, err)
	}
	if !p.LastCaddyKick().IsZero() || p.dataIsFile(CaddyKickFile) || bytes.Contains(caddy(), []byte(`"@id"`)) {
		t.Error("failed KickCaddy mutated caddy-kick or caddy.json")
	}

	// Retry once writes work: records the kick and writes caddy.json.
	beforeWrite = nil
	if w, err := p.KickCaddy(ctx, s, at); err != nil || !w {
		t.Fatalf("KickCaddy retry = %v, %v", w, err)
	}
	if !p.LastCaddyKick().Equal(at) || !bytes.Contains(caddy(), []byte(`"@id": "hg-kick-1797162699"`)) {
		t.Errorf("KickCaddy retry didn't persist kick: last=%v", p.LastCaddyKick())
	}
}

// CertLog.RetryAt is cleared on a newer error or certificate obtain,
// and an older "will retry" line cannot overwrite a newer failure's state.
func TestParseCaddyTLSLogRetryAtResetAndMonotonic(t *testing.T) {
	hosts := []string{"a.example.com"}

	// Newer error without a "will retry" clears the previous failure's RetryAt.
	lines := strings.Join([]string{
		`{"logger":"tls.obtain","msg":"could not get certificate from issuer","ts":1797162900,"identifier":"a.example.com","error":"HTTP 400 urn:ietf:params:acme:error:connection - reset"}`,
		`{"logger":"tls.obtain","msg":"will retry","ts":1797162900.1,"error":"[a.example.com] Obtain: fail","retrying_in":120}`,
		`{"logger":"tls.obtain","msg":"could not get certificate from issuer","ts":1797162930,"identifier":"a.example.com","error":"HTTP 429 urn:ietf:params:acme:error:rateLimited - limited"}`,
	}, "\n")
	c := ParseCaddyTLSLog([]byte(lines), hosts)["a.example.com"]
	if !c.ErrAt.Equal(unixF(1797162930)) || c.ErrType != "rateLimited" || !c.RetryAt.IsZero() {
		t.Errorf("newer error didn't clear RetryAt: %+v", c)
	}

	// "certificate obtained successfully" clears RetryAt.
	lines = strings.Join([]string{
		`{"logger":"tls.obtain","msg":"could not get certificate from issuer","ts":1797162900,"identifier":"a.example.com","error":"HTTP 400 urn:ietf:params:acme:error:connection - reset"}`,
		`{"logger":"tls.obtain","msg":"will retry","ts":1797162900.1,"error":"[a.example.com] Obtain: fail","retrying_in":120}`,
		`{"logger":"tls.obtain","msg":"certificate obtained successfully","ts":1797162950,"identifier":"a.example.com","issuer":"x"}`,
	}, "\n")
	c = ParseCaddyTLSLog([]byte(lines), hosts)["a.example.com"]
	if c.Failing() || !c.RetryAt.IsZero() {
		t.Errorf("obtain didn't clear RetryAt: %+v", c)
	}

	// An older "will retry" arriving after a newer failure cannot set or
	// overwrite RetryAt.
	lines = strings.Join([]string{
		`{"logger":"tls.obtain","msg":"could not get certificate from issuer","ts":1797162930,"identifier":"a.example.com","error":"HTTP 400 urn:ietf:params:acme:error:connection - newer"}`,
		`{"logger":"tls.obtain","msg":"will retry","ts":1797162900,"error":"[a.example.com] Obtain: older","retrying_in":120}`,
	}, "\n")
	c = ParseCaddyTLSLog([]byte(lines), hosts)["a.example.com"]
	if !c.ErrAt.Equal(unixF(1797162930)) || !c.RetryAt.IsZero() {
		t.Errorf("older will-retry overwrote newer error's cleared RetryAt: %+v", c)
	}

	lines = strings.Join([]string{
		`{"logger":"tls.obtain","msg":"could not get certificate from issuer","ts":1797162930,"identifier":"a.example.com","error":"HTTP 400 urn:ietf:params:acme:error:connection - newer"}`,
		`{"logger":"tls.obtain","msg":"will retry","ts":1797162930.5,"error":"[a.example.com] Obtain: newer","retrying_in":60}`,
		`{"logger":"tls.obtain","msg":"will retry","ts":1797162900,"error":"[a.example.com] Obtain: older","retrying_in":300}`,
	}, "\n")
	c = ParseCaddyTLSLog([]byte(lines), hosts)["a.example.com"]
	wantRetry := unixF(1797162930.5).Add(60 * time.Second)
	if !c.RetryAt.Equal(wantRetry) {
		t.Errorf("older will-retry overwrote newer RetryAt: got %v, want %v", c.RetryAt, wantRetry)
	}
}

// Renewals log to tls.renew, and a retry at the practice service is told
// apart from a refusal at the real one.
func TestParseCaddyTLSLogRenewAndPractice(t *testing.T) {
	const host = "a.hgspike.test"
	refused := func(logger string, ts int) string {
		return fmt.Sprintf(`{"level":"error","ts":%d,"logger":"%s","msg":"could not get certificate from issuer","identifier":"%s","issuer":"acme-v02.api.letsencrypt.org-directory","error":"HTTP 403 urn:ietf:params:acme:error:caa - CAA record for %s prevents issuance"}`, ts, logger, host, host) + "\n"
	}
	retry := func(ts int, ca string) string {
		return fmt.Sprintf(`{"level":"error","ts":%d,"logger":"tls.obtain","msg":"will retry","error":"[%s] Obtain: x (ca=%s)","attempt":2,"retrying_in":120}`, ts, host, ca) + "\n"
	}
	parse := func(data string) CertLog { return ParseCaddyTLSLog([]byte(data), []string{host})[host] }

	c := parse(refused("tls.renew", 1797162907))
	if !c.Failing() || c.ErrType != "caa" || c.StuckAtPractice(config.CALetsEncrypt) {
		t.Errorf("renewal = %+v", c)
	}
	text, _, _ := CertCause(c, host, config.CALetsEncrypt, c.ErrAt)
	if text != "A CAA record in a.hgspike.test's DNS doesn't allow Let's Encrypt to issue its certificate." {
		t.Errorf("cause = %q", text)
	}
	c = parse(refused("tls.renew", 1797162907) + `{"ts":1797162999,"logger":"tls.renew","msg":"certificate renewed successfully","identifier":"` + host + `"}`)
	if c.Failing() || c.OKAt.IsZero() {
		t.Errorf("renewed = %+v", c)
	}

	c = parse(refused("tls.obtain", 1797162907) + retry(1797162907, "https://acme-v02.api.letsencrypt.org/directory"))
	if c.StuckAtPractice(config.CALetsEncrypt) || c.RetryAt.IsZero() {
		t.Errorf("at the real one = %+v", c)
	}
	stuck := refused("tls.obtain", 1797162907) + retry(1797162907, render.LetsEncryptStagingDir)
	c = parse(stuck)
	if !c.StuckAtPractice(config.CALetsEncrypt) || c.StuckAtPractice(config.CALetsEncryptStaging) {
		t.Errorf("at the practice service = %+v", c)
	}
	text, raw, _ := CertCause(c, host, config.CALetsEncrypt, c.ErrAt)
	if !strings.Contains(text, "refuses Let's Encrypt's practice service") || !strings.HasPrefix(raw, "Let's Encrypt (practice)'s answer") {
		t.Errorf("cause = %q, %q", text, raw)
	}
	// The next refusal at the real one is no longer stuck.
	if c = parse(stuck + refused("tls.obtain", 1797163100)); c.StuckAtPractice(config.CALetsEncrypt) {
		t.Errorf("after a new refusal = %+v", c)
	}
}

// The switch for the request log outlives an Apply and a kick, and needs the
// volume.
func TestCountRequests(t *testing.T) {
	p, s := outTestProject(t, applyTestYAML)
	ctx := context.Background()
	p.LogsDir = filepath.Join(t.TempDir(), "caddy-logs")
	if _, err := p.SetCountRequests(ctx, s, true); err == nil || p.CountRequests() || p.CanCountRequests() {
		t.Errorf("on without the volume: %v", err)
	}
	if err := os.Mkdir(p.LogsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Setup(ctx, s, nil); err != nil {
		t.Fatal(err)
	}
	if w, err := p.SetCountRequests(ctx, s, true); err != nil || !w || !p.CountRequests() || len(p.LoggedHosts()) == 0 {
		t.Fatalf("on: %v, %v", w, err)
	}
	if w, err := p.SetCountRequests(ctx, s, true); err != nil || w {
		t.Errorf("on again: %v, %v", w, err)
	}
	if w, err := p.KickCaddy(ctx, s, time.Unix(1797162699, 0)); err != nil || !w || len(p.LoggedHosts()) == 0 {
		t.Errorf("a kick: %v, %v", w, err)
	}
	st, _ := p.LoadState()
	if cs, _ := p.Compare(mustPrepare(t, p, s, st).Files, nil); len(cs) != 0 {
		t.Errorf("waiting for Apply: %v", cs)
	}
	// Without the volume Caddy would refuse the log.
	os.Remove(p.LogsDir)
	if bytes.Contains(mustPrepare(t, p, s, st).Files[render.HomeCaddyJSON].Content, []byte("requests.log")) {
		t.Error("the log without the volume")
	}
	os.Mkdir(p.LogsDir, 0o755)
	if w, err := p.SetCountRequests(ctx, s, false); err != nil || !w || p.CountRequests() || p.LoggedHosts() != nil {
		t.Errorf("off: %v, %v", w, err)
	}
}
