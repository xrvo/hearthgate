package project

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func acmeLine(ts float64, uri, contact string) string {
	c := ""
	if contact != "" {
		c = `"` + contact + `"`
	}
	return fmt.Sprintf(`{"level":"info","ts":%f,"logger":"http","msg":"using ACME account","account_id":"%s","account_contact":[%s]}`, ts, uri, c)
}

func TestValidACMEAccount(t *testing.T) {
	if !ValidACMEAccount(testAccount) {
		t.Error("refused a good address")
	}
	for _, bad := range []string{
		"", testAccount + "\n", " " + testAccount, testAccount + "x", testAccount + "/1", testAccount + "; x",
		"http" + strings.TrimPrefix(testAccount, "https"),
		"https://acme-v02.api.letsencrypt.org/acme/acct/", "https://acme-v02.api.letsencrypt.org/acme/acct/0",
		"https://acme-v02.api.letsencrypt.org/acme/acct/" + strings.Repeat("1", 21),
		"https://acme-staging-v02.api.letsencrypt.org/acme/acct/1", "https://acme-v02.api.letsencrypt.org.evil.example/acme/acct/1",
		"https://acme-v02xapi.letsencrypt.org/acme/acct/1",
	} {
		if ValidACMEAccount(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestParseCaddyACMELog(t *testing.T) {
	const other = testAccount + "1"
	practice := "https://acme-staging-v02.api.letsencrypt.org/acme/acct/5"
	for name, c := range map[string]struct {
		lines        []string
		uri, contact string
	}{
		"one":          {[]string{acmeLine(1797162907.5, testAccount, "")}, testAccount, ""},
		"contact":      {[]string{acmeLine(1797162907.5, testAccount, "mailto:a@example.com")}, testAccount, "a@example.com"},
		"bad contact":  {[]string{acmeLine(1797162907.5, testAccount, "mailto:<b>")}, testAccount, ""},
		"newest":       {[]string{acmeLine(1797162907, testAccount, ""), acmeLine(1797162908, other, "")}, other, ""},
		"out of order": {[]string{acmeLine(1797162908, other, ""), acmeLine(1797162907, testAccount, "")}, other, ""},
		// A retry goes to the practice service: its account isn't home's.
		"then practice": {[]string{acmeLine(1797162907, testAccount, ""), acmeLine(1797162908, practice, "")}, testAccount, ""},
		"other logger":  {[]string{strings.Replace(acmeLine(1797162907, testAccount, ""), `"http"`, `"http.log.error"`, 1)}, "", ""},
		"other message": {[]string{strings.Replace(acmeLine(1797162907, testAccount, ""), "using ACME account", "not using ACME account", 1)}, "", ""},
		"too long":      {[]string{strings.Replace(acmeLine(1797162907, testAccount, ""), "{", `{"x":"`+strings.Repeat("x", caddyLogLineMax)+`",`, 1)}, "", ""},
		"not json":      {[]string{"using ACME account " + testAccount}, "", ""},
		"bad address":   {[]string{acmeLine(1797162907, testAccount+"<script>", "")}, "", ""},
	} {
		if a := ParseCaddyACMELog([]byte(strings.Join(c.lines, "\n"))); a.URI != c.uri || a.Contact != c.contact {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

func TestACMEAccountUpdate(t *testing.T) {
	const other = testAccount + "1"
	at := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	logged := func(uri string, d time.Duration) ACMEAccount {
		return ACMEAccount{URI: uri, Seen: at.Add(d), Source: ACMEFromLog}
	}
	a := ACMEAccount{}.Paste(testAccount, at)
	if a.Source != ACMEPasted || a.Previous != "" {
		t.Fatalf("pasted %+v", a)
	}
	if b := a.Update(ACMEAccount{}); b != a {
		t.Errorf("nothing logged: %+v", b)
	}
	if b := a.Update(logged(testAccount, -time.Hour)); b.Source != ACMEFromLog || b.Previous != "" {
		t.Errorf("the log confirms it: %+v", b)
	}
	b := a.Update(logged(other, time.Hour))
	if b.URI != other || b.Previous != testAccount {
		t.Errorf("another account: %+v", b)
	}
	if c := b.Update(logged(testAccount, 0)); c != b {
		t.Errorf("an older log won: %+v", c)
	}
	if c := b.Update(logged(testAccount, 2*time.Hour)); c.URI != testAccount || c.Previous != other {
		t.Errorf("back again: %+v", c)
	}
}

func TestACMEAccountFile(t *testing.T) {
	p := &Project{Dir: t.TempDir()}
	if a, err := p.ACMEAccount(); err != nil || a.Known() {
		t.Fatalf("none saved: %+v, %v", a, err)
	}
	want := ACMEAccount{URI: testAccount, Contact: "a@example.com", Seen: time.Date(2026, 12, 23, 1, 2, 3, 0, time.UTC), Source: ACMEFromLog, Previous: testAccount + "1"}
	if err := p.SaveACMEAccount(want); err != nil {
		t.Fatal(err)
	}
	if a, err := p.ACMEAccount(); err != nil || a != want {
		t.Errorf("read back %+v, %v", a, err)
	}
	path := filepath.Join(p.Dir, ACMEAccountsFile)
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != DataFileMode {
		t.Errorf("mode %v, %v", info.Mode(), err)
	}
	if err := p.SaveACMEAccount(ACMEAccount{URI: "https://evil.example/1", Source: ACMEPasted}); err == nil {
		t.Error("saved a bad address")
	}
	for name, data := range map[string]string{
		"address":  `{"letsencrypt":{"uri":"https://evil.example/\"><script>","source":"log"}}`,
		"source":   `{"letsencrypt":{"uri":"` + testAccount + `","source":"x"}}`,
		"practice": `{"letsencrypt-staging":{"uri":"` + testAccount + `","source":"log"}}`,
		"not json": `{`,
		"huge":     `{"letsencrypt":{"uri":"` + testAccount + `","source":"log"},"x":{"uri":"` + strings.Repeat("x", acmeAccountsMax) + `"}}`,
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if a, _ := p.ACMEAccount(); a.Known() {
			t.Errorf("%s: kept %+v", name, a)
		}
	}
}
