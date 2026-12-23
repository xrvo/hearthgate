// What a hostname's CAA records mean for home's certificates: RFC 8659's
// issue property with RFC 8657's accounturi, read the way Let's Encrypt reads
// them (Boulder's va/caa.go). The records come from DNS unauthenticated, so
// this is advice for a page, never a reason to refuse anything.

package project

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// CAAState is what the records mean for home.
type CAAState string

const (
	CAAMissing        CAAState = "missing"         // no issue record: any authority, any account
	CAARight          CAAState = "right"           // home's account at Let's Encrypt and nobody else
	CAALoose          CAAState = "loose"           // home is allowed, and so is somebody else
	CAAOtherAccount   CAAState = "other-account"   // names Let's Encrypt with another account only
	CAAOtherAuthority CAAState = "other-authority" // names no Let's Encrypt (or, with ";", nobody)
	CAAUnusable       CAAState = "unusable"        // Let's Encrypt can't satisfy or read it
	CAAAccountUnknown CAAState = "account-unknown" // names an account; home's isn't known
)

// Blocks reports whether home's next certificate or renewal will be refused.
func (s CAAState) Blocks() bool {
	return s == CAAOtherAccount || s == CAAOtherAuthority || s == CAAUnusable
}

const (
	caaIssuer       = "letsencrypt.org"
	maxCAAShown     = 6   // records CAAText shows
	maxCAAShownRune = 200 // of each value
)

var (
	caaParamTagRe   = regexp.MustCompile(`^[0-9A-Za-z](-*[0-9A-Za-z])*$`)
	caaParamValueRe = regexp.MustCompile(`^[\x21-\x3a\x3c-\x7e]*$`)
)

type caaParam struct{ tag, val string }

// parseCAAIssue splits an issue value into its authority and parameters
// (RFC 8659 § 4.2); ok is false when a parameter is malformed.
func parseCAAIssue(v string) (domain string, params []caaParam, ok bool) {
	parts := strings.Split(v, ";")
	domain = strings.Trim(parts[0], " \t")
	parts = parts[1:]
	if len(parts) == 1 && strings.Trim(parts[0], " \t") == "" {
		return domain, nil, true
	}
	for _, p := range parts {
		tag, val, eq := strings.Cut(p, "=")
		tag, val = strings.Trim(tag, " \t"), strings.Trim(val, " \t")
		if !eq || !caaParamTagRe.MatchString(tag) || !caaParamValueRe.MatchString(val) {
			return domain, nil, false
		}
		params = append(params, caaParam{tag, val})
	}
	return domain, params, true
}

// JudgeCAA says what recs (one set, from LookupCAA) mean for home's account
// address, "" when it isn't known, and which other accounts they name. Home
// asks for plain names over http-01 or tls-alpn-01, so issuewild is ignored.
func JudgeCAA(recs []CAARecord, account string) (state CAAState, otherAccounts []string) {
	var home, others, unusable, unknown, issue bool
	for _, r := range recs {
		switch r.Tag {
		case "issue":
		case "issuewild", "iodef", "issuemail", "issuevmc":
			continue
		default:
			if r.Flags&(128|1) != 0 { // Boulder takes bit 1 as critical too
				return CAAUnusable, nil // every authority must refuse
			}
			continue
		}
		issue = true
		domain, params, ok := parseCAAIssue(r.Value)
		switch {
		case domain == "": // ";" allows nobody
			continue
		case domain != caaIssuer:
			others = true
			continue
		case !ok:
			unusable = true
			continue
		}
		var uris, methods []string
		for _, p := range params {
			switch p.tag {
			case "accounturi":
				uris = append(uris, p.val)
			case "validationmethods":
				if methods != nil {
					methods = []string{} // given twice: refused
					break
				}
				methods = strings.Split(p.val, ",")
			}
		}
		switch {
		case len(uris) > 1, methods != nil && !slices.Contains(methods, "http-01") && !slices.Contains(methods, "tls-alpn-01"):
			unusable = true
		case len(uris) == 0:
			home, others = true, true // any account
		case account == "":
			unknown = true
		case uris[0] == account:
			home = true
		default:
			otherAccounts = append(otherAccounts, uris[0])
		}
	}
	switch {
	case !issue:
		return CAAMissing, nil
	case home && (others || len(otherAccounts) > 0):
		return CAALoose, otherAccounts
	case home:
		return CAARight, nil
	case unknown:
		return CAAAccountUnknown, nil
	case len(otherAccounts) > 0:
		return CAAOtherAccount, otherAccounts
	case unusable:
		return CAAUnusable, nil
	}
	return CAAOtherAuthority, nil
}

// CAAValue is the record's value that allows only account at Let's Encrypt.
func CAAValue(account string) string { return caaIssuer + "; accounturi=" + account }

// CAAText is recs as a page may show them: cleaned, capped text, one record
// each ("0 issue "…"").
func CAAText(recs []CAARecord) []string {
	var out []string
	for i, r := range recs {
		if i == maxCAAShown {
			return append(out, fmt.Sprintf("and %d more", len(recs)-i))
		}
		out = append(out, fmt.Sprintf("%d %s %q", r.Flags, cleanTLSText(r.Tag, 20), cleanTLSText(r.Value, maxCAAShownRune)))
	}
	return out
}
