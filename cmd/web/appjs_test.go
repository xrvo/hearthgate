package main

import (
	"regexp"
	"strings"
	"testing"
)

// appJSSource is static/app.js as embedded, so the checks below hold for what
// the server sends.
func appJSSource(t *testing.T) string {
	t.Helper()
	b, err := embedded.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// stripJSComments drops whole-line comments and trailing "// " comments, so
// the checks below look at code only. app.js has no "//" inside a string, which
// this plain pattern relies on.
func stripJSComments(src string) string {
	block := regexp.MustCompile(`(?s)/\*.*?\*/`)
	src = block.ReplaceAllString(src, "")
	line := regexp.MustCompile(`(?m)(^|\s)//.*$`)
	return line.ReplaceAllString(src, "")
}

// TestAppJSSize: the default is under 300 lines, so it stays readable.
func TestAppJSSize(t *testing.T) {
	n := strings.Count(appJSSource(t), "\n")
	if n >= 300 {
		t.Errorf("app.js has %d lines; the plan says under 300", n)
	}
}

// TestAppJSHasOneHTMLSink: the only place a string becomes markup is swap(),
// through the hg-swap Trusted Types policy. Nothing else may
// write or parse HTML, evaluate code, or touch the document stream.
func TestAppJSHasOneHTMLSink(t *testing.T) {
	code := stripJSComments(appJSSource(t))

	const head = "function swap("
	i := strings.Index(code, head)
	if i < 0 {
		t.Fatal("app.js has no swap()")
	}
	j := strings.Index(code[i:], "\n}\n")
	if j < 0 {
		t.Fatal("cannot find the end of swap()")
	}
	body := code[i : i+j]
	if n := strings.Count(body, ".innerHTML"); n != 1 || !strings.Contains(body, "toHTML(") {
		t.Errorf("swap() should assign innerHTML once, through toHTML(); found %d", n)
	}
	rest := code[:i] + code[i+j:]

	// The one cookie the script writes is the time zone (zone.go); it reads none.
	const zone = `document.cookie = "` + zoneCookie + `=" + Intl.`
	if n := strings.Count(rest, zone); n != 1 {
		t.Errorf("app.js names the time zone %d times, want once", n)
	}
	rest = strings.Replace(rest, zone, "", 1)

	for _, bad := range []string{
		"innerHTML", "outerHTML", "insertAdjacentHTML", "insertAdjacentElement", "DOMParser",
		"document.write", "createContextualFragment", "srcdoc", "setHTMLUnsafe", "parseHTMLUnsafe",
		"eval(", "new Function", "Function(", "setTimeout(\"", "setTimeout('", "setInterval(\"", "setInterval('",
		"importScripts", "document.cookie", "XMLHttpRequest",
	} {
		if strings.Contains(rest, bad) {
			t.Errorf("app.js uses %q outside swap()", bad)
		}
	}
	for _, bad := range []string{"eval(", "new Function", "DOMParser", "document.write", "outerHTML", "insertAdjacentHTML"} {
		if strings.Contains(body, bad) {
			t.Errorf("swap() uses %q", bad)
		}
	}
}

// TestAppJSTrustedTypes: one named policy, matching the CSP's trusted-types
// list, and no default policy.
func TestAppJSTrustedTypes(t *testing.T) {
	code := stripJSComments(appJSSource(t))
	if n := strings.Count(code, "createPolicy("); n != 1 {
		t.Errorf("app.js creates %d policies; want exactly one", n)
	}
	if !strings.Contains(code, `createPolicy("hg-swap"`) {
		t.Error(`the policy is not named "hg-swap"`)
	}
	if !strings.Contains(csp, "trusted-types hg-swap") {
		t.Error("the CSP does not allow the hg-swap policy")
	}
	if strings.Contains(code, `"default"`) {
		t.Error("app.js must not create a default policy")
	}
}

// TestAppJSNoDependencies: no network beyond the page's own origin, no
// imports, no inline-handler style code.
func TestAppJSNoDependencies(t *testing.T) {
	code := stripJSComments(appJSSource(t))
	for _, bad := range []string{"import ", "require(", "http://", "https://", "WebSocket", "sendBeacon", ".onclick", "setAttribute(\"on"} {
		if strings.Contains(code, bad) {
			t.Errorf("app.js contains %q", bad)
		}
	}
}

// TestAppJSFollowsFields: the SSH command follows the user, host and port
// fields as they are typed, through textContent (or a hidden input's value),
// never markup.
func TestAppJSFollowsFields(t *testing.T) {
	code := stripJSComments(appJSSource(t))
	for _, want := range []string{`addEventListener("input"`, `"[data-follow]"`, `getAttribute("data-follow")`,
		`el.textContent = followed(`, `el.value = input.value.trim()`, `"data-port"`, `"data-empty"`, `"button[data-needs]"`,
		`syncFields();`, `addEventListener("pageshow", (e) => { if (e.persisted) syncFields(); })`} {
		if !strings.Contains(code, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
}

// TestAppJSButtonsFollowTheOperation: data-busy buttons follow the
// top-bar control's data-running as it is swapped, so none stays disabled after
// its operation ended; a live output box is scrolled to its newest line.
func TestAppJSButtonsFollowTheOperation(t *testing.T) {
	code := stripJSComments(appJSSource(t))
	for _, want := range []string{`"[data-running]"`, `"button[data-busy], button[data-needs]"`, `m.region === "ops-control"`, `syncBusy()`,
		`"[data-scroll-end]"`, `b.scrollTop = b.scrollHeight`} {
		if !strings.Contains(code, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
	ctrl, err := embedded.ReadFile("templates/partials/progress.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ctrl), `{{if .Running}} data-running{{end}}`) {
		t.Error("the control doesn't mark a running operation for app.js")
	}
}

// TestAppJSCertSync: caSync hides the contact email for self-signed
// certificates and enables the submit button on either a CA or email change.
func TestAppJSCertSync(t *testing.T) {
	code := stripJSComments(appJSSource(t))
	for _, want := range []string{`function caSync(form)`, `"[data-ca-email]"`, `"data-current-email"`, `["change", "input"]`, `same && !mailChanged`} {
		if !strings.Contains(code, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
}

// TestAppJSFollowsDataGo: when a swapped region or loaded page carries
// [data-go] with a same-origin relative path, app.js follows it once.
func TestAppJSFollowsDataGo(t *testing.T) {
	code := stripJSComments(appJSSource(t))
	for _, want := range []string{
		`function followGo(root)`,
		`"[data-go]"`,
		`getAttribute("data-go")`,
		`u[0] === "/" && u[1] !== "/"`,
		`location.assign(u)`,
		`followGo(el)`,
		`followGo(document)`,
	} {
		if !strings.Contains(code, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
}

// TestAppJSSC5: swap skips identical HTML and preserves open <details>,
// startStream guards against stopStream/onerror races, live log templates carry
// data-scroll-end, and the CSS/template layout fixes hold.
func TestAppJSSC5(t *testing.T) {
	code := stripJSComments(appJSSource(t))
	for _, want := range []string{
		`if (el._hgHtml === key) return false`,
		`el._hgHtml = key`,
		`again.focus({ preventScroll: true })`,
		`"details[open] > summary"`,
		`"details > summary"`,
		`s.parentElement.open = true`,
		`if (!swap(el, m.html)) return`,
		`stopStream();`,
		`const cur = (es = new EventSource(url))`,
		`if (cur !== es || cur.readyState !== EventSource.CLOSED) return`,
		`if (cur !== es) return`,
		`if (cur === es) retry()`,
	} {
		if !strings.Contains(code, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
	for _, tc := range []struct{ file, want string }{
		{"templates/partials/edge-monitoring.tmpl", `<pre class="term follow" data-scroll-end>`},
		{"templates/partials/progress.tmpl", `<pre class="term" data-scroll-end>`},
		{"templates/dashboard/index.tmpl", `<div class="mini" role="cell"><span class="small ink2">{{.AvailTxt}}</span>{{.Strip}}`},
		{"templates/dashboard/index.tmpl", `<div class="mini" role="cell"><span class="small ink2">{{.RTTTxt}}</span>{{.RTT}}`},
		{"templates/edge/index.tmpl", `<div class="note info wcol">`},
		{"templates/edge/index.tmpl", `<div class="note bad wcol" id="stop" role="alert">`},
		{"templates/edge/index.tmpl", `<div class="filek">`},
	} {
		b, err := embedded.ReadFile(tc.file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), tc.want) {
			t.Errorf("%s lacks %s", tc.file, tc.want)
		}
	}
	dash, err := embedded.ReadFile("templates/dashboard/index.tmpl")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(dash), `<span class="mini">`) {
		t.Error("dashboard/index.tmpl still wraps charts in <span class=\"mini\">")
	}
	cssBytes, err := embedded.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	for _, want := range []string{
		`.fileb { padding: 10px 12px; overflow-x: auto; margin: 0; }`,
		`.filek {`,
		`.edge-sshres { display: flex; flex-direction: column; gap: 12px; }`,
		`.edge-sshres:empty { display: none; }`,
		`.note .tbl { display: block; overflow-x: auto; }`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css lacks %s", want)
		}
	}
	if strings.Contains(css, `.subrail li.cur + li::before`) {
		t.Error("app.css still colours the connector after .subrail li.cur")
	}
}

// TestAppJSUX21b: app.js preserves the active Changes/Recent tab across
// SSE swaps and guards against replaying the same toast animation on swap;
// app.css holds the Recent list and pure-CSS 6 s toast fade-out animations.
func TestAppJSUX21b(t *testing.T) {
	code := stripJSComments(appJSSource(t))
	for _, want := range []string{
		`"[data-toast-id]"`,
		`function syncTab(box, tab)`,
		`box.dataset.tab = tab`,
		`"[data-ptab]"`,
		`"[data-ppanel]"`,
		`if (el.dataset.tab) syncTab(el, el.dataset.tab)`,
	} {
		if !strings.Contains(code, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
	cssBytes, err := embedded.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	for _, want := range []string{
		`/* ---- changes tabs and toasts ---- */`,
		`.pbody[hidden] { display: none; }`,
		`.hist {`,
		`.hic.ok { color: var(--good); }`,
		`.hic.fail { color: var(--bad); }`,
		`.toast {`,
		`.toast-ok {`,
		`.toast-fail {`,
		`.tbar {`,
		`@keyframes hgtoast`,
		`@keyframes hgtbar`,
		`prefers-reduced-motion: reduce`,
		`pointer-events: none`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css lacks %s", want)
		}
	}
}

// TestAccessibleMarkup: the live regions announce from containers that stay,
// not from the content swapped into them; the layout has a skip link; the
// dashboard's hostname grid reads as a table; a page's own no-JS refresh
// gives way to the layout's while an operation runs.
func TestAccessibleMarkup(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := embedded.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for file, wants := range map[string][]string{
		"templates/layout.tmpl": {`<a class="skiplink" href="#main">Skip to content</a>`, `<main id="main"`,
			`<div id="ops-toast" aria-live="polite" data-live>`, `<div id="ops-control" class="syncslot" aria-live="polite" data-live>`},
		"templates/ops.tmpl":             {`<div id="ops-log" aria-live="polite" data-live>`},
		"templates/edge/index.tmpl":      {`<div id="edge-ssh" class="edge-sshres" aria-live="polite" data-live>`, `<th scope="col">Container</th>`},
		"templates/wizard/index.tmpl":    {`<div id="setup-status" class="wform" aria-live="polite" data-live>`, `<div id="setup-watch" class="wresult" aria-live="polite" data-live>`, `<span class="sr">Step {{.Num}}: </span>`},
		"templates/dashboard/index.tmpl": {`role="table" aria-labelledby="hn-t"`, `<span role="columnheader">Hostname</span>`, `{{if not (and .Ops .Ops.Refresh)}}<noscript>`},
		"templates/hostname/index.tmpl":  {`{{if not (and .Ops .Ops.Refresh)}}<noscript>`},
	} {
		src := read(file)
		for _, want := range wants {
			if !strings.Contains(src, want) {
				t.Errorf("%s lacks %s", file, want)
			}
		}
	}
	if strings.Contains(read("templates/partials/progress.tmpl"), "aria-live") {
		t.Error("progress.tmpl puts aria-live on content that is swapped")
	}
}
