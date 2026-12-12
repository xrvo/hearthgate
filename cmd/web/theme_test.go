package main

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Ticket V2: both themes are defined explicitly in app.css, and every text
// colour is 4.5:1 or better on every background it is used on (status and
// chart marks 3:1, WCAG 1.4.11).

// The pairs app.css uses. bg may be a translucent wash; over is then what
// it lies on.
var themePairs = []struct {
	fg, bg, over string
	min          float64
}{}

func init() {
	surfaces := []string{"bg", "panel", "raised", "sunk"}
	for _, fg := range []string{"ink", "ink2", "muted", "stale-ink", "accent-ink", "good-ink", "warn-ink", "bad-ink", "info-ink", "chart-text"} {
		for _, bg := range surfaces {
			themePairs = append(themePairs, struct {
				fg, bg, over string
				min          float64
			}{fg, bg, "", 4.5})
		}
	}
	add := func(fg, bg, over string, min float64) {
		themePairs = append(themePairs, struct {
			fg, bg, over string
			min          float64
		}{fg, bg, over, min})
	}
	// Pills and notes: status text on its wash, on a panel or a raised node.
	for _, s := range []string{"good", "warn", "bad", "info"} {
		for _, over := range []string{"panel", "raised", "sunk"} {
			add(s+"-ink", s+"-wash", over, 4.5)
			add("ink", s+"-wash", over, 4.5)
			add("ink2", s+"-wash", over, 4.5)
		}
	}
	for _, over := range []string{"panel", "raised"} {
		add("accent-ink", "accent-wash", over, 4.5)
	}
	add("on-accent", "accent", "", 4.5)
	add("on-bad", "bad-solid", "", 4.5)
	for _, fg := range []string{"term-ink", "term-dim", "term-good", "term-warn", "term-bad"} {
		add(fg, "term", "", 4.5)
	}
	// Marks: status dots, borders, icons-as-fills and chart colours.
	for _, fg := range []string{"good", "warn", "bad", "info", "accent", "field", "chart-series", "chart-good", "chart-warning", "chart-critical", "chart-axis-line", "chart-crosshair"} {
		for _, bg := range []string{"panel", "raised"} {
			add(fg, bg, "", 3)
		}
	}
	add("focus", "bg", "", 3)
	add("focus", "panel", "", 3)
}

type themeTokens map[string]string

// themeBlock returns the custom properties declared in the rule whose
// selector is exactly sel.
func themeBlock(t *testing.T, css, sel string) themeTokens {
	t.Helper()
	i := strings.Index(css, sel+" {")
	if i < 0 {
		t.Fatalf("app.css has no %q rule", sel)
	}
	body := css[i+len(sel)+2:]
	body = body[:strings.Index(body, "}")]
	tokens := themeTokens{}
	for _, m := range regexp.MustCompile(`--([a-z0-9-]+):\s*([^;]+);`).FindAllStringSubmatch(body, -1) {
		tokens[m[1]] = strings.TrimSpace(m[2])
	}
	return tokens
}

type rgba struct{ r, g, b, a float64 }

func parseColour(t *testing.T, s string) rgba {
	t.Helper()
	if m := regexp.MustCompile(`^#([0-9a-f]{6})$`).FindStringSubmatch(s); m != nil {
		v, _ := strconv.ParseUint(m[1], 16, 32)
		return rgba{float64(v >> 16 & 255), float64(v >> 8 & 255), float64(v & 255), 1}
	}
	if m := regexp.MustCompile(`^rgba\((\d+),\s*(\d+),\s*(\d+),\s*([0-9.]+)\)$`).FindStringSubmatch(s); m != nil {
		var c [4]float64
		for i := range c {
			c[i], _ = strconv.ParseFloat(m[i+1], 64)
		}
		return rgba{c[0], c[1], c[2], c[3]}
	}
	t.Fatalf("colour %q: want #rrggbb or rgba()", s)
	return rgba{}
}

func (c rgba) over(base rgba) rgba {
	mix := func(a, b float64) float64 { return a*c.a + b*(1-c.a) }
	return rgba{mix(c.r, base.r), mix(c.g, base.g), mix(c.b, base.b), 1}
}

func (c rgba) luminance() float64 {
	ch := func(v float64) float64 {
		v /= 255
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(c.r) + 0.7152*ch(c.g) + 0.0722*ch(c.b)
}

func contrast(a, b rgba) float64 {
	la, lb := a.luminance(), b.luminance()
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func TestThemesAreExplicitAndReadable(t *testing.T) {
	data, err := embedded.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	css := strings.ReplaceAll(string(data), "\r\n", "\n")
	light := themeBlock(t, css, `:root,
:root[data-theme="light"]`)
	darkMedia := themeBlock(t, css, `@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"])`)
	dark := themeBlock(t, css, `:root[data-theme="dark"]`)
	if !strings.Contains(css, "color-scheme: light;") || !strings.Contains(css, "color-scheme: dark;") {
		t.Error("each theme sets its color-scheme")
	}

	// Both dark blocks say the same; both themes define every token.
	for k, v := range dark {
		if darkMedia[k] != v {
			t.Errorf("--%s: %q under prefers-color-scheme, %q under data-theme=dark", k, darkMedia[k], v)
		}
	}
	if len(dark) != len(darkMedia) {
		t.Errorf("dark blocks have %d and %d tokens", len(darkMedia), len(dark))
	}
	for k := range light {
		if _, ok := dark[k]; !ok {
			t.Errorf("--%s is light only", k)
		}
	}
	for k := range dark {
		if _, ok := light[k]; !ok {
			t.Errorf("--%s is dark only", k)
		}
	}
	// Every var() the stylesheet uses is a token both themes define.
	for _, m := range regexp.MustCompile(`var\(--([a-z0-9-]+)\)`).FindAllStringSubmatch(css, -1) {
		if _, ok := light[m[1]]; !ok {
			t.Errorf("var(--%s) is not defined", m[1])
		}
	}

	for name, tokens := range map[string]themeTokens{"light": light, "dark": dark} {
		colour := func(k string) rgba {
			v, ok := tokens[k]
			if !ok {
				t.Fatalf("%s: no --%s", name, k)
			}
			return parseColour(t, v)
		}
		for _, p := range themePairs {
			bg := colour(p.bg)
			if p.over != "" {
				bg = bg.over(colour(p.over))
			} else if bg.a != 1 {
				t.Fatalf("%s: --%s is translucent; name what it lies on", name, p.bg)
			}
			fg := colour(p.fg)
			if fg.a != 1 {
				fg = fg.over(bg)
			}
			if c := contrast(fg, bg); c < p.min {
				on := p.bg
				if p.over != "" {
					on += " over " + p.over
				}
				t.Errorf("%s: --%s on --%s is %.2f:1, want %.1f:1", name, p.fg, on, c, p.min)
			}
		}
	}
}

func TestContrastFormula(t *testing.T) {
	black, white := rgba{0, 0, 0, 1}, rgba{255, 255, 255, 1}
	if c := contrast(black, white); math.Abs(c-21) > 0.01 {
		t.Errorf("black on white %.2f", c)
	}
	if c := contrast(parseColour(t, "#767676"), white); c < 4.5 || c > 4.6 {
		t.Errorf("#767676 on white %.2f, want about 4.54", c)
	}
	if got := parseColour(t, "rgba(0, 0, 0, 0.5)").over(white); math.Abs(got.r-127.5) > 0.01 {
		t.Errorf("half black over white %+v", got)
	}
}

// UX1: the theme toggle is an icon button named for what a click does; its
// moon and sun icons are hidden from screen readers, and no text says "Dark
// theme". app.js swaps the name and the icon (data-on) with the theme.
func TestThemeToggleIsANamedIconButton(t *testing.T) {
	d := newDashHarness(t, scenarioNamed(t, "healthy"), false)
	body := d.page("/")
	re := regexp.MustCompile(`(?s)<button [^>]*data-theme-toggle[^>]*>.*?</button>`)
	btn := re.FindString(body)
	if btn == "" {
		t.Fatalf("no theme toggle in\n%s", body)
	}
	wantAll(t, "toggle", btn, `type="button"`, `aria-label="Switch to dark theme"`, `title="Switch to dark theme"`,
		`data-on="light"`, `<svg class="ic moon"`, `<svg class="ic sun"`)
	if n := strings.Count(btn, `aria-hidden="true"`); n != 2 {
		t.Errorf("toggle: %d icons hidden from screen readers, want 2:\n%s", n, btn)
	}
	if text := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(btn, ""); strings.TrimSpace(text) != "" {
		t.Errorf("toggle has visible text %q", text)
	}
	js, err := embedded.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	wantAll(t, "app.js", string(js), `"Switch to light theme"`, `"Switch to dark theme"`, `setAttribute("aria-label"`, `setAttribute("data-on"`)
}
