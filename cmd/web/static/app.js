// Hearthgate web UI script. Every page works without it; it only makes the
// page update by itself. It does eight things: swap live regions, keep ages
// ticking, grey stale values, show chart readouts, fill typed fields into the
// commands that use them, let buttons wait while an operation runs, keep a
// live output's newest line in view, and toggle the theme. It
// runs under the CSP with Trusted Types (one policy, hg-swap), builds no HTML
// from data, and every action stays a form post. Served only to a session,
// from 'self'.
"use strict";

// ---- Region swaps -------------------------------------------------------

// Trusted Types: one policy, created once. Where the API is missing, the CSP
// directives are ignored too, so a plain string works. No default policy.
const toHTML = (() => {
  const tt = window.trustedTypes;
  if (tt && tt.createPolicy) {
    const p = tt.createPolicy("hg-swap", { createHTML: (s) => s });
    return (s) => p.createHTML(s);
  }
  return (s) => s;
})();

// swap replaces an element's children with server-rendered HTML. It is the
// only place app.js turns a string into markup: the parse happens in an inert
// template, and nothing is built from data in the browser.
function swap(el, html) {
  const t = document.createElement("template");
  t.innerHTML = toHTML(html);
  el.replaceChildren(t.content);
}

// ---- Live stream --------------------------------------------------------

const main = document.querySelector("main[data-live-view]");
let es = null;
let timer = 0;
let delay = 5000;

// One message per region: {"region": id, "html": the region's content}, the
// default event type. Only elements marked data-live are swapped, found by id.
function onMessage(ev) {
  let m;
  try {
    m = JSON.parse(ev.data);
  } catch (e) {
    return;
  }
  if (!m || typeof m.region !== "string" || typeof m.html !== "string") return;
  const el = document.getElementById(m.region);
  if (!el || !el.hasAttribute("data-live")) return;
  swap(el, m.html);
  scrollEnd(el);
  if (m.region === "ops-strip") syncBusy();
}

// ---- Waiting buttons and live output ----------------------------------

// The progress strip (in every page's stream) carries data-running while an
// operation runs. A button with data-busy is disabled while one does (the
// server renders it so; the strip's swaps keep it so), and one with
// data-needs while its input is empty: no button stays grey after its
// operation ended.
function busy() {
  const strip = document.getElementById("ops-strip");
  return !!(strip && strip.querySelector("[data-running]"));
}

function waits(b, isBusy) {
  const input = document.getElementById(b.getAttribute("data-needs") || "");
  const empty = input instanceof HTMLInputElement && input.value.trim() === "";
  b.disabled = (isBusy && b.hasAttribute("data-busy")) || empty;
}

function syncBusy() {
  document.querySelectorAll("button[data-busy]").forEach((b) => waits(b, busy()));
}

// A live output box (data-scroll-end) shows its newest line: scrolled to the
// bottom on load and after each swap.
function scrollEnd(root) {
  root.querySelectorAll("[data-scroll-end]").forEach((b) => (b.scrollTop = b.scrollHeight));
}
scrollEnd(document);

// retry reopens a closed stream after the current delay, which doubles up to 60 s.
function retry() {
  timer = setTimeout(startStream, delay);
  delay = Math.min(delay * 2, 60000);
}

// startStream starts the stream. EventSource retries by itself while CONNECTING;
// only a CLOSED stream (a 401 or a redirect ends it, and the status is never
// exposed) needs the probe: the sign-in page on 401 or a redirect, else
// reopen after 5 s, doubling to 60 s.
function startStream() {
  const q = main.getAttribute("data-live-query");
  const url = "/live?view=" + encodeURIComponent(main.getAttribute("data-live-view")) + (q ? "&" + q : "");
  es = new EventSource(url);
  es.onopen = () => {
    delay = 5000;
  };
  es.onmessage = onMessage;
  es.onerror = () => {
    if (es.readyState !== EventSource.CLOSED) return;
    fetch("/static/app.js", { method: "HEAD", credentials: "same-origin", redirect: "manual" })
      .then((r) => {
        if (r.status === 401 || r.type === "opaqueredirect") location.assign("/login");
        else retry();
      })
      .catch(retry);
  };
}

function stopStream() {
  clearTimeout(timer);
  if (es) es.close();
  es = null;
}

if (main && window.EventSource) {
  startStream();
  // A page kept in the back/forward cache must not hold a stream (four per session).
  addEventListener("pagehide", stopStream);
  addEventListener("pageshow", (e) => {
    if (e.persisted && !es) startStream();
  });
}

// ---- Ages and stale values ---------------------------------------------

// ago is "just now", "12 s ago", "4 min ago", "3 h ago" or "2 d ago", as the
// server writes them (agoText in internal/monitor, ago in cmd/web).
function ago(sec) {
  if (sec < 1) return "just now";
  if (sec < 60) return Math.floor(sec) + " s ago";
  if (sec < 3600) return Math.floor(sec / 60) + " min ago";
  if (sec < 48 * 3600) return Math.floor(sec / 3600) + " h ago";
  return Math.floor(sec / 86400) + " d ago";
}

// Each second: rewrite the text of every [data-since] element, and add
// "stale" once its age passes data-stale-after. The server adds "stale" itself
// when a value is already old, and the client never removes it.
function tick() {
  const now = Date.now();
  document.querySelectorAll("[data-since]").forEach((el) => {
    const t = Date.parse(el.getAttribute("data-since"));
    if (isNaN(t)) return;
    const sec = Math.max(0, (now - t) / 1000);
    const text = ago(sec);
    if (el.textContent !== text) el.textContent = text;
    const limit = parseInt(el.getAttribute("data-stale-after"), 10);
    if (limit > 0 && sec > limit) el.classList.add("stale");
  });
}
setInterval(tick, 1000);

// ---- Chart readouts -----------------------------------------------------

// Delegated, so charts that arrive in a swap work too. A step carries data-x
// (x centre in viewBox units) and data-readout (finished text); the figure has
// one .chart-crosshair line and one [data-readout-target] paragraph. Text is
// set with textContent only.
function hover(step) {
  const fig = step && step.closest("figure");
  if (!fig) return;
  const line = fig.querySelector(".chart-crosshair");
  const out = fig.querySelector("[data-readout-target]");
  const x = step.getAttribute("data-x");
  if (line && x !== null) {
    line.setAttribute("x1", x);
    line.setAttribute("x2", x);
  }
  if (out) out.textContent = step.getAttribute("data-readout") || "";
}

function unhover(fig) {
  const line = fig.querySelector(".chart-crosshair");
  const out = fig.querySelector("[data-readout-target]");
  if (line) {
    line.setAttribute("x1", "-1");
    line.setAttribute("x2", "-1");
  }
  if (out) out.textContent = "";
}

document.addEventListener("pointerover", (e) => {
  if (e.target instanceof Element) hover(e.target.closest("[data-x][data-readout]"));
});
document.addEventListener("pointerout", (e) => {
  if (!(e.target instanceof Element)) return;
  const fig = e.target.closest("figure");
  if (fig && !(e.relatedTarget instanceof Node && fig.contains(e.relatedTarget))) unhover(fig);
});

// ---- Fields followed as typed ------------------------------------------

// An element with data-follow="<input id>" follows that input as it is typed:
// a hidden input takes its value; any other element shows it, with textContent
// only. The text is data-empty while the input is empty; with data-port it is
// the format with # replaced by the port, nothing for 22 (ssh's default), and
// data-empty while the value isn't a port. A button with data-needs="<input
// id>" is disabled while that input is empty (and, with data-busy, while an
// operation runs). The server renders the same
// from the values it was sent, so the page works without this.
function followed(el, raw) {
  const v = raw.trim();
  const empty = el.getAttribute("data-empty") || "";
  const format = el.getAttribute("data-port");
  if (format === null) return v || empty;
  const n = /^[0-9]{1,5}$/.test(v) ? parseInt(v, 10) : 0;
  if (n < 1 || n > 65535) return empty;
  return n === 22 ? "" : format.replace("#", String(n));
}

document.addEventListener("input", (e) => {
  const input = e.target;
  if (!(input instanceof HTMLInputElement) || !input.id) return;
  document.querySelectorAll("[data-follow]").forEach((el) => {
    if (el.getAttribute("data-follow") !== input.id) return;
    if (el instanceof HTMLInputElement) el.value = input.value.trim();
    else el.textContent = followed(el, input.value);
  });
  const isBusy = busy();
  document.querySelectorAll("button[data-needs]").forEach((b) => b.getAttribute("data-needs") === input.id && waits(b, isBusy));
});

// ---- Theme --------------------------------------------------------------

// The theme follows prefers-color-scheme until the person picks one with a
// [data-theme-toggle] button; the pick is kept in localStorage (which may be
// blocked: then it lasts for the page only).
const THEME_KEY = "hg-theme";
const root = document.documentElement;
const dark = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : { matches: false };

function stored() {
  try {
    const v = localStorage.getItem(THEME_KEY);
    return v === "light" || v === "dark" ? v : "";
  } catch (e) {
    return "";
  }
}

function effective() {
  return root.getAttribute("data-theme") || (dark.matches ? "dark" : "light");
}

// pressed shows the theme that is on (data-on picks the icon: a moon in the
// light theme, a sun in the dark one) and names what a click does.
function pressed() {
  const on = effective();
  const label = on === "dark" ? "Switch to light theme" : "Switch to dark theme";
  document.querySelectorAll("[data-theme-toggle]").forEach((b) => {
    b.setAttribute("data-on", on);
    b.setAttribute("aria-label", label);
    b.setAttribute("title", label);
  });
}

const saved = stored();
if (saved) root.setAttribute("data-theme", saved);
pressed();
if (dark.addEventListener) dark.addEventListener("change", pressed);

document.addEventListener("click", (e) => {
  if (!(e.target instanceof Element) || !e.target.closest("[data-theme-toggle]")) return;
  const next = effective() === "dark" ? "light" : "dark";
  root.setAttribute("data-theme", next);
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch (err) {
    // blocked storage: the choice lasts until the page closes
  }
  pressed();
});

// ---- Certificate switch (UX13, UX18) ------------------------------------
// Sync the Let's Encrypt note, contact email, and submit button with the form.
function caSync(form) {
  const picked = form.querySelector("input[name=ca]:checked");
  const btn = form.querySelector("[data-switch]");
  if (!picked || !btn) return;
  const same = picked.hasAttribute("data-current"), le = picked.value !== "internal";
  const warn = form.querySelector("[data-ca-warn]"), box = form.querySelector("[data-ca-email]");
  const mail = form.querySelector("input[name=email]");
  const mailChanged = le && !!mail && mail.value.trim() !== (mail.getAttribute("data-current-email") || "");
  if (warn) warn.hidden = same || picked.value !== "letsencrypt";
  if (box) box.hidden = !le;
  btn.disabled = same && !mailChanged;
}
document.querySelectorAll("[data-ca-form]").forEach(caSync);
for (const ev of ["change", "input"]) document.addEventListener(ev, (e) => {
  const form = e.target instanceof Element && e.target.closest("[data-ca-form]");
  if (form) caSync(form);
});
