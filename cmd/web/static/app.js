// Hearthgate web UI script. Every page works without it; it swaps live
// regions, ticks ages, shows chart readouts, follows form inputs, syncs busy
// buttons, scrolls live output, follows data-go once, toggles the theme, and
// syncs the CA form. Runs under CSP + Trusted Types (hg-swap).
"use strict";

// ---- Region swaps -------------------------------------------------------

const toHTML = (() => {
  const tt = window.trustedTypes;
  if (tt && tt.createPolicy) {
    const p = tt.createPolicy("hg-swap", { createHTML: (s) => s });
    return (s) => p.createHTML(s);
  }
  return (s) => s;
})();

// swap is the only HTML sink: parses server-rendered HTML via hg-swap.
function swap(el, html) {
  if (el._hgHtml === html) return false;
  el._hgHtml = html;
  const open = new Set();
  el.querySelectorAll("details[open] > summary").forEach((s) => open.add(s.textContent.trim()));
  const t = document.createElement("template");
  t.innerHTML = toHTML(html);
  if (open.size) {
    t.content.querySelectorAll("details > summary").forEach((s) => {
      if (open.has(s.textContent.trim())) s.parentElement.open = true;
    });
  }
  el.replaceChildren(t.content);
  return true;
}

// ---- Live stream --------------------------------------------------------

const main = document.querySelector("main[data-live-view]");
let es = null;
let timer = 0;
let delay = 5000;
let went = false;

function followGo(root) {
  if (went) return;
  const a = root.querySelector("[data-go]");
  const u = a && a.getAttribute("data-go");
  if (u && u[0] === "/" && u[1] !== "/" && u[1] !== "\\") {
    went = true;
    location.assign(u);
  }
}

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
  if (!swap(el, m.html)) return;
  scrollEnd(el);
  followGo(el);
  if (m.region === "ops-strip") syncBusy();
}

// ---- Waiting buttons and live output ----------------------------------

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

function scrollEnd(root) {
  root.querySelectorAll("[data-scroll-end]").forEach((b) => (b.scrollTop = b.scrollHeight));
}
scrollEnd(document);
followGo(document);

function retry() {
  timer = setTimeout(startStream, delay);
  delay = Math.min(delay * 2, 60000);
}

// Reopen a CLOSED stream after probing auth (401/redirect -> /login).
function startStream() {
  stopStream();
  const q = main.getAttribute("data-live-query");
  const url = "/live?view=" + encodeURIComponent(main.getAttribute("data-live-view")) + (q ? "&" + q : "");
  const cur = (es = new EventSource(url));
  cur.onopen = () => { if (cur === es) delay = 5000; };
  cur.onmessage = (ev) => { if (cur === es) onMessage(ev); };
  cur.onerror = () => {
    if (cur !== es || cur.readyState !== EventSource.CLOSED) return;
    fetch("/static/app.js", { method: "HEAD", credentials: "same-origin", redirect: "manual" })
      .then((r) => {
        if (cur !== es) return;
        if (r.status === 401 || r.type === "opaqueredirect") location.assign("/login");
        else retry();
      })
      .catch(() => { if (cur === es) retry(); });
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

// Mirror input values into [data-follow] targets (textContent or hidden value)
// and sync button[data-needs].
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
