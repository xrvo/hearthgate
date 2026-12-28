// Hearthgate web UI script. Every page works without it; it swaps live
// regions, ticks ages, shows chart readouts, follows form inputs, syncs busy
// buttons, scrolls live output, toggles the theme and Changes panel, follows
// data-go once, and syncs the CA form. Runs under CSP + Trusted Types (hg-swap).
"use strict";

// ---- Region swaps -------------------------------------------------------
const toHTML = (() => {
  const tt = window.trustedTypes;
  const p = tt && tt.createPolicy && tt.createPolicy("hg-swap", { createHTML: (s) => s });
  return (s) => (p ? p.createHTML(s) : s);
})();

// controlKey finds a control again after a swap.
const controlKey = (c) => [c.tagName, c.id, c.name, c.getAttribute("href"), c.form && c.form.getAttribute("action"), c.textContent.trim()].join("|");

// swap is the only HTML sink: parses server-rendered HTML via hg-swap. New
// ages alone are no change (tick keeps them), so buttons stay put.
function swap(el, html) {
  const key = html.replace(/(data-since="[^"]*"[^>]*>)[^<]*/g, "$1");
  if (el._hgHtml === key) return false;
  el._hgHtml = key;
  const at = document.activeElement, focused = at && at !== el && el.contains(at) ? controlKey(at) : "";
  const open = new Set();
  el.querySelectorAll("details[open] > summary").forEach((s) => open.add(s.textContent.trim()));
  const t = document.createElement("template");
  t.innerHTML = toHTML(html);
  if (open.size) {
    t.content.querySelectorAll("details > summary").forEach((s) => {
      if (open.has(s.textContent.trim())) s.parentElement.open = true;
    });
  }
  const ct = el.querySelector("[data-toast-id]"), nt = t.content.querySelector("[data-toast-id]");
  if (ct && nt && ct.getAttribute("data-toast-id") === nt.getAttribute("data-toast-id") && ct.className === nt.className) return false;
  const left = [...el.querySelectorAll("[data-keep-scroll]")].map((s) => s.scrollLeft);
  el.replaceChildren(t.content);
  el.querySelectorAll("[data-keep-scroll]").forEach((s, i) => { s.scrollLeft = left[i] || 0; });
  const again = focused && [...el.querySelectorAll("a, button, input, summary")].find((c) => controlKey(c) === focused);
  if (again) again.focus({ preventScroll: true });
  return true;
}

try { document.cookie = "hg-tz=" + Intl.DateTimeFormat().resolvedOptions().timeZone + "; Path=/; Max-Age=31536000; SameSite=Strict; Secure"; } catch (e) {} // zone.go: before the stream opens
// ---- Live stream --------------------------------------------------------
const main = document.querySelector("main[data-live-view]");
let es = null, timer = 0, delay = 5000, went = false;

function followGo(root) {
  if (went) return;
  const a = root.querySelector("[data-go]"), u = a && a.getAttribute("data-go");
  if (u && u[0] === "/" && u[1] !== "/" && u[1] !== "\\") {
    went = true;
    location.assign(u);
  }
}

function onMessage(ev) {
  let m;
  try { m = JSON.parse(ev.data); } catch (e) { return; }
  if (!m || typeof m.region !== "string" || typeof m.html !== "string") return;
  const el = document.getElementById(m.region);
  if (!el || !el.hasAttribute("data-live")) return;
  if (!swap(el, m.html)) return;
  if (el.dataset.tab) syncTab(el, el.dataset.tab);
  scrollEnd(el);
  followGo(el);
  if (m.region === "ops-control") syncBusy();
}

// ---- Waiting buttons and live output ----------------------------------
function busy() {
  const ctrl = document.getElementById("ops-control");
  return !!(ctrl && ctrl.querySelector("[data-running]"));
}

function waits(b, isBusy) {
  const input = document.getElementById(b.getAttribute("data-needs") || "");
  const empty = input instanceof HTMLInputElement && input.value.trim() === "";
  b.disabled = (isBusy && b.hasAttribute("data-busy")) || empty;
}

function syncBusy() {
  document.querySelectorAll("button[data-busy], button[data-needs]").forEach((b) => waits(b, busy()));
}

function scrollEnd(root) {
  root.querySelectorAll("[data-scroll-end]").forEach((b) => (b.scrollTop = b.scrollHeight));
}
scrollEnd(document);
followGo(document);

function retry() { timer = setTimeout(startStream, delay); delay = Math.min(delay * 2, 60000); }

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
        if (r.status === 401 || r.type === "opaqueredirect") location.assign("/login"); else retry();
      })
      .catch(() => { if (cur === es) retry(); });
  };
}

function stopStream() { clearTimeout(timer); if (es) es.close(); es = null; }

if (main && window.EventSource) {
  startStream();
  addEventListener("pagehide", stopStream);
  addEventListener("pageshow", (e) => { if (e.persisted && !es) startStream(); });
}

// ---- Changes panel ------------------------------------------------------
function syncTab(box, tab) {
  if (!box || !tab) return;
  box.dataset.tab = tab;
  box.querySelectorAll("[data-ptab]").forEach((a) => a.setAttribute("aria-selected", String(a.getAttribute("data-ptab") === tab)));
  box.querySelectorAll("[data-ppanel]").forEach((p) => (p.hidden = p.getAttribute("data-ppanel") !== tab));
}

function setPanel(open) {
  const d = document.getElementById("ops-drawer");
  if (!d) return;
  const was = !d.hidden;
  d.hidden = !open;
  if (open) {
    syncTab(document.getElementById("ops-panel"), "changes");
    const close = d.querySelector("button[data-panel-close]");
    if (close) close.focus();
  } else if (was) {
    const trig = document.querySelector("[data-panel-open]");
    if (trig) trig.focus();
  }
}

if (new URLSearchParams(location.search).get("panel") === "1") {
  setPanel(true);
  if (history.replaceState) {
    const u = new URL(location.href);
    u.searchParams.delete("panel");
    history.replaceState(null, "", u.pathname + u.search + u.hash);
  }
}
document.addEventListener("keydown", (e) => { if (e.key === "Escape") setPanel(false); });

// ---- Ages and stale values ---------------------------------------------
function ago(sec) {
  if (sec < 1) return "just now";
  if (sec < 60) return Math.floor(sec) + " s ago";
  if (sec < 3600) return Math.floor(sec / 60) + " min ago";
  if (sec < 48 * 3600) return Math.floor(sec / 3600) + " h ago";
  return Math.floor(sec / 86400) + " d ago";
}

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
function hover(step) {
  const fig = step && step.closest("figure");
  if (!fig) return;
  const lines = fig.querySelectorAll(".chart-crosshair"), out = fig.querySelector("[data-readout-target]");
  const x = step.getAttribute("data-x");
  if (x !== null) lines.forEach((l) => { l.setAttribute("x1", x); l.setAttribute("x2", x); });
  if (out) out.textContent = step.getAttribute("data-readout") || "";
}

function unhover(fig) {
  const lines = fig.querySelectorAll(".chart-crosshair"), out = fig.querySelector("[data-readout-target]");
  lines.forEach((l) => { l.setAttribute("x1", "-1"); l.setAttribute("x2", "-1"); });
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
function followed(el, raw) {
  const v = raw.split(el.getAttribute("data-cut") || "\n")[0].trim(), empty = el.getAttribute("data-empty") || "", format = el.getAttribute("data-port");
  if (format === null) return v || empty;
  const n = /^[0-9]{1,5}$/.test(v) ? parseInt(v, 10) : 0;
  if (n < 1 || n > 65535) return empty;
  return n === 22 ? "" : format.replace("#", String(n));
}

function follow(el, input) {
  if (el instanceof HTMLInputElement) el.value = input.value.trim(); else el.textContent = followed(el, input.value);
}

document.addEventListener("input", (e) => {
  const input = e.target;
  if (!(input instanceof HTMLInputElement) || !input.id) return;
  document.querySelectorAll("[data-follow]").forEach((el) => el.getAttribute("data-follow") === input.id && follow(el, input));
  const isBusy = busy();
  document.querySelectorAll("button[data-needs]").forEach((b) => b.getAttribute("data-needs") === input.id && waits(b, isBusy));
});

// The browser can restore typed values on reload and back/forward: follow them.
function syncFields() {
  document.querySelectorAll("[data-follow]").forEach((el) => {
    const input = document.getElementById(el.getAttribute("data-follow"));
    if (input instanceof HTMLInputElement) follow(el, input);
  });
  syncBusy();
  document.querySelectorAll("[data-ca-form]").forEach(caSync);
}
syncFields();
{ const on = document.querySelector(".topbar nav [aria-current]"); if (on) on.scrollIntoView({ block: "nearest", inline: "nearest" }); } // off-screen on a phone
addEventListener("pageshow", (e) => { if (e.persisted) syncFields(); });

// ---- Theme & panel clicks -----------------------------------------------
const THEME_KEY = "hg-theme", root = document.documentElement;
const dark = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : { matches: false };

function stored() {
  try {
    const v = localStorage.getItem(THEME_KEY);
    return v === "light" || v === "dark" ? v : "";
  } catch (e) { return ""; }
}

function effective() { return root.getAttribute("data-theme") || (dark.matches ? "dark" : "light"); }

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
  if (!(e.target instanceof Element)) return;
  if (e.target.closest("[data-panel-open]")) {
    if (document.getElementById("ops-drawer")) { e.preventDefault(); setPanel(true); }
    return;
  }
  if (e.target.closest("[data-panel-close]")) { setPanel(false); return; }
  const tab = e.target.closest("[data-ptab]");
  if (tab) {
    const box = tab.closest("#ops-panel, #changes-body");
    if (box) { e.preventDefault(); syncTab(box, tab.getAttribute("data-ptab")); }
    return;
  }
  if (!e.target.closest("[data-theme-toggle]")) return;
  const next = effective() === "dark" ? "light" : "dark";
  root.setAttribute("data-theme", next);
  try { localStorage.setItem(THEME_KEY, next); } catch (err) {}
  pressed();
});

// ---- Certificate switch -------------------------------------------------
function caSync(form) {
  const picked = form.querySelector("input[name=ca]:checked"), btn = form.querySelector("[data-switch]");
  if (!picked || !btn) return;
  const same = picked.hasAttribute("data-current"), le = picked.value !== "internal";
  const warn = form.querySelector("[data-ca-warn]"), box = form.querySelector("[data-ca-email]");
  const mail = form.querySelector("input[name=email]");
  const mailChanged = le && !!mail && mail.value.trim() !== (mail.getAttribute("data-current-email") || "");
  if (warn) warn.hidden = same || picked.value !== "letsencrypt";
  if (box) box.hidden = !le;
  btn.disabled = same && !mailChanged;
}
for (const ev of ["change", "input"]) document.addEventListener(ev, (e) => {
  const form = e.target instanceof Element && e.target.closest("[data-ca-form]");
  if (form) caSync(form);
});
