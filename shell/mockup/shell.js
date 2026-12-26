// SPDX-License-Identifier: MPL-2.0
// WCOS shell mockup behaviour (UX iteration only, not product code).
// Start menu, live clock, draggable windows, and the personalisation settings required by
// shell/M1_SPEC.md section 6: taskbar position (4 edges), removable Recommended section,
// never-combine taskbar buttons, user-chosen web search provider.
//
// Query hooks for deterministic tests/screenshots (they override but never persist):
//   ?start=open  ?settings=open  ?time=ISO  ?taskbar=top|bottom|left|right
//   ?combine=always|never  ?recommended=on|off  ?search=<provider id>|none
// The mockup makes no network requests and has no ad or suggestion surfaces.
const pinnedApps = [
  ["Files", "ico-folder"], ["Terminal", "ico-term"], ["Browser", "ico-web"], ["Settings", "ico-gear"],
  ["hello_min", "ico-app"], ["Notepad", "ico-doc"], ["This Computer", "ico-pc"], ["App Store", "ico-app"],
  ["Recycle Bin", "ico-trash"], ["Docs", "ico-doc"], ["Setup", "ico-app"], ["Tasks", "ico-gear"],
];
const files = [
  ["Projects", "Dec 14, 2026 7:58 PM", "File folder", "", "ico-folder"],
  ["Receipts", "Dec 2, 2026 11:10 AM", "File folder", "", "ico-folder"],
  ["hello_min.exe", "Dec 14, 2026 8:13 PM", "Application (PE32+)", "7 KB", "ico-app"],
  ["msgbox.exe", "Dec 14, 2026 8:13 PM", "Application (PE32+)", "7 KB", "ico-app"],
  ["M1_SPEC.md", "Dec 14, 2026 8:20 PM", "Markdown document", "14 KB", "ico-doc"],
  ["notes.txt", "Nov 30, 2026 4:02 PM", "Text document", "38 KB", "ico-doc"],
];
// Open windows shown on the taskbar: [app, window title, icon]. 4 apps, 6 windows.
const windows = [
  ["Files", "Documents", "ico-folder"], ["Files", "Downloads", "ico-folder"],
  ["Terminal", "build log", "ico-term"],
  ["Browser", "Wine AppDB notes", "ico-web"], ["Browser", "WCOS wiki", "ico-web"],
  ["Settings", "Personalization", "ico-gear"],
];
// Web search providers are listed alphabetically (neutral order); none is selected by default.
const providers = [
  ["bing", "Bing", "https://www.bing.com/search?q="], ["brave", "Brave Search", "https://search.brave.com/search?q="],
  ["ddg", "DuckDuckGo", "https://duckduckgo.com/?q="], ["ecosia", "Ecosia", "https://www.ecosia.org/search?q="],
  ["google", "Google", "https://www.google.com/search?q="], ["mojeek", "Mojeek", "https://www.mojeek.com/search?q="],
  ["qwant", "Qwant", "https://www.qwant.com/?q="], ["startpage", "Startpage", "https://www.startpage.com/do/search?q="],
];
const recommendedItems = [
  ["ico-doc", "M1_SPEC.md", "Kernel team · 2 min ago"],
  ["ico-app", "hello_min.exe", "opened with wcos-peload · 5 min ago"],
  ["ico-doc", "WINE_INTEGRATION.md", "docs/compat · today"],
];
const DEFAULTS = { taskbar: "bottom", combine: "always", recommended: true, search: "none" };
const STORE_KEY = "wcos.shell.settings.v1";
const $ = (s) => document.querySelector(s);
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

// Settings files are untrusted input: anything malformed falls back to defaults per key.
function sanitizeSettings(raw) {
  const out = { ...DEFAULTS };
  let o;
  try { o = typeof raw === "string" ? JSON.parse(raw) : raw; } catch (e) { return out; }
  if (!o || typeof o !== "object" || Array.isArray(o)) return out;
  if (["bottom", "top", "left", "right"].includes(o.taskbar)) out.taskbar = o.taskbar;
  if (["always", "never"].includes(o.combine)) out.combine = o.combine;
  if (typeof o.recommended === "boolean") out.recommended = o.recommended;
  if (o.search === "none" || providers.some((p) => p[0] === o.search)) out.search = o.search;
  return out;
}
function loadSettings() {
  let raw = null;
  try { raw = localStorage.getItem(STORE_KEY); } catch (e) { /* storage unavailable */ }
  return raw === null ? { ...DEFAULTS } : sanitizeSettings(raw);
}
function saveSettings() { try { localStorage.setItem(STORE_KEY, JSON.stringify(settings)); } catch (e) { /* ignore */ } }

const params = new URLSearchParams(location.search);
let settings = loadSettings();
const overrides = {};
if (params.has("taskbar")) overrides.taskbar = params.get("taskbar");
if (params.has("combine")) overrides.combine = params.get("combine");
if (params.has("recommended")) {
  const rec = params.get("recommended");
  if (rec === "on") overrides.recommended = true;
  else if (rec === "off") overrides.recommended = false;
}
if (params.has("search")) overrides.search = params.get("search");
settings = sanitizeSettings({ ...settings, ...overrides });

$("#pinned").replaceChildren(...pinnedApps.map(([n, i]) => {
  const pin = el("div", "pin");
  pin.tabIndex = 0;
  pin.append(el("span", "ico " + i), document.createTextNode(n));
  return pin;
}));
$("#filerows").replaceChildren(...files.map(([n, d, t, s, i]) => {
  const tr = document.createElement("tr");
  const td0 = document.createElement("td");
  td0.append(el("span", "ico sm " + i), document.createTextNode(n));
  tr.append(td0, el("td", "", d), el("td", "", t), el("td", "", s));
  return tr;
}));
const optNone = el("option", "", "None (search this computer only)");
optNone.value = "none";
$("#opt-search").replaceChildren(optNone, ...providers.map(([id, name]) => {
  const opt = el("option", "", name);
  opt.value = id;
  return opt;
}));

function buildRecommendedSection() {
  const sec = document.createElement("section");
  sec.id = "recommended";
  sec.setAttribute("aria-label", "Recommended");
  const head = el("div", "start-h");
  head.append(el("span", "", "Recommended"));
  const ul = el("ul", "recent");
  for (const [ico, title, meta] of recommendedItems) {
    const li = document.createElement("li");
    const box = document.createElement("div");
    box.append(el("b", "", title), el("small", "", meta));
    li.append(el("span", "ico " + ico + " sm"), box);
    ul.append(li);
  }
  sec.append(head, ul);
  return sec;
}

function renderTaskbarApps() {
  const never = settings.combine === "never";
  let items;
  if (never) items = windows.map(([app, title, ico]) => ({ app, label: title, ico, count: 1 }));
  else {
    items = [];
    for (const [app, , ico] of windows) {
      const hit = items.find((i) => i.app === app);
      if (hit) hit.count++; else items.push({ app, label: app, ico, count: 1 });
    }
  }
  $("#tbapps").replaceChildren(...items.map((i, n) => {
    const b = el("button", "tb-app" + (n === 0 ? " active" : ""));
    b.dataset.app = i.app;
    b.title = never ? i.app + " — " + i.label : i.app;
    b.append(el("span", "ico " + i.ico));
    if (never) b.append(el("span", "tb-label", i.label));
    if (!never && i.count > 1) {
      const badge = el("span", "tb-badge", String(i.count));
      badge.setAttribute("aria-label", i.count + " windows");
      b.append(badge);
    }
    return b;
  }));
}

// Recommended is added to / removed from the DOM, not just emptied or hidden.
function renderRecommended() {
  const slot = $("#recommended-slot");
  if (settings.recommended) slot.replaceChildren(buildRecommendedSection());
  else slot.replaceChildren();
  $("#startmenu").classList.toggle("no-recommended", !settings.recommended);
}

function providerById(id) { return providers.find((p) => p[0] === id); }
function renderSearchUi() {
  const p = providerById(settings.search);
  $(".start-search").placeholder = p ? "Type to search this computer and the web" : "Type to search apps, settings and files";
  $(".tb-search .lbl").textContent = "Search";
  $(".tb-search").title = p ? "Search this computer, web results from " + p[1] : "Search this computer";
  runSearch($("#start-search").value);
}
// Local search first. The web row exists only when the user has chosen a provider.
function runSearch(q) {
  q = String(q).trim().toLowerCase();
  const list = $("#results");
  $("#start-home").hidden = q !== "";
  list.hidden = q === "";
  if (q === "") { list.replaceChildren(); return; }
  const local = [...pinnedApps.map(([n, i]) => ["App", n, i]), ...files.map(([n, , , , i]) => ["File", n, i])]
    .filter(([, n]) => n.toLowerCase().includes(q));
  const nodes = local.map(([k, n, i]) => {
    const li = el("li", "res res-local");
    li.append(el("span", "ico sm " + i), el("b", "", n), el("small", "", k + " · this computer"));
    return li;
  });
  if (!local.length) nodes.push(el("li", "res res-none", "No matches on this computer"));
  const p = providerById(settings.search);
  if (p && typeof p[2] === "string" && p[2].startsWith("https://")) {
    const li = el("li", "res res-web");
    const a = document.createElement("a");
    a.href = p[2] + encodeURIComponent(q);
    a.rel = "noopener noreferrer";
    a.textContent = "Search the web for “" + q + "” with " + p[1];
    li.append(a);
    nodes.push(li);
  }
  list.replaceChildren(...nodes);
}

function applySettings() {
  const root = document.documentElement;
  root.dataset.taskbar = settings.taskbar;
  root.dataset.combine = settings.combine;
  renderTaskbarApps(); renderRecommended(); renderSearchUi();
  document.querySelectorAll('input[name="taskbar"]').forEach((r) => (r.checked = r.value === settings.taskbar));
  document.querySelectorAll('input[name="combine"]').forEach((r) => (r.checked = r.value === settings.combine));
  $("#opt-recommended").checked = settings.recommended;
  $("#opt-search").value = settings.search;
}
function update(patch) { settings = sanitizeSettings({ ...settings, ...patch }); saveSettings(); applySettings(); }
document.querySelectorAll('input[name="taskbar"]').forEach((r) => r.addEventListener("change", () => r.checked && update({ taskbar: r.value })));
document.querySelectorAll('input[name="combine"]').forEach((r) => r.addEventListener("change", () => r.checked && update({ combine: r.value })));
$("#opt-recommended").addEventListener("change", (e) => update({ recommended: e.target.checked }));
$("#opt-search").addEventListener("change", (e) => update({ search: e.target.value }));
$("#opt-reset").addEventListener("click", () => update({ ...DEFAULTS }));
$("#start-search").addEventListener("input", (e) => runSearch(e.target.value));

const start = $("#startmenu"), btn = $("#startbtn"), settingsWin = $("#settings");
function setStart(open) {
  start.hidden = !open; btn.setAttribute("aria-expanded", String(open));
  if (open) { $("#start-search").focus(); } else { $("#start-search").value = ""; runSearch(""); }
}
function setSettings(open) { settingsWin.hidden = !open; }
btn.addEventListener("click", (e) => { e.stopPropagation(); setStart(start.hidden); });
$("#tbapps").addEventListener("click", (e) => { if (e.target.closest('[data-app="Settings"]')) { e.stopPropagation(); setSettings(true); } });
$("#settings-close").addEventListener("click", () => setSettings(false));
document.addEventListener("click", (e) => { if (!start.contains(e.target)) setStart(false); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") setStart(false); if (e.key === "Meta") setStart(start.hidden); });
applySettings();
if (params.get("start") === "open") setStart(true);
if (params.get("settings") === "open") setSettings(true);

function tick() {
  const fixed = params.get("time"); // deterministic screenshots
  const parsed = fixed ? new Date(fixed) : null;
  const d = (parsed && !Number.isNaN(parsed.getTime())) ? parsed : new Date();
  $("#clock").textContent = d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) + "\n" + d.toLocaleDateString();
}
tick(); setInterval(tick, 15000);

function makeDraggable(win) {
  const bar = win.querySelector(".titlebar");
  bar.addEventListener("pointerdown", (e) => {
    const ox = e.clientX - win.offsetLeft, oy = e.clientY - win.offsetTop;
    const move = (ev) => { win.style.left = ev.clientX - ox + "px"; win.style.top = Math.max(0, ev.clientY - oy) + "px"; };
    const up = () => { removeEventListener("pointermove", move); removeEventListener("pointerup", up); };
    addEventListener("pointermove", move); addEventListener("pointerup", up);
  });
}
makeDraggable($("#explorer")); makeDraggable(settingsWin);
