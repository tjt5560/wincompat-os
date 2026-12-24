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
const DEFAULTS = { taskbar: "bottom", combine: "always", recommended: true, search: "none" };
const STORE_KEY = "wcos.shell.settings.v1";
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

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
if (params.has("recommended")) overrides.recommended = params.get("recommended") === "on";
if (params.has("search")) overrides.search = params.get("search");
settings = sanitizeSettings({ ...settings, ...overrides });

$("#pinned").innerHTML = pinnedApps.map(([n, i]) => `<div class="pin" tabindex="0"><span class="ico ${i}"></span>${n}</div>`).join("");
$("#filerows").innerHTML = files.map(([n, d, t, s, i]) => `<tr><td><span class="ico sm ${i}"></span>${n}</td><td>${d}</td><td>${t}</td><td>${s}</td></tr>`).join("");
$("#opt-search").innerHTML = '<option value="none">None (search this computer only)</option>' +
  providers.map(([id, name]) => `<option value="${id}">${name}</option>`).join("");

const recommendedHTML = `<section id="recommended" aria-label="Recommended">
  <div class="start-h"><span>Recommended</span></div>
  <ul class="recent">
    <li><span class="ico ico-doc sm"></span><div><b>M1_SPEC.md</b><small>Kernel team · 2 min ago</small></div></li>
    <li><span class="ico ico-app sm"></span><div><b>hello_min.exe</b><small>opened with wcos-peload · 5 min ago</small></div></li>
    <li><span class="ico ico-doc sm"></span><div><b>WINE_INTEGRATION.md</b><small>docs/compat · today</small></div></li>
  </ul></section>`;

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
  $("#tbapps").innerHTML = items.map((i, n) =>
    `<button class="tb-app${n === 0 ? " active" : ""}" data-app="${esc(i.app)}" title="${esc(i.app)}${never ? " — " + esc(i.label) : ""}">` +
    `<span class="ico ${i.ico}"></span>${never ? `<span class="tb-label">${esc(i.label)}</span>` : ""}` +
    `${!never && i.count > 1 ? `<span class="tb-badge" aria-label="${i.count} windows">${i.count}</span>` : ""}</button>`).join("");
}

// Recommended is added to / removed from the DOM, not just emptied or hidden.
function renderRecommended() {
  $("#recommended-slot").innerHTML = settings.recommended ? recommendedHTML : "";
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
  q = q.trim().toLowerCase();
  const list = $("#results");
  $("#start-home").hidden = q !== "";
  list.hidden = q === "";
  if (q === "") { list.innerHTML = ""; return; }
  const local = [...pinnedApps.map(([n, i]) => ["App", n, i]), ...files.map(([n, , , , i]) => ["File", n, i])]
    .filter(([, n]) => n.toLowerCase().includes(q));
  let html = local.map(([k, n, i]) => `<li class="res res-local"><span class="ico sm ${i}"></span><b>${esc(n)}</b><small>${k} · this computer</small></li>`).join("");
  if (!local.length) html += '<li class="res res-none">No matches on this computer</li>';
  const p = providerById(settings.search);
  if (p) html += `<li class="res res-web"><a href="${p[2]}${encodeURIComponent(q)}" rel="noreferrer">Search the web for “${esc(q)}” with ${esc(p[1])}</a></li>`;
  list.innerHTML = html;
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
  const d = fixed ? new Date(fixed) : new Date();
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
