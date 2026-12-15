// WCOS shell mockup behaviour: Start menu toggle, live clock, draggable window,
// file list. ?start=open opens the Start menu (used for screenshots).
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
  ["notes.txt", "Nov 30, 2026 4:02 PM", "Spreadsheet", "38 KB", "ico-doc"],
];
const $ = (s) => document.querySelector(s);
$("#pinned").innerHTML = pinnedApps.map(([n, i]) => `<div class="pin" tabindex="0"><span class="ico ${i}"></span>${n}</div>`).join("");
$("#filerows").innerHTML = files.map(([n, d, t, s, i]) => `<tr><td><span class="ico sm ${i}"></span>${n}</td><td>${d}</td><td>${t}</td><td>${s}</td></tr>`).join("");

const start = $("#startmenu"), btn = $("#startbtn");
function setStart(open) { start.hidden = !open; btn.setAttribute("aria-expanded", String(open)); if (open) start.querySelector("input").focus(); }
btn.addEventListener("click", (e) => { e.stopPropagation(); setStart(start.hidden); });
document.addEventListener("click", (e) => { if (!start.contains(e.target)) setStart(false); });
document.addEventListener("keydown", (e) => { if (e.key === "Escape") setStart(false); if (e.key === "Meta") setStart(start.hidden); });
if (new URLSearchParams(location.search).get("start") === "open") setStart(true);

function tick() {
  const fixed = new URLSearchParams(location.search).get("time"); // deterministic screenshots
  const d = fixed ? new Date(fixed) : new Date();
  $("#clock").textContent = d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" }) + "\n" + d.toLocaleDateString();
}
tick(); setInterval(tick, 15000);

const win = $("#explorer"), bar = win.querySelector(".titlebar");
bar.addEventListener("pointerdown", (e) => {
  const ox = e.clientX - win.offsetLeft, oy = e.clientY - win.offsetTop;
  const move = (ev) => { win.style.left = ev.clientX - ox + "px"; win.style.top = Math.max(0, ev.clientY - oy) + "px"; };
  const up = () => { removeEventListener("pointermove", move); removeEventListener("pointerup", up); };
  addEventListener("pointermove", move); addEventListener("pointerup", up);
});
