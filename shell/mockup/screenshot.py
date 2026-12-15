#!/usr/bin/env python3
"""Render the WCOS shell mockup to PNG with Playwright (headless Chromium) and run the
shell behaviour tests (one or more cases per personalisation toggle).
Serves the folder over a throwaway localhost HTTP server (the box's Chrome does
not execute scripts for file:// pages). Fails on any JavaScript error, any non-local
network request, or any failed case, so it doubles as a smoke test.

Every case runs in a fresh browser context so saved settings never leak between cases."""
import functools, http.server, json, pathlib, random, shutil, sys, threading
from playwright.sync_api import sync_playwright

HERE = pathlib.Path(__file__).resolve().parent
T = "time=2026-12-14T20:30:00"
SHOTS = {  # screenshot name -> query string
    "screenshot-start-open.png": f"?start=open&{T}",
    "screenshot-desktop.png": f"?{T}",
    "screenshot-taskbar-top.png": f"?taskbar=top&start=open&{T}",
    "screenshot-taskbar-left-never-combine.png": f"?taskbar=left&combine=never&{T}",
    "screenshot-start-no-recommended.png": f"?start=open&recommended=off&{T}",
    "screenshot-settings.png": f"?settings=open&{T}",
}
VW, VH = 1366, 768

class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(HERE)))
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_address[1]}/index.html"
errors, problems, results = [], [], []
external = []

def box(page, sel):
    b = page.locator(sel).bounding_box()
    assert b, f"{sel} has no box"
    return b

def overlaps(a, b):
    return a["x"] < b["x"] + b["width"] - 0.5 and b["x"] < a["x"] + a["width"] - 0.5 and \
           a["y"] < b["y"] + b["height"] - 0.5 and b["y"] < a["y"] + a["height"] - 0.5

CASES = []
def case(fn):
    CASES.append(fn); return fn

@case
def default_state(page, go):
    """Defaults: bottom taskbar, combined buttons, Recommended present, no web provider."""
    go("")
    assert page.locator("#filerows tr").count() == 6
    assert page.locator("#pinned .pin").count() == 12
    assert page.evaluate("document.documentElement.dataset.taskbar") == "bottom"
    assert page.evaluate("document.documentElement.dataset.combine") == "always"
    assert not page.locator("#startmenu").is_visible() and not page.locator("#settings").is_visible()

def taskbar_case(edge):
    def run(page, go):
        go(f"?taskbar={edge}&start=open&{T}")
        tb, desk, st = box(page, "#taskbar"), box(page, "#desktop"), box(page, "#startmenu")
        assert page.evaluate("document.documentElement.dataset.taskbar") == edge
        if edge == "bottom": assert abs(tb["y"] + tb["height"] - VH) < 1 and tb["width"] == VW
        if edge == "top": assert tb["y"] == 0 and tb["width"] == VW
        if edge == "left": assert tb["x"] == 0 and tb["height"] == VH
        if edge == "right": assert abs(tb["x"] + tb["width"] - VW) < 1 and tb["height"] == VH
        assert not overlaps(tb, desk), f"taskbar overlaps desktop: {tb} {desk}"
        assert not overlaps(tb, st), f"Start overlaps taskbar: {tb} {st}"
        assert st["x"] >= 0 and st["y"] >= 0 and st["x"] + st["width"] <= VW and st["y"] + st["height"] <= VH, f"Start outside screen: {st}"
        parts = [("#startbtn", page.locator("#startbtn")), (".tb-search", page.locator(".tb-search")), ("#clock", page.locator("#clock"))]
        parts += [(".tb-app", page.locator(".tb-app").nth(i)) for i in range(page.locator(".tb-app").count())]
        for sel, loc in parts:  # everything reachable inside the bar
            b = loc.bounding_box()
            assert b["x"] >= tb["x"] - 1 and b["y"] >= tb["y"] - 1 and b["x"] + b["width"] <= tb["x"] + tb["width"] + 1 \
                and b["y"] + b["height"] <= tb["y"] + tb["height"] + 1, f"{sel} {b} outside taskbar {tb}"
    run.__name__ = f"taskbar_position_{edge}"
    return run
for _e in ("bottom", "top", "left", "right"):
    case(taskbar_case(_e))

@case
def taskbar_position_via_settings_persists(page, go):
    """Choosing an edge in Settings applies immediately and survives a reload."""
    go(f"?settings=open&{T}")
    page.check('input[name="taskbar"][value="right"]')
    assert page.evaluate("document.documentElement.dataset.taskbar") == "right"
    go(f"?{T}")  # fresh load, no override: persisted value must win
    assert page.evaluate("document.documentElement.dataset.taskbar") == "right"

@case
def settings_reset_restores_defaults(page, go):
    go(f"?settings=open&{T}")
    page.check('input[name="taskbar"][value="top"]'); page.check('input[name="combine"][value="never"]')
    page.uncheck("#opt-recommended"); page.select_option("#opt-search", "ddg")
    page.click("#opt-reset")
    s = page.evaluate("settings")
    assert s == {"taskbar": "bottom", "combine": "always", "recommended": True, "search": "none"}, s

@case
def recommended_removable(page, go):
    """Recommended is removed from the DOM (not merely empty/hidden) and the menu shrinks."""
    go(f"?start=open&{T}")
    assert page.locator("#recommended").count() == 1 and page.locator("#recommended li").count() == 3
    h_on = box(page, "#startmenu")["height"]
    go(f"?start=open&recommended=off&{T}")
    assert page.locator("#recommended").count() == 0, "Recommended section still in the DOM"
    assert "Recommended" not in page.inner_text("#startmenu")
    h_off = box(page, "#startmenu")["height"]
    assert h_off < h_on - 80, f"Start did not shrink: {h_on} -> {h_off}"
    assert page.locator("#pinned .pin").count() == 12  # pinned grid unaffected

@case
def recommended_toggle_via_settings_persists(page, go):
    go(f"?settings=open&{T}")
    page.uncheck("#opt-recommended")
    go(f"?start=open&{T}")
    assert page.locator("#recommended").count() == 0
    go(f"?settings=open&{T}")
    page.check("#opt-recommended")
    go(f"?start=open&{T}")
    assert page.locator("#recommended").count() == 1

@case
def never_combine_labels(page, go):
    """Never-combine: one button per window with a visible label; combined: one per app + count badge."""
    go(f"?{T}")
    assert page.locator(".tb-app").count() == 4
    assert page.locator(".tb-badge").count() == 2  # Files and Browser have 2 windows each
    assert page.locator(".tb-label").count() == 0
    go(f"?combine=never&{T}")
    assert page.locator(".tb-app").count() == 6
    assert page.locator(".tb-badge").count() == 0
    labels = [t.strip() for t in page.locator(".tb-label").all_inner_texts()]
    assert len(labels) == 6 and all(labels), labels
    assert len(set(labels)) == 6, f"labels must tell windows apart: {labels}"
    for i in range(6):
        assert page.locator(".tb-label").nth(i).is_visible()
    tb = box(page, "#taskbar")
    for i in range(6):  # all buttons fit inside the bar
        b = page.locator(".tb-app").nth(i).bounding_box()
        assert b["x"] + b["width"] <= tb["x"] + tb["width"] + 1, f"button {i} overflows: {b}"

@case
def never_combine_vertical(page, go):
    go(f"?taskbar=left&combine=never&{T}")
    tb = box(page, "#taskbar")
    assert tb["width"] > 150, "vertical never-combine bar must be wide enough for labels"
    for i in range(6):
        b = page.locator(".tb-app").nth(i).bounding_box()
        assert b["x"] >= tb["x"] and b["x"] + b["width"] <= tb["x"] + tb["width"] + 1 and b["y"] + b["height"] <= VH, b

@case
def never_combine_via_settings_persists(page, go):
    go(f"?settings=open&{T}")
    page.check('input[name="combine"][value="never"]')
    assert page.locator(".tb-app").count() == 6
    go(f"?{T}")
    assert page.locator(".tb-app").count() == 6

@case
def search_provider_is_user_choice(page, go):
    """Local search first; no web row until the user picks a provider; any listed provider works."""
    go(f"?start=open&{T}")
    assert page.evaluate("settings.search") == "none"
    page.fill("#start-search", "hello")
    assert page.locator(".res-local").count() >= 1 and page.locator(".res-web").count() == 0
    assert not page.locator("#start-home").is_visible()
    opts = page.locator("#opt-search option").all_inner_texts()
    assert opts[0].startswith("None") and len(opts) >= 6, opts
    go(f"?settings=open&{T}")
    page.select_option("#opt-search", "ddg")
    go(f"?start=open&{T}")  # persisted
    page.fill("#start-search", "hello")
    assert page.locator(".res-local").count() >= 1 and page.locator(".res-web").count() == 1
    assert "DuckDuckGo" in page.inner_text(".res-web") and "q=hello" in page.get_attribute(".res-web a", "href")
    go(f"?settings=open&{T}")
    page.select_option("#opt-search", "none")
    go(f"?start=open&{T}")
    page.fill("#start-search", "hello")
    assert page.locator(".res-web").count() == 0

@case
def search_no_match_has_no_filler(page, go):
    go(f"?start=open&{T}")
    page.fill("#start-search", "zzzz-no-such-thing")
    assert page.locator(".res-local").count() == 0 and page.locator(".res-none").count() == 1

@case
def settings_in_one_place(page, go):
    """Every option is reachable from one Settings window opened from the taskbar."""
    go(f"?{T}")
    assert not page.locator("#settings").is_visible()
    page.click('.tb-app[data-app="Settings"]')
    assert page.locator("#settings").is_visible()
    for sel in ('input[name="taskbar"]', 'input[name="combine"]', "#opt-recommended", "#opt-search"):
        assert page.locator(sel).count() >= 1 and page.locator(sel).first.is_visible(), sel

@case
def no_ads_or_suggestion_surfaces(page, go):
    go(f"?start=open&{T}")
    assert page.locator(".ad,.ads,.promo,.sponsored,[data-ad],[data-sponsored]").count() == 0
    text = (page.inner_text("body") + page.inner_text("#startmenu")).lower()
    for word in ("sponsored", "promoted", "suggested app", "try it now", "get started with", "upgrade"):
        assert word not in text, word

@case
def corrupt_settings_fall_back_to_defaults(page, go):
    """Fuzz-style: 600 seeded random/garbled settings payloads never throw and always sanitise."""
    go(f"?{T}")
    rng = random.Random(1214)
    seeds = ['{"taskbar":"top","combine":"never","recommended":false,"search":"ddg"}', "{}", "null", "[]", "123", '"x"']
    payloads = []
    for _ in range(600):
        s = list(rng.choice(seeds))
        for _ in range(rng.randint(0, 6)):
            op = rng.choice("fid")
            i = rng.randrange(len(s) + 1)
            if op == "f" and s: s[min(i, len(s) - 1)] = chr(rng.randrange(1, 255))
            elif op == "i": s.insert(i, rng.choice('{}[]",:0tfn\\ x'))
            elif op == "d" and s: del s[min(i, len(s) - 1)]
        payloads.append("".join(s))
    payloads += ['{"taskbar":"__proto__"}', '{"__proto__":{"taskbar":"top"}}', '{"taskbar":["top"]}', '{"recommended":"false"}']
    bad = page.evaluate("""(ps) => { const out = [];
        for (const p of ps) { try { const s = sanitizeSettings(p);
          const ok = ['bottom','top','left','right'].includes(s.taskbar) && ['always','never'].includes(s.combine) &&
                     typeof s.recommended === 'boolean' && (s.search === 'none' || providers.some(x => x[0] === s.search));
          if (!ok) out.push(p); } catch (e) { out.push('THROW ' + p); } }
        return out; }""", payloads)
    assert not bad, bad[:3]
    # and a corrupt stored file must not break boot
    page.evaluate("localStorage.setItem('wcos.shell.settings.v1', '{{{not json')")
    go(f"?{T}")
    assert page.evaluate("settings.taskbar") == "bottom" and page.locator("#pinned .pin").count() == 12

@case
def no_external_network_requests(page, go):
    go(f"?start=open&{T}")
    page.fill("#start-search", "hello")
    page.wait_for_timeout(200)
    assert not external, external  # telemetry/ads would show up here

with sync_playwright() as p:
    exe = shutil.which("google-chrome") or shutil.which("chromium")  # system browser if present
    b = p.chromium.launch(args=["--no-sandbox"], executable_path=exe) if exe else p.chromium.launch(args=["--no-sandbox"])

    def fresh():
        ctx = b.new_context(viewport={"width": VW, "height": VH})
        page = ctx.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on("console", lambda m: m.type == "error" and errors.append(m.text))
        page.on("request", lambda r: not r.url.startswith(("http://127.0.0.1", "data:")) and external.append(r.url))
        def go(q):
            page.goto(base + q); page.wait_for_timeout(120)
        return ctx, page, go

    for name, q in SHOTS.items():  # screenshots + render sanity, default storage each time
        ctx, page, go = fresh()
        go(q)
        rows = page.locator("#filerows tr").count(); pins = page.locator("#pinned .pin").count()
        start_open = page.locator("#startmenu").is_visible()
        if rows != 6 or pins != 12 or start_open != ("start=open" in q):
            problems.append(f"{name}: rows={rows} pins={pins} start_open={start_open}")
        page.screenshot(path=str(HERE / name))
        print(f"{name}: file rows={rows} pinned={pins} start_open={start_open}")
        ctx.close()

    for fn in CASES:
        ctx, page, go = fresh()
        try:
            fn(page, go); results.append((fn.__name__, True, ""))
        except Exception as e:  # noqa: BLE001 - report every failing case
            results.append((fn.__name__, False, f"{type(e).__name__}: {str(e)[:300]}"))
        ctx.close()
    b.close()
srv.shutdown()

for n, ok, msg in results:
    print(("  ok   " if ok else "  FAIL ") + n + (f"  {msg}" if msg else ""))
passed = sum(1 for _, ok, _ in results if ok); failed = len(results) - passed
print(f"shell mockup tests: {passed} passed, {failed} failed")
if errors or problems or failed or external:
    print("FAILED:", *errors, *problems, *external, sep="\n  "); sys.exit(1)
print("mockup render OK")
