#!/usr/bin/env python3
"""Render the WCOS shell mockup to PNG with Playwright (headless Chromium).
Serves the folder over a throwaway localhost HTTP server (the box's Chrome does
not execute scripts for file:// pages). Fails on any JavaScript error or if the
UI did not populate, so it doubles as a smoke test."""
import functools, http.server, pathlib, shutil, sys, threading
from playwright.sync_api import sync_playwright

HERE = pathlib.Path(__file__).resolve().parent
SHOTS = {"screenshot-start-open.png": "?start=open&time=2026-12-14T20:30:00",
         "screenshot-desktop.png": "?time=2026-12-14T20:30:00"}

class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=str(HERE)))
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{srv.server_address[1]}/index.html"
errors, problems = [], []
with sync_playwright() as p:
    exe = shutil.which("google-chrome") or shutil.which("chromium")  # system browser if present
    b = p.chromium.launch(args=["--no-sandbox"], executable_path=exe) if exe else p.chromium.launch(args=["--no-sandbox"])
    page = b.new_page(viewport={"width": 1366, "height": 768})
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("console", lambda m: m.type == "error" and errors.append(m.text))
    for name, q in SHOTS.items():
        page.goto(base + q)
        page.wait_for_timeout(500)
        rows = page.locator("#filerows tr").count()
        pins = page.locator("#pinned .pin").count()
        start_open = page.locator("#startmenu").is_visible()
        if rows != 6 or pins != 12 or start_open != ("start=open" in q):
            problems.append(f"{name}: rows={rows} pins={pins} start_open={start_open}")
        page.screenshot(path=str(HERE / name))
        print(f"{name}: file rows={rows} pinned={pins} start_open={start_open}")
    b.close()
srv.shutdown()
if errors or problems:
    print("FAILED:", *errors, *problems, sep="\n  "); sys.exit(1)
print("mockup render OK")
