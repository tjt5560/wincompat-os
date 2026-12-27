#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""A plain coloured GTK 4 window for live_shell_test.py. It has no title bar and prints its own
size and state each time they change: "PROBE <width> <height> maximised|normal".

    probe_window.py --title T --color '#rrggbb' [--maximize] [--retitle T2 SECONDS]
        [--app-id ID] [--ignore-close]
"""
import argparse
import math
import re
import sys

MAX_TEXT_BYTES = 256
MAX_RETITLE_SECS = 3600.0
_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_USER_PATH_RE = re.compile(r"(?:[A-Za-z]:\\Users\\[^\\\s'\":,)]+|[/\\]root(?:[/\\][^\s'\":,;)\]]*|(?![A-Za-z0-9_-]))|[/\\](?:home|Users|run[/\\]media|media|mnt)[/\\][^/\\\s'\":,)]+)", re.IGNORECASE)


def _scrub_pii(text: str) -> str:
    raw = str(text)
    if "%" not in raw and "&" not in raw:
        return _USER_PATH_RE.sub("<user-path>", raw)
    cur = raw
    orig_starts = list(range(len(raw) + 1))
    for _ in range(4):
        if "%" not in cur and "&" not in cur:
            break
        decoded_chars = []
        step_starts = []
        changed = False
        i = 0
        n = len(cur)
        while i < n:
            if cur[i] == "%" and i + 5 < n:
                u6 = cur[i : i + 6].lower()
                if u6 == "%u005c":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if u6 == "%u002f":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if cur[i] == "&":
                e5 = cur[i : i + 5].lower()
                if e5 == "&#92;":
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                if e5 in ("&#47;", "&sol;"):
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 5
                    changed = True
                    continue
                e6 = cur[i : i + 6].lower()
                if e6 in ("&#x5c;", "&bsol;"):
                    decoded_chars.append("\\")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
                if e6 == "&#x2f;":
                    decoded_chars.append("/")
                    step_starts.append(i)
                    i += 6
                    changed = True
                    continue
            if i + 2 < n and cur[i] == "%":
                hex_pair = cur[i + 1 : i + 3]
                if all(ch in "0123456789abcdefABCDEF" for ch in hex_pair):
                    byte_val = int(hex_pair, 16)
                    if 0x20 <= byte_val < 0x7F:
                        decoded_chars.append(chr(byte_val))
                        step_starts.append(i)
                        i += 3
                        changed = True
                        continue
            decoded_chars.append(cur[i])
            step_starts.append(i)
            i += 1
        if not changed:
            break
        step_starts.append(n)
        cur = "".join(decoded_chars)
        orig_starts = [orig_starts[idx] for idx in step_starts]
    matches = list(_USER_PATH_RE.finditer(cur))
    if not matches:
        return raw
    out = []
    cursor = 0
    for m in matches:
        o_start = orig_starts[m.start()]
        o_end = orig_starts[m.end()]
        if o_start < cursor:
            continue
        out.append(raw[cursor:o_start])
        out.append("<user-path>")
        cursor = o_end
    out.append(raw[cursor:])
    return "".join(out)


def _validate_text(value: str, label: str) -> str:
    if not isinstance(value, str) or len(value.encode("utf-8", errors="surrogateescape")) > MAX_TEXT_BYTES:
        raise ValueError(f"{label} exceeds {MAX_TEXT_BYTES} bytes")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError(f"{label} contains forbidden control characters")
    return value


def _validate_args(args) -> tuple[str, str, str | None, tuple[str, float] | None]:
    title = _validate_text(args.title, "--title")
    if not _HEX_COLOR_RE.fullmatch(args.color or ""):
        raise ValueError("--color must be a 6-digit hex value like #ff8800")
    if args.app_id is not None:
        if not args.app_id.strip():
            raise ValueError("--app-id must not be empty")
        app_id = _validate_text(args.app_id, "--app-id")
    else:
        app_id = None
    retitle = None
    if args.retitle is not None:
        new_title = _validate_text(args.retitle[0], "--retitle title")
        try:
            secs = float(args.retitle[1])
        except ValueError as exc:
            raise ValueError("--retitle seconds must be a finite number") from exc
        if not math.isfinite(secs) or secs < 0.0 or secs > MAX_RETITLE_SECS:
            raise ValueError(f"--retitle seconds must be between 0 and {MAX_RETITLE_SECS}")
        retitle = (new_title, secs)
    return title, args.color, app_id, retitle


ap = argparse.ArgumentParser()
ap.add_argument("--title", default="Probe")
ap.add_argument("--color", default="#ff8800")
ap.add_argument("--maximize", action="store_true")
ap.add_argument("--retitle", nargs=2)
ap.add_argument("--app-id")
ap.add_argument("--ignore-close", action="store_true", help="stay open when asked to close")


def main(argv=None) -> int:
    args = ap.parse_args(argv)
    try:
        title, color, app_id, retitle = _validate_args(args)
    except ValueError as exc:
        print(f"error: {_scrub_pii(exc)}", file=sys.stderr)
        return 2

    try:
        import gi

        gi.require_version("Gtk", "4.0")
        gi.require_version("Gdk", "4.0")
        from gi.repository import Gdk, GLib, Gtk  # noqa: E402
    except Exception as exc:  # noqa: BLE001
        print(f"SKIP: GTK 4 bindings unavailable: {_scrub_pii(exc)}", file=sys.stderr)
        return 77

    if app_id:
        GLib.set_prgname(app_id)  # GTK uses it as the window's app ID
    Gtk.init()
    display = Gdk.Display.get_default()
    if display is None:
        print("error: no Wayland/GTK display available", file=sys.stderr)
        return 2
    css = Gtk.CssProvider()
    css.load_from_string("window.probe { background: %s; border-radius: 0; box-shadow: none; }" % color)
    Gtk.StyleContext.add_provider_for_display(display, css, 900)
    win = Gtk.Window(title=title)
    win.add_css_class("probe")
    win.set_decorated(False)
    win.set_default_size(600, 400)
    loop = GLib.MainLoop()
    win.connect("close-request", lambda *_: True if args.ignore_close else loop.quit())

    def report(surface, *_):
        state = "maximised" if surface.get_state() & Gdk.ToplevelState.MAXIMIZED else "normal"
        print("PROBE", surface.get_width(), surface.get_height(), state, flush=True)

    win.realize()
    win.get_surface().connect("layout", report)
    win.get_surface().connect("notify::state", report)
    if args.maximize:
        win.maximize()
    win.present()
    if retitle:
        GLib.timeout_add(int(retitle[1] * 1000), lambda: win.set_title(retitle[0]) and False)
    loop.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
