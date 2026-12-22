#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""A plain coloured GTK 4 window for live_shell_test.py. It has no title bar and prints its own
size and state each time they change: "PROBE <width> <height> maximised|normal".

    probe_window.py --title T --color '#rrggbb' [--maximize] [--retitle T2 SECONDS]
        [--app-id ID] [--ignore-close]
"""
import argparse
import sys

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, GLib, Gtk  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--title", default="Probe")
ap.add_argument("--color", default="#ff8800")
ap.add_argument("--maximize", action="store_true")
ap.add_argument("--retitle", nargs=2)
ap.add_argument("--app-id")
ap.add_argument("--ignore-close", action="store_true", help="stay open when asked to close")
args = ap.parse_args()

if args.app_id:
    GLib.set_prgname(args.app_id)  # GTK uses it as the window's app ID
Gtk.init()
css = Gtk.CssProvider()
css.load_from_string("window.probe { background: %s; border-radius: 0; box-shadow: none; }" % args.color)
Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, 900)
win = Gtk.Window(title=args.title)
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
if args.retitle:
    GLib.timeout_add(int(float(args.retitle[1]) * 1000), lambda: win.set_title(args.retitle[0]) and False)
loop.run()
sys.exit(0)
