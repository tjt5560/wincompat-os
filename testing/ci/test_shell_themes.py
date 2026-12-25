#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for testing/smoke/shell_themes.py, with made-up pictures and, when labwc is installed, a stand-in shell."""
import contextlib
import io
import os
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "smoke"))
import shell_themes as th  # noqa: E402

W, H, BAR, MENU = 200, 100, (0, 90, 200, 10), (5, 20, 60, 68)
COLOURS = {"aurora": (250, 251, 255), "glass-silk": (230, 220, 245), "dusk-ridges": (40, 35, 60)}
# A real GTK shell with themes. MODE names the one thing that doesn't work.
STAND_IN = '''#!/usr/bin/python3
# WCOS-SHELL-THEME
import os, pathlib, sys
MODE = %r
if os.environ.get("LD_PRELOAD") is None:
    os.environ["LD_PRELOAD"] = "libgtk4-layer-shell.so.0"
    os.execv(sys.executable, [sys.executable, *sys.argv])
import gi
gi.require_version("Gtk", "4.0"); gi.require_version("Gtk4LayerShell", "1.0")
from gi.repository import Gdk, Gio, GLib, Gtk, Gtk4LayerShell as Layer
COLOURS = {"aurora": "#fafbff", "glass-silk": "#e6dcf5", "dusk-ridges": "#28233c"}
conf = pathlib.Path(os.environ["XDG_CONFIG_HOME"], "wcos/shell.conf")
app = Gtk.Application(application_id="org.wcos.Standin", flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
css, state = Gtk.CssProvider(), {"theme": None, "start": None}
def surface(name, height, *edges):
    w = Gtk.Window(application=app); w.add_css_class(name)
    Layer.init_for_window(w); Layer.set_namespace(w, name)
    for e in edges: Layer.set_anchor(w, e, True)
    w.set_default_size(300, height); w.set_child(Gtk.Label(label=name)); w.present(); return w
def apply():
    theme = conf.read_text().split("=")[1].strip()
    if theme != state["theme"]:
        first = state["theme"] is None
        state["theme"] = theme
        if MODE == "restart" and not first: os._exit(3)
        if not (MODE == "stuck" and not first):
            start = COLOURS["aurora"] if MODE == "start-forgotten" and not first else COLOURS[theme]
            css.load_from_string(".wcos-bar { background: %%s } .wcos-start { background: %%s }" %% (COLOURS[theme], start))
        GLib.timeout_add(200, lambda: print("WCOS-SHELL-THEME", theme, flush=True))
    return True
def run(app, cmd):
    if "--toggle-start" in cmd.get_arguments():
        surface("wcos-start", 300, Layer.Edge.LEFT)
        GLib.timeout_add(300, lambda: print("WCOS-SHELL-START-OPEN 0 210 300 300", flush=True))
    else:
        Gtk.StyleContext.add_provider_for_display(Gdk.Display.get_default(), css, 700)
        surface("wcos-bar", 52, Layer.Edge.BOTTOM, Layer.Edge.LEFT, Layer.Edge.RIGHT)
        GLib.timeout_add(300, lambda: print("WCOS-SHELL-READY 0 668 1280 52", flush=True))
        apply(); GLib.timeout_add(100, apply)
    return 0
app.connect("command-line", run)
app.run(sys.argv)
'''


def picture(theme, start=None, extra=()):
    px = bytearray(bytes((20, 60, 90)) * (W * H))
    for (x, y, w, h), colour in ((BAR, COLOURS[theme]), (MENU, COLOURS[start or theme]), *extra):
        for row in range(y, y + h):
            px[(row * W + x) * 3:(row * W + x + w) * 3] = bytes(colour) * w
    return b"P6\n%d %d\n255\n" % (W, H) + bytes(px)


def evidence():
    once = {"rects": {"taskbar": BAR, "start": MENU}, "counts": {"the shell was started": 1}}
    pics = {t: picture(t) for t in th.THEMES}
    pics.update({"aurora-again": picture("aurora"), **{f"fresh-{t}": picture(t) for t in th.THEMES[1:]}})
    return {"problems": [], "sessions": {n: dict(once) for n in ("live", *th.FRESH)}}, pics


class Judge(unittest.TestCase):
    def expect(self, said, facts, pics):
        problems = th.judge(facts, pics)
        self.assertTrue(any(said in p for p in problems), problems)

    def test_good(self):
        self.assertEqual(th.judge(*evidence()), [])

    def test_text_cursor_may_blink(self):
        facts, pics = evidence()
        pics["aurora-again"] = picture("aurora", extra=[((10, 25, 1, 12), (0, 0, 0))])
        self.assertEqual(th.judge(facts, pics), [])

    def test_bad(self):
        facts, pics = evidence()
        self.expect("only 0.0% looks different between aurora and glass-silk", facts,
                    {**pics, "glass-silk": pics["aurora"], "fresh-glass-silk": pics["aurora"]})
        self.expect("start: 100.0% of dusk-ridges looks different when the shell starts", facts,
                    {**pics, "dusk-ridges": picture("dusk-ridges", start="glass-silk")})
        self.expect("after switching back", facts, {**pics, "aurora-again": pics["dusk-ridges"]})
        self.expect("no picture of dusk-ridges", facts, {k: v for k, v in pics.items() if k != "dusk-ridges"})
        self.expect("can't be judged", facts, {**pics, "aurora": b"nonsense"})
        facts["sessions"]["live"] = {**facts["sessions"]["live"], "counts": {"the shell was started": 2}}
        self.expect("the shell was started 2 times", facts, pics)

    def test_no_evidence_is_no_pass(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(th.verdict(pathlib.Path(d)), 1)
            self.assertEqual(th.main(["--bin", "/nonexistent"]), 77)
            self.assertEqual(th.main(["--bin", os.path.realpath("/bin/true")]), 77)  # a shell without themes
        self.assertNotIn("PASS", out.getvalue())


@unittest.skipIf(th.session.missing("grim"), "labwc, grim, dbus-daemon or GTK 4 for Python is missing")
class Live(unittest.TestCase):
    def test_stand_in_shells(self):
        for mode, code, said in (("good", 0, "SHELL-THEMES: PASS"), ("stuck", 1, "looks different between"),
                                 ("start-forgotten", 1, "start: "), ("restart", 1, "the shell was started 4 times")):
            with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out:
                shell = pathlib.Path(d, "wcos-shell")
                shell.write_text(STAND_IN % mode)
                shell.chmod(0o755)
                self.assertEqual(th.main(["--bin", str(shell), "--out", d]), code, f"{mode}: {out.getvalue()}")
            self.assertIn(said, out.getvalue(), mode)


if __name__ == "__main__":
    unittest.main()
