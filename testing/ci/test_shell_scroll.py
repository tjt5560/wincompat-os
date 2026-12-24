#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for testing/smoke/shell_scroll.py: made-up logs and, when labwc is installed, a stand-in list that scrolls."""
import contextlib
import io
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "smoke"))
import shell_scroll as sc  # noqa: E402

STAND_IN = '''#!/usr/bin/python3
import os, pathlib, sys, time
MODE = %r
if os.environ.get("LD_PRELOAD") is None:
    os.environ["LD_PRELOAD"] = "libgtk4-layer-shell.so.0"
    os.execv(sys.executable, [sys.executable, *sys.argv])
import gi
gi.require_version("Gtk", "4.0"); gi.require_version("Gtk4LayerShell", "1.0")
from gi.repository import Gio, GLib, Gtk, Gtk4LayerShell as Layer
app = Gtk.Application(application_id="org.wcos.Standin", flags=Gio.ApplicationFlags.HANDLES_COMMAND_LINE)
def run(app, cmd):
    w = Gtk.Window(application=app)
    Layer.init_for_window(w); Layer.set_anchor(w, Layer.Edge.LEFT, True); Layer.set_anchor(w, Layer.Edge.TOP, True)
    if "--toggle-start" in cmd.get_arguments():
        Layer.set_namespace(w, "wcos-start")
        names = sorted(p.name for p in pathlib.Path(os.environ["XDG_DATA_HOME"], "applications").iterdir())
        box = Gtk.Box(orientation=1)
        for n in names[:5] if MODE == "short" else names: box.append(Gtk.Label(label=n, height_request=36))
        s = Gtk.ScrolledWindow(); s.set_child(box); w.set_child(s); w.set_default_size(300, 400)
        if MODE == "slow": s.get_vadjustment().connect("value-changed", lambda *_: time.sleep(0.06))
        print("WCOS-SHELL-START-OPEN 0 0 300 400", flush=True)
    else:
        w.set_default_size(300, 52)
        print("WCOS-SHELL-READY 0 0 300 52", flush=True)
    w.present()
    return 0
app.connect("command-line", run)
app.run(sys.argv)
'''
LOG = '''[ 1.0] {Default Queue} discarded wp_presentation#15.clock_id(1)
[ 1.1] {Default Queue}  -> zwlr_layer_shell_v1#36.get_layer_surface(new id zwlr_layer_surface_v1#38, wl_surface#5, nil, 2, "wcos-taskbar")
[ 1.2] {Default Queue}  -> zwlr_layer_shell_v1#36.get_layer_surface(new id zwlr_layer_surface_v1#39, wl_surface#6, wl_output#9, 2, "wcos-start")
[ 2.0] {Default Queue}  -> wp_presentation#15.feedback(wl_surface#6, new id wp_presentation_feedback#45)
[ 2.1] {Default Queue}  -> wp_presentation#15.feedback(wl_surface#5, new id wp_presentation_feedback#40)
[ 2.2] {Default Queue} wp_presentation_feedback#45.presented(0, 10, 500, 16666666, 0, 7, 7)
[ 2.3] {Default Queue} wp_presentation_feedback#40.presented(0, 10, 600, 16666666, 0, 7, 7)
[ 3.0] {Default Queue}  -> wp_presentation#15.feedback(wl_surface#6, new id wp_presentation_feedback#40)
[ 3.1] {Default Queue} wp_presentation_feedback#40.discarded()
[ 4.0] {Default Queue}  -> wl_surface#6.destroy()
[ 4.1] {Default Queue}  -> wp_presentation#15.feedback(wl_surface#6, new id wp_presentation_feedback#41)
[ 4.2] {Default Queue} wp_presentation_feedback#41.presented(0, 11, 0, 16666666, 0, 7, 7)
'''


def ticks(ms, seconds=5):
    return [int(i * ms * 1e6) for i in range(int(seconds * 1000 / ms) + 1)]


def facts(times=None, **changes):
    good = {"problems": [], "real_display": True, "virtual": "", "screens": [{"driver": "amdgpu"}], "flags": [7],
            "moved": 0.4, "clock": 1, "numbers": sc.measure(times or ticks(16.67), 0, 5 * 10**9)}
    return {**good, **changes}


class Numbers(unittest.TestCase):
    def test_only_starts_frames_are_read(self):
        shown, dropped, clock = sc.frames(LOG)
        self.assertEqual((shown, dropped, clock), ([(10 * 10**9 + 500, 16666666, 7)], 1, 1))
        self.assertEqual(sc.frames(LOG.replace("#", "@")), (shown, dropped, clock))      # older libwayland

    def test_measure(self):
        n = sc.measure(ticks(16.67), 0, 5 * 10**9)
        self.assertAlmostEqual(n["fps"], 60, delta=0.5)
        self.assertAlmostEqual(n["p95_ms"], 16.67, delta=0.02)
        self.assertEqual(n["over_33ms"], 0)
        stopped = sc.measure([t for t in ticks(16.67) if t < 3 * 10**9], 0, 5 * 10**9)
        self.assertGreater(stopped["longest_ms"], 1900)

    def test_smooth_on_a_real_screen_passes(self):
        self.assertEqual(sc.judge(facts()), ([], []))
        self.assertEqual(sc.judge(facts(ticks(8.33))), ([], []))        # a 120 Hz screen

    def test_not_smooth_fails(self):
        steady = ticks(16.67)
        for times, said in ((ticks(25), "frames a second"),
                            ([t for i, t in enumerate(steady) if i % 15], "1 in 20 frames"),
                            ([t for t in steady if not 10**9 < t < 1.12 * 10**9], "stood still")):
            problems, _ = sc.judge(facts(times))
            self.assertTrue(any(said in p for p in problems), (said, problems))

    def test_only_real_hardware_is_proof(self):
        for change in ({"real_display": False}, {"virtual": "kvm"}, {"screens": []}, {"flags": [0]}, {"flags": [1, 7]},
                       {"flags": []}, {"screens": [{"driver": "virtio_gpu"}]}, {"screens": [{"driver": ""}]}):
            problems, reasons = sc.judge(facts(**change))
            self.assertEqual(problems, [], change)
            self.assertTrue(reasons, change)

    def test_a_run_that_measured_nothing_fails(self):
        for bad in ({}, {"problems": []}, facts(moved=0.0), facts([0]), facts(clock=0), facts(problems=["x"])):
            self.assertTrue(sc.judge(bad)[0], bad)

    def test_screens_are_read_from_sys(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "drivers/amdgpu").mkdir(parents=True)
            (d / "card1/device").mkdir(parents=True)
            (d / "card1/device/driver").symlink_to(d / "drivers/amdgpu")
            for name, state in (("card1-HDMI-A-1", "connected"), ("card1-DP-1", "disconnected")):
                (d / name).mkdir()
                (d / name / "status").write_text(state + "\n")
                (d / name / "modes").write_text("1920x1080\n1280x720\n")
            self.assertEqual(sc.machine(True, d)["screens"],
                             [{"output": "card1-HDMI-A-1", "driver": "amdgpu", "mode": "1920x1080"}])
            self.assertEqual(sc.machine(False, d)["screens"], [])


@unittest.skipIf(sc.session.missing("grim"), "labwc, grim, dbus-daemon or GTK 4 for Python is missing")
class Live(unittest.TestCase):
    def run_with(self, mode):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out:
            shell = pathlib.Path(d, "wcos-shell")
            shell.write_text(STAND_IN % mode)
            shell.chmod(0o755)
            code = sc.main(["--bin", str(shell), "--out", d, "--seconds", "3"])
            return code, out.getvalue(), sc.json.loads(pathlib.Path(d, "results.json").read_text())

    def test_a_list_that_scrolls_is_measured_but_is_no_proof(self):
        code, text, got = self.run_with("good")
        self.assertEqual(code, 77, text)
        self.assertGreater(got["numbers"]["frames"], 20, text)
        self.assertIn("it ran without a screen", text)
        self.assertNotIn("PASS", text)

    def test_slow_frames_show_in_the_numbers(self):
        _, text, got = self.run_with("slow")
        self.assertGreater(got["numbers"]["p95_ms"], 50, text)
        self.assertLess(got["numbers"]["fps"], 45, text)

    def test_a_list_that_cannot_scroll_fails(self):
        code, text, _ = self.run_with("short")
        self.assertEqual(code, 1, text)
        self.assertIn("the list didn't scroll", text)


if __name__ == "__main__":
    unittest.main()
