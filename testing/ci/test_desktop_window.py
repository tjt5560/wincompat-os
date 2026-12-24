#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for testing/smoke/desktop_window.py against a pretend desktop that reacts to the mouse. No QEMU."""
import contextlib
import io
import pathlib
import shlex
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "smoke"))
import desktop_window as dw  # noqa: E402

W, H = 320, 200
GUEST_LOG = "".join(f"NPP-GUEST: CHECK {n} PASS - as expected\r\n" for n in dw.GUEST_CHECKS) + "WCOS-SYSTEMD-OK\r\n"


class Desktop:
    """One window, a taskbar with its button and a clock. `broken` names the one thing that doesn't work."""

    def __init__(self, serial, edge="bottom", broken=None):
        self.serial, self.broken, self.edge = serial, broken, edge
        self.bar = {"bottom": (0, 180, W, 20), "top": (0, 0, W, 20), "left": (0, 0, 30, H)}[edge]
        self.button = (40, self.bar[1], 60, 20) if edge != "left" else (0, 40, 30, 40)
        self.menu = (60, 100, 50, 30)
        self.win, self.shown, self.exists, self.menu_open = [50, 40, 160, 100], True, False, False
        self.pointer, self.held, self.minutes, self.typed = (0, 0), None, 0, None
        self.say(f"WCOS-SHELL-READY {' '.join(map(str, self.bar))}")

    def say(self, line):
        with open(self.serial, "a") as f:
            f.write(line + "\r\n")

    def __call__(self, command, **a):
        if command == "screendump":
            pathlib.Path(a["filename"]).write_bytes(self.picture())
            return
        if command == "send-key":
            self.key(a["keys"][0]["data"])
            return
        for e in a["events"]:
            d = e["data"]
            if e["type"] == "abs":
                size = W if d["axis"] == "x" else H
                v = round(d["value"] * (size - 1) / 0x7FFF)
                self.pointer = (v, self.pointer[1]) if d["axis"] == "x" else (self.pointer[0], v)
            else:
                self.mouse(d["button"], d["down"])

    def key(self, name):
        if name == "meta_l" and self.broken != "start":
            self.typed = ""
            self.say("WCOS-SHELL-START-OPEN 0 20 100 150")
        elif name == "ret":
            self.exists = self.typed == "notepad" and self.broken != "open"
        elif self.typed is not None:
            self.typed += name

    def mouse(self, which, down):
        x, y = self.pointer
        if not down:
            if self.held and self.broken != "move":
                self.win[0] += x - self.held[0]
                self.win[1] += y - self.held[1]
            self.held = None
        elif self.menu_open:
            self.menu_open = False
            if dw.inside(x, y, self.menu) and self.broken != "close":
                self.exists = False
        elif self.exists and dw.inside(x, y, self.button):
            if which == "right" and self.broken != "menu":
                self.menu_open = True
                self.say(f"WCOS-SHELL-CLOSE-ITEM {' '.join(map(str, self.menu))}")
            elif which == "left" and self.broken == "minimise-closes":
                self.exists = False
            elif which == "left" and self.broken != "minimise":
                self.shown = not self.shown
        elif self.exists and self.shown and dw.inside(x, y, (*self.win[:2], self.win[2], 20)):
            self.held = (x, y)

    def picture(self):
        self.minutes += 1               # the clock is different in every picture
        px = [[(20, 60, 90)] * W for _ in range(H)]

        def fill(rect, colour):
            for y in range(rect[1], rect[1] + rect[3]):
                for x in range(rect[0], rect[0] + rect[2]):
                    if 0 <= x < W and 0 <= y < H:
                        px[y][x] = colour(x - rect[0], y - rect[1])
        fill(self.bar, lambda x, y: (240, 240, 230 + (x + y) % 12))
        clock = (W - 24, self.bar[1] + 4, 16, 8) if self.edge != "left" else (4, H - 14, 16, 8)
        fill(clock, lambda x, y: (self.minutes * 7 % 256, 0, 0))
        if self.exists:
            fill(self.button, lambda x, y: (250, 200, 100) if self.shown else (190, 190, 190))
            if self.shown:
                fill(self.win, lambda x, y: (x % 256, y * 2 % 256, 128))
        if self.menu_open:
            fill(self.menu, lambda x, y: (255, 255, 255))
        for i in range(3):
            y, x = min(self.pointer[1] + i, H - 1), self.pointer[0]
            px[y][x] = (0, 0, 0)
        return b"P6\n%d %d\n255\n" % (W, H) + b"".join(bytes(c) for row in px for c in row)


class Running:
    def poll(self):
        return None


class Window(unittest.TestCase):
    def run_with(self, broken=None, edge="bottom", guest=GUEST_LOG):
        with tempfile.TemporaryDirectory() as d:
            out = pathlib.Path(d)
            serial = out / "serial.log"
            desktop = Desktop(serial, edge, broken)

            def tell(word):
                desktop.say({"begin": "NPP-GUEST: waiting for opened",
                             "opened": "NPP-GUEST: waiting for moved",
                             "moved": "NPP-GUEST: waiting for closed"}.get(word, ""))
                return True
            real, dw.shot.shoot = dw.shot.shoot, lambda *a, tries=2, pause=0: real(*a, tries=2, pause=0)
            wait, dw.shot.wait_until = dw.shot.wait_until, lambda seen, s, *_: seen(s.read_text().replace("\r", ""))
            try:
                dw.work_window(desktop, serial, Running(), out, tell, lambda: dw.time.monotonic() + 5, pause=0)
            finally:
                dw.shot.shoot, dw.shot.wait_until = real, wait
            desktop.say(guest)
            with contextlib.redirect_stdout(io.StringIO()) as text:
                code = dw.verdict(out)
            return code, text.getvalue()

    def test_everything_works_on_three_edges(self):
        for edge in ("bottom", "top", "left"):
            code, text = self.run_with(edge=edge)
            self.assertEqual(code, 0, f"{edge}: {text}")
            self.assertIn("DESKTOP-WINDOW: PASS", text)

    def test_each_broken_step_is_named(self):
        for broken, said in (("start", "open: no picture"), ("open", "open: no window appeared"), ("move", "moved: the window is at"),
                             ("minimise", "minimised:"), ("minimise-closes", "the taskbar button is gone too"),
                             ("menu", "menu: no picture"), ("close", "closed:")):
            code, text = self.run_with(broken)
            self.assertEqual(code, 1, broken)
            self.assertIn(said, text, broken)

    def test_guest_checks_count(self):
        for bad in ("", GUEST_LOG.replace("close PASS", "close FAIL"), GUEST_LOG.replace("SYSTEMD-OK", "SYSTEMD-FAIL"),
                    GUEST_LOG.replace("NPP-GUEST: CHECK wayland PASS - as expected\r\n", "")):
            self.assertEqual(self.run_with(guest=bad)[0], 1)

    def test_no_evidence_is_no_pass(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(dw.verdict(pathlib.Path(d)), 1)
            self.assertEqual(dw.main([]), 77)
        self.assertNotIn("PASS", out.getvalue())


class Parts(unittest.TestCase):
    def test_drag_goes_where_there_is_room(self):
        self.assertEqual(dw.move_for((0, 0, 1100, 700), (0, 748, 1280, 52), 1280, 800), (120, 48))
        self.assertEqual(dw.move_for((180, 40, 1100, 700), (0, 748, 1280, 52), 1280, 800), (-120, -40))
        self.assertEqual(dw.move_for((0, 0, 1280, 748), (0, 748, 1280, 52), 1280, 800), (0, 0))

    def test_guest_script_uses_steps_that_exist(self):
        source = (dw.HERE / "desktop/guest_window.py").read_text()
        for name in set(dw.re.findall(r"\bnpp\.(\w+)", source)):
            self.assertTrue(hasattr(dw.npp.guest, name), name)

    def test_nothing_in_the_guest_starts_notepad(self):
        source = (dw.HERE / "desktop/guest_window.py").read_text()
        for name in ("open_notepad", "launch", "EXE"):
            self.assertNotIn(f"npp.{name}", source)

    def test_payload_runs_only_this_test(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            app, tool = d / "app", d / "wintext.exe"
            app.mkdir()
            (app / "notepad++.exe").write_bytes(b"x")
            tool.write_bytes(b"y")
            real = dw.npp.payload
            dw.npp.payload = lambda root: real(root, app, tool)
            try:
                dw.payload(d / "root")
            finally:
                dw.npp.payload = real
            exec_line = dict(ln.split("=", 1) for ln in (d / "root" / dw.ENTRY).read_text().splitlines()[1:])["Exec"]
            self.assertEqual(shlex.split(exec_line.replace("\\\\", "\\")),
                             ["/usr/bin/wcos-run", dw.npp.guest.EXE, "-multiInst", "-nosession",
                              r"Z:\opt\wcos-npp\npp-hello.txt"])
            units = [p.name for p in (d / "root/etc/systemd/system").iterdir()]
            self.assertEqual(units, ["wcos-window-check.service"])
            self.assertTrue((d / "root/usr/local/sbin/wcos-window-check").stat().st_mode & 0o100)


if __name__ == "__main__":
    unittest.main()
