# SPDX-License-Identifier: MPL-2.0
"""Unit tests for testing/smoke/desktop_screenshot.py on made-up pictures and logs. No guest is booted."""
import contextlib
import io
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "smoke"))
import desktop_screenshot as shot  # noqa: E402

W, H = 80, 60
BAR, MENU = (0, 54, 80, 6), (0, 14, 40, 40)
LOG = "boot\r\nWCOS-SHELL-READY 0 54 80 6\r\nWCOS-SHELL-START-OPEN 0 14 40 40\r\n"


GUEST_LOG = "".join(f"DESKTOP-GUEST: CHECK {n} PASS - as expected\r\n" for n in shot.CHECKS) + \
    "WCOS-SELFTEST: failed-units=[]\r\nWCOS-SYSTEMD-OK\r\n"


def picture(*areas, w=W, h=H):
    """A flat background, with a many-coloured pattern in each (rect, seed)."""
    rgb = bytearray(b"\x20\x40\x80" * (w * h))
    for (x, y, rw, rh), seed in areas:
        for r in range(y, y + rh):
            for c in range(x, x + rw):
                rgb[(r * w + c) * 3:(r * w + c) * 3 + 3] = bytes((c * 3 % 256, r * 4 % 256, seed))
    return b"P6\n%d %d\n255\n" % (w, h) + bytes(rgb)


DESKTOP = picture((BAR, 1))
START = picture((BAR, 1), (MENU, 2))


class Judge(unittest.TestCase):
    def bad(self, text, log=LOG, desktop=DESKTOP, start=START):
        problems = shot.judge(log, desktop, start)
        self.assertTrue(any(text in p for p in problems), problems)

    def test_good_desktop_passes(self):
        self.assertEqual(shot.judge(LOG, DESKTOP, START), [])

    def test_taskbar_on_another_edge_passes(self):
        bar = (0, 0, 6, 60)
        log = LOG.replace("0 54 80 6", "0 0 6 60").replace("0 14 40 40", "6 0 40 40")
        self.assertEqual(shot.judge(log, picture((bar, 1)), picture((bar, 1), ((6, 0, 40, 40), 2))), [])

    def test_lines_without_pixels_fail(self):
        blank = picture()
        self.bad("nearly blank", desktop=blank, start=blank)

    def test_menu_that_never_opens_fails(self):
        self.bad("0% of the Start menu area changed", start=DESKTOP)

    def test_whole_screen_changing_fails(self):
        self.bad("outside the Start menu", start=picture(((0, 0, W, H), 9)))

    def test_missing_lines_and_pictures_fail(self):
        self.bad("never reported taskbar", log="")
        self.bad("never reported start-open", log=LOG.splitlines()[1])
        self.bad("no start picture", start=None)

    def test_bad_positions_fail(self):
        self.bad("off the 80x60 screen", log=LOG.replace("0 54 80 6", "0 58 80 6"))
        self.bad("one screen edge", log=LOG.replace("0 54 80 6", "0 50 80 6"))
        self.bad("one screen edge", log=LOG.replace("0 54 80 6", "0 0 80 60"))

    def test_bad_pictures_fail(self):
        self.bad("cut short", start=START[:-1])
        self.bad("not a binary PPM", desktop=b"")
        self.bad("screen size changed", start=picture(w=40))


class Command(unittest.TestCase):
    def run_main(self, *argv):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            return shot.main(list(argv)), out.getvalue()

    def test_no_image_is_a_skip_not_a_pass(self):
        with unittest.mock.patch.dict("os.environ"):
            shot.os.environ.pop("WCOS_DESKTOP_IMAGE", None)
            code, out = self.run_main()
        self.assertEqual(code, 77)
        self.assertNotIn("PASS", out)

    def test_missing_image_fails(self):
        self.assertEqual(self.run_main("--image", "/nonexistent.img")[0], 1)

    def test_verdict_only(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            self.assertEqual(self.run_main("--verdict-only", str(d))[0], 1)
            (d / "serial.log").write_text(LOG + GUEST_LOG)
            (d / "desktop.ppm").write_bytes(DESKTOP)
            (d / "start.ppm").write_bytes(START)
            self.assertEqual(self.run_main("--verdict-only", str(d))[0], 0)
            (d / "serial.log").write_text(LOG)      # good pictures alone aren't enough
            self.assertEqual(self.run_main("--verdict-only", str(d))[0], 1)


class JudgeGuest(unittest.TestCase):
    def bad(self, text, log):
        problems = shot.judge_guest(log)
        self.assertTrue(any(text in p for p in problems), problems)

    def test_all_checks_pass(self):
        self.assertEqual(shot.judge_guest(GUEST_LOG), [])

    def test_missing_failed_repeated_or_unknown_check(self):
        line = "DESKTOP-GUEST: CHECK socket-folder PASS - as expected\r\n"
        self.bad("socket-folder: did not run", GUEST_LOG.replace(line, ""))
        self.bad("socket-folder: wcos-app add: ok", GUEST_LOG.replace(line, line.replace("PASS - as expected",
                                                                                         "FAIL - wcos-app add: ok")))
        self.bad("more than once", GUEST_LOG + line)
        self.bad("unknown guest check: new", GUEST_LOG + line.replace("socket-folder", "new"))

    def test_self_test_counts(self):
        self.bad("own self-test", GUEST_LOG.replace("WCOS-SYSTEMD-OK", ""))
        self.bad("own self-test", GUEST_LOG + "WCOS-SYSTEMD-FAIL: nproc\r\n")
        self.bad("no failed units", GUEST_LOG.replace("[]", "[wcos-desktop.service ]"))


def quarters(colours=shot.QUARTERS):
    rows = [b"".join(bytes(c) * (W // 2) for c in colours[i:i + 2]) * (H // 2) for i in (0, 2)]
    return b"P6\n%d %d\n255\n" % (W, H) + b"".join(rows)


class Placeholder(unittest.TestCase):
    LINE = "WCOS-SHELL-PLACEHOLDER-READY 80 60\r\n"

    def test_four_colours_pass(self):
        self.assertEqual(shot.judge_placeholder(self.LINE, quarters()), [])

    def test_wrong_screens_fail(self):
        q = shot.QUARTERS
        self.assertEqual(len(shot.judge_placeholder(self.LINE, picture())), 4)
        self.assertEqual(len(shot.judge_placeholder(self.LINE, quarters((q[1], q[0], q[2], q[3])))), 2)
        self.assertIn("on a 80x60", shot.judge_placeholder(self.LINE.replace("80", "90"), quarters())[0])
        self.assertIn("never reported", shot.judge_placeholder("", quarters())[0])
        self.assertIn("no desktop", shot.judge_placeholder(self.LINE, None)[0])

    def test_colours_match_the_real_placeholder(self):
        source = (shot.ROOT / "kernel/systemd-image/desktop/wcos-shell-placeholder").read_text()
        self.assertIn("COLOURS = (" + ", ".join("0x" + bytes(c).hex().upper() for c in shot.QUARTERS) + ")", source)

    def test_never_counts_as_the_real_desktop(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as out:
            d = pathlib.Path(d)
            (d / "serial.log").write_text(self.LINE + GUEST_LOG)
            (d / "desktop.ppm").write_bytes(quarters())
            self.assertEqual(shot.main(["--verdict-only", str(d), "--placeholder"]), 0)
            self.assertNotIn("DESKTOP-SCREENSHOT", out.getvalue())
            self.assertEqual(shot.main(["--verdict-only", str(d)]), 1)


FAKE_UEFI = r"""#!/usr/bin/env python3
# Stands in for run-uefi-qemu.sh: a guest that draws, waits for "go", then reports its checks.
import json, os, pathlib, re, socket, sys, threading, time
extra, log = os.environ["QEMU_EXTRA"], pathlib.Path(os.environ["QEMU_LOG"])
root = pathlib.Path(os.environ["WCOS_EXTRA_UNITS"])
assert (root / "usr/local/libexec/wcos-test/wine").stat().st_mode & 0o111
assert (root / "opt/wcos-test/probe.exe").read_bytes()[:2] == b"MZ"
def listen(option):
    s = socket.socket(socket.AF_UNIX); s.bind(re.search(option + r" unix:([^,]+)", extra)[1]); s.listen(1); return s
def say(text):
    with log.open("a") as f: f.write(text)
data = json.loads(os.environ["FAKE"])
qmp, serial = listen("-qmp"), listen("-serial")
shown = ["desktop"]
def control():
    f = qmp.accept()[0].makefile("rw"); f.write("{}\n"); f.flush()
    for line in f:
        c = json.loads(line)
        if c["execute"] == "screendump":
            pathlib.Path(c["arguments"]["filename"]).write_bytes(pathlib.Path(data[shown[0]]).read_bytes())
        if c["execute"] == "send-key":
            shown[0] = "start"; say(data["start_line"])
        f.write('{"return": {}}\n'); f.flush()
        if c["execute"] == "quit": os._exit(0)
threading.Thread(target=control, daemon=True).start()
port = serial.accept()[0]
say(data["ready_line"] + "DESKTOP-GUEST: waiting\r\n")
assert port.recv(8).startswith(b"go")
say("DESKTOP-GUEST: go\r\n" + data["guest"])
time.sleep(1)
"""


class Boot(unittest.TestCase):
    """boot() from start to end against a stand-in guest: the order, the two sockets and the files handed over."""

    def boot(self, start_line, limit, desktop=DESKTOP, ready="WCOS-SHELL-READY 0 54 80 6\r\n", placeholder=False):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "a.ppm").write_bytes(desktop)
            (d / "b.ppm").write_bytes(START)
            (d / "uefi").write_text(FAKE_UEFI)
            (d / "uefi").chmod(0o755)
            fake = json.dumps({"desktop": str(d / "a.ppm"), "start": str(d / "b.ppm"), "guest": GUEST_LOG,
                               "ready_line": ready, "start_line": start_line})
            with unittest.mock.patch.object(shot, "UEFI", d / "uefi"), \
                    unittest.mock.patch.dict("os.environ", FAKE=fake), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                shot.boot(d / "image", d, limit, placeholder)
                code = shot.verdict(d, placeholder)
            return code, out.getvalue() + (d / "qemu.out").read_text()

    def test_good_boot(self):
        code, out = self.boot("WCOS-SHELL-START-OPEN 0 14 40 40\r\n", 30)
        self.assertEqual(code, 0, out)

    def test_placeholder_boot(self):
        code, out = self.boot("", 30, quarters(), Placeholder.LINE, True)
        self.assertEqual(code, 0, out)

    def test_guest_checks_run_even_when_start_never_opens(self):
        code, out = self.boot("", 5)
        self.assertEqual(code, 1, out)
        self.assertIn("never reported start-open", out)
        self.assertNotIn("guest check", out)


class Retry(unittest.TestCase):
    def shoot(self, frames, ready):
        """Returns (result, pictures taken, the picture kept) for a screen that shows these frames in turn."""
        taken = []

        def screendump(command, filename):
            taken.append(command)
            pathlib.Path(filename).write_bytes(frames[min(len(taken), len(frames)) - 1])
        with tempfile.TemporaryDirectory() as d:
            path = pathlib.Path(d, "s.ppm")
            got = shot.shoot(screendump, path, ready, tries=4, pause=0)
            return got, len(taken), path.read_bytes()

    def test_late_taskbar_frame_is_caught(self):
        self.assertEqual(self.shoot([picture(), picture(), DESKTOP], lambda p: shot.drawn(p, BAR)), (True, 3, DESKTOP))

    def test_late_menu_frame_is_caught(self):
        self.assertEqual(self.shoot([DESKTOP, START], lambda p: not shot.judge(LOG, DESKTOP, p)), (True, 2, START))

    def test_blank_screen_gives_up_and_keeps_the_picture(self):
        self.assertEqual(self.shoot([picture()], lambda p: shot.drawn(p, BAR)), (False, 4, picture()))

    def test_unreadable_or_off_screen_is_not_drawn(self):
        self.assertFalse(shot.drawn(b"junk", BAR))
        self.assertFalse(shot.drawn(DESKTOP, (0, 100, 80, 6)))


@unittest.skipUnless(shutil.which("qemu-system-x86_64"), "qemu-system-x86_64 not found")
class RealQmp(unittest.TestCase):
    """An empty, stopped QEMU: no guest code runs, but the commands and the picture format are real."""

    def test_key_and_screendump(self):
        with tempfile.TemporaryDirectory() as d:
            sock, ppm = pathlib.Path(d) / "q", pathlib.Path(d) / "s.ppm"
            proc = subprocess.Popen(["qemu-system-x86_64", "-S", "-m", "64", "-accel", "tcg", "-display", "none",
                                     "-nodefaults", "-vga", "none", "-device", "virtio-gpu-pci",
                                     "-device", "virtio-keyboard-pci", "-qmp", f"unix:{sock},server=on,wait=off"])
            try:
                for _ in range(100):
                    if sock.exists():
                        break
                    time.sleep(0.1)
                qmp = shot.Qmp(sock)
                self.addCleanup(qmp.close)
                qmp("send-key", keys=[{"type": "qcode", "data": "meta_l"}])
                qmp("screendump", filename=str(ppm))
                w, h, rgb = shot.read_ppm(ppm.read_bytes())
                self.assertGreater(w * h, 0)
                self.assertTrue(shot.png(w, h, rgb).startswith(b"\x89PNG"))
                with self.assertRaises(RuntimeError):
                    qmp("no-such-command")
                qmp("quit")
                self.assertEqual(proc.wait(10), 0)
            finally:
                proc.kill()
                proc.wait()


if __name__ == "__main__":
    unittest.main()
