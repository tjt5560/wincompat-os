# SPDX-License-Identifier: MPL-2.0
"""Unit tests for testing/smoke/shell_live.py, its guest side and desktop_reference.sh. No guest is booted."""
import contextlib
import copy
import hashlib
import io
import json
import os
import pathlib
import pty
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tty
import unittest
from unittest import mock

SMOKE = pathlib.Path(__file__).resolve().parents[1] / "smoke"
sys.path[:0] = [str(SMOKE), str(SMOKE / "desktop")]
import guest_shell_live as guest  # noqa: E402
import shell_live as live  # noqa: E402

LOG = "failed-units=[]\r\nWCOS-SYSTEMD-OK\r\n"
RECTS = {"taskbar": [0, 36, 60, 4], "start": [0, 0, 30, 30]}
ONCE = {"the shell was started": 1, "the taskbar said it was ready": 1, "Start said it was open": 1}
GOOD = {"reference": True, "accel": "kvm", "qemu_display": live.DISPLAY,
        "themes": {"problems": [], "sessions": {n: {"rects": RECTS, "counts": ONCE} for n in ("live", *live.themes.FRESH)}},
        "scroll": {"problems": [], "moved": 0.4, "clock": time.CLOCK_MONOTONIC, "virtual": "kvm", "flags": [7],
                   "screens": [{"output": "card0-Virtual-1", "driver": "virtio_gpu", "mode": "1280x800"}],
                   "renderer": {"labwc": "pixman", "wcos-shell": "cairo", "virtio_gpu": "-virgl"},
                   "numbers": {"frames": 700, "fps": 59.9, "median_ms": 16.7, "p95_ms": 17.0, "longest_ms": 34.0}}}
COLOUR = {"aurora": b"\x10\x20\x90", "glass-silk": b"\xe0\xe0\xf0", "dusk-ridges": b"\x90\x40\x20"}


def ppm(theme):
    return b"P6\n60 40\n255\n" + COLOUR[theme] * 2400


class Verdict(unittest.TestCase):
    def run_it(self, change=lambda f: None, log=LOG, pictures=None):
        facts = copy.deepcopy(GOOD)
        change(facts)
        shown = {n: ppm(n.removeprefix("fresh-").removesuffix("-again")) for n in (*live.themes.LIVE, *live.themes.FRESH)}
        with tempfile.TemporaryDirectory() as t:
            t = pathlib.Path(t)
            (t / "facts.json").write_text(json.dumps(facts))
            (t / "serial.log").write_text(log)
            for name, data in {**shown, **(pictures or {})}.items():
                (t / f"{name}.ppm").write_bytes(data)
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                rc = live.verdict(t)
        return rc, said.getvalue()

    def test_good_reference_run_passes_and_names_the_graphics(self):
        rc, said = self.run_it()
        self.assertEqual(rc, 0, said)
        for text in ("THEMES: PASS", "SCROLL: PASS", "fps 59.9", "software graphics", live.DISPLAY):
            self.assertIn(text, said)

    def test_slow_reference_run_fails(self):
        for key, value in (("fps", 41.0), ("p95_ms", 33.4), ("longest_ms", 180.0)):
            rc, said = self.run_it(lambda f: f["scroll"]["numbers"].update({key: value}))
            self.assertEqual(rc, 1)
            self.assertIn("SCROLL: FAIL", said)

    def test_other_machines_only_record(self):
        def box(f, fps):
            f.update(reference=False, accel="tcg")
            f["scroll"]["virtual"] = "qemu"
            f["scroll"]["numbers"]["fps"] = fps
        for fps in (12.0, 60.0):
            rc, said = self.run_it(lambda f: box(f, fps))
            self.assertEqual(rc, 0)
            self.assertIn(f"fps {fps}", said)
            self.assertIn("SCROLL: RECORDED", said)
            self.assertNotIn("SCROLL: PASS", said)

    def test_reference_without_hardware_virtualisation_is_no_pass(self):
        for change in (lambda f: f.update(accel="tcg"), lambda f: f["scroll"].update(virtual="qemu"),
                       lambda f: f["scroll"].update(screens=[])):
            rc, said = self.run_it(change)
            self.assertEqual(rc, 1)
            self.assertNotIn("SCROLL: PASS", said)

    def test_nothing_moved_or_restarted_fails_everywhere(self):
        for change in (lambda f: f["scroll"].update(moved=0.0), lambda f: f["scroll"].pop("numbers"),
                       lambda f: f["scroll"]["problems"].append("the shell restarted during the run")):
            def box(f):
                change(f)
                f["reference"] = False
            self.assertEqual(self.run_it(box)[0], 1)

    def test_theme_problems_fail(self):
        self.assertEqual(self.run_it(pictures={"glass-silk": ppm("aurora")})[0], 1)
        self.assertEqual(self.run_it(pictures={"fresh-dusk-ridges": ppm("aurora")})[0], 1)
        self.assertEqual(self.run_it(
            lambda f: f["themes"]["sessions"]["live"].update(counts={**ONCE, "the shell was started": 2}))[0], 1)
        self.assertEqual(self.run_it(log="WCOS-SYSTEMD-FAIL\n")[0], 1)

    def test_hardware_graphics_need_all_three(self):
        facts = copy.deepcopy(GOOD)
        r = facts["scroll"]["renderer"] = {"labwc": "gles2", "wcos-shell": "automatic", "virtio_gpu": "+virgl +edid"}
        self.assertEqual(live.graphics(facts), "hardware")
        for key, value in (("labwc", "pixman"), ("wcos-shell", "cairo"), ("virtio_gpu", "-virgl")):
            facts["scroll"]["renderer"] = {**r, key: value}
            self.assertEqual(live.graphics(facts), "software")

    def test_command_line(self):
        run = subprocess.run([sys.executable, "-B", live.__file__], capture_output=True, text=True, env={"PATH": os.environ["PATH"]})
        self.assertEqual((run.returncode, run.stdout[:5]), (77, "SKIP:"))
        with mock.patch.dict(os.environ, QEMU_ACCEL="tcg"), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(live.main(["--image", __file__, "--reference"]), 1)


class GuestSide(unittest.TestCase):
    def test_commands_over_a_serial_port(self):
        master, slave = pty.openpty()
        tty.setraw(master)

        def fail():
            raise OSError("no such theme")
        with mock.patch.object(guest, "PORT", os.ttyname(slave)), \
                mock.patch.object(guest, "COMMANDS", {"add": lambda a, b: a + b, "fail": fail, "big": lambda: "x" * 100000}), \
                contextlib.redirect_stdout(io.StringIO()) as said:
            t = threading.Thread(target=guest.main, daemon=True)
            t.start()
            while "waiting" not in said.getvalue():
                time.sleep(0.01)

            class Port:
                settimeout = staticmethod(lambda _: None)
                sendall = staticmethod(lambda d: os.write(master, d))
                recv = staticmethod(lambda n: os.read(master, n))
            g = live.Guest(None, Port, None, None, 5)
            self.assertEqual(g.ask("add", 2, 3), 5)
            self.assertEqual(len(g.ask("big")), 100000)
            with self.assertRaisesRegex(OSError, "no such theme"):
                g.ask("fail")
            os.write(master, b'["done"]\n')
            t.join(5)
            self.assertFalse(t.is_alive())
        os.close(master)
        os.close(slave)

    def test_payload_runs_from_where_it_is_installed(self):
        with tempfile.TemporaryDirectory() as t:
            t = pathlib.Path(t)
            live.payload(t)
            r = subprocess.run([sys.executable, "-B", "-c", "import guest_shell_live as g; print(sorted(g.COMMANDS))"],
                               cwd=t / "usr/local/lib/wcos-test/desktop", capture_output=True, text=True)
            self.assertIn("measure", r.stdout, r.stderr)
            self.assertEqual(len(list((t / live.APPS).glob("*.desktop"))), live.scroll.APPS)


    def test_ask_skips_preboot_noise_and_blank_lines(self):
        import socket
        a, b = socket.socketpair()
        try:
            a.sendall(b"\x00\r\n\n")
            g = live.Guest(None, b, None, None, 5)
            g.drain()
            a.sendall(b"\x00\r\n{\"answer\": \"ok\"}\n")
            self.assertEqual(g.ask("theme", "glass-silk"), "ok")
            self.assertEqual(json.loads(a.recv(4096)), ["theme", "glass-silk"])
        finally:
            a.close()
            b.close()

    def test_ask_skips_non_json_uart_noise_and_prefix_bytes(self):
        import socket
        a, b = socket.socketpair()
        try:
            g = live.Guest(None, b, None, None, 5)
            a.sendall(b"stray-uart-line\r\n[1, 2, 3]\n\xff{\"answer\": \"ok\"}\n")
            self.assertEqual(g.ask("theme", "glass-silk"), "ok")
            self.assertEqual(json.loads(a.recv(4096)), ["theme", "glass-silk"])
        finally:
            a.close()
            b.close()

    def test_lines_of_an_earlier_session_do_not_count(self):
        with tempfile.TemporaryDirectory() as t:
            log = pathlib.Path(t, "serial.log")
            log.write_text("x: WCOS-SHELL-READY 0 1 2 3\r\n")
            g = live.Guest(None, None, log, mock.Mock(poll=lambda: None), 1)
            self.assertEqual(g.rect(live.READY), [0, 1, 2, 3])
            g.new_session()
            self.assertEqual(g.lines(live.READY), [])


class Reference(unittest.TestCase):
    """desktop_reference.sh in a made-up checkout, with a plain file for /dev/kvm and stand-ins for the tests."""

    def run_it(self, window_exit, sha=None):
        with tempfile.TemporaryDirectory() as t:
            t = pathlib.Path(t)
            smoke = t / "testing/smoke"
            smoke.mkdir(parents=True)
            (t / "kvm").touch()
            (t / "image").write_bytes(b"image")
            script = (SMOKE / "desktop_reference.sh").read_text().replace("/dev/kvm", str(t / "kvm"))
            (smoke / "desktop_reference.sh").write_text(script)
            for name, code in (("desktop_screenshot", 0), ("shell_live", 0), ("desktop_window", window_exit)):
                (smoke / f"{name}.py").write_text(
                    f"import os, pathlib, sys\nd = pathlib.Path('testing/results/{name}'); d.mkdir(parents=True, exist_ok=True)\n"
                    f"(d / 'facts.json').write_text(os.environ['QEMU_ACCEL'])\nprint('{name}', sys.argv[1:])\nsys.exit({code})\n")
            (t / "bin").mkdir()
            (t / "bin/qemu-system-x86_64").write_text("#!/bin/sh\necho QEMU test\n")
            (t / "bin/qemu-system-x86_64").chmod(0o755)
            r = subprocess.run(["bash", str(smoke / "desktop_reference.sh"), str(t / "image"),
                                sha or hashlib.sha256(b"image").hexdigest(), str(t / "out")], capture_output=True, text=True,
                               env={**os.environ, "PATH": f"{t}/bin:{os.environ['PATH']}"})
            names = tarfile.open(t / "out/results.tgz").getnames() if (t / "out/results.tgz").exists() else []
        return r, names

    def test_runs_everything_and_packs_it(self):
        r, names = self.run_it(0)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("DESKTOP-REFERENCE: PASS", r.stdout)
        self.assertEqual(r.stdout.count("'--reference'"), 3)
        for name in ("machine.txt", "summary.txt", "testing/results/shell_live/facts.json"):
            self.assertIn(name, names)

    def test_a_failure_is_reported_and_still_packed(self):
        r, names = self.run_it(1)
        self.assertEqual(r.returncode, 1)
        self.assertIn("DESKTOP-REFERENCE: FAIL ( window )", r.stdout)
        self.assertIn("summary.txt", names)

    def test_wrong_image_is_refused(self):
        r, names = self.run_it(0, sha="0" * 64)
        self.assertEqual((r.returncode, names), (1, []))
        self.assertIn("wrong image", r.stdout)


if __name__ == "__main__":
    unittest.main()
