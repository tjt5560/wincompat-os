#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for the opt-in guest notepad (Wine Wayland driver) smoke wrapper (no QEMU is started)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "kernel/systemd-image/guest_notepad_wayland_smoke.py"
GUEST = REPO / "kernel/systemd-image/guest_notepad_wayland/notepad_wayland_guest.py"
UNIT = REPO / "kernel/systemd-image/guest_notepad_wayland/wcos-notepad-wayland-test.service"
PNG = b"\x89PNG\r\n\x1a\n" + bytes(range(256)) * 3


def load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = load(SCRIPT, "wcos_guest_notepad_smoke")
GMOD = load(GUEST, "wcos_guest_notepad_guest")


def good_log(png: bytes = PNG, sha: str | None = None) -> str:
    t = "NOTEPAD-WAYLAND:"
    p = "[   80.1] python3[512]: "
    lines = ["[   24.6] wcos-boot-check[336]: WCOS-BOOTCHECK: OK",
             f"{p}{t} PASS tools wine wineserver labwc grim wcos-vkbd-type",
             f"{p}\x1b[0;1m{t} PASS compositor labwc headless pixman wayland-0\x1b[0m",
             f"{p}{t} PASS prefix template wine-10.0 (Debian 10.0~repack-6) Graphics=wayland",
             f"{p}{t} PASS notepad-started winewayland.so loaded pid=901",
             f"{p}{t} PASS window-drawn colours=54 lit_permille=380",
             f"{p}{t} PASS typed",
             f"{p}{t} PASS saved 28 bytes",
             f"{p}{t} SCREENSHOT sha256={sha or hashlib.sha256(png).hexdigest()} bytes={len(png)}",
             f"{p}{t} BEGIN-PNG"]
    enc = base64.b64encode(png).decode()
    lines += [f"{p}NPB64 {enc[i:i + 76]}" for i in range(0, len(enc), 76)]
    lines += [f"{p}{t} END-PNG", f"{p}{t} RESULT GUEST PASS",
              "[  128.9] wcos-selftest[622]: WCOS-SELFTEST: failed-units=[]",
              "[  132.4] wcos-selftest[622]: WCOS-SYSTEMD-OK"]
    return "\n".join(lines) + "\n"


class GuestNotepadSmokeContract(unittest.TestCase):
    def test_shape_license_umask_and_no_network(self) -> None:
        for path in (SCRIPT, GUEST):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755, path.name)
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
            self.assertIn("os.umask(0o077)", src)
            for bad in ("import socket", "urllib", "http.client", "requests"):
                self.assertNotIn(bad, src, f"{path.name}: {bad}")
        self.assertIn('"--extra-units"', SCRIPT.read_text(encoding="utf-8"))
        self.assertEqual(MOD.STEPS, ("tools", "compositor", "prefix", "notepad-started", "window-drawn",
                                     "typed", "saved"))

    def test_guest_uses_headless_labwc_wayland_driver_and_no_x(self) -> None:
        src = GUEST.read_text(encoding="utf-8")
        for needle in ('WLR_BACKENDS="headless"', 'WLR_RENDERER="pixman"', '"Graphics"="wayland"',
                       '"winewayland.so"', '"DISPLAY"', '"notepad"', '"grim"'):
            self.assertIn(needle, src)
        self.assertNotIn("Xwayland", src)
        self.assertNotIn('"wtype"', src, "stock wtype crashes Wine 10.0's Wayland driver; use wcos-vkbd-type")

    def test_unit_runs_unprivileged_before_selftest(self) -> None:
        u = UNIT.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", u)
        for needle in ("User=wcos-user", "Before=wcos-selftest.service", "Type=oneshot",
                       "/usr/local/lib/wcos-notepad-wayland/notepad_wayland_guest.py"):
            self.assertIn(needle, u)
        self.assertNotIn("User=root", u)

    def test_good_log_passes_and_png_recovered(self) -> None:
        self.assertEqual(MOD.check_log(good_log()), [])
        data, why = MOD.screenshot(good_log())
        self.assertEqual((data, why), (PNG, ""))
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "serial.log"
            log.write_text(good_log(), encoding="utf-8")
            out = Path(td) / "shot.png"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = MOD.main(["--check-log", str(log), "--png-out", str(out)])
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertEqual(out.read_bytes(), PNG)
            self.assertIn("NOTEPAD-GUEST: PASS log", buf.getvalue())
            self.assertNotIn("NPB64", buf.getvalue())

    def test_bad_logs_fail(self) -> None:
        good = good_log()
        cases = {
            "missing step": good.replace("PASS typed", "typed?"),
            "fail line": good.replace("PASS saved 28 bytes", "FAIL saved file missing"),
            "no driver": good.replace("winewayland.so loaded", "loaded"),
            "no result": good.replace("RESULT GUEST PASS", "RESULT FAIL"),
            "failed units": good.replace("failed-units=[]", "failed-units=['x.service']"),
            "no systemd ok": good.replace("WCOS-SYSTEMD-OK", ""),
            "bad sha": good_log(sha="0" * 64),
            "not png": good_log(png=b"GIF89a" + b"x" * 40),
            "no png block": good.replace("BEGIN-PNG", "BEGIN"),
        }
        for name, text in cases.items():
            with self.subTest(name):
                self.assertNotEqual(MOD.check_log(text), [], name)

    def test_opt_in_skips_without_qemu(self) -> None:
        with mock.patch.object(MOD, "qemu_running", side_effect=AssertionError("must not probe")), \
                redirect_stdout(io.StringIO()):
            self.assertEqual(MOD.preflight({})[0], 77)
            self.assertEqual(MOD.preflight({"WCOS_GUEST_NOTEPAD": "1"})[0], 77)
            self.assertEqual(MOD.preflight({"WCOS_GUEST_NOTEPAD": "1",
                                            "WCOS_NOTEPAD_GUEST_IMAGE": "/nonexistent/x.img"})[0], 77)
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "g.img"
            img.write_bytes(b"x")
            env = {"WCOS_GUEST_NOTEPAD": "1", "WCOS_NOTEPAD_GUEST_IMAGE": str(img)}
            with mock.patch.object(MOD, "qemu_running", return_value=True), redirect_stdout(io.StringIO()):
                self.assertEqual(MOD.preflight(env)[0], 77)
            with mock.patch.object(MOD, "qemu_running", return_value=False):
                self.assertEqual(MOD.preflight(env), (None, img))

    def test_stage_layout_or_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "extra"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = MOD.main(["--stage", str(dest)])
            if rc == 77:
                self.assertIn("SKIP:", buf.getvalue())
                self.assertFalse(dest.exists())
                return
            self.assertEqual(rc, 0, buf.getvalue())
            lib = dest / "usr/local/lib/wcos-notepad-wayland"
            link = dest / "etc/systemd/system/multi-user.target.wants/wcos-notepad-wayland-test.service"
            self.assertTrue(link.is_symlink())
            self.assertEqual(os.readlink(link), "/etc/systemd/system/wcos-notepad-wayland-test.service")
            for name in ("notepad_wayland_guest.py", "wcos-vkbd-type"):
                self.assertEqual(stat.S_IMODE((lib / name).stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(lib.stat().st_mode), 0o755)
            self.assertIn('"wcos-vkbd-type"', (lib / "manifest.json").read_text(encoding="utf-8"))
            with redirect_stdout(io.StringIO()):
                self.assertEqual(MOD.main(["--stage", str(dest)]), 1)

    def test_guest_ppm_stats(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "a.ppm"
            p.write_bytes(b"P6\n# c\n4 2\n255\n" + b"\0\0\0" * 7 + b"\xff\xff\xff")
            self.assertEqual(GMOD.ppm_stats(p), (2, 500))  # samples pixels 0 and 7
            p.write_bytes(b"P6 2 1 255\n" + b"\xff\0\0\0\xff\0")
            self.assertEqual(GMOD.ppm_stats(p), (1, 1000))


if __name__ == "__main__":
    unittest.main()
