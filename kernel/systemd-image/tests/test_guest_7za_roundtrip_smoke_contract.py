#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for the opt-in 7-Zip guest smoke wrapper (no QEMU is started)."""

from __future__ import annotations

import importlib.util
import io
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "kernel/systemd-image/guest_7za_roundtrip_smoke.py"


def load():
    spec = importlib.util.spec_from_file_location("wcos_guest_7za_smoke", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = load()


def good_log() -> str:
    lines = ["[   24.6] wcos-boot-check[336]: WCOS-BOOTCHECK: OK",
             "[   25.2] python3[358]: 7ZA-ROUNDTRIP: kernel 7.3.9-wcos machine x86_64"]
    for step in MOD.STEPS:
        lines.append(f"[   26.0] python3[358]: \x1b[0;1m7ZA-ROUNDTRIP: PASS {step} (n)\x1b[0m")
    lines += ["[   28.4] python3[358]: 7ZA-ROUNDTRIP: RESULT GUEST PASS",
              "[   28.9] wcos-selftest[422]: WCOS-SELFTEST: failed-units=[]",
              "[   32.4] wcos-selftest[422]: WCOS-SYSTEMD-OK"]
    return "\n".join(lines) + "\n"


class Guest7zaSmokeContract(unittest.TestCase):
    def test_script_shape(self) -> None:
        self.assertEqual(stat.S_IMODE(SCRIPT.stat().st_mode), 0o755)
        src = SCRIPT.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn('"--extra-units"', src)
        self.assertIn("os.umask(0o077)", src)
        self.assertEqual(len(MOD.STEPS), 12)

    def test_good_log_passes_and_lines_are_extracted(self) -> None:
        self.assertEqual(MOD.check_log(good_log()), [])
        lines = MOD.roundtrip_lines(good_log())
        self.assertEqual(lines[-1], "7ZA-ROUNDTRIP: RESULT GUEST PASS")
        self.assertEqual(len(lines), 14)

    def test_bad_logs_fail(self) -> None:
        log = good_log()
        self.assertIn("missing PASS 7z-cmp", MOD.check_log(log.replace("PASS 7z-cmp", "PASS 7z-cmpx")))
        bad = log + "7ZA-ROUNDTRIP: RESULT FAIL: zip-cmp differs\n"
        self.assertIn("7ZA-ROUNDTRIP: RESULT FAIL: zip-cmp differs", MOD.check_log(bad))
        self.assertIn("missing RESULT GUEST PASS", MOD.check_log(log.replace("RESULT GUEST PASS", "")))
        self.assertIn("failed units or no selftest line",
                      MOD.check_log(log.replace("failed-units=[]", "failed-units=[x.service]")))
        self.assertIn("missing WCOS-SYSTEMD-OK", MOD.check_log(log.replace("WCOS-SYSTEMD-OK", "")))
        self.assertTrue(MOD.check_log(""))

    def test_check_log_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            good, bad = Path(td) / "good.log", Path(td) / "bad.log"
            good.write_text(good_log(), encoding="utf-8")
            bad.write_text(good_log().replace("PASS zip-test", "FAIL zip-test"), encoding="utf-8")
            r = subprocess.run([sys.executable, "-B", str(SCRIPT), "--check-log", str(good)],
                               capture_output=True, text=True, check=False)
            self.assertEqual((r.returncode, r.stdout.strip()), (0, "7ZA-GUEST: PASS log"))
            r = subprocess.run([sys.executable, "-B", str(SCRIPT), "--check-log", str(bad)],
                               capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 1)
            self.assertIn("7ZA-GUEST: FAIL missing PASS zip-test", r.stdout)

    def run_quiet(self, env: dict[str, str]) -> tuple[int, str]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = MOD.run(env)
        return code, buf.getvalue()

    def test_skips_without_opt_in_image_or_free_slot(self) -> None:
        code, out = self.run_quiet({})
        self.assertEqual(code, 77)
        self.assertTrue(out.startswith("SKIP: opt-in guest test"))
        code, out = self.run_quiet({"WCOS_GUEST_7ZA": "1"})
        self.assertEqual((code, out.strip()), (77, "SKIP: WCOS_7ZA_GUEST_IMAGE is not set"))
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "guest.img"
            code, out = self.run_quiet({"WCOS_GUEST_7ZA": "1", "WCOS_7ZA_GUEST_IMAGE": str(img)})
            self.assertEqual((code, out.strip()), (77, "SKIP: guest image missing or not a regular file"))
            img.write_bytes(b"x")
            link = Path(td) / "link.img"
            os.symlink(img, link)
            code, _ = self.run_quiet({"WCOS_GUEST_7ZA": "1", "WCOS_7ZA_GUEST_IMAGE": str(link)})
            self.assertEqual(code, 77)
            orig = MOD.qemu_running
            MOD.qemu_running = lambda: True
            try:
                code, out = self.run_quiet({"WCOS_GUEST_7ZA": "1", "WCOS_7ZA_GUEST_IMAGE": str(img)})
            finally:
                MOD.qemu_running = orig
            self.assertEqual((code, out.strip()),
                             (77, "SKIP: another QEMU guest is running (heavy-job slot busy)"))

    def test_plain_run_never_starts_qemu(self) -> None:
        env = {k: v for k, v in os.environ.items() if not k.startswith("WCOS_GUEST_7ZA")}
        r = subprocess.run([sys.executable, "-B", str(SCRIPT)], env=env,
                           capture_output=True, text=True, check=False, timeout=30)
        self.assertEqual(r.returncode, 77)


if __name__ == "__main__":
    unittest.main()
