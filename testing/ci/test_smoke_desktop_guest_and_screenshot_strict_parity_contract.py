#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for the final 4 testing/smoke/ modules:
- testing/smoke/desktop/guest_data_partition.py
- testing/smoke/desktop/guest_desktop.py
- testing/smoke/desktop/guest_window.py
- testing/smoke/desktop_screenshot.py
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
TARGETS = [
    REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_data_partition.py",
    REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_desktop.py",
    REPO_ROOT / "testing" / "smoke" / "desktop" / "guest_window.py",
    REPO_ROOT / "testing" / "smoke" / "desktop_screenshot.py",
]


class SmokeDesktopGuestAndScreenshotStrictParityTest(unittest.TestCase):
    def test_all_four_modules_declare_strict_guards(self) -> None:
        for p in TARGETS:
            src = p.read_text(encoding="utf-8")
            for tok in ("os.umask(0o077)", ".strip()", "S_ISFIFO", "os.lstat"):
                self.assertIn(tok, src, f"{p}: missing {tok}")

    def test_cli_entrypoints_fail_closed_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            fifo = td_p / "bad.fifo"
            os.mkfifo(fifo, 0o600)
            reg = td_p / "not_a_dir"
            reg.write_text("x", encoding="utf-8")
            non_dir_child = reg / "child"
            sym = td_p / "bad.link"
            sym.symlink_to(reg)

            for guest_script in TARGETS[:3]:
                res = subprocess.run(
                    [sys.executable, str(guest_script), "--unexpected-arg"],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"{guest_script.name}: rc={res.returncode}")

            ds = TARGETS[3]
            for bad in ("", "   ", "/tmp/a\x07b", "/tmp/../etc/passwd", "/proc/self", str(fifo), str(sym), str(non_dir_child)):
                res = subprocess.run(
                    [sys.executable, str(ds), "--verdict-only", bad],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(res.returncode, 2, f"desktop_screenshot {bad!r}: rc={res.returncode} stderr={res.stderr}")


if __name__ == "__main__":
    unittest.main()
