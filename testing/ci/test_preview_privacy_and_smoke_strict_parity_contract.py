#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract tests for:
- testing/preview/check_image_contents.py
- testing/privacy/privacy_lint.py
- testing/smoke/smoke.py
- testing/smoke/trend_report.py
- testing/smoke/phase3_signoff_check.py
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
    REPO_ROOT / "testing" / "preview" / "check_image_contents.py",
    REPO_ROOT / "testing" / "privacy" / "privacy_lint.py",
    REPO_ROOT / "testing" / "smoke" / "smoke.py",
    REPO_ROOT / "testing" / "smoke" / "trend_report.py",
    REPO_ROOT / "testing" / "smoke" / "phase3_signoff_check.py",
]


class PreviewPrivacyAndSmokeStrictParityTest(unittest.TestCase):
    def test_all_five_modules_declare_strict_guards(self) -> None:
        for p in TARGETS:
            src = p.read_text(encoding="utf-8")
            self.assertIn("os.umask(0o077)", src, str(p))
            self.assertIn("S_ISFIFO", src, str(p))
            self.assertIn("O_NOFOLLOW", src, str(p))
            self.assertIn("O_NONBLOCK", src, str(p))
            self.assertIn("O_CLOEXEC", src, str(p))
            self.assertIn("O_NOCTTY", src, str(p))

    def test_all_five_clis_refuse_whitespace_control_and_fifo_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fifo = pathlib.Path(td) / "bad.fifo"
            os.mkfifo(fifo, 0o600)
            cases = [
                (REPO_ROOT / "testing" / "preview" / "check_image_contents.py", lambda bad: ["--repo", bad, "dummy.img"]),
                (REPO_ROOT / "testing" / "privacy" / "privacy_lint.py", lambda bad: ["--no-gitleaks", "--repo", bad]),
                (REPO_ROOT / "testing" / "smoke" / "smoke.py", lambda bad: ["--list", "--suite", bad]),
                (REPO_ROOT / "testing" / "smoke" / "trend_report.py", lambda bad: ["--results-dir", bad]),
                (REPO_ROOT / "testing" / "smoke" / "phase3_signoff_check.py", lambda bad: ["--ref-dir", bad]),
            ]
            for script, mk_args in cases:
                for bad in ("", "   ", "/tmp/a\x07b", str(fifo), "/proc/self"):
                    res = subprocess.run(
                        [sys.executable, str(script), *mk_args(bad)],
                        cwd=str(REPO_ROOT),
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(
                        res.returncode,
                        2,
                        f"{script.name} {bad!r}: rc={res.returncode} stderr={res.stderr}",
                    )


if __name__ == "__main__":
    unittest.main()
