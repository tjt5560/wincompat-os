#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The shell mockup test must name a missing font and skip, before it can report a layout failure."""
import hashlib
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

MOCKUP = pathlib.Path(__file__).resolve().parents[2] / "shell/mockup"
sys.path.insert(0, str(MOCKUP))
import fonts  # noqa: E402


class Fonts(unittest.TestCase):
    def test_all_present(self):
        self.assertIsNone(fonts.problem(lambda n: (["Other", fonts.REQUIRED[n][0]], fonts.REQUIRED[n][1])))

    def test_each_missing_font_is_named(self):
        self.assertEqual(fonts.problem(lambda n: (["Fallback"], "")), "missing fonts the baselines need: " + ", ".join(
            f"{f} (would use Fallback)" for f in ("Inter", "Arimo", "DejaVu Sans", "DejaVu Sans Mono")))

    def test_similar_name_does_not_count(self):
        self.assertIn("Inter (would use Inter Tight)", fonts.problem(
            lambda n: (["Inter Tight"], "") if n == "Inter" else ([fonts.REQUIRED[n][0]], fonts.REQUIRED[n][1])))

    def test_same_name_from_another_file_is_named(self):
        for digest, shown in (("f" * 64, "f" * 12), ("", "unreadable")):
            got = fonts.problem(lambda n: ([fonts.REQUIRED[n][0]], digest if n == "Inter" else fonts.REQUIRED[n][1]))
            self.assertEqual(got, "different font files from the ones the baselines need: "
                                  f"Inter (sha256 {shown}, expected 0be2399ea925)")

    def test_fc_match_hashes_the_picked_file(self):
        with tempfile.TemporaryDirectory() as d:
            font, fake = pathlib.Path(d, "a.ttf"), pathlib.Path(d, "fc-match")
            font.write_bytes(b"font")
            fake.write_text(f"#!/bin/sh\nprintf 'Inter,Inter Medium\\n{font}'\n")
            fake.chmod(0o755)
            with unittest.mock.patch.dict(os.environ, {"PATH": f"{d}:{os.environ['PATH']}"}):
                self.assertEqual(fonts.fc_match("Inter"),
                                 (["Inter", "Inter Medium"], hashlib.sha256(b"font").hexdigest()))

    def test_script_skips_and_names_the_font(self):
        try:
            import playwright.sync_api  # noqa: F401
            import PIL  # noqa: F401
        except ImportError:
            self.skipTest("Playwright or Pillow is not installed")
        with tempfile.TemporaryDirectory() as d:
            fake = pathlib.Path(d, "fc-match")
            fake.write_text("#!/bin/sh\nprintf 'DejaVu Sans'\n")
            fake.chmod(0o755)
            p = subprocess.run([sys.executable, str(MOCKUP / "screenshot.py"), "--out", d + "/out"], text=True,
                               capture_output=True, env={**os.environ, "PATH": f"{d}:{os.environ['PATH']}"})
        self.assertEqual(p.returncode, 77, p.stdout + p.stderr)
        self.assertIn("missing fonts the baselines need: Inter (would use DejaVu Sans)", p.stdout)


if __name__ == "__main__":
    unittest.main()
