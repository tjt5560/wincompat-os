#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for 5 UI/triage compat/apps modules."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import controller_launch  # noqa: E402
import desktop_metadata  # noqa: E402
import feedback_triage  # noqa: E402
import gen_compat_center  # noqa: E402

CONTROLLER_LAUNCH = REPO_ROOT / "compat" / "apps" / "controller_launch.py"
CRASH_EXPLAINER = REPO_ROOT / "compat" / "apps" / "crash_explainer.py"
DESKTOP_METADATA = REPO_ROOT / "compat" / "apps" / "desktop_metadata.py"
FEEDBACK_TRIAGE = REPO_ROOT / "compat" / "apps" / "feedback_triage.py"
GEN_COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "gen_compat_center.py"

ALL_MODS = (CONTROLLER_LAUNCH, CRASH_EXPLAINER, DESKTOP_METADATA, FEEDBACK_TRIAGE, GEN_COMPAT_CENTER)
JSON_PARSE_MODS = (CONTROLLER_LAUNCH, DESKTOP_METADATA, FEEDBACK_TRIAGE)


class CompatAppsUiAndTriageStrictParityTests(unittest.TestCase):
    def test_static_strict_parity_invariants_across_all_five_modules(self) -> None:
        for mod in ALL_MODS:
            src = mod.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, mod.name)
            self.assertIn("def _raw_cli_path(", src, mod.name)
            self.assertIn("0x7F", src, mod.name)
            self.assertIn("O_NOFOLLOW", src, mod.name)
            self.assertIn("O_NONBLOCK", src, mod.name)
            self.assertIn("O_CLOEXEC", src, mod.name)
            self.assertIn("O_NOCTTY", src, mod.name)
            self.assertIn("allow_nan=False", src, mod.name)
            self.assertNotIn("type=Path,", src, mod.name)
            self.assertNotIn("type=pathlib.Path", src, mod.name)
        for mod in JSON_PARSE_MODS:
            src = mod.read_text(encoding="utf-8")
            self.assertIn("object_pairs_hook", src, mod.name)
            self.assertIn("parse_constant", src, mod.name)

    def test_cli_empty_and_control_char_paths_exit_2_across_all_five_modules(self) -> None:
        cases = [
            (CONTROLLER_LAUNCH, ["--state-root", "", "show", "demo"]),
            (CONTROLLER_LAUNCH, ["--controller-dir", "/tmp/bad\x7fdir", "show", "demo"]),
            (CONTROLLER_LAUNCH, ["catalog", "--input-dir", ""]),
            (CRASH_EXPLAINER, ["--app-id", "demo", "--exit-code", "1", "--stderr-file", ""]),
            (CRASH_EXPLAINER, ["--app-id", "demo", "--exit-code", "1", "--stderr-file", "/tmp/bad\x7f.log"]),
            (DESKTOP_METADATA, ["--compat-center", ""]),
            (DESKTOP_METADATA, ["--compat-center", "/tmp/bad\n.json"]),
            (FEEDBACK_TRIAGE, [""]),
            (FEEDBACK_TRIAGE, ["--compat-center", "", "/tmp/r.json"]),
            (FEEDBACK_TRIAGE, ["--out-json", "/tmp/bad\x7f.json", "/tmp/r.json"]),
            (GEN_COMPAT_CENTER, ["--corpus", "", "--check"]),
            (GEN_COMPAT_CENTER, ["--out", "/tmp/bad\x7f.md", "--check"]),
            (GEN_COMPAT_CENTER, ["--data", "", "--check"]),
        ]
        for mod, argv in cases:
            r = subprocess.run(
                [sys.executable, str(mod), *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 2, f"{mod.name} {argv!r} -> rc={r.returncode} stderr={r.stderr!r}")

    def test_fifo_non_regular_write_targets_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ui-triage-strict-") as tmp:
            t = Path(tmp)

            # controller_launch.save_controller_config refuses FIFO target
            cdir = t / "ctrl"
            cdir.mkdir(mode=0o700)
            cfifo = controller_launch.config_path(cdir, "demo-app")
            os.mkfifo(cfifo)
            with self.assertRaises(controller_launch.ControllerLaunchError):
                controller_launch.save_controller_config(cdir, controller_launch.default_controller_config("demo-app"))

            # desktop_metadata._atomic_write_text refuses FIFO target
            dfifo = t / "desk.fifo"
            os.mkfifo(dfifo)
            with self.assertRaises(ValueError):
                desktop_metadata._atomic_write_text(dfifo, "hello\n", mode=0o600)

            # feedback_triage._atomic_write_text refuses FIFO target
            ffifo = t / "triage.fifo"
            os.mkfifo(ffifo)
            with self.assertRaises(ValueError):
                feedback_triage._atomic_write_text(ffifo, "hello\n", mode=0o600)

            # gen_compat_center._atomic_write_text refuses FIFO target
            gfifo = t / "center.fifo"
            os.mkfifo(gfifo)
            with self.assertRaises(ValueError):
                gen_compat_center._atomic_write_text(gfifo, "hello\n", mode=0o600)


if __name__ == "__main__":
    unittest.main()
