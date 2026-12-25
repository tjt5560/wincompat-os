#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for the remaining 5 compat/apps modules."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import gpu_tiers  # noqa: E402
import prefix_undo  # noqa: E402
import setup_manifest  # noqa: E402
import tester_bundle  # noqa: E402
import triage_bridge  # noqa: E402

GPU_TIERS = REPO_ROOT / "compat" / "apps" / "gpu_tiers.py"
PREFIX_UNDO = REPO_ROOT / "compat" / "apps" / "prefix_undo.py"
SETUP_MANIFEST = REPO_ROOT / "compat" / "apps" / "setup_manifest.py"
TESTER_BUNDLE = REPO_ROOT / "compat" / "apps" / "tester_bundle.py"
TRIAGE_BRIDGE = REPO_ROOT / "compat" / "apps" / "triage_bridge.py"

ALL_MODS = (GPU_TIERS, PREFIX_UNDO, SETUP_MANIFEST, TESTER_BUNDLE, TRIAGE_BRIDGE)
CLI_MODS = (PREFIX_UNDO, SETUP_MANIFEST, TESTER_BUNDLE, TRIAGE_BRIDGE)


class CompatAppsRemainingStrictParityTests(unittest.TestCase):
    def test_static_strict_parity_invariants_across_all_five_modules(self) -> None:
        for mod in ALL_MODS:
            src = mod.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, mod.name)
            self.assertIn("0x7F", src, mod.name)
            self.assertIn("O_NOFOLLOW", src, mod.name)
            self.assertIn("O_NONBLOCK", src, mod.name)
            self.assertIn("O_CLOEXEC", src, mod.name)
            self.assertIn("O_NOCTTY", src, mod.name)
            self.assertIn("object_pairs_hook", src, mod.name)
            self.assertIn("parse_constant", src, mod.name)
            self.assertNotIn("type=Path,", src, mod.name)
            self.assertNotIn("type=Path)", src, mod.name)
            self.assertNotIn("type=pathlib.Path", src, mod.name)
        for mod in CLI_MODS:
            src = mod.read_text(encoding="utf-8")
            self.assertIn("def _raw_cli_path(", src, mod.name)
            self.assertIn("allow_nan=False", src, mod.name)

    def test_cli_empty_and_control_char_paths_exit_2_across_cli_modules(self) -> None:
        cases = [
            (PREFIX_UNDO, ["--state-root", "", "list", "demo"]),
            (PREFIX_UNDO, ["--state-root", "/tmp/bad\x7froot", "list", "demo"]),
            (SETUP_MANIFEST, ["--state-root", "", "export"]),
            (SETUP_MANIFEST, ["--profiles-dir", "/tmp/bad\nprof", "export"]),
            (SETUP_MANIFEST, ["validate", ""]),
            (SETUP_MANIFEST, ["validate", "/tmp/bad\x7f.json"]),
            (TESTER_BUNDLE, ["stage", ""]),
            (TESTER_BUNDLE, ["verify", "/tmp/bad\x7fdir"]),
            (TRIAGE_BRIDGE, ["--compat-report", ""]),
            (TRIAGE_BRIDGE, ["--compat-report", "/tmp/r.json", "--hw-report", ""]),
            (TRIAGE_BRIDGE, ["--compat-report", "/tmp/r.json", "--compat-center", "/tmp/bad\x7f.json"]),
            (TRIAGE_BRIDGE, ["--compat-report", "/tmp/r.json", "--out", ""]),
        ]
        for mod, argv in cases:
            r = subprocess.run(
                [sys.executable, str(mod), *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 2, f"{mod.name} {argv!r} -> rc={r.returncode} stderr={r.stderr!r}")

    def test_gpu_tiers_and_fifo_non_regular_write_targets_refused(self) -> None:
        with self.assertRaises(ValueError):
            gpu_tiers.read_hwcheck_report("")
        with self.assertRaises(ValueError):
            gpu_tiers.read_hwcheck_report("/tmp/bad\x7f.json")
        with self.assertRaises(ValueError):
            gpu_tiers.read_hwcheck_report("/tmp/x.json", max_bytes=True)  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory(prefix="wcos-rem-strict-") as tmp:
            t = Path(tmp)

            with self.assertRaises(prefix_undo.UndoError):
                prefix_undo._assert_safe_path(t / "bad\x7f", allow_missing=True)
            pfifo = t / "undo.fifo"
            os.mkfifo(pfifo)
            with self.assertRaises(prefix_undo.UndoError):
                prefix_undo._atomic_write_json(pfifo, {"ok": True})

            sfifo = t / "manifest.fifo"
            os.mkfifo(sfifo)
            with self.assertRaises(setup_manifest.ManifestError):
                setup_manifest._atomic_write_json(sfifo, {"ok": True})

            tfifo = t / "bundle.fifo"
            os.mkfifo(tfifo)
            with self.assertRaises(ValueError):
                tester_bundle._atomic_write_bytes(tfifo, b"hello\n", mode=0o600)

            bfifo = t / "bridge.fifo"
            os.mkfifo(bfifo)
            with self.assertRaises(triage_bridge.BridgeError):
                triage_bridge._write_atomic_0600(bfifo, "hello\n")


if __name__ == "__main__":
    unittest.main()
