#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: case-insensitive /root PII scrubbing across CI, docs, and phase exit scripts."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]

TARGETS = (
    ("check_change_ships_test", REPO / "testing/ci/check_change_ships_test.py"),
    ("rust_check", REPO / "testing/ci/rust_check.py"),
    ("check_docs_consistency", REPO / "testing/docs/check_docs_consistency.py"),
    ("check_phase5_exits", REPO / "testing/phase5/check_phase5_exits.py"),
    ("check_phase6_exits", REPO / "testing/phase6/check_phase6_exits.py"),
    ("check_phase7_exits", REPO / "testing/phase7/check_phase7_exits.py"),
)


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(f"_wcos_root_pii_{name}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _win_user_path(sep: str) -> str:
    return "C:" + sep + "Users" + sep + "alice" + sep + "secret.txt"


class CiDocsAndPhaseExitsRootPiiFailClosedNegativeContractTest(unittest.TestCase):
    def test_01_all_six_scrubbers_redact_bare_and_subpath_root_case_insensitively(self) -> None:
        win_bs = _win_user_path(chr(92))
        win_fs = _win_user_path("/")
        cases = (
            ("/root", ("/root",)),
            ("/root/", ("/root",)),
            ("/ROOT", ("/ROOT", "/root")),
            ("/ROOT/", ("/ROOT", "/root")),
            ("error on '/root'", ("/root",)),
            ("error on (/ROOT/secret/file.txt)", ("/ROOT", "secret")),
            ("/root/secret/sub", ("/root", "secret")),
            ("/home/alice/work", ("/home/alice", "alice")),
            ("/Users/alice/work", ("/Users/alice", "alice")),
            ("/run/media/alice/usb", ("/run/media/alice", "alice")),
            (win_bs, ("alice",)),
            (win_fs, ("alice",)),
        )
        for name, path in TARGETS:
            with self.subTest(module=name):
                mod = _load_module(name, path)
                scrub = getattr(mod, "_scrub_pii")
                for sample, forbidden in cases:
                    out = scrub(sample)
                    self.assertIn("/<user-dir>", out, (name, sample, out))
                    for tok in forbidden:
                        self.assertNotIn(tok, out, (name, sample, out))
                self.assertEqual(scrub("/rootfs/etc/fstab"), "/rootfs/etc/fstab", name)

    def test_02_cli_error_paths_scrub_root_and_fail_closed(self) -> None:
        env = _clean_env()
        with tempfile.TemporaryDirectory(prefix="wcos-root-pii-neg-") as td:
            cli_cases = (
                (
                    "check_change_ships_test",
                    [sys.executable, str(REPO / "testing/ci/check_change_ships_test.py"), "--base", "/ROOT/secret/ref"],
                ),
                (
                    "rust_check",
                    [sys.executable, str(REPO / "testing/ci/rust_check.py"), "--root", "/ROOT/secret/repo"],
                ),
                (
                    "check_docs_consistency",
                    [sys.executable, str(REPO / "testing/docs/check_docs_consistency.py"), "--repo", "/ROOT/secret/repo"],
                ),
                (
                    "check_phase5_exits",
                    [sys.executable, str(REPO / "testing/phase5/check_phase5_exits.py"), "--evidence-dir", "/ROOT/secret/ev"],
                ),
                (
                    "check_phase6_exits",
                    [
                        sys.executable,
                        str(REPO / "testing/phase6/check_phase6_exits.py"),
                        "--dry-run",
                        "--feedback-evidence",
                        "/ROOT/secret/fb.json",
                    ],
                ),
                (
                    "check_phase7_exits",
                    [
                        sys.executable,
                        str(REPO / "testing/phase7/check_phase7_exits.py"),
                        "--dry-run",
                        "--write-evidence",
                        "/ROOT/secret/out.json",
                    ],
                ),
                (
                    "check_docs_consistency_bare_root",
                    [sys.executable, str(REPO / "testing/docs/check_docs_consistency.py"), "--repo", "/root"],
                ),
                (
                    "check_phase7_exits_bare_root",
                    [
                        sys.executable,
                        str(REPO / "testing/phase7/check_phase7_exits.py"),
                        "--dry-run",
                        "--write-evidence",
                        "/root",
                    ],
                ),
            )
            for label, cmd in cli_cases:
                with self.subTest(cli=label):
                    r = subprocess.run(cmd, cwd=td, env=env, capture_output=True, text=True, timeout=30)
                    combined = (r.stdout or "") + "\n" + (r.stderr or "")
                    self.assertNotEqual(r.returncode, 0, (label, r.returncode, combined))
                    self.assertNotIn("/ROOT", combined, (label, combined))
                    self.assertNotIn("/root", combined, (label, combined))
                    self.assertNotIn("secret", combined, (label, combined))


if __name__ == "__main__":
    unittest.main()
