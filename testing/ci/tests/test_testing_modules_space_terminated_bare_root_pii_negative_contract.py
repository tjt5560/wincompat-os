#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: space-terminated bare /root PII scrubbing across 23 Testing modules."""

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
    ("testing/ci/hypothesis_check.py", "_scrub_pii"),
    ("testing/ci/pc_queue.py", "_scrub_pii"),
    ("testing/phase7/generate_phase7_signoff.py", "_scrub_user_path"),
    ("testing/smoke/corpus/guest_corpus.py", "_scrub_pii"),
    ("testing/smoke/corpus_signoff.py", "_scrub_pii"),
    ("testing/smoke/data_partition_guest.py", "_scrub_pii"),
    ("testing/smoke/data_partition_layout.py", "_scrub_pii"),
    ("testing/smoke/desktop/guest_data_partition.py", "_scrub_pii"),
    ("testing/smoke/desktop/guest_desktop.py", "_scrub_pii"),
    ("testing/smoke/desktop/guest_shell_live.py", "_scrub_pii"),
    ("testing/smoke/desktop/guest_window.py", "_scrub_pii"),
    ("testing/smoke/desktop_screenshot.py", "_scrub_pii"),
    ("testing/smoke/desktop_window.py", "_scrub_pii"),
    ("testing/smoke/explorer_desktop.py", "_scrub_pii"),
    ("testing/smoke/network/guest_network.py", "_scrub_pii"),
    ("testing/smoke/network_quiet.py", "_scrub_pii"),
    ("testing/smoke/phase3_signoff_check.py", "_scrub_pii"),
    ("testing/smoke/phase4_signoff_check.py", "_scrub_pii"),
    ("testing/smoke/shell_live.py", "_scrub_pii"),
    ("testing/smoke/shell_quiet.py", "_scrub_pii"),
    ("testing/smoke/shell_scroll.py", "_scrub_pii"),
    ("testing/smoke/shell_session.py", "_scrub_pii"),
    ("testing/smoke/shell_themes.py", "_scrub_pii"),
)


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _load_module(idx: int, rel: str):
    path = REPO / rel
    spec = importlib.util.spec_from_file_location(f"_wcos_space_root_{idx}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _win_user_path(sep: str) -> str:
    return "C:" + sep + "Users" + sep + "alice" + sep + "secret.txt"


class TestingModulesSpaceTerminatedBareRootPiiNegativeContractTest(unittest.TestCase):
    def test_01_all_23_modules_scrub_space_terminated_bare_root_and_preserve_rootfs(self) -> None:
        win_bs = _win_user_path(chr(92))
        win_fs = _win_user_path("/")
        cases = (
            ("/root", ("/root",)),
            ("/root ", ("/root",)),
            ("cannot read /root now", ("/root",)),
            ("cannot read /ROOT now", ("/ROOT", "/root")),
            ("bad path '/root' in (/ROOT)", ("/root", "/ROOT")),
            ("/root/", ("/root",)),
            ("/root/secret/file", ("/root", "secret")),
            ("/ROOT/secret/file", ("/ROOT", "secret")),
            ("/home/alice/work", ("/home/alice", "alice")),
            ("/Users/alice/work", ("/Users/alice", "alice")),
            (win_bs, ("alice",)),
            (win_fs, ("alice",)),
        )
        for idx, (rel, fn_name) in enumerate(TARGETS):
            with self.subTest(module=rel):
                mod = _load_module(idx, rel)
                scrub = getattr(mod, fn_name)
                for sample, forbidden in cases:
                    out = scrub(sample)
                    self.assertIn("<user-", out, (rel, sample, out))
                    for tok in forbidden:
                        self.assertNotIn(tok, out, (rel, sample, out))
                self.assertEqual(scrub("/rootfs/etc/fstab"), "/rootfs/etc/fstab", rel)
                self.assertEqual(scrub("mount /rootfs ok"), "mount /rootfs ok", rel)

    def test_02_cli_error_paths_scrub_bare_root_followed_by_text(self) -> None:
        env = _clean_env()
        with tempfile.TemporaryDirectory(prefix="wcos-t23-root-") as td:
            cli_cases = (
                (
                    "pc_queue_bare_root",
                    [sys.executable, str(REPO / "testing/ci/pc_queue.py"), "status", "--queue", "/root"],
                ),
                (
                    "generate_phase7_signoff_bare_root",
                    [
                        sys.executable,
                        str(REPO / "testing/phase7/generate_phase7_signoff.py"),
                        "--evidence",
                        "/root",
                        "--out",
                        str(Path(td) / "out.md"),
                    ],
                ),
                (
                    "shell_quiet_bare_root",
                    [sys.executable, str(REPO / "testing/smoke/shell_quiet.py"), "--bin", "/root"],
                ),
            )
            for label, cmd in cli_cases:
                with self.subTest(cli=label):
                    r = subprocess.run(cmd, cwd=td, env=env, capture_output=True, text=True, timeout=30)
                    combined = (r.stdout or "") + "\n" + (r.stderr or "")
                    self.assertNotEqual(r.returncode, 0, (label, r.returncode, combined))
                    self.assertNotIn("/root", combined, (label, combined))
                    self.assertNotIn("/ROOT", combined, (label, combined))


if __name__ == "__main__":
    unittest.main()
