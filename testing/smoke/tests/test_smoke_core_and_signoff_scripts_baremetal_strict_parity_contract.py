#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal / clean-archive fail-closed parity contract for testing/smoke core & signoff scripts.

Covers:
  - testing/smoke/smoke.py
  - testing/smoke/trend_report.py
  - testing/smoke/corpus_signoff.py
  - testing/smoke/phase3_signoff_check.py
  - testing/smoke/phase4_signoff_check.py
  - testing/smoke/data_partition_layout.py
"""

from __future__ import annotations

import ast
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TARGET_FILES = (
    "testing/smoke/smoke.py",
    "testing/smoke/trend_report.py",
    "testing/smoke/corpus_signoff.py",
    "testing/smoke/phase3_signoff_check.py",
    "testing/smoke/phase4_signoff_check.py",
    "testing/smoke/data_partition_layout.py",
)
FORBIDDEN_NET_MODULES = {
    "aiohttp",
    "http",
    "httpx",
    "requests",
    "urllib",
    "urllib3",
}


def _load_module(name: str, rel: str):
    path = REPO_ROOT / rel
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SmokeCoreAndSignoffScriptsBaremetalStrictParityContractTest(unittest.TestCase):
    def test_all_six_modules_have_spdx_and_zero_network_imports(self) -> None:
        for rel in TARGET_FILES:
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", "\n".join(txt.splitlines()[:10]), f"Missing SPDX in {rel}")
            tree = ast.parse(txt, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, f"Net import in {rel}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, f"Net import in {rel}")

    def test_unified_pii_scrubbing_across_all_six_modules(self) -> None:
        sample = r"err /home/alice/a /Users/bob/b /run/media/usb0/c /media/usb1/d /mnt/usb2/e C:\Users\carol\f C:\\Users\\dave\\g"
        leaks = ("alice", "bob", "usb0", "usb1", "usb2", "carol", "dave")
        for idx, rel in enumerate(TARGET_FILES):
            mod = _load_module(f"wcos_smk_pii_{idx}", rel)
            scrubbed = mod._scrub_pii(sample)
            for leak in leaks:
                self.assertNotIn(leak, scrubbed, f"{rel} leaked {leak!r} in {scrubbed!r}")

    def test_backslash_traversal_refusal_and_scrubbed_errors(self) -> None:
        bad = r"C:\Users\secretuser\..\evil.txt"
        for idx, rel in enumerate(TARGET_FILES):
            mod = _load_module(f"wcos_smk_trav_{idx}", rel)
            with self.assertRaises(ValueError) as ctx:
                mod._assert_safe_path(Path(bad), label="test-path")
            self.assertNotIn("secretuser", str(ctx.exception), f"{rel} leaked user in ValueError")

    def test_unreadable_0o000_file_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-smk-000-") as td:
            f = Path(td) / "secret.log"
            f.write_text("hello\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                smoke = _load_module("wcos_smk_000_smoke", "testing/smoke/smoke.py")
                trend = _load_module("wcos_smk_000_trend", "testing/smoke/trend_report.py")
                corpus = _load_module("wcos_smk_000_corpus", "testing/smoke/corpus_signoff.py")
                p3 = _load_module("wcos_smk_000_p3", "testing/smoke/phase3_signoff_check.py")
                p4 = _load_module("wcos_smk_000_p4", "testing/smoke/phase4_signoff_check.py")

                with self.assertRaises(PermissionError):
                    smoke._read_regular_bytes(f, 1024)
                with self.assertRaises(PermissionError):
                    trend._read_regular_text(f, 1024)
                with self.assertRaises(PermissionError):
                    corpus._read_regular_text(f, 1024)
                with self.assertRaises(PermissionError):
                    p3._read_text(f)
                with self.assertRaises(PermissionError):
                    p4._read_regular_text(f, 1024)
            finally:
                os.chmod(f, 0o600)

    def test_deepest_ancestor_0o555_readonly_dir_refusal_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-smk-555-") as td:
            ro = Path(td) / "ro"
            ro.mkdir()
            os.chmod(ro, 0o555)
            try:
                smoke = _load_module("wcos_smk_555_smoke", "testing/smoke/smoke.py")
                trend = _load_module("wcos_smk_555_trend", "testing/smoke/trend_report.py")
                corpus = _load_module("wcos_smk_555_corpus", "testing/smoke/corpus_signoff.py")

                with self.assertRaises(PermissionError):
                    smoke.new_run_dir(ro / "nested" / "results")
                with self.assertRaises(PermissionError):
                    smoke._write_bytes_atomic_0600(ro / "nested" / "out.json", b"{}\n")
                with self.assertRaises(PermissionError):
                    trend._write_text_atomic(ro / "nested" / "trend.md", "hi\n")
                with self.assertRaises(PermissionError):
                    corpus._write_json_atomic_0600(ro / "nested" / "corpus.json", {"ok": True})
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)


if __name__ == "__main__":
    unittest.main()
