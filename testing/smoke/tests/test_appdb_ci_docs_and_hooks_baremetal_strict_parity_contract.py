#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal / clean-archive fail-closed parity contract for testing/{appdb,ci,docs,hooks}.

Covers:
  - testing/appdb/gen_list.py
  - testing/ci/check_change_ships_test.py
  - testing/ci/hypothesis_check.py
  - testing/ci/pc_queue.py
  - testing/ci/rust_check.py
  - testing/docs/check_docs_consistency.py
  - testing/hooks/commit_guard.py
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
    "testing/appdb/gen_list.py",
    "testing/ci/check_change_ships_test.py",
    "testing/ci/hypothesis_check.py",
    "testing/ci/pc_queue.py",
    "testing/ci/rust_check.py",
    "testing/docs/check_docs_consistency.py",
    "testing/hooks/commit_guard.py",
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


class AppdbCiDocsHooksBaremetalStrictParityContractTest(unittest.TestCase):
    def test_all_seven_modules_have_spdx_and_zero_network_imports(self) -> None:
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

    def test_unified_pii_scrubbing_across_all_seven_modules(self) -> None:
        sample = r"err /home/alice/a /Users/bob/b /run/media/usb0/c /media/usb1/d /mnt/usb2/e C:\Users\carol\f C:\\Users\\dave\\g"
        leaks = ("alice", "bob", "usb0", "usb1", "usb2", "carol", "dave")
        for idx, rel in enumerate(TARGET_FILES):
            mod = _load_module(f"wcos_bm_mod_{idx}", rel)
            scrubbed = mod._scrub_pii(sample)
            for leak in leaks:
                self.assertNotIn(leak, scrubbed, f"{rel} leaked {leak!r} in {scrubbed!r}")

    def test_backslash_traversal_refusal_and_scrubbed_errors(self) -> None:
        bad = r"C:\Users\secretuser\..\evil.txt"
        mods = (
            ("gen_list", "testing/appdb/gen_list.py"),
            ("pc_queue", "testing/ci/pc_queue.py"),
            ("rust_check", "testing/ci/rust_check.py"),
            ("docs_chk", "testing/docs/check_docs_consistency.py"),
            ("commit_guard", "testing/hooks/commit_guard.py"),
        )
        for name, rel in mods:
            mod = _load_module(f"wcos_trav_{name}", rel)
            with self.assertRaises(ValueError) as ctx:
                mod._assert_safe_path(Path(bad), "test-path")
            self.assertNotIn("secretuser", str(ctx.exception), f"{rel} leaked user in ValueError")

    def test_unreadable_0o000_file_refusal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-000-") as td:
            f = Path(td) / "secret.txt"
            f.write_text("hello\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                gen_list = _load_module("wcos_000_gen", "testing/appdb/gen_list.py")
                pc_queue = _load_module("wcos_000_pcq", "testing/ci/pc_queue.py")
                rust_check = _load_module("wcos_000_rst", "testing/ci/rust_check.py")
                docs_chk = _load_module("wcos_000_doc", "testing/docs/check_docs_consistency.py")
                commit_guard = _load_module("wcos_000_cg", "testing/hooks/commit_guard.py")

                with self.assertRaises(PermissionError):
                    gen_list._read_regular_text(f, 1024)
                with self.assertRaises(PermissionError):
                    pc_queue._read_regular_text(f, "test")
                with self.assertRaises(PermissionError):
                    rust_check._read_regular_bytes(f, 1024)
                with self.assertRaises(PermissionError):
                    docs_chk._read_regular_text(f, 1024)
                with self.assertRaises(PermissionError):
                    commit_guard._read_regular_text(f, 1024)
            finally:
                os.chmod(f, 0o600)

    def test_deepest_ancestor_0o555_readonly_dir_refusal_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-555-") as td:
            ro = Path(td) / "ro"
            ro.mkdir()
            os.chmod(ro, 0o555)
            try:
                gen_list = _load_module("wcos_555_gen", "testing/appdb/gen_list.py")
                pc_queue = _load_module("wcos_555_pcq", "testing/ci/pc_queue.py")
                rust_check = _load_module("wcos_555_rst", "testing/ci/rust_check.py")

                with self.assertRaises(PermissionError):
                    gen_list._write_text_atomic(ro / "nested" / "out.md", "hi\n")
                with self.assertRaises(PermissionError):
                    pc_queue._assert_writable_dir(ro / "nested" / "bundle", "bundle dir")
                with self.assertRaises(PermissionError):
                    rust_check._assert_writable_dir(ro / "nested" / "fuzz", "fuzz dir")
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

    def test_rust_check_git_ignored_non_git_archive_parity(self) -> None:
        rust_check = _load_module("wcos_nogit_rst", "testing/ci/rust_check.py")
        with tempfile.TemporaryDirectory(prefix="wcos-bm-nogit-") as td:
            root = Path(td)
            (root / "crate").mkdir()
            self.assertEqual(rust_check.git_ignored(root, ["crate"]), set())


if __name__ == "__main__":
    unittest.main()
