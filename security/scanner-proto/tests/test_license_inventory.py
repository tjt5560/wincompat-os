#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit tests for security/scanner-proto/license_inventory.py."""

from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import license_inventory as li  # noqa: E402


class LicenseInventoryTests(unittest.TestCase):
    def test_live_repo_inventory_passes_and_writes_0600_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-licinv-live-") as td:
            out_path = Path(td) / "license-inventory.json"
            doc1 = li.run_license_inventory(REPO_ROOT, out_path=out_path)
            doc2 = li.run_license_inventory(REPO_ROOT)

            self.assertEqual(doc1["schema"], "wcos-phase6-license-inventory-v1")
            self.assertTrue(doc1["passed"], doc1)
            self.assertEqual(doc1["inventory_sha256"], doc2["inventory_sha256"])

            v = doc1["checks"]["vendored_crates"]
            self.assertTrue(v["passed"], v)
            self.assertEqual(v["trees"]["security-rust-verifier"]["crate_count"], 31)
            self.assertEqual(v["trees"]["shell-native"]["crate_count"], 94)
            self.assertEqual(v["total_vendored_crates"], 125)

            b = doc1["checks"]["bundled_notices"]
            self.assertTrue(b["passed"], b)
            self.assertTrue(b["mpl_license_parity"])
            self.assertTrue(b["public_release_human_review_still_required"])
            comp_names = [c["component"] for c in b["components"]]
            self.assertEqual(comp_names, ["wcos-first-party", "linux-kernel", "wine", "gtk4"])

            mode = stat.S_IMODE(os.stat(out_path).st_mode)
            self.assertEqual(mode, 0o600)
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["inventory_sha256"], doc1["inventory_sha256"])

    def test_spdx_expression_validation_allow_and_reject(self) -> None:
        for good in (
            "MIT",
            "MIT OR Apache-2.0",
            "MIT/Apache-2.0",
            "Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
            "(MIT OR Apache-2.0) AND Unicode-3.0",
            "MIT OR Apache-2.0 OR LGPL-2.1-or-later",
            "BSD-3-Clause",
        ):
            ok, reason = li.validate_spdx_expression(good)
            self.assertTrue(ok, f"expected {good!r} to pass, got {reason}")

        for bad in (
            "",
            "GPL-3.0-only",
            "AGPL-3.0-or-later",
            "MIT AND LGPL-2.1-or-later",
            "LGPL-2.1-or-later",
            "Proprietary",
            "MIT WITH Unknown-Exception",
            "MadeUpLicense-1.0",
        ):
            ok, _ = li.validate_spdx_expression(bad)
            self.assertFalse(ok, f"expected {bad!r} to fail closed")

    def test_fail_closed_on_bad_vendor_crates_and_unsafe_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-licinv-neg-") as td:
            root = Path(td)
            v1 = root / "security" / "rust-verifier" / "vendor"
            v2 = root / "shell" / "native" / "vendor"
            v1.mkdir(parents=True)
            v2.mkdir(parents=True)

            # Crate 1: forbidden GPL-3.0-only
            c1 = v1 / "bad-gpl-0.1.0"
            c1.mkdir()
            (c1 / "Cargo.toml").write_text(
                '[package]\nname = "bad-gpl"\nversion = "0.1.0"\nlicense = "GPL-3.0-only"\n',
                encoding="utf-8",
            )
            # Crate 2: missing license
            c2 = v2 / "nolicense-0.1.0"
            c2.mkdir()
            (c2 / "Cargo.toml").write_text(
                '[package]\nname = "nolicense"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            # Crate 3: license-file path traversal
            c3 = v2 / "escape-0.1.0"
            c3.mkdir()
            (c3 / "Cargo.toml").write_text(
                '[package]\nname = "escape"\nversion = "0.1.0"\nlicense-file = "../../secret"\n',
                encoding="utf-8",
            )
            res = li.audit_vendored_crates(root)
            self.assertFalse(res["passed"])
            self.assertGreaterEqual(len(res["findings"]), 3)

            # Unsafe output paths refused fail-closed
            with self.assertRaises(ValueError):
                li.run_license_inventory(REPO_ROOT, out_path=Path("/dev/null"))
            sym = root / "sym.json"
            sym.symlink_to(root / "target.json")
            with self.assertRaises(ValueError):
                li.run_license_inventory(REPO_ROOT, out_path=sym)

    def test_zero_network_imports_and_cli_execution(self) -> None:
        forbidden = {
            "socket", "urllib", "http", "requests", "httpx",
            "ftplib", "smtplib", "ssl", "xmlrpc", "asyncio",
        }
        src = (PROTO_DIR / "license_inventory.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        found: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in forbidden:
                        found.append(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in forbidden:
                    found.append(node.module)
        self.assertEqual(found, [])

        res = subprocess.run(
            [sys.executable, str(PROTO_DIR / "license_inventory.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PHASE6-LICENSE-INVENTORY: PASS", res.stdout)
        self.assertIn("crates=125", res.stdout)


if __name__ == "__main__":
    unittest.main()
