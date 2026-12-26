#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test: all 40 top-level security/scanner-proto/*.py modules and
security/rust-verifier/fuzz/ (Cargo.toml, fuzz_targets/, corpus/) SPDX,
py_compile/TOML cleanliness, offline-default safety (OFFICIAL_SOURCE == "",
no unexpected outbound network imports), json.rs byte parity, and zero
host-path/PII hygiene.
"""

from __future__ import annotations

import ast
import py_compile
import re
import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_ROOT = REPO_ROOT / "security/scanner-proto"
FUZZ_ROOT = REPO_ROOT / "security/rust-verifier/fuzz"

FORBIDDEN_PY_NET = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)


def _top_level_scanner_py() -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(REPO_ROOT), "ls-files", "security/scanner-proto/*.py"],
        text=True,
    )
    return sorted(line for line in out.splitlines() if line and line.count("/") == 2)


def _fuzz_files() -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(REPO_ROOT), "ls-files", "security/rust-verifier/fuzz/"],
        text=True,
    )
    return sorted(line for line in out.splitlines() if line)


class TestScannerProtoModulesAndRustFuzzParityContract(unittest.TestCase):
    def test_all_40_scanner_proto_modules_spdx_py_compile_zero_host_paths_and_offline_imports(self) -> None:
        files = _top_level_scanner_py()
        self.assertGreaterEqual(len(files), 40)
        host_token = "/home/" + "box"

        with tempfile.TemporaryDirectory() as tmpdir:
            for rel in files:
                path = REPO_ROOT / rel
                self.assertTrue(path.is_file(), f"missing file: {rel}")
                text = path.read_text(encoding="utf-8")
                head = text[:512]
                self.assertTrue(
                    "SPDX-License-Identifier: MPL-2.0" in head
                    or "SPDX-License-Identifier: MIT" in head,
                    f"missing MPL-2.0/MIT SPDX header in {rel}",
                )
                self.assertNotIn(host_token, text, f"host path leaked in {rel}")

                tree = ast.parse(text, filename=str(path))
                imported: set[str] = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            imported.add(alias.name.split(".")[0])
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        imported.add(node.module.split(".")[0])

                net_hits = imported & FORBIDDEN_PY_NET
                if rel == "security/scanner-proto/wcos_update_check.py":
                    self.assertTrue(
                        net_hits <= {"http", "ssl"},
                        f"unexpected network imports in {rel}: {sorted(net_hits)}",
                    )
                else:
                    self.assertEqual(net_hits, set(), f"unexpected network imports in {rel}: {sorted(net_hits)}")

                out_pyc = Path(tmpdir) / (path.name + ".pyc")
                py_compile.compile(str(path), cfile=str(out_pyc), doraise=True)

    def test_update_check_official_source_empty_by_default(self) -> None:
        path = PROTO_ROOT / "wcos_update_check.py"
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        found = False
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == "OFFICIAL_SOURCE":
                        self.assertIsInstance(node.value, ast.Constant)
                        self.assertEqual(node.value.value, "", "OFFICIAL_SOURCE must remain empty by default")
                        found = True
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "OFFICIAL_SOURCE":
                self.assertIsInstance(node.value, ast.Constant)
                self.assertEqual(node.value.value, "", "OFFICIAL_SOURCE must remain empty by default")
                found = True
        self.assertTrue(found, "OFFICIAL_SOURCE assignment not found in wcos_update_check.py")

    def test_rust_verifier_fuzz_tree_spdx_toml_corpus_and_json_rs_byte_parity(self) -> None:
        files = _fuzz_files()
        self.assertGreaterEqual(len(files), 25)
        host_token = "/home/" + "box"

        cargo_text = (FUZZ_ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", cargo_text[:512])
        cargo_data = tomllib.loads(cargo_text)
        self.assertIs(cargo_data["package"]["publish"], False)
        bin_names = [b["name"] for b in cargo_data.get("bin", [])]
        self.assertIn("fuzz_manifest", bin_names)

        target_text = (FUZZ_ROOT / "fuzz_targets/fuzz_manifest.rs").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", target_text[:512])
        self.assertNotIn("std::net", target_text)
        stripped = target_text.replace("#![forbid(unsafe_code)]", "")
        self.assertIsNone(re.search(r"\bunsafe\b", stripped), "unexpected unsafe in fuzz_manifest.rs")

        seeds = [f for f in files if f.startswith("security/rust-verifier/fuzz/corpus/fuzz_manifest/")]
        self.assertGreaterEqual(len(seeds), 22)
        for rel in files:
            raw = (REPO_ROOT / rel).read_bytes()
            self.assertNotIn(host_token.encode("utf-8"), raw, f"host path leaked in {rel}")

        self.assertEqual(
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            "security and shell json.rs must remain byte-identical",
        )


if __name__ == "__main__":
    unittest.main()
