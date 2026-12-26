#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test: license, clean-room, allowlist, and spec parity across
LICENSES/MPL-2.0.txt, root LICENSE, docs/{CLEAN_ROOM_AND_IP_GUIDELINES.md,
LEGAL_CLEANROOM.md,LICENSE_ALLOWLIST.md,OPEN_SOURCE.md}, docs/contracts/README.md,
security/{M1_SPEC.md,M2_M4_ROADMAP.md}, and security/scanner-proto/license_inventory.py.
"""

from __future__ import annotations

import ast
import json
import os
import py_compile
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

AUDITED_DOCS = (
    "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md",
    "docs/LEGAL_CLEANROOM.md",
    "docs/LICENSE_ALLOWLIST.md",
    "docs/OPEN_SOURCE.md",
    "docs/contracts/README.md",
    "security/M1_SPEC.md",
    "security/M2_M4_ROADMAP.md",
)

FORBIDDEN_NETWORK_IMPORTS = frozenset(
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

MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")
HOST_HOME_RE = re.compile(r"/home/(?!wcos-user\b|<user>\b)[A-Za-z0-9._-]+")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
CRATE_ROW_RE = re.compile(
    r"^\|\s*([A-Za-z0-9_-]+)\s*\|\s*([0-9]+\.[0-9]+\.[0-9]+[^|]*?)\s*\|\s*([^|]+?)\s*\|\s*([0-9a-f]{64})\s*\|"
)


class TestLicenseCleanroomAllowlistAndSpecParityContract(unittest.TestCase):
    def test_license_files_byte_parity_and_docs_spdx_links_hygiene(self) -> None:
        self.assertEqual(
            (REPO_ROOT / "LICENSES/MPL-2.0.txt").read_bytes(),
            (REPO_ROOT / "LICENSE").read_bytes(),
            "LICENSES/MPL-2.0.txt must match root LICENSE byte-for-byte",
        )
        for rel in AUDITED_DOCS:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"missing audited doc: {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:256], f"missing SPDX in {rel}")
            self.assertIsNone(HOST_HOME_RE.search(text), f"unexpected host /home path in {rel}")
            for target in MD_LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (path.parent / target).resolve()
                self.assertTrue(resolved.exists(), f"broken relative link in {rel}: {target}")

    def test_allowlist_matches_all_vendored_crates_in_security_and_shell(self) -> None:
        allow_text = (REPO_ROOT / "docs/LICENSE_ALLOWLIST.md").read_text(encoding="utf-8")
        allow_crates: set[str] = set()
        for line in allow_text.splitlines():
            m = CRATE_ROW_RE.match(line)
            if m:
                name, ver, spdx, sha = m.group(1), m.group(2).strip(), m.group(3).strip(), m.group(4)
                self.assertRegex(sha, HEX64_RE)
                self.assertTrue(spdx)
                allow_crates.add(f"{name}-{ver}")

        self.assertGreaterEqual(len(allow_crates), 116)

        vendor_dirs = (
            REPO_ROOT / "security/rust-verifier/vendor",
            REPO_ROOT / "shell/native/vendor",
        )
        vendored_names: list[str] = []
        missing_from_allowlist: list[str] = []
        for vdir in vendor_dirs:
            for entry in sorted(vdir.iterdir()):
                if not entry.is_dir():
                    continue
                vendored_names.append(entry.name)
                if entry.name not in allow_crates:
                    # Also allow bare crate name when version is un-suffixed in vendor dir
                    cargo_toml = entry / "Cargo.toml"
                    found = False
                    if cargo_toml.is_file():
                        ct = cargo_toml.read_text(encoding="utf-8")
                        nm = re.search(r'^name\s*=\s*"([^"]+)"', ct, re.M)
                        vm = re.search(r'^version\s*=\s*"([^"]+)"', ct, re.M)
                        if nm and vm and f"{nm.group(1)}-{vm.group(1)}" in allow_crates:
                            found = True
                    if not found:
                        missing_from_allowlist.append(f"{vdir.relative_to(REPO_ROOT)}/{entry.name}")

        self.assertEqual(len(vendored_names), 125)
        self.assertEqual(
            missing_from_allowlist,
            [],
            f"vendored crates missing from docs/LICENSE_ALLOWLIST.md: {missing_from_allowlist}",
        )

    def test_license_inventory_cli_passes_offline_under_nonexistent_home(self) -> None:
        li_path = REPO_ROOT / "security/scanner-proto/license_inventory.py"
        src = li_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256])

        tree = ast.parse(src, filename=str(li_path))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NETWORK_IMPORTS, set())

        with tempfile.TemporaryDirectory() as tmpdir:
            py_compile.compile(str(li_path), cfile=str(Path(tmpdir) / "li.pyc"), doraise=True)
            out_json = Path(tmpdir) / "inventory.json"
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            env["HOME"] = "/nonexistent"
            proc = subprocess.run(
                [sys.executable, str(li_path), "--out", str(out_json)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report.get("schema"), "wcos-phase6-license-inventory-v1")
            self.assertIs(report.get("passed"), True)
            self.assertIn("crates=125", proc.stdout)
            self.assertIn("bundled_ok=True", proc.stdout)

    def test_cleanroom_sec13_contracts_readme_and_json_rs_parity(self) -> None:
        cleanroom = (REPO_ROOT / "docs/CLEAN_ROOM_AND_IP_GUIDELINES.md").read_text(encoding="utf-8")
        self.assertIn("## 13.", cleanroom)

        contracts_readme = (REPO_ROOT / "docs/contracts/README.md").read_text(encoding="utf-8")
        self.assertIn("security-broker.md", contracts_readme)
        self.assertIn("verifier-cli.md", contracts_readme)

        self.assertEqual(
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            (REPO_ROOT / "shell/native/src/json.rs").read_bytes(),
            "security and shell json.rs must remain byte-identical",
        )


if __name__ == "__main__":
    unittest.main()
