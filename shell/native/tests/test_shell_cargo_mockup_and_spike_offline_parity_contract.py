#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for shell/native/.cargo/, shell/mockup/, and shell/spike/.

Verifies:
- shell/native/.cargo/config.toml enforces offline vendored builds
  (replace-with = "vendored-sources", directory = "vendor", gtk4-layer-shell
  rustflags) and every external crate in shell/native/Cargo.lock is present
  in shell/native/vendor/ with Cargo.toml and .cargo-checksum.json.
- All first-party code/config/markup files under shell/native/.cargo/,
  shell/mockup/, and shell/spike/ (excluding upstream Wayland protocol XMLs)
  carry SPDX-License-Identifier headers.
- All Python files under shell/mockup/ and shell/spike/ compile cleanly and
  contain zero outbound network imports (AST check).
- Zero hardcoded host user or workspace paths across tracked text files
  under shell/native/.cargo/, shell/mockup/, and shell/spike/.
- shell/native/src/json.rs stays byte-identical to security/rust-verifier/src/json.rs.
"""

from __future__ import annotations

import ast
import pathlib
import py_compile
import re
import subprocess
import tomllib
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
NATIVE_DIR = REPO_ROOT / "shell" / "native"

FORBIDDEN_NET_IMPORTS = frozenset(
    {"urllib", "requests", "httpx", "aiohttp", "http.client", "ftplib", "smtplib", "socket"}
)
FORBIDDEN_HOST_PATH_RE = re.compile(r"(" + "/" + r"home/box|" + "/" + r"workspace/)")


class TestShellCargoMockupAndSpikeOfflineParity(unittest.TestCase):
    def test_cargo_config_and_vendor_lock_parity(self) -> None:
        cfg_path = NATIVE_DIR / ".cargo" / "config.toml"
        cfg_text = cfg_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(cfg_text.splitlines()[:5]))
        cfg = tomllib.loads(cfg_text)
        self.assertEqual(cfg["source"]["crates-io"]["replace-with"], "vendored-sources")
        self.assertEqual(cfg["source"]["vendored-sources"]["directory"], "vendor")
        self.assertIn("dylib=gtk4-layer-shell", cfg["build"]["rustflags"])

        lock = tomllib.loads((NATIVE_DIR / "Cargo.lock").read_text(encoding="utf-8"))
        vendor_dir = NATIVE_DIR / "vendor"
        self.assertTrue(vendor_dir.is_dir(), "shell/native/vendor must exist")
        vendor_entries = {p.name: p for p in vendor_dir.iterdir() if p.is_dir()}

        checked = 0
        for pkg in lock.get("package", []):
            if "source" not in pkg:
                continue
            checked += 1
            name, ver = pkg["name"], pkg["version"]
            crate_dir = vendor_entries.get(name) or vendor_entries.get(f"{name}-{ver}")
            self.assertIsNotNone(crate_dir, f"missing vendored crate {name}-{ver}")
            assert crate_dir is not None
            self.assertTrue((crate_dir / "Cargo.toml").is_file(), f"{crate_dir} missing Cargo.toml")
            self.assertTrue(
                (crate_dir / ".cargo-checksum.json").is_file(),
                f"{crate_dir} missing .cargo-checksum.json",
            )
        self.assertGreaterEqual(checked, 90)

    def test_spdx_headers_and_zero_host_paths(self) -> None:
        tracked = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "ls-files", "shell/native/.cargo", "shell/mockup", "shell/spike"],
            text=True,
        ).splitlines()
        self.assertGreaterEqual(len(tracked), 20)
        for rel in tracked:
            p = REPO_ROOT / rel
            if p.suffix in (".png", ".jpg", ".svg"):
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            self.assertNotRegex(text, FORBIDDEN_HOST_PATH_RE, f"{rel} leaks hardcoded host path")
            if rel.startswith("shell/spike/toplevels/protocols/"):
                continue  # upstream Wayland protocol XMLs keep upstream headers
            if p.suffix in (".md", ".txt", ".json", ".lock"):
                continue
            head = "\n".join(text.splitlines()[:6])
            self.assertIn("SPDX-License-Identifier:", head, f"{rel} missing SPDX header")

    def test_mockup_and_spike_python_offline_and_syntax(self) -> None:
        py_files = sorted(
            list((REPO_ROOT / "shell" / "mockup").rglob("*.py"))
            + list((REPO_ROOT / "shell" / "spike").rglob("*.py"))
        )
        self.assertGreaterEqual(len(py_files), 4)
        for p in py_files:
            py_compile.compile(str(p), doraise=True)
            tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NET_IMPORTS, f"{p} imports {alias.name}")
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{p} imports {alias.name}")
                        if top == "http":
                            self.assertEqual(p.name, "screenshot.py", f"unexpected http import in {p}")
                            self.assertEqual(alias.name, "http.server", f"unexpected http import {alias.name}")
                            self.assertIn("127.0.0.1", p.read_text(encoding="utf-8"))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(node.module, FORBIDDEN_NET_IMPORTS, f"{p} imports from {node.module}")
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{p} imports from {node.module}")
                    if top == "http":
                        self.assertEqual(p.name, "screenshot.py", f"unexpected http import in {p}")
                        self.assertEqual(node.module, "http.server", f"unexpected http import {node.module}")

    def test_json_rs_byte_identical(self) -> None:
        self.assertEqual(
            (NATIVE_DIR / "src" / "json.rs").read_bytes(),
            (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
            "shell/native/src/json.rs must stay byte-identical to security/rust-verifier/src/json.rs",
        )


if __name__ == "__main__":
    unittest.main()
