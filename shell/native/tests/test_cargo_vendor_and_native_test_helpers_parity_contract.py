#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for shell/native Cargo vendoring and non-contract test helpers."""

from __future__ import annotations

import ast
import os
import re
import shutil
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
NATIVE_DIR = REPO_ROOT / "shell/native"
CARGO_CONFIG = NATIVE_DIR / ".cargo/config.toml"
CARGO_TOML = NATIVE_DIR / "Cargo.toml"
CARGO_LOCK = NATIVE_DIR / "Cargo.lock"
VENDOR_DIR = NATIVE_DIR / "vendor"

PY_HELPERS = (
    "shell/native/tests/atspi_nodes.py",
    "shell/native/tests/live_shell_test.py",
    "shell/native/tests/probe_window.py",
)
RS_HELPER = "shell/native/tests/security_status_bus.rs"

FORBIDDEN_NET_MODULES = {
    "urllib",
    "urllib3",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "socket",
    "ftplib",
    "smtplib",
    "poplib",
    "imaplib",
    "telnetlib",
    "xmlrpc",
}
FORBIDDEN_RS_TOKENS = ("std::net", "TcpStream", "UdpSocket", "reqwest", "hyper", "curl", "unsafe")


class CargoVendorAndNativeTestHelpersParityTest(unittest.TestCase):
    """Lock offline Cargo vendoring, SPDX/mode/syntax, and zero-PII/network invariants."""

    def test_cargo_config_manifest_and_vendored_sources_parity(self) -> None:
        cfg_text = CARGO_CONFIG.read_text(encoding="utf-8")
        toml_text = CARGO_TOML.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(cfg_text.splitlines()[:5]))
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(toml_text.splitlines()[:5]))

        cfg = tomllib.loads(cfg_text)
        self.assertEqual(cfg["source"]["crates-io"]["replace-with"], "vendored-sources")
        self.assertEqual(cfg["source"]["vendored-sources"]["directory"], "vendor")
        rustflags = cfg["build"]["rustflags"]
        self.assertIn("dylib=gtk4-layer-shell", rustflags)

        manifest = tomllib.loads(toml_text)
        pkg = manifest["package"]
        self.assertEqual(pkg["name"], "wcos-shell")
        self.assertEqual(pkg["license"], "MPL-2.0")
        self.assertFalse(pkg["publish"])

        deps = manifest["dependencies"]
        self.assertGreaterEqual(len(deps), 5)
        for dep_name, spec in deps.items():
            ver = spec["version"] if isinstance(spec, dict) else spec
            self.assertTrue(
                isinstance(ver, str) and ver.startswith("="),
                f"direct dep {dep_name} must use exact version pin, got {ver!r}",
            )

        lock = tomllib.loads(CARGO_LOCK.read_text(encoding="utf-8"))
        locked_external = {
            (p["name"], p["version"])
            for p in lock["package"]
            if p.get("source")
        }
        vendor_dirs = [p for p in sorted(VENDOR_DIR.iterdir()) if p.is_dir()]
        self.assertEqual(len(vendor_dirs), len(locked_external))

        vendored_pairs = set()
        for vdir in vendor_dirs:
            self.assertTrue((vdir / "Cargo.toml").is_file(), f"missing Cargo.toml in {vdir.name}")
            self.assertTrue(
                (vdir / ".cargo-checksum.json").is_file(),
                f"missing .cargo-checksum.json in {vdir.name}",
            )
            vpkg = tomllib.loads((vdir / "Cargo.toml").read_text(encoding="utf-8"))["package"]
            vendored_pairs.add((vpkg["name"], vpkg["version"]))

        self.assertEqual(vendored_pairs, locked_external)

        for dep_name, spec in deps.items():
            ver = (spec["version"] if isinstance(spec, dict) else spec).lstrip("=")
            self.assertIn((dep_name, ver), vendored_pairs, f"missing vendored crate {dep_name}={ver}")

    def test_native_test_helpers_spdx_modes_syntax_fmt_and_hygiene(self) -> None:
        forbidden_patterns = (
            re.compile(r"/" + r"home/[A-Za-z0-9._-]+"),
            re.compile(r"/" + r"Users/[A-Za-z0-9._-]+"),
            re.compile(r"C:" + r"\\Users\\[A-Za-z0-9._-]+"),
        )

        raw_ls = subprocess.check_output(
            ["git", "ls-files", "-s", *PY_HELPERS, RS_HELPER, "shell/native/.cargo/config.toml", "shell/native/Cargo.toml"],
            cwd=REPO_ROOT,
            text=True,
        )
        modes = {}
        for line in raw_ls.splitlines():
            meta, rel = line.split("\t", 1)
            modes[rel] = meta.split()[0]

        for rel in PY_HELPERS:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(lines[:5]), f"{rel} missing SPDX")
            self.assertTrue(lines and lines[0].startswith("#!"), f"{rel} missing shebang")
            self.assertEqual(modes.get(rel), "100755", f"{rel} must be 100755")
            self.assertTrue(os.access(path, os.X_OK), f"{rel} not executable on disk")

            tree = ast.parse(text, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, f"{rel} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, f"{rel} imports {node.module}")

            for pat in forbidden_patterns:
                self.assertIsNone(pat.search(text), f"{rel} leaks host/personal path")

        proc = subprocess.run(
            [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", *(str(REPO_ROOT / r) for r in PY_HELPERS)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"py_compile failed: {proc.stderr}")

        rs_path = REPO_ROOT / RS_HELPER
        rs_text = rs_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(rs_text.splitlines()[:5]))
        self.assertEqual(modes.get(RS_HELPER), "100644")
        for tok in FORBIDDEN_RS_TOKENS:
            self.assertNotIn(tok, rs_text, f"{RS_HELPER} contains forbidden token {tok}")
        for pat in forbidden_patterns:
            self.assertIsNone(pat.search(rs_text), f"{RS_HELPER} leaks host/personal path")

        rustfmt = shutil.which("rustfmt")
        if rustfmt:
            fmt = subprocess.run(
                [rustfmt, "--edition", "2021", "--check", str(rs_path)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fmt.returncode, 0, f"rustfmt --check failed: {fmt.stdout}\n{fmt.stderr}")

    def test_json_rs_byte_identical_and_suite_zero_pythonpath(self) -> None:
        self.assertEqual(
            (NATIVE_DIR / "src/json.rs").read_bytes(),
            (REPO_ROOT / "security/rust-verifier/src/json.rs").read_bytes(),
            "json.rs files diverged",
        )
        suite_text = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_text)


if __name__ == "__main__":
    unittest.main()
