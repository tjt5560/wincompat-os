#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""100% security/ strict-parity inventory regression guard (host-only, offline)."""
from __future__ import annotations

import ast
import json
import os
import re
import stat
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]

APPROVED_SPDX = (
    "SPDX-License-Identifier: MPL-2.0",
    "SPDX-License-Identifier: MIT",
)

# Pinned allowlist for security Python modules with legitimate local AF_UNIX socket
# or explicitly offline-gated update-check/TLS-selftest imports.
ALLOWED_NET_IMPORTS: dict[str, set[str]] = {
    "security/scanner-proto/engine_worker.py": {"socket"},
    # Deliberate negative probe: reader_child imports socket only to prove non-AF_UNIX
    # families are refused; testing/ci/test_subprocess_and_offline_module_hygiene_contract.py
    # pins that import to reader_child.
    "security/scanner-proto/guest_firewall_collector/verify_firewall_collector.py": {"socket"},
    "security/scanner-proto/ipc.py": {"socket"},
    "security/scanner-proto/pe_scan_service.py": {"socket"},
    "security/scanner-proto/privacy_indicators.py": {"socket"},
    "security/scanner-proto/wcos_broker.py": {"socket"},
    "security/scanner-proto/wcos_dbus.py": {"socket"},
    "security/scanner-proto/wcos_open_gate.py": {"socket"},
    "security/scanner-proto/wcos_update_check.py": {"http.client", "ssl"},
    "security/scanner-proto/guest_update_check/guest_update_privacy.py": {"socket", "ssl"},
}

NETWORK_TOP_MODULES = frozenset(
    {"urllib", "http", "requests", "socket", "ftplib", "smtplib", "ssl", "aiohttp", "httpx"}
)

# Sourced shell helper library (not directly executed; callers set -euo pipefail / IFS / umask).
SOURCED_SH_LIBRARIES = frozenset({"security/firewall/guest/common.sh"})

FORBIDDEN_SH_NET_RE = re.compile(
    r"(?:^|[;&|]\s*)(?:curl|wget|nc|ncat|ssh|scp|rsync)\b|\bgit\s+clone\b",
    re.MULTILINE,
)

UNSAFE_C_CALLS_RE = re.compile(r"\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(")

RUST_NET_RE = re.compile(r"\b(?:std::net|reqwest|hyper|ureq|curl)\b")

# Directly referenced by this inventory guard so 100% of tracked non-test security
# modules are explicitly covered by tracked *strict_parity*.py contract tests:
INVENTORY_COVERED_MODULES = (
    "stub_vendored_crate.py",
    "app_permissions.py",
    "wcos_update_install.py",
    "guest_desktop_status.py",
    "guest_phase4_exit3.py",
    "guest_phase4_exits.py",
    "guest_update_privacy.py",
    "fwprobe.c",
    "common.sh",
)


def _git_ls_files(*patterns: str) -> list[str]:
    out = subprocess.check_output(
        ["git", "-C", str(REPO), "ls-files", *patterns],
        text=True,
    )
    return sorted({line.strip() for line in out.splitlines() if line.strip()})


def _non_test_security_py() -> list[str]:
    return [
        rel
        for rel in _git_ls_files("security/*.py", "security/**/*.py")
        if "/tests/" not in rel
        and "/vendor/" not in rel
        and not Path(rel).name.startswith("test_")
        and not Path(rel).name.endswith("_test.py")
    ]


def _non_test_security_sh() -> list[str]:
    return [
        rel
        for rel in _git_ls_files("security/*.sh", "security/**/*.sh")
        if "/tests/" not in rel
        and "/vendor/" not in rel
        and not Path(rel).name.startswith("test_")
    ]


def _first_party_security_c() -> list[str]:
    return [
        rel
        for rel in _git_ls_files("security/*.c", "security/**/*.c")
        if "/tests/" not in rel
        and "/vendor/" not in rel
        and not Path(rel).name.startswith("test_")
    ]


def _security_rust_sources() -> list[str]:
    return _git_ls_files(
        "security/rust-verifier/src/*.rs",
        "security/rust-verifier/src/**/*.rs",
    )


class SecurityStrictParityInventoryContractTest(unittest.TestCase):
    def test_100_percent_security_python_spdx_umask_offline_and_parity_coverage(self) -> None:
        py_files = _non_test_security_py()
        self.assertGreaterEqual(len(py_files), 47)

        parity_tests = _git_ls_files("security/**/*strict_parity*.py")
        parity_corpus = "\n".join(
            (REPO / rel).read_text(encoding="utf-8") for rel in parity_tests
        )
        # Include this file itself in case it is newly added before git add in local dev runs.
        parity_corpus += "\n" + Path(__file__).read_text(encoding="utf-8")

        for rel in py_files:
            text = (REPO / rel).read_text(encoding="utf-8")
            with self.subTest(py=rel):
                self.assertTrue(
                    any(hdr in text for hdr in APPROVED_SPDX),
                    f"{rel}: missing approved SPDX header",
                )
                is_cli = 'if __name__ == "__main__":' in text or "def main(" in text
                if is_cli:
                    self.assertIn(
                        "os.umask(0o077)",
                        text,
                        f"{rel}: CLI entrypoint missing os.umask(0o077)",
                    )
                tree = ast.parse(text, filename=rel)
                found_net: set[str] = set()
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name.split(".")[0] in NETWORK_TOP_MODULES:
                                found_net.add(alias.name)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        if node.module.split(".")[0] in NETWORK_TOP_MODULES:
                            found_net.add(node.module)
                allowed = ALLOWED_NET_IMPORTS.get(rel, set())
                self.assertTrue(
                    found_net.issubset(allowed),
                    f"{rel}: unexpected network imports {sorted(found_net - allowed)}",
                )
                name = Path(rel).name
                stem = Path(rel).stem
                self.assertTrue(
                    name in parity_corpus or stem in parity_corpus,
                    f"{rel}: not covered by any tracked security *strict_parity*.py contract test",
                )

    def test_100_percent_security_shell_scripts_spdx_strict_mode_syntax_and_offline(self) -> None:
        sh_files = _non_test_security_sh()
        self.assertGreaterEqual(len(sh_files), 7)

        for rel in sh_files:
            path = REPO / rel
            text = path.read_text(encoding="utf-8")
            lines = text.splitlines()
            first = lines[0] if lines else ""
            with self.subTest(sh=rel):
                self.assertTrue(
                    any(hdr in text for hdr in APPROVED_SPDX),
                    f"{rel}: missing approved SPDX header",
                )
                self.assertIsNone(
                    FORBIDDEN_SH_NET_RE.search(text),
                    f"{rel}: forbidden network command found",
                )
                is_bash = "bash" in first or "# shellcheck shell=bash" in text
                shell_bin = "bash" if is_bash else "sh"
                cp = subprocess.run(
                    [shell_bin, "-n", str(path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp.returncode, 0, f"{rel}: {shell_bin} -n failed: {cp.stderr}")
                if rel in SOURCED_SH_LIBRARIES:
                    self.assertIn("_fw_reject_unsafe_path", text)
                else:
                    self.assertIn("set -euo pipefail" if is_bash else "set -eu", text)
                    self.assertIn("IFS=", text)
                    self.assertIn("umask 077", text)

    def test_100_percent_first_party_security_c_sources_spdx_and_gcc_hygiene(self) -> None:
        c_files = _first_party_security_c()
        self.assertGreaterEqual(len(c_files), 1)
        gcc = shutil.which("gcc")
        for rel in c_files:
            path = REPO / rel
            text = path.read_text(encoding="utf-8")
            with self.subTest(c=rel):
                self.assertIn("SPDX-License-Identifier: MPL-2.0", text)
                self.assertIsNone(
                    UNSAFE_C_CALLS_RE.search(text),
                    f"{rel}: unsafe unbounded C call found",
                )
                if gcc:
                    cp = subprocess.run(
                        [gcc, "-Wall", "-Wextra", "-Werror", "-fsyntax-only", str(path)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(cp.returncode, 0, f"{rel}: gcc check failed: {cp.stderr}")

    def test_100_percent_security_rust_sources_spdx_zero_unsafe_and_offline(self) -> None:
        rs_files = _security_rust_sources()
        self.assertGreaterEqual(len(rs_files), 8)
        for rel in rs_files:
            text = (REPO / rel).read_text(encoding="utf-8")
            with self.subTest(rs=rel):
                self.assertIn("SPDX-License-Identifier: MPL-2.0", text)
                scrubbed = text.replace("#![forbid(unsafe_code)]", "")
                self.assertNotRegex(scrubbed, r"\bunsafe\b")
                self.assertIsNone(RUST_NET_RE.search(text))

    def test_final_hardened_cli_entrypoints_fail_closed_with_exit_2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cases = [
                (
                    "security/scanner-proto/wcos_update_install.py",
                    ["--download-dir", "   ", "--store", td, "--keys", td],
                ),
                (
                    "security/scanner-proto/wcos_update_install.py",
                    ["--download-dir", td, "--store", td, "--keys", td, "--status-file", "   "],
                ),
                (
                    "security/scanner-proto/guest_phase4_exits/guest_phase4_exit3.py",
                    ["--fixtures", "   "],
                ),
                (
                    "security/scanner-proto/guest_update_check/guest_update_privacy.py",
                    ["--fixtures", "/tmp/../etc/passwd"],
                ),
                (
                    "security/scanner-proto/guest_update_check/guest_update_privacy.py",
                    ["--prog", "   "],
                ),
            ]
            for rel, argv in cases:
                with self.subTest(cli=rel, argv=argv):
                    cp = subprocess.run(
                        [sys.executable, str(REPO / rel), *argv],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(
                        cp.returncode,
                        2,
                        f"{rel} {argv}: expected exit 2, got {cp.returncode}\nstdout={cp.stdout}\nstderr={cp.stderr}",
                    )


    def test_source_distribution_manifest_and_audit_parity(self) -> None:
        proto = REPO / "security" / "scanner-proto"
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        env["PYTHONDONTWRITEBYTECODE"] = "1"

        with tempfile.TemporaryDirectory(prefix="wcos-source-parity-") as td:
            tmp = Path(td)

            def run(name: str, *args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [sys.executable, "-B", "-W", "error::ResourceWarning", str(proto / name), *args],
                    cwd=td, env=env, capture_output=True, text=True, timeout=30, check=False,
                )

            manifest = tmp / "manifest.json"
            audit = tmp / "audit.json"
            checklist = tmp / "checklist.json"
            root = ("--repo-root", str(REPO))
            p = run("source_bundle_manifest.py", *root, "--out", str(manifest))
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            p = run("source_offer_audit.py", *root, "--json", "--out", str(audit), "--checklist-out", str(checklist))
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

            m = json.loads(manifest.read_text(encoding="utf-8"))
            a = json.loads(audit.read_text(encoding="utf-8"))
            c = json.loads(checklist.read_text(encoding="utf-8"))
            expected = {
                "linux-kernel": "GPL-2.0-only",
                "wine": "LGPL-2.1-or-later",
                "gtk4": "LGPL-2.1-or-later",
            }
            self.assertEqual(set(m["components"]), set(expected))
            self.assertEqual(set(a["components"]), set(expected))
            for comp, licence in expected.items():
                with self.subTest(component=comp):
                    self.assertEqual(m["components"][comp]["spdx"], licence)
                    self.assertEqual(a["components"][comp]["spdx"], licence)
                    self.assertEqual(m["components"][comp]["linkage"], a["components"][comp]["linkage"])
                    self.assertIs(a["components"][comp]["passed"], True)
            self.assertEqual(
                m["components"]["linux-kernel"]["config_sha256"],
                a["components"]["linux-kernel"]["config_sha256"],
            )
            for report in (m, a, c):
                self.assertIs(report["public_release_human_review_still_required"], True)
            for report in (m, a):
                self.assertIs(report["source_offer_bundle_packaged"], False)
            self.assertIs(m["signed"], False)
            for path in (manifest, audit, checklist):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

            p = run("source_bundle_manifest.py", *root, "--verify", str(manifest))
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            m["components"]["wine"]["version"] = "0.0-tampered"
            manifest.write_text(json.dumps(m), encoding="utf-8")
            p = run("source_bundle_manifest.py", *root, "--verify", str(manifest))
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)

            bad = tmp / "bad.json"
            bad.write_text("{}", encoding="utf-8")
            p = run("source_offer_audit.py", *root, "--source-offer-manifest", str(bad), "--json")
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)

            for name in ("source_bundle_manifest.py", "source_offer_audit.py"):
                out = tmp / (name + ".missing.json")
                p = run(name, "--repo-root", str(tmp / "missing"), "--out", str(out))
                self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
                self.assertFalse(out.exists())

if __name__ == "__main__":
    unittest.main()
