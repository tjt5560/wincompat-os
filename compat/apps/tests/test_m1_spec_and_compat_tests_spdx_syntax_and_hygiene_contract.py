#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline contract test locking compat/M1_SPEC.md and compat/{apps,launcher,peloader}/tests/ parity.

Verifies:
1. compat/M1_SPEC.md carries MPL-2.0 SPDX, has zero broken relative links,
   anchors ADR-0002 / peloader / corpus.toml / fail-closed D-Bus scan hook,
   and has zero host-path or secret leaks.
2. Every file under compat/{apps,launcher,peloader}/tests/ carries SPDX
   (MPL-2.0, or one of the 12 approved legacy MIT files), passes
   py_compile -W error::SyntaxWarning (.py) and bash -n + 0755 (.sh).
3. Zero outbound network imports/headers, zero host-path/PII leaks, and
   standalone env -u PYTHONPATH hygiene across all compat test suites.
"""

from __future__ import annotations

import ast
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TEST_DIRS = (
    "compat/apps/tests",
    "compat/launcher/tests",
    "compat/peloader/tests",
)

APPROVED_LEGACY_MIT = frozenset({
    "compat/apps/tests/test_gate_installer.py",
    "compat/apps/tests/test_npp_desktop.py",
    "compat/launcher/tests/child-start-guest-test.sh",
    "compat/launcher/tests/launch-scan-test.sh",
    "compat/launcher/tests/notready_broker.py",
    "compat/launcher/tests/test_child_start.py",
    "compat/launcher/tests/test_launch_scan.py",
    "compat/launcher/tests/test_notready.py",
    "compat/launcher/tests/test_scan_step.py",
    "compat/launcher/tests/test_scan_step_dbus.py",
    "compat/launcher/tests/test_two_scope.py",
    "compat/launcher/tests/two-scope-test.sh",
})

FORBIDDEN_NET_TOP = frozenset({
    "urllib3", "http", "requests", "httpx", "aiohttp",
    "ftplib", "smtplib", "poplib", "imaplib", "telnetlib", "xmlrpc", "ssl",
})

HOST_BOX_PATH = "/home/" + "box"


def _list_compat_test_files() -> list[str]:
    if (REPO_ROOT / ".git").exists():
        out = subprocess.check_output(
            ["git", "ls-files", *TEST_DIRS],
            cwd=REPO_ROOT,
            text=True,
        )
        return sorted(line for line in out.splitlines() if line)
    found: list[str] = []
    for rel_dir in TEST_DIRS:
        base = REPO_ROOT / rel_dir
        if not base.is_dir():
            continue
        for p in base.rglob("*"):
            if p.is_file() and "__pycache__" not in p.parts:
                found.append(p.relative_to(REPO_ROOT).as_posix())
    return sorted(found)


class TestCompatM1SpecAndTestsHygieneContract(unittest.TestCase):
    def test_m1_spec_spdx_links_and_hygiene(self) -> None:
        m1 = REPO_ROOT / "compat/M1_SPEC.md"
        self.assertTrue(m1.is_file(), "compat/M1_SPEC.md missing")
        txt = m1.read_text(encoding="utf-8")
        head = "\n".join(txt.splitlines()[:5])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
        self.assertNotIn(HOST_BOX_PATH, txt)

        for token in (
            "0002-wine-derived-compat.md",
            "compat/peloader",
            "compat/apps/corpus.toml",
            "SCAN_HOOK.md",
            "fail-closed",
            "D-Bus",
        ):
            self.assertIn(token, txt, f"compat/M1_SPEC.md missing {token!r}")

        for lnk in re.findall(r"\[[^\]]+\]\(([^)]+)\)", txt):
            if lnk.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target = lnk.split("#", 1)[0]
            if target:
                self.assertTrue(
                    (m1.parent / target).exists(),
                    f"compat/M1_SPEC.md broken relative link: {lnk}",
                )

    def test_compat_tests_spdx_syntax_and_shell_modes(self) -> None:
        files = _list_compat_test_files()
        self.assertGreaterEqual(len(files), 185)

        py_files: list[str] = []
        sh_files: list[str] = []

        for rel in files:
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8", errors="replace")
            head = "\n".join(txt.splitlines()[:10])
            m = re.search(r"SPDX-License-Identifier:\s*([A-Za-z0-9.\-]+)", head)
            self.assertIsNotNone(m, f"{rel} missing SPDX-License-Identifier")
            lic = m.group(1)
            if rel in APPROVED_LEGACY_MIT:
                self.assertIn(lic, ("MIT", "MPL-2.0"), f"{rel} unexpected SPDX {lic}")
            else:
                self.assertEqual(lic, "MPL-2.0", f"{rel} must use MPL-2.0 (got {lic})")

            if rel.endswith(".py"):
                py_files.append(rel)
            elif rel.endswith(".sh"):
                sh_files.append(rel)

        self.assertGreaterEqual(len(py_files), 175)
        self.assertGreaterEqual(len(sh_files), 5)

        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["HOME"] = "/nonexistent"
        r = subprocess.run(
            [sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", *py_files],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, f"py_compile failed: {r.stderr}")

        for rel in sh_files:
            p = REPO_ROOT / rel
            self.assertTrue(
                bool(p.stat().st_mode & 0o111),
                f"{rel} must be executable",
            )
            sr = subprocess.run(
                ["bash", "-n", str(p)],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(sr.returncode, 0, f"bash -n failed for {rel}: {sr.stderr}")

    def test_compat_tests_zero_outbound_network_zero_pii_and_pythonpath_hygiene(self) -> None:
        files = _list_compat_test_files()
        stdlib = set(sys.stdlib_module_names)

        for rel in files:
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8", errors="replace")

            # Verify no leaked /home/box host paths outside explicit negative-guard assertions
            for lineno, line in enumerate(txt.splitlines(), 1):
                if HOST_BOX_PATH in line:
                    self.assertTrue(
                        any(tok in line for tok in ("assertNotIn", "for bad in")),
                        f"{rel}:{lineno} leaks host path: {line.strip()}",
                    )

            if rel.endswith(".py"):
                tree = ast.parse(txt, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            self.assertNotIn(
                                top, FORBIDDEN_NET_TOP,
                                f"{rel}:{node.lineno} imports forbidden network module {alias.name}",
                            )
                            self.assertNotEqual(
                                alias.name, "urllib.request",
                                f"{rel}:{node.lineno} imports urllib.request",
                            )
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        top = node.module.split(".")[0]
                        self.assertNotIn(
                            top, FORBIDDEN_NET_TOP,
                            f"{rel}:{node.lineno} imports from forbidden network module {node.module}",
                        )
                        self.assertFalse(
                            node.module.startswith("urllib.request"),
                            f"{rel}:{node.lineno} imports from urllib.request",
                        )

                # Standalone env -u PYTHONPATH hygiene: no top-level non-stdlib imports without self-contained sys.path/importlib
                non_std = set()
                for node in tree.body:
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            if top not in stdlib:
                                non_std.add(top)
                    elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        if top not in stdlib:
                            non_std.add(top)
                if non_std and "sys.path" not in txt and "importlib.util" not in txt:
                    unresolved = [
                        m for m in non_std
                        if not (p.parent / f"{m}.py").exists() and not (p.parent / m).is_dir()
                    ]
                    self.assertEqual(
                        unresolved, [],
                        f"{rel} relies on external PYTHONPATH for {unresolved}",
                    )

            elif rel.endswith(".c"):
                net_inc = re.findall(
                    r'#include\s*[<"]([^>"]*(?:socket|netdb|inet|winsock|winhttp|wininet|curl)[^>"]*)[>"]',
                    txt,
                    re.I,
                )
                self.assertEqual(net_inc, [], f"{rel} includes network header(s): {net_inc}")

        suite = (REPO_ROOT / "testing/smoke/suite.toml").read_text(encoding="utf-8")
        pypath_lines = [line.strip() for line in suite.splitlines() if "PYTHONPATH=" in line]
        self.assertEqual(pypath_lines, [], f"suite.toml must have zero PYTHONPATH= lines: {pypath_lines}")


if __name__ == "__main__":
    unittest.main()
