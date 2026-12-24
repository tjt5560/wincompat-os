#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for Phase 5/6 exit checkers and preview image checks.

Covers:
  - testing/phase5/check_phase5_exits.py
  - testing/phase5/test_check_phase5_exits.py
  - testing/phase6/check_phase6_exits.py
  - testing/preview/check_image_contents.py
  - testing/preview/test_broker_install.py
  - testing/preview/test_check_image_contents.py
"""

from __future__ import annotations

import ast
import json
import py_compile
import re
import stat
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PHASE5_CHECK = REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py"
PHASE5_TEST = REPO_ROOT / "testing" / "phase5" / "test_check_phase5_exits.py"
PHASE6_CHECK = REPO_ROOT / "testing" / "phase6" / "check_phase6_exits.py"
PREVIEW_CHECK = REPO_ROOT / "testing" / "preview" / "check_image_contents.py"
PREVIEW_BROKER_TEST = REPO_ROOT / "testing" / "preview" / "test_broker_install.py"
PREVIEW_CONTENTS_TEST = REPO_ROOT / "testing" / "preview" / "test_check_image_contents.py"
SUITE_TOML = REPO_ROOT / "testing" / "smoke" / "suite.toml"

EXECUTABLE_CLI_TARGETS = (
    PHASE5_CHECK,
    PHASE6_CHECK,
    PREVIEW_CHECK,
)

ALL_TARGETS = (
    PHASE5_CHECK,
    PHASE5_TEST,
    PHASE6_CHECK,
    PREVIEW_CHECK,
    PREVIEW_BROKER_TEST,
    PREVIEW_CONTENTS_TEST,
)

EXPECTED_SPDX = {
    PHASE5_CHECK: "MIT",
    PHASE5_TEST: "MIT",
    PHASE6_CHECK: "MPL-2.0",
    PREVIEW_CHECK: "MPL-2.0",
    PREVIEW_BROKER_TEST: "MPL-2.0",
    PREVIEW_CONTENTS_TEST: "MPL-2.0",
}

FORBIDDEN_NETWORK_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "socket",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)

URL_SCHEME_RE = re.compile(r"\bhttps?://", re.IGNORECASE)
NET_CMD_RE = re.compile(r"(?:^|[;&|(\s])(?:curl|wget|nc|ncat|ssh|scp)\b")


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestPhase5Phase6ExitCheckersAndPreviewContentsContract(unittest.TestCase):
    def test_spdx_executable_bits_syntax_and_zero_network_ast(self) -> None:
        this_file = Path(__file__).resolve()
        for cli_path in (*EXECUTABLE_CLI_TARGETS, this_file):
            rel = str(cli_path.relative_to(REPO_ROOT))
            with self.subTest(executable=rel):
                self.assertTrue(cli_path.is_file(), f"Missing {rel}")
                self.assertTrue(
                    cli_path.stat().st_mode & stat.S_IXUSR,
                    f"{rel} must be executable",
                )

        expected = {**EXPECTED_SPDX, this_file: "MPL-2.0"}
        for path, spdx_id in expected.items():
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(path=rel):
                self.assertTrue(path.is_file(), f"Missing {rel}")
                head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:6])
                self.assertIn(
                    f"SPDX-License-Identifier: {spdx_id}",
                    head,
                    f"Expected SPDX-License-Identifier: {spdx_id} in {rel}",
                )
                py_compile.compile(str(path), doraise=True)
                net = _imported_roots(path) & FORBIDDEN_NETWORK_MODULES
                self.assertEqual(net, set(), f"Forbidden network imports in {rel}: {net}")

    def test_cli_help_and_fail_closed_invocations(self) -> None:
        help_expectations = (
            (
                PHASE5_CHECK,
                ("--dry-run", "--evidence-dir", "--live-evidence", "--iso", "--run-live-oobe", "--json"),
            ),
            (
                PHASE6_CHECK,
                ("--repo-root", "--dry-run", "--demo-evidence", "--feedback-evidence", "--strict-spdx", "--json"),
            ),
            (
                PREVIEW_CHECK,
                ("--repo", "--commit", "targets"),
            ),
        )
        for script, flags in help_expectations:
            rel = str(script.relative_to(REPO_ROOT))
            with self.subTest(help_for=rel):
                cp = subprocess.run(
                    [sys.executable, str(script), "--help"],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(cp.returncode, 0, msg=cp.stdout + cp.stderr)
                for flag in flags:
                    self.assertIn(flag, cp.stdout, f"Missing {flag} in {rel} --help")

        cp5 = subprocess.run(
            [sys.executable, str(PHASE5_CHECK), "--live-evidence", "/nonexistent/wcos-p5-missing.json", "--json"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(cp5.returncode, 1, msg=cp5.stdout + cp5.stderr)
        rep5 = json.loads(cp5.stdout)
        self.assertFalse(rep5["passed"])

        cp6 = subprocess.run(
            [
                sys.executable,
                str(PHASE6_CHECK),
                "--demo-evidence",
                "/nonexistent/wcos-p6-missing.json",
                "--strict-spdx",
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertNotEqual(cp6.returncode, 0, msg="Phase 6 checker must fail closed on missing demo evidence")

        cp_prev = subprocess.run(
            [sys.executable, str(PREVIEW_CHECK), "/nonexistent/wcos-preview-missing.tar.zst"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(cp_prev.returncode, 2, msg=cp_prev.stdout + cp_prev.stderr)
        self.assertIn("image-contents: ERROR", cp_prev.stderr)

    def test_phase5_and_phase6_dry_run_json_contract(self) -> None:
        cp5 = subprocess.run(
            [sys.executable, str(PHASE5_CHECK), "--dry-run", "--json"],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        self.assertEqual(cp5.returncode, 0, msg=cp5.stdout + cp5.stderr)
        rep5 = json.loads(cp5.stdout)
        self.assertEqual(rep5.get("mode"), "dry-run")
        self.assertTrue(rep5.get("passed"), msg=rep5)
        self.assertEqual(rep5.get("passed_count"), 6)
        self.assertEqual(rep5.get("total_exits"), 6)
        self.assertEqual([e["exit"] for e in rep5.get("exits", [])], [1, 2, 3, 4, 5, 6])

        cp6 = subprocess.run(
            [sys.executable, str(PHASE6_CHECK), "--dry-run", "--strict-spdx", "--json"],
            capture_output=True,
            text=True,
            timeout=45,
            check=False,
        )
        self.assertEqual(cp6.returncode, 0, msg=cp6.stdout + cp6.stderr)
        rep6 = json.loads(cp6.stdout)
        self.assertTrue(rep6.get("passed"), msg=rep6)
        self.assertEqual(rep6.get("passed_count"), 4)
        self.assertEqual(rep6.get("total_exits"), 4)
        self.assertEqual([e["exit"] for e in rep6.get("exits", [])], [1, 2, 3, 4])

    def test_preview_contents_targets_and_suite_registration_parity(self) -> None:
        for rel in (
            "kernel/systemd-image/build-image.sh",
            "kernel/boot/install-security.sh",
            "security/scanner-proto",
        ):
            self.assertTrue((REPO_ROOT / rel).exists(), f"Preview checker dependency missing: {rel}")

        preview_src = PREVIEW_CHECK.read_text(encoding="utf-8")
        for marker in (
            "kernel/systemd-image/build-image.sh",
            "kernel/boot/install-security.sh",
            "security/scanner-proto",
            "/etc/wcos/security/broker.json",
            "root-x86-64",
        ):
            self.assertIn(marker, preview_src, f"Missing marker {marker!r} in check_image_contents.py")

        with SUITE_TOML.open("rb") as fh:
            suite_data = tomllib.load(fh)
        cmds = "\n".join(str(entry.get("cmd", "")) for entry in suite_data.get("test", []))
        for test_rel in (
            "testing/phase5/test_check_phase5_exits.py",
            "testing/phase6/tests/test_check_phase6_exits.py",
            "testing/preview/test_broker_install.py",
            "testing/preview/test_check_image_contents.py",
        ):
            self.assertIn(test_rel, cmds, f"{test_rel} is not registered in testing/smoke/suite.toml")

    def test_zero_secrets_pii_and_url_hygiene(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto"))
        sys.path.insert(0, str(REPO_ROOT / "testing" / "privacy"))
        import privacy_lint  # noqa: E402
        import secret_leak_audit  # noqa: E402

        patterns = privacy_lint.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
        this_file = Path(__file__).resolve()
        for path in (*ALL_TARGETS, this_file):
            rel = str(path.relative_to(REPO_ROOT))
            text = path.read_text(encoding="utf-8")
            with self.subTest(hygiene=rel):
                self.assertEqual(
                    secret_leak_audit.scan_text_for_secrets(text, rel),
                    [],
                    f"Secret finding in {rel}",
                )
                for label, rx in patterns:
                    self.assertIsNone(
                        re.search(rx, text, re.IGNORECASE),
                        f"Privacy lint pattern {label!r} matched in {rel}",
                    )
                if path != this_file:
                    self.assertIsNone(URL_SCHEME_RE.search(text), f"Hardcoded URL found in {rel}")
                    self.assertIsNone(NET_CMD_RE.search(text), f"Network shell command found in {rel}")


if __name__ == "__main__":
    unittest.main()
