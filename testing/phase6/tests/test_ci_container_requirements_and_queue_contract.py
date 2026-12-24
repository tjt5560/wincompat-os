#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Phase 6 contract tests for CI container, requirements, ci_local, and pc_queue.

Verifies offline/pinning hygiene, shell/Python syntax, SPDX headers, cross-file
parity, and zero secrets/PII across:
  - testing/ci/container/Dockerfile
  - testing/ci/container/run-job.sh
  - testing/ci/requirements-ci.txt
  - testing/ci/requirements-fuzz.txt
  - testing/ci/ci_local.sh
  - testing/ci/pc_queue.py
  - testing/ci/README.md
"""

from __future__ import annotations

import ast
import os
import py_compile
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DOCKERFILE = REPO_ROOT / "testing" / "ci" / "container" / "Dockerfile"
RUN_JOB = REPO_ROOT / "testing" / "ci" / "container" / "run-job.sh"
REQ_CI = REPO_ROOT / "testing" / "ci" / "requirements-ci.txt"
REQ_FUZZ = REPO_ROOT / "testing" / "ci" / "requirements-fuzz.txt"
CI_LOCAL = REPO_ROOT / "testing" / "ci" / "ci_local.sh"
PC_QUEUE = REPO_ROOT / "testing" / "ci" / "pc_queue.py"
CI_README = REPO_ROOT / "testing" / "ci" / "README.md"

ALL_TARGETS = (
    DOCKERFILE,
    RUN_JOB,
    REQ_CI,
    REQ_FUZZ,
    CI_LOCAL,
    PC_QUEUE,
    CI_README,
)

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
        "xmlrpc",
    }
)

EXACT_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+==[A-Za-z0-9_.-]+$")
FROM_DIGEST_RE = re.compile(r"^FROM\s+\S+@sha256:[0-9a-f]{64}\s*$", re.MULTILINE)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)]*)?\)")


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


class TestCiContainerRequirementsAndQueueContract(unittest.TestCase):
    def test_dockerfile_pinning_and_reproducibility_hygiene(self) -> None:
        self.assertTrue(DOCKERFILE.is_file(), "Dockerfile must exist")
        text = DOCKERFILE.read_text(encoding="utf-8")

        from_lines = [l.strip() for l in text.splitlines() if l.strip().startswith("FROM ")]
        self.assertEqual(len(from_lines), 1, "Dockerfile must have exactly one FROM stage")
        self.assertRegex(
            from_lines[0],
            FROM_DIGEST_RE,
            "Dockerfile FROM image must be pinned by @sha256:<64-hex>",
        )
        self.assertNotIn(":latest", from_lines[0])

        for marker in (
            "ARG DEBIAN_SNAPSHOT=",
            "ARG RUST_VERSION=",
            "ARG CARGO_DENY_VERSION=",
            "WCOS_CI_CONTAINER=1",
            'SHELL ["/bin/bash", "-o", "pipefail", "-c"]',
            "/etc/wcos-ci/versions.txt",
            "requirements-ci.txt",
        ):
            self.assertIn(marker, text, f"Dockerfile missing required marker: {marker}")

    def test_requirements_ci_and_fuzz_exact_pinning_and_parity(self) -> None:
        expected_packages = {
            REQ_CI: {"dbus-next"},
            REQ_FUZZ: {"hypothesis", "sortedcontainers", "atheris"},
        }
        for req_path, required_names in expected_packages.items():
            with self.subTest(path=str(req_path.relative_to(REPO_ROOT))):
                self.assertTrue(req_path.is_file())
                raw_lines = req_path.read_text(encoding="utf-8").splitlines()
                pkgs: list[str] = []
                for idx, line in enumerate(raw_lines, 1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    self.assertNotIn("://", stripped, f"{req_path.name}:{idx} must not use URLs")
                    self.assertFalse(
                        stripped.startswith(("-", "git+")),
                        f"{req_path.name}:{idx} must not use flags or VCS refs",
                    )
                    self.assertRegex(
                        stripped,
                        EXACT_PIN_RE,
                        f"{req_path.name}:{idx} must use exact name==version pin: {stripped!r}",
                    )
                    pkgs.append(stripped.split("==", 1)[0].lower())
                self.assertEqual(len(pkgs), len(set(pkgs)), f"Duplicate pin in {req_path.name}")
                self.assertTrue(
                    required_names.issubset(set(pkgs)),
                    f"{req_path.name} missing required packages: {required_names - set(pkgs)}",
                )

    def test_shell_and_python_syntax_spdx_and_zero_network_ast(self) -> None:
        for script in (RUN_JOB, CI_LOCAL):
            with self.subTest(script=str(script.relative_to(REPO_ROOT))):
                mode = script.stat().st_mode
                self.assertTrue(mode & stat.S_IXUSR, f"{script.name} must be executable")
                head = "\n".join(script.read_text(encoding="utf-8").splitlines()[:5])
                self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
                proc = subprocess.run(
                    ["bash", "-n", str(script)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

        for py_path in (PC_QUEUE, Path(__file__).resolve()):
            with self.subTest(py=str(py_path.relative_to(REPO_ROOT))):
                mode = py_path.stat().st_mode
                self.assertTrue(mode & stat.S_IXUSR, f"{py_path.name} must be executable")
                head = "\n".join(py_path.read_text(encoding="utf-8").splitlines()[:5])
                self.assertIn("SPDX-License-Identifier: MPL-2.0", head)
                py_compile.compile(str(py_path), doraise=True)
                net = _imported_roots(py_path) & FORBIDDEN_NETWORK_MODULES
                self.assertEqual(net, set(), f"Forbidden network imports in {py_path.name}: {net}")

    def test_run_job_ci_local_pc_queue_and_readme_parity(self) -> None:
        run_job_text = RUN_JOB.read_text(encoding="utf-8")
        for job in ("build-test", "boot", "change-gate", "fuzz", "tsan", "rust"):
            self.assertIn(f"{job})", run_job_text, f"run-job.sh missing case branch for {job}")

        ci_local_text = CI_LOCAL.read_text(encoding="utf-8")
        for marker in ("Dockerfile", "run-job.sh", "pipefail"):
            self.assertIn(marker, ci_local_text, f"ci_local.sh missing marker: {marker}")

        pc_queue_text = PC_QUEUE.read_text(encoding="utf-8")
        self.assertIn('ZoneInfo("America/Toronto")', pc_queue_text)
        for subcmd in ("status", "check", "claim", "release", "prepare", "record", "prune-cmd"):
            self.assertIn(f'"{subcmd}"', pc_queue_text, f"pc_queue.py missing subcommand: {subcmd}")

        readme_text = CI_README.read_text(encoding="utf-8")
        for marker in (
            "ci_local.sh",
            "requirements-ci.txt",
            "requirements-fuzz.txt",
            "docs/pc-runner/QUEUE.md",
        ):
            self.assertIn(marker, readme_text, f"testing/ci/README.md missing reference: {marker}")

        for match in MD_LINK_RE.finditer(readme_text):
            target = match.group(1)
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (CI_README.parent / target).resolve()
            self.assertTrue(
                resolved.exists(),
                f"Broken relative link in testing/ci/README.md: {target}",
            )

    def test_zero_secrets_and_zero_pii_across_ci_files(self) -> None:
        sys.path.insert(0, str(REPO_ROOT / "testing" / "privacy"))
        sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto"))
        import privacy_lint as pl  # type: ignore
        import secret_leak_audit as sla  # type: ignore

        patterns = pl.load_patterns(REPO_ROOT / "testing" / "privacy" / "patterns.txt")
        for path in ALL_TARGETS:
            rel = str(path.relative_to(REPO_ROOT))
            with self.subTest(path=rel):
                text = path.read_text(encoding="utf-8")
                secret_hits = sla.scan_text_for_secrets(text, rel)
                self.assertEqual(secret_hits, [], f"Secret hits in {rel}: {secret_hits}")
                for label, rx in patterns:
                    m = re.search(rx, text, re.IGNORECASE)
                    self.assertIsNone(m, f"Privacy pattern {label!r} matched in {rel}")


if __name__ == "__main__":
    unittest.main()
