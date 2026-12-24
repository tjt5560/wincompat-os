#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only PC-runner queue, D-0037/D-0038, and PHASE1_CLOSEOUT parity test.

Verifies alignment across:
  - docs/decisions/D-0037-test-pc-build-runner.md, docs/pc-runner/QUEUE.md,
    and testing/ci/ci_local.sh (single-slot queue, git-bundle staging, fail-closed pc-job)
  - docs/MINI_PC_TESTING.md and docs/pc-runner/INSTALL_LOG.md (WSL2/KVM runner,
    non-root wcos user, pinned toolchains, runner/accel labels)
  - docs/decisions/D-0038-phase1-closed.md, kernel/PHASE1_CLOSEOUT.md, and
    docs/decisions/README.md (all 6 Phase 1 exits and accepted status)
  - Relative Markdown link integrity across all 6 documents
  - Static AST zero-network-import guarantee.
"""

from __future__ import annotations

import ast
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
MINI_PC_DOC = REPO_ROOT / "docs" / "MINI_PC_TESTING.md"
INSTALL_LOG_DOC = REPO_ROOT / "docs" / "pc-runner" / "INSTALL_LOG.md"
QUEUE_DOC = REPO_ROOT / "docs" / "pc-runner" / "QUEUE.md"
D0037_DOC = REPO_ROOT / "docs" / "decisions" / "D-0037-test-pc-build-runner.md"
D0038_DOC = REPO_ROOT / "docs" / "decisions" / "D-0038-phase1-closed.md"
DECISIONS_INDEX = REPO_ROOT / "docs" / "decisions" / "README.md"
PHASE1_DOC = REPO_ROOT / "kernel" / "PHASE1_CLOSEOUT.md"
CI_LOCAL_SH = REPO_ROOT / "testing" / "ci" / "ci_local.sh"
SMOKE_PY = REPO_ROOT / "testing" / "smoke" / "smoke.py"

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")

FORBIDDEN_NET_MODULES = {
    "aiohttp",
    "ftplib",
    "http",
    "httplib",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "telnetlib",
    "urllib",
    "urllib3",
    "xmlrpc",
}


class TestPCRunnerQueueDecisionsAndPhase1CloseoutParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.minipc = MINI_PC_DOC.read_text(encoding="utf-8")
        cls.install_log = INSTALL_LOG_DOC.read_text(encoding="utf-8")
        cls.queue = QUEUE_DOC.read_text(encoding="utf-8")
        cls.d0037 = D0037_DOC.read_text(encoding="utf-8")
        cls.d0038 = D0038_DOC.read_text(encoding="utf-8")
        cls.decisions_idx = DECISIONS_INDEX.read_text(encoding="utf-8")
        cls.phase1 = PHASE1_DOC.read_text(encoding="utf-8")
        cls.ci_local = CI_LOCAL_SH.read_text(encoding="utf-8")

    def test_d0037_and_queue_single_slot_staging_rules_parity(self) -> None:
        """Verify D-0037, QUEUE.md, and ci_local.sh enforce single-slot queue and git-bundle staging."""
        for tok in ("id: D-0037", "status: accepted", "One heavy job runs on the test PC at a time", "code stays in the main repo"):
            self.assertIn(tok, self.d0037, f"D-0037 missing required token: {tok}")

        for tok in (
            "One heavy job on the test PC at a time.",
            "Code stays in the box repo.",
            "`git bundle`",
            "/home/wcos/wcos-jobs/<team>-<shorthash>",
            "${WCOS_JOBS_DIR:-$HOME/wcos-jobs}",
            "Empty the stage folder after each job.",
            "| Team | Job | Est. minutes | Start (America/Toronto) |",
        ):
            self.assertIn(tok, self.queue, f"QUEUE.md missing required rule/token: {tok}")

        for tok in (
            "pc-job)",
            'JOBS_DIR="${WCOS_JOBS_DIR:-$HOME/wcos-jobs}"',
            "pc-job: need --bundle FILE --sha SHA",
            "pc-job: HEAD mismatch",
            "git bundle",
        ):
            self.assertIn(tok, self.ci_local, f"ci_local.sh missing pc-job staging contract: {tok}")

    def test_mini_pc_testing_and_install_log_runner_parity(self) -> None:
        """Verify MINI_PC_TESTING.md and INSTALL_LOG.md align on WSL2/KVM, wcos user, and runner labels."""
        for tok in ("WSL2", "/dev/kvm", "QEMU 10.0.13", "C:\\WCOS-VM\\", "--runner", "WCOS_RUNNER", "WCOS_QEMU_ACCEL"):
            self.assertIn(tok, self.minipc, f"MINI_PC_TESTING.md missing: {tok}")

        for tok in (
            "WSL 2",
            "Debian 13.5 (trixie)",
            "QEMU 10.0.13",
            "/dev/kvm",
            "/home/wcos/wcos-jobs",
            "usermod -aG kvm wcos",
            "wine-10.0 (Debian 10.0~repack-6)",
            "gitleaks_8.30.1_linux_x64.tar.gz",
            "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
            "vm.mmap_rnd_bits=28",
            "99-wcos-tsan.conf",
        ):
            self.assertIn(tok, self.install_log, f"INSTALL_LOG.md missing: {tok}")

        smoke_text = SMOKE_PY.read_text(encoding="utf-8")
        for sym in ("--runner", "WCOS_RUNNER", "WCOS_QEMU_ACCEL"):
            self.assertIn(sym, smoke_text)

    def test_d0038_and_phase1_closeout_exits_parity(self) -> None:
        """Verify D-0038, PHASE1_CLOSEOUT.md, and decisions/README.md agree on Phase 1 closure and all 6 exits."""
        for tok in ("id: D-0038", "status: accepted", "2026-12-16", "kernel/PHASE1_CLOSEOUT.md"):
            self.assertIn(tok, self.d0038, f"D-0038 missing: {tok}")

        self.assertIn("[D-0037](D-0037-test-pc-build-runner.md)", self.decisions_idx)
        self.assertIn("[D-0038](D-0038-phase1-closed.md)", self.decisions_idx)

        for tok in (
            "## Exit 1:",
            "## Exit 2:",
            "## Exit 3:",
            "## Exit 4:",
            "## Exit 5:",
            "PHASE1-NONROOT: uid 1001 PASS",
            "phase1.boot-firewall",
            "PHASE1-SCOPES: 2 apps, 2 scopes PASS",
            "systemd-bless-boot",
            "ab-rollback-test: 10 passed, 0 failed",
            "ab-rollback-test: 9 passed, 0 failed",
            "make smoke-all",
        ):
            self.assertIn(tok, self.phase1, f"PHASE1_CLOSEOUT.md missing: {tok}")

    def test_ci_local_pc_job_fail_closed_and_relative_links(self) -> None:
        """Exercise ci_local.sh pc-job fail-closed without args and verify zero broken relative doc links."""
        res = subprocess.run(
            ["bash", str(CI_LOCAL_SH), "pc-job"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res.returncode, 0, "ci_local.sh pc-job without --bundle/--sha must fail closed")
        self.assertIn("pc-job: need --bundle FILE --sha SHA", res.stderr + res.stdout)

        broken: list[str] = []
        for doc in (MINI_PC_DOC, INSTALL_LOG_DOC, QUEUE_DOC, D0037_DOC, D0038_DOC, PHASE1_DOC):
            text = doc.read_text(encoding="utf-8")
            for target in LINK_RE.findall(text):
                if target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                path_part = target.split("#", 1)[0].strip()
                if not path_part:
                    continue
                resolved = (doc.parent / path_part).resolve()
                if not resolved.exists():
                    broken.append(f"{doc.relative_to(REPO_ROOT)} -> {target}")
        self.assertEqual(broken, [], f"Broken relative Markdown links: {broken}")

    def test_zero_network_imports_ast(self) -> None:
        """Verify zero network module imports in this test file."""
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=__file__)
        found: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        found.add(top)
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top in FORBIDDEN_NET_MODULES:
                    found.add(top)
        self.assertEqual(found, set(), f"Forbidden network imports found: {sorted(found)}")


if __name__ == "__main__":
    unittest.main()
