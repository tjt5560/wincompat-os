#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only KERNEL_CONFIG_PROPOSAL, D-0010/D-0029, and kernel-references parity test.

Verifies alignment across:
  - docs/security/KERNEL_CONFIG_PROPOSAL.md, kernel/config/wcos.config, and
    kernel/boot/verify-config.sh (built-in security suite options, deferred
    IMA_APPRAISE/BTF, exact CONFIG_LSM list, and LSM-to-CONFIG=y check)
  - docs/decisions/D-0010-ab-updates-timeline.md, docs/research/kernel-references.md,
    kernel/systemd-image/ab-rollback-test.sh, and kernel/systemd-image/build-image.sh
  - docs/decisions/D-0029-phase1-exit6-met.md, docs/decisions/README.md, and
    kernel/PHASE1_CLOSEOUT.md
  - Live fail-closed verify-config.sh check on a synthetic missing-LSM .config
  - Zero broken relative Markdown links and static AST zero-network guarantee.
"""

from __future__ import annotations

import ast
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
D0010_DOC = REPO_ROOT / "docs" / "decisions" / "D-0010-ab-updates-timeline.md"
D0029_DOC = REPO_ROOT / "docs" / "decisions" / "D-0029-phase1-exit6-met.md"
DECISIONS_INDEX = REPO_ROOT / "docs" / "decisions" / "README.md"
PROPOSAL_DOC = REPO_ROOT / "docs" / "security" / "KERNEL_CONFIG_PROPOSAL.md"
KERNEL_REFS_DOC = REPO_ROOT / "docs" / "research" / "kernel-references.md"
PHASE1_DOC = REPO_ROOT / "kernel" / "PHASE1_CLOSEOUT.md"
WCOS_CONFIG = REPO_ROOT / "kernel" / "config" / "wcos.config"
VERIFY_CONFIG_SH = REPO_ROOT / "kernel" / "boot" / "verify-config.sh"
AB_ROLLBACK_SH = REPO_ROOT / "kernel" / "systemd-image" / "ab-rollback-test.sh"
BUILD_IMAGE_SH = REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh"

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")

EXPECTED_LSM = 'CONFIG_LSM="landlock,lockdown,yama,safesetid,integrity,bpf"'

REQUIRED_BUILTIN_OPTIONS = (
    "CONFIG_BINFMT_MISC",
    "CONFIG_NTSYNC",
    "CONFIG_FANOTIFY",
    "CONFIG_FANOTIFY_ACCESS_PERMISSIONS",
    "CONFIG_BPF_SYSCALL",
    "CONFIG_BPF_JIT",
    "CONFIG_BPF_LSM",
    "CONFIG_CGROUP_BPF",
    "CONFIG_SECURITY_SAFESETID",
    "CONFIG_NF_TABLES",
    "CONFIG_NF_TABLES_INET",
    "CONFIG_NF_CONNTRACK",
    "CONFIG_NFT_CT",
    "CONFIG_NFT_SOCKET",
    "CONFIG_NFT_REJECT",
    "CONFIG_NFT_REJECT_INET",
    "CONFIG_NFT_LIMIT",
    "CONFIG_NFT_LOG",
    "CONFIG_SECURITY_LANDLOCK",
    "CONFIG_SECURITY_YAMA",
    "CONFIG_AUDIT",
    "CONFIG_AUDITSYSCALL",
    "CONFIG_X86_USER_SHADOW_STACK",
    "CONFIG_IMA",
    "CONFIG_EVM",
    "CONFIG_INTEGRITY_SIGNATURE",
    "CONFIG_MODULE_SIG",
    "CONFIG_SECURITY_LOCKDOWN_LSM",
    "CONFIG_FORTIFY_SOURCE",
    "CONFIG_INIT_ON_ALLOC_DEFAULT_ON",
    "CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT",
)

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


class TestKernelConfigProposalAndABDecisionsParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.d0010 = D0010_DOC.read_text(encoding="utf-8")
        cls.d0029 = D0029_DOC.read_text(encoding="utf-8")
        cls.decisions_idx = DECISIONS_INDEX.read_text(encoding="utf-8")
        cls.proposal = PROPOSAL_DOC.read_text(encoding="utf-8")
        cls.kernel_refs = KERNEL_REFS_DOC.read_text(encoding="utf-8")
        cls.phase1 = PHASE1_DOC.read_text(encoding="utf-8")
        cls.wcos_config = WCOS_CONFIG.read_text(encoding="utf-8")
        cls.verify_config = VERIFY_CONFIG_SH.read_text(encoding="utf-8")
        cls.ab_rollback = AB_ROLLBACK_SH.read_text(encoding="utf-8")
        cls.build_image = BUILD_IMAGE_SH.read_text(encoding="utf-8")

    def test_kernel_config_proposal_options_and_lsm_rule_parity(self) -> None:
        """Verify KERNEL_CONFIG_PROPOSAL.md matches kernel/config/wcos.config and verify-config.sh."""
        active_lines = {
            line.strip()
            for line in self.wcos_config.splitlines()
            if line.strip() and not line.strip().startswith("#")
        }

        for opt in REQUIRED_BUILTIN_OPTIONS:
            self.assertIn(f"{opt}=y", active_lines, f"Missing built-in {opt}=y in wcos.config")
            self.assertNotIn(f"{opt}=m", active_lines, f"{opt} must be built-in (=y), not modular (=m)")

        self.assertIn(EXPECTED_LSM, active_lines, "CONFIG_LSM mismatch in wcos.config")
        self.assertIn(EXPECTED_LSM, self.proposal, "KERNEL_CONFIG_PROPOSAL.md missing expected CONFIG_LSM")
        self.assertNotIn("CONFIG_IMA_APPRAISE=y", active_lines, "CONFIG_IMA_APPRAISE must stay deferred")
        self.assertNotIn("CONFIG_DEBUG_INFO_BTF=y", active_lines, "CONFIG_DEBUG_INFO_BTF must stay deferred")

        for tok in ("LSM-CHECK: FAIL:", "CONFIG_LSM", "safesetid"):
            self.assertIn(tok, self.verify_config, f"verify-config.sh missing LSM guard: {tok}")

    def test_d0010_and_kernel_references_ab_mapping_parity(self) -> None:
        """Verify D-0010 and kernel-references.md align with kernel/systemd-image/ A/B scripts."""
        for tok in ("id: D-0010", "status: accepted", "current timeline", "installer comes first"):
            self.assertIn(tok, self.d0010, f"D-0010 missing: {tok}")

        for tok in (
            "wcos-a+3.conf",
            "wcos-b+3.conf",
            "systemd-bless-boot",
            "wcos-boot-check",
            ":wcos-wine:M::MZ::/usr/bin/wcos-run:F",
            "/var/lib/wcos-app/.wcos/prefix",
        ):
            self.assertIn(tok, self.kernel_refs, f"kernel-references.md missing: {tok}")

        for tok in (
            'MODE="${MODE:-bootcheck}"',
            "MODE=watchdog",
            "wcos-boot-check",
            "systemd-bless-boot",
            "wcos-a\\+0-3\\.conf",
            "wcos-b\\.conf",
            "WCOS-AB: boot complete on entry wcos-b",
        ):
            self.assertIn(tok, self.ab_rollback, f"ab-rollback-test.sh missing: {tok}")

        for tok in ("wcos-a", "wcos-b"):
            self.assertIn(tok, self.build_image, f"build-image.sh missing slot token: {tok}")

    def test_d0029_phase1_exit6_and_decisions_index_parity(self) -> None:
        """Verify D-0029, decisions/README.md, and PHASE1_CLOSEOUT.md agree on Exit 6."""
        for tok in ("id: D-0029", "status: accepted", "c38decb", "35 passed, 0 failed, 3 skipped", "rc=0"):
            self.assertIn(tok, self.d0029, f"D-0029 missing: {tok}")

        self.assertIn("[D-0010](D-0010-ab-updates-timeline.md)", self.decisions_idx)
        self.assertIn("[D-0029](D-0029-phase1-exit6-met.md)", self.decisions_idx)
        self.assertIn("c38decb", self.phase1)
        self.assertIn("35 passed, 0 failed, 3 skipped", self.phase1)

    def test_verify_config_fail_closed_and_relative_links(self) -> None:
        """Exercise verify-config.sh fail-closed on missing LSM option and verify relative doc links."""
        with tempfile.TemporaryDirectory(prefix="wcos-verify-cfg-") as td:
            bad_cfg = Path(td) / "bad.config"
            bad_lines = [
                line
                for line in self.wcos_config.splitlines()
                if line.strip() != "CONFIG_SECURITY_SAFESETID=y"
            ]
            bad_cfg.write_text("\n".join(bad_lines) + "\n", encoding="utf-8")
            res = subprocess.run(
                ["bash", str(VERIFY_CONFIG_SH), str(bad_cfg), str(WCOS_CONFIG)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, "verify-config.sh must fail closed when a CONFIG_LSM option is absent")
            self.assertIn("LSM-CHECK: FAIL: 'safesetid'", res.stdout + res.stderr)

        broken: list[str] = []
        for doc in (D0010_DOC, D0029_DOC, PROPOSAL_DOC, KERNEL_REFS_DOC):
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
