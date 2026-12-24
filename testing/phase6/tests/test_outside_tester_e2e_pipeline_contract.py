# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only cross-component outside-tester E2E pipeline contract tests.

Chains the full offline outside-tester workflow end-to-end:
  1. kernel/systemd-image/wcos_hw_report.py
  2. compat/apps/compat_report.py preview --opt-in --write
  3. compat/apps/compat_cli.py triage-bundle
  4. compat/apps/feedback_triage.py
  5. installer/recovery_verify.py diagnose --hw-report --dry-run
  6. security/scanner-proto/release_security_audit.py --check-host-env

Verifies schema lockstep, strict 0600 output permissions, fail-closed dry-run
behavior, and zero PII leakage across every stage.
"""

from __future__ import annotations

import ast
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

PII_SENTINELS = (
    "alice.tester@example.com",
    "192.168.77.42",
    "C:\\Users\\AliceTester\\Desktop",
)

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "requests", "httpx", "aiohttp", "socket", "ftplib", "smtplib", "ssl", "xmlrpc"}
)


def _assert_mode_0600(tc: unittest.TestCase, path: Path) -> None:
    tc.assertTrue(path.is_file(), f"Expected file {path} to exist")
    mode = stat.S_IMODE(path.stat().st_mode)
    tc.assertEqual(mode, 0o600, f"Expected 0600 on {path.name}, got {oct(mode)}")


def _assert_no_pii(tc: unittest.TestCase, text: str, label: str) -> None:
    for sentinel in PII_SENTINELS:
        tc.assertNotIn(sentinel, text, f"PII sentinel {sentinel!r} leaked in {label}")


class OutsideTesterE2EPipelineContractTests(unittest.TestCase):
    def test_full_six_stage_offline_pipeline_lockstep_0600_and_zero_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-e2e-tester-") as tmp:
            root = Path(tmp)
            fake_sysfs = root / "sys"
            fake_proc = root / "proc"
            fake_dev = root / "dev"
            meta_dir = root / "meta"
            for d in (fake_sysfs, fake_proc, fake_dev, meta_dir):
                d.mkdir(parents=True, exist_ok=True)
            (fake_proc / "cmdline").write_text(
                "root=LABEL=WCOS_ROOT_A user_note=alice.tester@example.com ip=192.168.77.42\n",
                encoding="utf-8",
            )

            hw_out = root / "hw_report.json"
            compat_out = root / "compat_report.json"
            bundle_json = root / "triage_bundle.json"
            bundle_md = root / "triage_bundle.md"
            triage_json = root / "feedback_triage.json"
            triage_md = root / "feedback_triage.md"
            rec_out = root / "recovery_diag.json"
            rec_hw_out = root / "recovery_hw.json"
            audit_out = root / "release_audit.json"

            # Stage 1: wcos_hw_report.py
            r1 = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "kernel" / "systemd-image" / "wcos_hw_report.py"),
                    "--sysfs",
                    str(fake_sysfs),
                    "--proc",
                    str(fake_proc),
                    "--dev",
                    str(fake_dev),
                    "--cmdline",
                    str(fake_proc / "cmdline"),
                    "--out",
                    str(hw_out),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r1.returncode, 0, f"Stage 1 failed: {r1.stdout}\n{r1.stderr}")
            _assert_mode_0600(self, hw_out)
            hw_raw = hw_out.read_text(encoding="utf-8")
            _assert_no_pii(self, hw_raw, "hw_report.json")
            hw_doc = json.loads(hw_raw)
            self.assertEqual(hw_doc.get("schema"), "wcos-hw-report-v1")
            self.assertTrue(hw_doc.get("offline_only"))
            self.assertTrue(hw_doc.get("pii_scrubbed"))

            # Stage 2: compat_report.py preview --opt-in --write
            r2 = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "compat" / "apps" / "compat_report.py"),
                    "preview",
                    "--app-id",
                    "7zip",
                    "--app-version",
                    "24.09",
                    "--status",
                    "works_with_issues",
                    "--comment",
                    "Contact alice.tester@example.com from 192.168.77.42 at C:\\Users\\AliceTester\\Desktop",
                    "--write",
                    str(compat_out),
                    "--opt-in",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r2.returncode, 0, f"Stage 2 failed: {r2.stdout}\n{r2.stderr}")
            _assert_mode_0600(self, compat_out)
            compat_raw = compat_out.read_text(encoding="utf-8")
            _assert_no_pii(self, compat_raw, "compat_report.json")
            compat_doc = json.loads(compat_raw)
            self.assertEqual(compat_doc.get("schema"), "wcos-compat-report-v1")
            self.assertEqual(compat_doc.get("app_id"), "7zip")

            # Stage 3: compat_cli.py triage-bundle
            r3 = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "compat" / "apps" / "compat_cli.py"),
                    "triage-bundle",
                    "--compat-report",
                    str(compat_out),
                    "--hw-report",
                    str(hw_out),
                    "--out-json",
                    str(bundle_json),
                    "--out-md",
                    str(bundle_md),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r3.returncode, 0, f"Stage 3 failed: {r3.stdout}\n{r3.stderr}")
            _assert_mode_0600(self, bundle_json)
            _assert_mode_0600(self, bundle_md)
            bundle_raw = bundle_json.read_text(encoding="utf-8")
            bundle_md_raw = bundle_md.read_text(encoding="utf-8")
            _assert_no_pii(self, bundle_raw, "triage_bundle.json")
            _assert_no_pii(self, bundle_md_raw, "triage_bundle.md")
            bundle_doc = json.loads(bundle_raw)
            self.assertEqual(bundle_doc.get("schema"), "wcos-compat-triage-bridge-v1")

            # Stage 4: feedback_triage.py
            r4 = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "compat" / "apps" / "feedback_triage.py"),
                    str(compat_out),
                    "--out-json",
                    str(triage_json),
                    "--out-md",
                    str(triage_md),
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(r4.returncode, 0, f"Stage 4 failed: {r4.stdout}\n{r4.stderr}")
            _assert_mode_0600(self, triage_json)
            _assert_mode_0600(self, triage_md)
            triage_raw = triage_json.read_text(encoding="utf-8")
            triage_md_raw = triage_md.read_text(encoding="utf-8")
            _assert_no_pii(self, triage_raw, "feedback_triage.json")
            _assert_no_pii(self, triage_md_raw, "feedback_triage.md")
            self.assertIn("7zip", triage_raw)

            # Stage 5: installer/recovery_verify.py diagnose --hw-report --dry-run
            r5 = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "installer" / "recovery_verify.py"),
                    "diagnose",
                    "--metadata-dir",
                    str(meta_dir),
                    "--hw-report",
                    str(hw_out),
                    "--out-report",
                    str(rec_out),
                    "--hw-report-out",
                    str(rec_hw_out),
                    "--dry-run",
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertIn(r5.returncode, (0, 1), f"Stage 5 failed: {r5.stdout}\n{r5.stderr}")
            self.assertFalse(rec_out.exists(), "--dry-run must not write out-report")
            self.assertFalse(rec_hw_out.exists(), "--dry-run must not write hw-report-out")
            _assert_no_pii(self, r5.stdout, "recovery_verify diagnose --dry-run stdout")
            rec_doc = json.loads(r5.stdout)
            self.assertEqual(rec_doc.get("schema"), "wcos-recovery-diagnostic-v1")
            self.assertTrue(rec_doc.get("hw_report_attached"))
            self.assertTrue(rec_doc.get("offline_only"))
            self.assertTrue(rec_doc.get("redacted"))

            # Stage 6: security/scanner-proto/release_security_audit.py --check-host-env
            r6 = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "security" / "scanner-proto" / "release_security_audit.py"),
                    "--repo-root",
                    str(REPO_ROOT),
                    "--check-host-env",
                    "--out",
                    str(audit_out),
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=45,
            )
            self.assertEqual(r6.returncode, 0, f"Stage 6 failed: {r6.stdout}\n{r6.stderr}")
            _assert_mode_0600(self, audit_out)
            audit_raw = audit_out.read_text(encoding="utf-8")
            _assert_no_pii(self, audit_raw, "release_audit.json")
            audit_doc = json.loads(audit_raw)
            self.assertIn("host_security_env", audit_doc.get("checks", {}))
            self.assertTrue(audit_doc["checks"]["host_security_env"].get("passed"))
            self.assertEqual(audit_doc["checks"]["host_security_env"].get("schema"), "wcos-security-env-preflight-v1")

    def test_zero_network_imports(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(Path(__file__)))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    roots.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                roots.add(node.module.split(".")[0])
        self.assertEqual(roots & FORBIDDEN_NET_MODULES, set())


if __name__ == "__main__":
    unittest.main()
