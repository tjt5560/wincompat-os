#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit tests for Phase 6 offline release-readiness security & privacy audit."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROTO_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = PROTO_DIR.parents[1]
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import release_security_audit as rsa  # noqa: E402


class ReleaseSecurityAuditTests(unittest.TestCase):
    def test_live_repo_release_security_audit_passes_and_writes_0600_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rel-audit-") as td:
            out_path = Path(td) / "audit.json"
            doc = rsa.run_release_security_audit(REPO_ROOT, out_path=out_path)
            self.assertEqual(doc["schema"], rsa.SCHEMA)
            self.assertTrue(doc["passed"], json.dumps(doc, indent=2))
            self.assertTrue(doc["checks"]["license_and_spdx"]["passed"])
            self.assertEqual(doc["checks"]["license_and_spdx"]["security_spdx_missing"], [])
            self.assertTrue(doc["checks"]["standing_defaults"]["passed"])
            self.assertTrue(doc["checks"]["opt_in_reports_and_offline"]["passed"])
            self.assertEqual(stat.S_IMODE(os.stat(out_path).st_mode), 0o600)
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["audit_sha256"], doc["audit_sha256"])

    def test_opt_in_report_export_zero_pii_and_zero_network_leakage(self) -> None:
        # Static AST zero-network check on release_security_audit.py itself + compat tools
        for rel in (
            "security/scanner-proto/release_security_audit.py",
            "compat/apps/compat_report.py",
            "compat/apps/tester_bundle.py",
        ):
            self.assertEqual(rsa._find_network_imports(REPO_ROOT / rel), [], rel)

        cr_mod = rsa._load_py_module(
            "test_compat_report_pii", REPO_ROOT / "compat" / "apps" / "compat_report.py"
        )
        # Unredacted raw PII injected directly into payload must fail verify_report_privacy closed
        dirty_payload = {
            "schema": "wcos-compat-report-v1",
            "app_id": "7zip-7zr-26.06",
            "app_version": "26.06",
            "wcos_version": "0.1.0-preview",
            "wine_version": "10.0",
            "observed_status": "works",
            "failed_checks": [],
            "alternative_installed": False,
            "gpu_tier": "unknown",
            "comment": "email me at private@example.com from /home/user/docs",
        }
        findings = cr_mod.verify_report_privacy(dirty_payload)
        self.assertTrue(len(findings) >= 1, "unredacted PII must be rejected fail-closed")

        # Built preview redacts all PII and refuses export when opt_in=False
        clean_preview = cr_mod.build_report_preview(
            app_id="7zip-7zr-26.06",
            app_version="26.06",
            wcos_version="0.1.0-preview",
            wine_version="10.0",
            observed_status="works",
            gpu_tier="unknown",
            comment="email private@example.com path /home/user/docs ip 10.0.0.42",
        )
        self.assertEqual(cr_mod.verify_report_privacy(clean_preview), [])
        self.assertNotIn("private@example.com", clean_preview["comment"])
        self.assertNotIn("/home/user/docs", clean_preview["comment"])
        self.assertNotIn("10.0.0.42", clean_preview["comment"])

        with tempfile.TemporaryDirectory(prefix="wcos-optin-test-") as td:
            out_f = Path(td) / "r.json"
            with self.assertRaises(Exception):
                cr_mod.export_opt_in_report(clean_preview, out_f, opt_in=False)
            self.assertFalse(out_f.exists())
            cr_mod.export_opt_in_report(clean_preview, out_f, opt_in=True)
            self.assertEqual(stat.S_IMODE(os.stat(out_f).st_mode), 0o600)
            verified, v_findings = cr_mod.load_and_verify_report_file(out_f)
            self.assertEqual(v_findings, [])
            self.assertEqual(verified["schema"], "wcos-compat-report-v1")

    def test_tester_bundle_quickstart_and_manifest_tamper_rejected(self) -> None:
        tb_mod = rsa._load_py_module(
            "test_tester_bundle_tamper", REPO_ROOT / "compat" / "apps" / "tester_bundle.py"
        )
        with tempfile.TemporaryDirectory(prefix="wcos-tb-tamper-") as td:
            bdir = Path(td) / "bundle"
            tb_mod.stage_tester_bundle(bdir)
            ok_res = tb_mod.verify_tester_bundle(bdir)
            self.assertTrue(ok_res["ok"])
            self.assertTrue((bdir / "QUICKSTART.md").is_file())
            self.assertTrue((bdir / "MANIFEST.sha256").is_file())

            # Tamper 1 byte in QUICKSTART.md -> verification must fail closed
            qs = bdir / "QUICKSTART.md"
            qs.write_text(qs.read_text(encoding="utf-8") + "\n", encoding="utf-8")
            bad_res = tb_mod.verify_tester_bundle(bdir)
            self.assertFalse(bad_res["ok"])
            self.assertTrue(bad_res["errors"])

    def test_fail_closed_on_license_mismatch_raw_eicar_and_unsafe_out_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fail-closed-") as td:
            fake_root = Path(td) / "repo"
            (fake_root / "LICENSES").mkdir(parents=True)
            (fake_root / "security" / "firewall").mkdir(parents=True)
            (fake_root / "security" / "scanner-proto").mkdir(parents=True)
            (fake_root / "LICENSE").write_text("MPL-2.0\n", encoding="utf-8")
            (fake_root / "LICENSES" / "MPL-2.0.txt").write_text("WRONG\n", encoding="utf-8")
            (fake_root / "CONTRIBUTING.md").write_text("DCO\n", encoding="utf-8")
            lic_res = rsa.check_license_and_spdx(fake_root)
            self.assertFalse(lic_res["passed"])
            self.assertFalse(lic_res["license_parity_ok"])

            # Copy minimal standing-default files and plant dynamic EICAR in a fixture -> must fail
            shutil.copy(
                REPO_ROOT / "security" / "firewall" / "wcos_fw.py",
                fake_root / "security" / "firewall" / "wcos_fw.py",
            )
            for fn in ("wcos_open_gate.py", "security_center_status.py", "wcos_update_check.py"):
                shutil.copy(
                    REPO_ROOT / "security" / "scanner-proto" / fn,
                    fake_root / "security" / "scanner-proto" / fn,
                )
            (fake_root / "security" / "scanner-proto" / "bad_eicar.txt").write_bytes(rsa._eicar_bytes())
            def_res = rsa.check_standing_defaults(fake_root)
            self.assertFalse(def_res["passed"])
            self.assertIn("security/scanner-proto/bad_eicar.txt", def_res["raw_eicar_hits"])

            # Unsafe output paths (/dev/null and symlink) must raise fail-closed
            with self.assertRaises(rsa.ReleaseAuditError):
                rsa._atomic_write_0600_json(Path("/dev/null"), {"ok": True})
            real_f = Path(td) / "real.json"
            real_f.write_text("{}", encoding="utf-8")
            sym_f = Path(td) / "sym.json"
            os.symlink(real_f, sym_f)
            with self.assertRaises(rsa.ReleaseAuditError):
                rsa._atomic_write_0600_json(sym_f, {"ok": True})

    def test_cli_runs_cleanly_on_repo(self) -> None:
        script = str(PROTO_DIR / "release_security_audit.py")
        res = subprocess.run(
            [sys.executable, script, "--repo-root", str(REPO_ROOT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PHASE6-RELEASE-SECURITY-AUDIT: PASS", res.stdout)


if __name__ == "__main__":
    unittest.main()
