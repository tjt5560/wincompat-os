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
            inv = doc["checks"]["third_party_license_inventory"]
            self.assertTrue(inv["passed"], inv)
            self.assertEqual(inv["total_vendored_crates"], 125)
            self.assertTrue(inv["redistribution_doc_present"])
            self.assertTrue(inv["public_release_human_review_still_required"])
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


    def test_phase6_guides_and_scripts_offline_and_fail_closed(self) -> None:
        live = rsa.check_phase6_guides_and_scripts(REPO_ROOT)
        self.assertTrue(live["passed"], live)
        self.assertEqual(
            live["guides_checked"],
            [
                "docs/compat/HOW_TO_REPORT_APP_COMPAT.md",
                "kernel/baseline/PHASE6_OLDER_HW_REPORT.md",
                "docs/shell/THEME_AUTHORING.md",
            ],
        )
        self.assertTrue(live["phase6_tuning_script_spdx"])
        self.assertEqual(live["phase6_tuning_script_net_imports"], [])

        # Inject a forbidden https:// URL into a temp copy -> must fail closed
        with tempfile.TemporaryDirectory(prefix="wcos-p6-guide-neg-") as td:
            root = Path(td)
            for rel in (
                "docs/compat/HOW_TO_REPORT_APP_COMPAT.md",
                "kernel/baseline/PHASE6_OLDER_HW_REPORT.md",
                "docs/shell/THEME_AUTHORING.md",
                "kernel/baseline/phase6_constrained_tuning.py",
            ):
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((REPO_ROOT / rel).read_bytes())
            g = root / "docs/compat/HOW_TO_REPORT_APP_COMPAT.md"
            g.write_text(
                g.read_text(encoding="utf-8") + "\nhttps://example.invalid/upload\n",
                encoding="utf-8",
            )
            bad_url = rsa.check_phase6_guides_and_scripts(root)
            self.assertFalse(bad_url["passed"])
            self.assertTrue(any("forbidden URL" in f for f in bad_url["findings"]))

            # Restore guide, inject network import into phase6_constrained_tuning.py -> fail closed
            g.write_bytes((REPO_ROOT / "docs/compat/HOW_TO_REPORT_APP_COMPAT.md").read_bytes())
            s = root / "kernel/baseline/phase6_constrained_tuning.py"
            s.write_text("import urllib.request\n" + s.read_text(encoding="utf-8"), encoding="utf-8")
            bad_net = rsa.check_phase6_guides_and_scripts(root)
            self.assertFalse(bad_net["passed"])
            self.assertIn("urllib.request", bad_net["phase6_tuning_script_net_imports"])

    def test_release_security_audit_chains_signed_iso_and_rejects_tamper(self) -> None:
        import base64
        import hashlib

        sys.path.insert(0, str(REPO_ROOT / "security" / "scanner-proto" / "tests"))
        import test_phase5_security_verify as tp5

        helper = tp5.Phase5LiveIsoVerifyTests()
        helper.setUp()
        try:
            iso_s, sha_s = helper._build_synthetic_live_iso("audit-chain", signed_efi=True)
            iso_path = Path(iso_s)
            sha_path = Path(sha_s)
            tdir = Path(helper.root)

            priv = tdir / "reltest.key.pem"
            pub_der = tdir / "reltest.pub.der"
            subprocess.run(
                ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
                check=True,
                capture_output=True,
            )
            os.chmod(priv, 0o600)
            subprocess.run(
                ["openssl", "pkey", "-in", str(priv), "-pubout", "-outform", "DER", "-out", str(pub_der)],
                check=True,
                capture_output=True,
            )
            pub_raw = pub_der.read_bytes()[-32:]
            key_id = hashlib.sha256(pub_raw).hexdigest()[:16]
            keys_dir = tdir / "audit-keys"
            keys_dir.mkdir()
            (keys_dir / f"{key_id}.pub").write_text(
                "ed25519 " + base64.b64encode(pub_raw).decode("ascii") + "\n",
                encoding="utf-8",
            )

            sig_path = tdir / "wcos-live-x86_64.iso.sig.json"
            subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "security" / "scanner-proto" / "phase5_security_verify.py"),
                    "sign-iso",
                    "--iso",
                    str(iso_path),
                    "--sha256",
                    str(sha_path),
                    "--privkey-pem",
                    str(priv),
                    "--out-sig",
                    str(sig_path),
                ],
                check=True,
                capture_output=True,
            )

            doc = rsa.run_release_security_audit(
                REPO_ROOT,
                iso_path=iso_path,
                sha256_path=sha_path,
                sig_path=sig_path,
                keys_dir=keys_dir,
                require_signature=True,
                require_authenticode=True,
            )
            self.assertTrue(doc["passed"], doc)
            self.assertTrue(doc["checks"]["live_iso"]["signature_verified"])
            self.assertTrue(doc["checks"]["live_iso"]["all_efi_authenticode_present"])
            self.assertEqual(doc["checks"]["live_iso"]["signing_key_id"], key_id)

            # Tamper 1 byte in ISO -> audit with --require-signature must fail closed
            with open(iso_path, "r+b") as fh:
                fh.seek(64)
                b = fh.read(1)
                fh.seek(64)
                fh.write(bytes([b[0] ^ 0xFF]))
            with self.assertRaises(Exception):
                rsa.run_release_security_audit(
                    REPO_ROOT,
                    iso_path=iso_path,
                    sha256_path=sha_path,
                    sig_path=sig_path,
                    keys_dir=keys_dir,
                    require_signature=True,
                )
        finally:
            helper.tearDown()

    def test_third_party_license_inventory_wired_and_fail_closed(self) -> None:
        self.assertEqual(
            rsa._find_network_imports(
                REPO_ROOT / "security" / "scanner-proto" / "license_inventory.py"
            ),
            [],
        )
        live = rsa.check_third_party_license_inventory(REPO_ROOT)
        self.assertTrue(live["passed"], live)
        self.assertEqual(live["security_verifier_crates"], 31)
        self.assertEqual(live["shell_native_crates"], 94)

        with tempfile.TemporaryDirectory(prefix="wcos-audit-licinv-neg-") as td:
            fake = Path(td) / "repo"
            (fake / "security" / "scanner-proto").mkdir(parents=True)
            shutil.copy2(
                REPO_ROOT / "security" / "scanner-proto" / "license_inventory.py",
                fake / "security" / "scanner-proto" / "license_inventory.py",
            )
            bad_crate = fake / "security" / "rust-verifier" / "vendor" / "bad-0.1.0"
            bad_crate.mkdir(parents=True)
            (bad_crate / "Cargo.toml").write_text(
                '[package]\nname = "bad"\nversion = "0.1.0"\nlicense = "GPL-3.0-only"\n',
                encoding="utf-8",
            )
            (fake / "shell" / "native" / "vendor").mkdir(parents=True)
            res = rsa.check_third_party_license_inventory(fake)
            self.assertFalse(res["passed"])
            self.assertFalse(res["redistribution_doc_present"])
            self.assertTrue(
                any("THIRD_PARTY_REDISTRIBUTION.md" in f for f in res["findings"])
            )
            self.assertTrue(any("GPL-3.0-only" in f for f in res["findings"]))

    def test_opt_in_check_host_env_passes_when_satisfied_and_fails_closed_with_hints(self) -> None:
        import contextlib
        import io
        from unittest import mock

        # 1. Opt-in by default: omitted unless --check-host-env / check_host_env=True is passed.
        default_doc = rsa.run_release_security_audit(REPO_ROOT)
        self.assertTrue(default_doc["passed"])
        self.assertNotIn("host_security_env", default_doc["checks"])

        # 2. Satisfied host environment passes cleanly (exit 0) and writes atomic 0600 JSON.
        with tempfile.TemporaryDirectory(prefix="wcos-audit-hostenv-") as td:
            out_path = Path(td) / "audit-hostenv.json"
            buf_out = io.StringIO()
            buf_err = io.StringIO()
            with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
                rc = rsa.main(["--repo-root", str(REPO_ROOT), "--check-host-env", "--out", str(out_path)])
            self.assertEqual(rc, 0, buf_err.getvalue())
            self.assertIn("host_env=True", buf_out.getvalue())
            self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)
            parsed = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertTrue(parsed["passed"])
            he = parsed["checks"]["host_security_env"]
            self.assertTrue(he["passed"])
            self.assertEqual(he["schema"], "wcos-security-env-preflight-v1")
            self.assertEqual(he["failing_checks"], [])
            self.assertEqual(he["remediation"], [])
            self.assertEqual(he["host_env_preflight_net_imports"], [])

        # 3. Missing required host dependency fails closed (exit 2) with exact remediation hints.
        import security_env_preflight as sep  # noqa: E402

        missing_report = sep.run_security_env_preflight(
            REPO_ROOT,
            yara_mod=False,
            which_fn=lambda _name: None,
        )
        import types

        fake_mod = types.SimpleNamespace(run_security_env_preflight=lambda _root: missing_report)
        orig_load = rsa._load_py_module

        def _selective_load(name: str, path: Path):
            if name == "wcos_audit_security_env_preflight":
                return fake_mod
            return orig_load(name, path)

        with mock.patch.object(rsa, "_load_py_module", side_effect=_selective_load):
            # JSON mode
            j_out = io.StringIO()
            with contextlib.redirect_stdout(j_out):
                rc_json = rsa.main(["--repo-root", str(REPO_ROOT), "--check-host-env", "--json"])
            self.assertEqual(rc_json, 2)
            j_doc = json.loads(j_out.getvalue())
            self.assertFalse(j_doc["passed"])
            he_fail = j_doc["checks"]["host_security_env"]
            self.assertFalse(he_fail["passed"])
            self.assertIn("yara_runtime", he_fail["failing_checks"])
            self.assertIn("cpio_tool", he_fail["failing_checks"])
            self.assertIn("busybox_static", he_fail["failing_checks"])
            hints = {item["check"]: item["hint"] for item in he_fail["remediation"]}
            self.assertIn("python3-yara", hints["yara_runtime"])
            self.assertIn("cpio", hints["cpio_tool"])
            self.assertIn("busybox-static", hints["busybox_static"])

            # Non-JSON mode prints exact remediation hints to stderr
            t_out = io.StringIO()
            t_err = io.StringIO()
            with contextlib.redirect_stdout(t_out), contextlib.redirect_stderr(t_err):
                rc_txt = rsa.main(["--repo-root", str(REPO_ROOT), "--check-host-env"])
            self.assertEqual(rc_txt, 2)
            self.assertIn("host_env=False", t_out.getvalue())
            self.assertIn("sudo apt-get install -y python3-yara", t_err.getvalue())
            self.assertIn("sudo apt-get install -y busybox-static", t_err.getvalue())


if __name__ == "__main__":
    unittest.main()
