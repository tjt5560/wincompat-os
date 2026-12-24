#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only cross-component integration tests for verified Phase 7 CLIs.

Exercises verified Phase 7 Kernel, Compat, and Security CLIs together to enforce:
  1. Structured JSON schema parity across subsystems and Shell consumers.
  2. Strict offline-only static import guarantees (zero network modules).
  3. Fail-closed symlink and malformed-input handling across CLIs.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

PHASE7_CLI_MODULES = [
    "security/scanner-proto/privacy_indicators.py",
    "security/scanner-proto/app_permissions.py",
    "security/scanner-proto/app_receipts.py",
    "security/scanner-proto/disposable_sandbox.py",
    "security/scanner-proto/guest_session.py",
    "compat/apps/compat_cli.py",
    "kernel/config/merge_hardware_config.py",
    "kernel/systemd-image/wcos_ab_rollback.py",
    "kernel/systemd-image/wcos_display_caps.py",
    "kernel/systemd-image/wcos_file_history.py",
    "kernel/systemd-image/wcos_live_persistence.py",
    "kernel/systemd-image/wcos_sleep_check.py",
]

FORBIDDEN_NET_MODULES = {
    "urllib",
    "http",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "ssl",
    "paramiko",
}


def _run_cli(rel_path: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(REPO_ROOT / rel_path), *args],
        capture_output=True,
        text=True,
        check=False,
        cwd=str(REPO_ROOT),
    )


class Phase7CrossComponentIntegrationTest(unittest.TestCase):
    def test_cross_component_json_schema_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            # Security: privacy_indicators snapshot + validate
            pi_out = tmp / "privacy.json"
            r_pi = _run_cli("security/scanner-proto/privacy_indicators.py", "snapshot", "--out", str(pi_out))
            self.assertEqual(r_pi.returncode, 0, r_pi.stdout + r_pi.stderr)
            pi_data = json.loads(pi_out.read_text(encoding="utf-8"))
            self.assertEqual(pi_data.get("schema"), "wcos-privacy-indicators-v1")
            r_pi_val = _run_cli("security/scanner-proto/privacy_indicators.py", "validate", str(pi_out))
            self.assertEqual(r_pi_val.returncode, 0, r_pi_val.stdout + r_pi_val.stderr)

            # Security: app_permissions register + export (deny-by-default)
            perm_store = tmp / "perms.json"
            r_reg = _run_cli(
                "security/scanner-proto/app_permissions.py",
                "--store",
                str(perm_store),
                "register",
                "--name",
                "Test App",
                "org.wcos.testapp",
            )
            self.assertEqual(r_reg.returncode, 0, r_reg.stdout + r_reg.stderr)
            r_exp = _run_cli(
                "security/scanner-proto/app_permissions.py",
                "--store",
                str(perm_store),
                "export",
            )
            self.assertEqual(r_exp.returncode, 0, r_exp.stdout + r_exp.stderr)
            exp_data = json.loads(r_exp.stdout)
            self.assertIn("apps", exp_data)

            # Security: app_receipts record + query
            receipts_path = tmp / "receipts.jsonl"
            r_rec = _run_cli(
                "security/scanner-proto/app_receipts.py",
                "--path",
                str(receipts_path),
                "record",
                "--app-id",
                "org.wcos.testapp",
                "--app-name",
                "Test App",
                "--event-type",
                "permission_denied",
                "--resource",
                "camera",
                "--outcome",
                "denied",
                "--summary",
                "Camera access denied by default",
            )
            self.assertEqual(r_rec.returncode, 0, r_rec.stdout + r_rec.stderr)
            r_qry = _run_cli(
                "security/scanner-proto/app_receipts.py",
                "--path",
                str(receipts_path),
                "query",
            )
            self.assertEqual(r_qry.returncode, 0, r_qry.stdout + r_qry.stderr)
            qry_data = json.loads(r_qry.stdout)
            self.assertIsInstance(qry_data, (dict, list))

            # Compat: compat_cli summary --json
            r_cmp = _run_cli("compat/apps/compat_cli.py", "summary", "--json")
            self.assertEqual(r_cmp.returncode, 0, r_cmp.stdout + r_cmp.stderr)
            cmp_data = json.loads(r_cmp.stdout)
            self.assertEqual(cmp_data.get("schema"), "wcos-compat-dashboard-v1")

            # Kernel: merge_hardware_config --check --json
            r_hw = _run_cli("kernel/config/merge_hardware_config.py", "--check", "--json")
            self.assertEqual(r_hw.returncode, 0, r_hw.stdout + r_hw.stderr)
            hw_data = json.loads(r_hw.stdout)
            self.assertTrue(hw_data.get("ok") or hw_data.get("passed") or hw_data.get("conflicts") == [])

            # Kernel: wcos_display_caps probe --json on empty mock DRM root
            drm_root = tmp / "drm"
            drm_root.mkdir()
            r_dc = _run_cli("kernel/systemd-image/wcos_display_caps.py", "--drm-root", str(drm_root), "--json", "probe")
            self.assertEqual(r_dc.returncode, 0, r_dc.stdout + r_dc.stderr)
            dc_data = json.loads(r_dc.stdout)
            self.assertIn("outputs", dc_data)

            # Kernel: wcos_live_persistence init + status --json
            persist_root = tmp / "persist"
            r_lp_init = _run_cli(
                "kernel/systemd-image/wcos_live_persistence.py",
                "--persist-root",
                str(persist_root),
                "--json",
                "init",
            )
            self.assertEqual(r_lp_init.returncode, 0, r_lp_init.stdout + r_lp_init.stderr)
            r_lp_st = _run_cli(
                "kernel/systemd-image/wcos_live_persistence.py",
                "--persist-root",
                str(persist_root),
                "--json",
                "status",
            )
            self.assertEqual(r_lp_st.returncode, 0, r_lp_st.stdout + r_lp_st.stderr)
            lp_data = json.loads(r_lp_st.stdout)
            self.assertEqual(lp_data.get("schema"), "wcos-live-persistence-v1")
            self.assertTrue(lp_data.get("ok"))
            self.assertEqual(lp_data.get("status"), "ready")
            self.assertFalse(lp_data.get("telemetry_enabled", True))

            # Kernel: wcos_sleep_check probe --json on empty mock sysfs
            sysfs_root = tmp / "sysfs"
            sysfs_root.mkdir()
            r_sl = _run_cli("kernel/systemd-image/wcos_sleep_check.py", "--sysfs-root", str(sysfs_root), "--json", "probe")
            self.assertEqual(r_sl.returncode, 0, r_sl.stdout + r_sl.stderr)
            sl_data = json.loads(r_sl.stdout)
            self.assertIsInstance(sl_data, dict)

    def test_offline_only_static_ast_guarantees(self) -> None:
        for rel in PHASE7_CLI_MODULES:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing Phase 7 CLI module: {rel}")
            src = path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{rel} imports forbidden network module {top}")
                        if top == "socket":
                            self.assertEqual(
                                rel,
                                "security/scanner-proto/privacy_indicators.py",
                                f"Unexpected socket import in {rel}",
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{rel} imports forbidden network module {top}")
            if rel == "security/scanner-proto/privacy_indicators.py":
                for forbidden_tok in ("AF_INET", "AF_INET6", "create_connection"):
                    self.assertNotIn(forbidden_tok, src, f"{rel} must stay AF_UNIX-only, found {forbidden_tok}")

    def test_fail_closed_symlink_and_malformed_input_handling(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            # 1. privacy_indicators validate refuses malformed JSON and symlinks
            bad_json = tmp / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            r_bad = _run_cli("security/scanner-proto/privacy_indicators.py", "validate", str(bad_json))
            self.assertNotEqual(r_bad.returncode, 0)

            sym_json = tmp / "sym.json"
            sym_json.symlink_to(bad_json)
            r_sym = _run_cli("security/scanner-proto/privacy_indicators.py", "validate", str(sym_json))
            self.assertNotEqual(r_sym.returncode, 0)

            # 2. app_permissions validate refuses symlink store
            real_store = tmp / "real_store.json"
            real_store.write_text("{}", encoding="utf-8")
            sym_store = tmp / "sym_store.json"
            sym_store.symlink_to(real_store)
            r_psym = _run_cli("security/scanner-proto/app_permissions.py", "--store", str(sym_store), "validate")
            self.assertNotEqual(r_psym.returncode, 0)

            # 3. disposable_sandbox stage refuses symlink target
            real_bin = tmp / "sample.exe"
            real_bin.write_bytes(b"MZ" + b"\x00" * 64)
            sym_bin = tmp / "sym.exe"
            sym_bin.symlink_to(real_bin)
            r_sb = _run_cli("security/scanner-proto/disposable_sandbox.py", "stage", str(sym_bin))
            self.assertNotEqual(r_sb.returncode, 0)

            # 4. check_phase7_exits --write-evidence refuses symlink destination
            ev_target = tmp / "ev_real.json"
            ev_target.write_text("{}", encoding="utf-8")
            ev_link = tmp / "ev_link.json"
            ev_link.symlink_to(ev_target)
            r_ev = _run_cli("testing/phase7/check_phase7_exits.py", "--dry-run", "--write-evidence", str(ev_link))
            self.assertEqual(r_ev.returncode, 2)

    def test_privacy_indicators_producer_shell_consumer_contract_parity(self) -> None:
        tray_rs = REPO_ROOT / "shell/native/src/privacy_tray.rs"
        self.assertTrue(tray_rs.is_file())
        rs_src = tray_rs.read_text(encoding="utf-8")
        self.assertIn("wcos-privacy-indicators-v1", rs_src)
        with tempfile.TemporaryDirectory() as td:
            pi_out = Path(td) / "privacy.json"
            r = _run_cli("security/scanner-proto/privacy_indicators.py", "snapshot", "--out", str(pi_out))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            data = json.loads(pi_out.read_text(encoding="utf-8"))
            self.assertEqual(data["schema"], "wcos-privacy-indicators-v1")
            self.assertFalse(data.get("telemetry_enabled", True))
            indicators = data.get("indicators", {})
            self.assertIn('"indicators"', rs_src)
            for key in ("microphone", "camera", "screen_capture"):
                self.assertIn(key, indicators)
                self.assertIn(f'"{key}"', rs_src)


if __name__ == "__main__":
    unittest.main()
