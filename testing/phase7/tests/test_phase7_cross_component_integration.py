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
import zipfile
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
    "security/scanner-proto/nearby_drop.py",
    "security/scanner-proto/phone_link.py",
    "security/scanner-proto/archive_scan_hook.py",
    "compat/apps/setup_manifest.py",
    "compat/apps/controller_launch.py",
    "testing/phase7/generate_phase7_signoff.py",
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


    def test_wave5_backends_schema_and_gaming_hid_udev_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            # Security P7-32: nearby_drop off by default, zero telemetry
            nd_state = tmp / "nearby_state.json"
            r_nd = _run_cli("security/scanner-proto/nearby_drop.py", "--state", str(nd_state), "status")
            self.assertEqual(r_nd.returncode, 0, r_nd.stdout + r_nd.stderr)
            nd_data = json.loads(r_nd.stdout)
            self.assertEqual(nd_data.get("schema"), "wcos-nearby-drop-v1")
            self.assertFalse(nd_data.get("enabled", True))
            self.assertFalse(nd_data.get("telemetry_enabled", True))

            # Security P7-18: archive_scan_hook inspects clean zip and rejects zip-slip
            good_zip = tmp / "clean.zip"
            with zipfile.ZipFile(good_zip, "w") as zf:
                zf.writestr("notes/readme.txt", "hello wcos")
            r_az = _run_cli("security/scanner-proto/archive_scan_hook.py", "inspect", str(good_zip))
            self.assertEqual(r_az.returncode, 0, r_az.stdout + r_az.stderr)
            az_data = json.loads(r_az.stdout)
            self.assertEqual(az_data.get("schema"), "wcos-archive-hook-v1")

            bad_zip = tmp / "zipslip.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zf.writestr("../escape.txt", "bad")
            r_bad_zip = _run_cli("security/scanner-proto/archive_scan_hook.py", "inspect", str(bad_zip))
            self.assertNotEqual(r_bad_zip.returncode, 0)

            # Compat P7-38: setup_manifest export -> validate -> restore (dry-run) + symlink refusal
            state_root = tmp / "compat-state"
            profiles_dir = tmp / "compat-profiles"
            state_root.mkdir()
            profiles_dir.mkdir()
            manifest_out = tmp / "setup_manifest.json"
            r_exp = _run_cli(
                "compat/apps/setup_manifest.py",
                "--state-root",
                str(state_root),
                "--profiles-dir",
                str(profiles_dir),
                "export",
                "--out",
                str(manifest_out),
            )
            self.assertEqual(r_exp.returncode, 0, r_exp.stdout + r_exp.stderr)
            man_data = json.loads(manifest_out.read_text(encoding="utf-8"))
            self.assertEqual(man_data.get("schema"), "wcos-compat-setup-manifest-v1")
            self.assertFalse(man_data.get("contains_binaries", True))
            self.assertTrue(man_data.get("offline_only"))
            self.assertFalse(man_data.get("telemetry_enabled", True))

            r_val = _run_cli("compat/apps/setup_manifest.py", "validate", str(manifest_out))
            self.assertEqual(r_val.returncode, 0, r_val.stdout + r_val.stderr)

            sym_man = tmp / "sym_manifest.json"
            sym_man.symlink_to(manifest_out)
            r_sym_man = _run_cli("compat/apps/setup_manifest.py", "validate", str(sym_man))
            self.assertNotEqual(r_sym_man.returncode, 0)

            # Compat P7-36 + Kernel P7-36 udev rules parity
            ctrl_dir = tmp / "controller-meta"
            ctrl_dir.mkdir()
            r_cat = _run_cli(
                "compat/apps/controller_launch.py",
                "--state-root",
                str(state_root),
                "--profiles-dir",
                str(profiles_dir),
                "--controller-dir",
                str(ctrl_dir),
                "catalog",
            )
            self.assertEqual(r_cat.returncode, 0, r_cat.stdout + r_cat.stderr)
            cat_data = json.loads(r_cat.stdout)
            self.assertEqual(cat_data.get("schema"), "wcos-controller-launch-v1")

            udev_rules = REPO_ROOT / "kernel/systemd-image/udev/70-wcos-gaming-hid.rules"
            self.assertTrue(udev_rules.is_file())
            rules_txt = udev_rules.read_text(encoding="utf-8")
            self.assertIn('TAG+="uaccess"', rules_txt)
            self.assertIn('MODE="0660"', rules_txt)
            active_rules = "\n".join(ln for ln in rules_txt.splitlines() if ln.strip() and not ln.lstrip().startswith("#"))
            self.assertNotIn('MODE="0666"', active_rules)
            for drv in ("xpad", "playstation", "nintendo"):
                self.assertIn(drv, rules_txt)

    def test_phone_link_and_p736_udev_controller_handoff(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)

            # Security P7-41: phone_link off by default, LAN-only, zero telemetry/cloud relay, symlink refusal
            pl_state = tmp / "phone_link_state.json"
            r_pl = _run_cli("security/scanner-proto/phone_link.py", "--state", str(pl_state), "status")
            self.assertEqual(r_pl.returncode, 0, r_pl.stdout + r_pl.stderr)
            pl_data = json.loads(r_pl.stdout)
            self.assertEqual(pl_data.get("schema"), "wcos-phone-link-v1")
            self.assertFalse(pl_data.get("enabled", True))
            self.assertFalse(pl_data.get("telemetry_enabled", True))
            self.assertFalse(pl_data.get("cloud_relay_enabled", True))

            r_wan = _run_cli("security/scanner-proto/phone_link.py", "--state", str(pl_state), "enable", "--bind", "8.8.8.8")
            self.assertNotEqual(r_wan.returncode, 0)

            real_pl = tmp / "real_pl.json"
            real_pl.write_text("{}", encoding="utf-8")
            sym_pl = tmp / "sym_pl.json"
            sym_pl.symlink_to(real_pl)
            r_sym = _run_cli("security/scanner-proto/phone_link.py", "--state", str(sym_pl), "status")
            self.assertNotEqual(r_sym.returncode, 0)

            # P7-36 cross-team handoff: controller_launch.py <-> 70-wcos-gaming-hid.rules <-> build-image.sh
            build_img = (REPO_ROOT / "kernel/systemd-image/build-image.sh").read_text(encoding="utf-8")
            self.assertIn("70-wcos-gaming-hid.rules", build_img)
            ctrl_src = (REPO_ROOT / "compat/apps/controller_launch.py").read_text(encoding="utf-8")
            rules_txt = (REPO_ROOT / "kernel/systemd-image/udev/70-wcos-gaming-hid.rules").read_text(encoding="utf-8")
            for drv_hint, udev_tok in (
                ("xpad", 'DRIVERS=="xpad"'),
                ("hid-playstation", "playstation"),
                ("hid-nintendo", "nintendo"),
            ):
                self.assertIn(drv_hint, ctrl_src)
                self.assertIn(udev_tok, rules_txt)

if __name__ == "__main__":
    unittest.main()
