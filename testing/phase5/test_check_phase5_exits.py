#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Unit tests for testing/phase5/check_phase5_exits.py (Phase 5 Exits 1-6)."""
from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "testing" / "phase5"))

import check_phase5_exits as p5  # noqa: E402


def _write_valid_evidence(d: Path, iso_sha: str = "a" * 64) -> None:
    (d / "timed_install.json").write_text(
        json.dumps(
            {
                "mode": "alongside",
                "desktop_reached": True,
                "elapsed_seconds": 412.5,
                "steps": [
                    "Boot live USB",
                    "Choose Install alongside Windows",
                    "Confirm partition layout",
                    "Complete offline copy and reboot to first desktop",
                ],
                "bitlocker_blocked": False,
                "live_iso_sha256": iso_sha,
                "live_iso_uefi_boot_verified": True,
            }
        ),
        encoding="utf-8",
    )
    (d / "dual_boot_runs.json").write_text(
        json.dumps(
            {
                "total_runs": 5,
                "windows_bootable_runs": 5,
                "bitlocker_unsafe_overwrites": 0,
            }
        ),
        encoding="utf-8",
    )
    (d / "offline_firstboot.json").write_text(
        json.dumps(
            {
                "install_completed": True,
                "firstboot_completed": True,
                "network_packets": 0,
                "online_account_prompt": False,
                "telemetry_enabled": False,
                "security_gate_passed": True,
            }
        ),
        encoding="utf-8",
    )
    (d / "oobe_search.json").write_text(
        json.dumps(
            {
                "preselected_engine": None,
                "providers_alphabetical": True,
                "has_none_option": True,
                "has_decide_later_option": True,
            }
        ),
        encoding="utf-8",
    )
    (d / "power_loss_recovery.json").write_text(
        json.dumps(
            {
                "phases_tested": [
                    "before_partition_commit",
                    "mid_slot_a_write",
                    "pre_esp_entry_switch",
                ],
                "all_recoverable": True,
                "prior_system_bootable_or_unchanged": True,
                "single_recovery_step_shown": True,
                "ab_rollback_verified": True,
            }
        ),
        encoding="utf-8",
    )
    (d / "oobe_budget.json").write_text(
        json.dumps(
            {
                "default_clicks": 4,
                "screens": 4,
                "online_account_screens": 0,
                "live_iso_boot_entries_ok": True,
            }
        ),
        encoding="utf-8",
    )


class Phase5ExitsTests(unittest.TestCase):
    def test_dry_run_passes_against_live_repo(self) -> None:
        cp = subprocess.run(
            [sys.executable, str(REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py"), "--dry-run"],
            cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, msg=cp.stdout)
        self.assertIn("PHASE5-EXITS-1-6-DRYRUN: PASS (6/6 exits)", cp.stdout)

    def test_valid_evidence_dir_and_iso_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p5-ev-") as td:
            d = Path(td)
            iso = d / "wcos-live.iso"
            payload = b"WCOS-LIVE-ISO-TEST-PAYLOAD"
            iso.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            _write_valid_evidence(d, iso_sha=digest)
            (d / "wcos-live.iso.sha256").write_text(f"{digest}  wcos-live.iso\n", encoding="utf-8")

            rep = p5.evaluate_evidence_dir(d, iso_path=iso)
            self.assertTrue(rep["passed"], msg=rep)
            self.assertEqual(rep["passed_count"], 6)
            cp = subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py"),
                    "--evidence-dir",
                    str(d),
                    "--iso",
                    str(iso),
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 0, msg=cp.stdout)
            parsed = json.loads(cp.stdout)
            self.assertTrue(parsed["passed"])
            self.assertEqual(parsed["passed_count"], 6)

    def test_exit1_and_exit2_fail_closed_cases(self) -> None:
        base = {
            "mode": "alongside",
            "desktop_reached": True,
            "elapsed_seconds": 300.0,
            "steps": ["step 1"],
            "bitlocker_blocked": False,
        }
        self.assertTrue(p5.eval_exit1_evidence(base)["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "elapsed_seconds": 900.1})["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "mode": "replace_disk"})["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "steps": []})["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "desktop_reached": False})["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "bitlocker_blocked": True})["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "live_iso_sha256": "not-hex"})["passed"])
        self.assertFalse(p5.eval_exit1_evidence({**base, "live_iso_uefi_boot_verified": False})["passed"])

        self.assertTrue(p5.eval_exit2_evidence({"total_runs": 3, "windows_bootable_runs": 3})["passed"])
        self.assertFalse(p5.eval_exit2_evidence({"total_runs": 3, "windows_bootable_runs": 2})["passed"])
        self.assertFalse(p5.eval_exit2_evidence({"total_runs": 0, "windows_bootable_runs": 0})["passed"])
        self.assertFalse(
            p5.eval_exit2_evidence(
                {"total_runs": 3, "windows_bootable_runs": 3, "bitlocker_unsafe_overwrites": 1}
            )["passed"]
        )

    def test_exit3_exit4_exit5_exit6_fail_closed_cases(self) -> None:
        e3 = {
            "install_completed": True,
            "firstboot_completed": True,
            "network_packets": 0,
            "online_account_prompt": False,
            "telemetry_enabled": False,
            "security_gate_passed": True,
        }
        self.assertTrue(p5.eval_exit3_evidence(e3)["passed"])
        self.assertFalse(p5.eval_exit3_evidence({**e3, "network_packets": 1})["passed"])
        self.assertFalse(p5.eval_exit3_evidence({**e3, "online_account_prompt": True})["passed"])
        self.assertFalse(p5.eval_exit3_evidence({**e3, "telemetry_enabled": True})["passed"])
        self.assertFalse(p5.eval_exit3_evidence({**e3, "security_gate_passed": False})["passed"])

        e4 = {
            "preselected_engine": None,
            "providers_alphabetical": True,
            "has_none_option": True,
            "has_decide_later_option": True,
        }
        self.assertTrue(p5.eval_exit4_evidence(e4)["passed"])
        self.assertFalse(p5.eval_exit4_evidence({**e4, "preselected_engine": "DuckDuckGo"})["passed"])
        self.assertFalse(p5.eval_exit4_evidence({**e4, "providers_alphabetical": False})["passed"])

        e5 = {
            "phases_tested": ["before_partition_commit", "mid_slot_a_write", "pre_esp_entry_switch"],
            "all_recoverable": True,
            "prior_system_bootable_or_unchanged": True,
            "single_recovery_step_shown": True,
            "ab_rollback_verified": True,
        }
        self.assertTrue(p5.eval_exit5_evidence(e5)["passed"])
        self.assertFalse(p5.eval_exit5_evidence({**e5, "phases_tested": ["before_partition_commit"]})["passed"])
        self.assertFalse(p5.eval_exit5_evidence({**e5, "all_recoverable": False})["passed"])
        self.assertFalse(p5.eval_exit5_evidence({**e5, "ab_rollback_verified": False})["passed"])

        e6 = {
            "default_clicks": 4,
            "screens": 4,
            "online_account_screens": 0,
            "live_iso_boot_entries_ok": True,
        }
        self.assertTrue(p5.eval_exit6_evidence(e6)["passed"])
        self.assertFalse(p5.eval_exit6_evidence({**e6, "default_clicks": 7})["passed"])
        self.assertFalse(p5.eval_exit6_evidence({**e6, "screens": 6})["passed"])
        self.assertFalse(p5.eval_exit6_evidence({**e6, "online_account_screens": 1})["passed"])
        self.assertFalse(p5.eval_exit6_evidence({**e6, "live_iso_boot_entries_ok": False})["passed"])

    def test_iso_tamper_and_symlink_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p5-iso-") as td:
            d = Path(td)
            iso = d / "wcos.iso"
            iso.write_bytes(b"ISO-DATA")
            (d / "wcos.iso.sha256").write_text("0" * 64 + "  wcos.iso\n", encoding="utf-8")
            ok, msg, _ = p5.verify_live_iso_artifact(iso)
            self.assertFalse(ok)
            self.assertIn("mismatch", msg)

            link_iso = d / "link.iso"
            os.symlink(iso, link_iso)
            ok2, _, _ = p5.verify_live_iso_artifact(link_iso)
            self.assertFalse(ok2)

    def test_refuses_symlinks_missing_and_oversized_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p5-sec-") as td:
            d = Path(td) / "ev"
            d.mkdir()
            _write_valid_evidence(d)

            link_dir = Path(td) / "ev-link"
            os.symlink(d, link_dir)
            rep_link_dir = p5.evaluate_evidence_dir(link_dir)
            self.assertFalse(rep_link_dir["passed"])
            self.assertEqual(rep_link_dir["passed_count"], 0)

            real_f = Path(td) / "real.json"
            real_f.write_text((d / "oobe_search.json").read_text(encoding="utf-8"), encoding="utf-8")
            (d / "oobe_search.json").unlink()
            os.symlink(real_f, d / "oobe_search.json")
            rep_sym_file = p5.evaluate_evidence_dir(d)
            self.assertFalse(rep_sym_file["passed"])
            self.assertEqual(rep_sym_file["passed_count"], 5)

            (d / "oobe_search.json").unlink()
            (d / "oobe_search.json").write_text("{" + " " * (p5.MAX_JSON_BYTES + 10) + "}", encoding="utf-8")
            rep_big = p5.evaluate_evidence_dir(d)
            self.assertFalse(rep_big["passed"])
            self.assertEqual(rep_big["passed_count"], 5)

    def test_zero_network_imports(self) -> None:
        forbidden = {"socket", "urllib", "http", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
        src = (REPO_ROOT / "testing" / "phase5" / "check_phase5_exits.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.add(node.module.split(".")[0])
        self.assertEqual(found & forbidden, set())



    def test_live_evidence_combined_kvm_and_iso(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p5-live-") as td:
            d = Path(td)
            iso = d / "wcos-live-x86_64.iso"
            payload = b"WCOS-LIVE-KVM-ISO"
            iso.write_bytes(payload)
            digest = hashlib.sha256(payload).hexdigest()
            (d / "wcos-live-x86_64.iso.sha256").write_text(f"{digest}  wcos-live-x86_64.iso\n", encoding="utf-8")

            bundle = {
                "schema": "wcos-phase5-live-evidence-v1",
                "qemu_accel": "kvm",
                "live_iso": {
                    "sha256": digest,
                    "ovmf_cdrom_boot_ok": True,
                    "ovmf_usb_boot_ok": True,
                },
                "timed_install": {
                    "mode": "alongside",
                    "desktop_reached": True,
                    "elapsed_seconds": 380.0,
                    "steps": ["Boot OVMF ISO", "Choose alongside", "Install", "Desktop"],
                    "bitlocker_blocked": False,
                    "live_iso_sha256": digest,
                    "live_iso_uefi_boot_verified": True,
                },
                "dual_boot_runs": {
                    "total_runs": 3,
                    "windows_bootable_runs": 3,
                    "bitlocker_unsafe_overwrites": 0,
                },
                "offline_firstboot": {
                    "install_completed": True,
                    "firstboot_completed": True,
                    "network_packets": 0,
                    "online_account_prompt": False,
                    "telemetry_enabled": False,
                    "security_gate_passed": True,
                },
                "oobe_search": {
                    "preselected_engine": None,
                    "providers_alphabetical": True,
                    "has_none_option": True,
                    "has_decide_later_option": True,
                },
                "power_loss_recovery": {
                    "phases_tested": [
                        "before_partition_commit",
                        "mid_slot_a_write",
                        "pre_esp_entry_switch",
                    ],
                    "all_recoverable": True,
                    "prior_system_bootable_or_unchanged": True,
                    "single_recovery_step_shown": True,
                    "ab_rollback_verified": True,
                },
                "oobe_budget": {
                    "default_clicks": 4,
                    "screens": 4,
                    "online_account_screens": 0,
                    "live_iso_boot_entries_ok": True,
                },
            }
            ev_file = d / "live_evidence.json"
            ev_file.write_text(json.dumps(bundle), encoding="utf-8")

            rep = p5.evaluate_live_evidence(ev_file, iso_path=iso)
            self.assertTrue(rep["passed"], msg=rep)
            self.assertEqual(rep["passed_count"], 6)

            # Reject non-KVM accel
            bad_bundle = {**bundle, "qemu_accel": "tcg"}
            bad_file = d / "bad_tcg.json"
            bad_file.write_text(json.dumps(bad_bundle), encoding="utf-8")
            rep_tcg = p5.evaluate_live_evidence(bad_file, iso_path=iso)
            self.assertFalse(rep_tcg["passed"])

            # Reject symlinked live evidence file
            sym_ev = d / "sym_ev.json"
            os.symlink(ev_file, sym_ev)
            with self.assertRaises(ValueError):
                p5.evaluate_live_evidence(sym_ev, iso_path=iso)


if __name__ == "__main__":
    unittest.main()
