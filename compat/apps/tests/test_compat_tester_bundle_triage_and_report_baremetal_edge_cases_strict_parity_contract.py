#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict-parity contract for bare-metal Live USB tester-bundle, triage & report edge cases.

Covers compat/apps/compat_report.py, compat/apps/tester_bundle.py,
compat/apps/triage_bridge.py, and compat/apps/feedback_triage.py:
  - Truncated/corrupt JSON inputs from interrupted Live USB runs
  - Non-UTF-8 / Windows-1252 log bytes from Windows apps
  - Read-only (0555) USB output paths failing closed with exit 2 (zero traceback, zero partial files)
  - Strict zero-PII scrubbing (/home/<user>, /run/media/<user>, /media/<user>,
    C:\\Users\\<user>, MAC, IPv4, email, hardware serials) across reports and triage summaries
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
COMPAT_REPORT = REPO_ROOT / "compat" / "apps" / "compat_report.py"
TESTER_BUNDLE = REPO_ROOT / "compat" / "apps" / "tester_bundle.py"
TRIAGE_BRIDGE = REPO_ROOT / "compat" / "apps" / "triage_bridge.py"
FEEDBACK_TRIAGE = REPO_ROOT / "compat" / "apps" / "feedback_triage.py"
SELF_PATH = pathlib.Path(__file__).resolve()

FORBIDDEN_NET_IMPORTS = frozenset(
    {"urllib", "urllib3", "http", "requests", "socket", "ftplib", "smtplib", "aiohttp", "httpx"}
)


def _load_mod(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sample_hw_report(*, extra_note: str = "clean", use_preflight_status: bool = True) -> dict:
    hwcheck = {"gpu": {"tier": "Full", "driver_default": "amdgpu"}}
    if use_preflight_status:
        hwcheck["preflight_status"] = "pass"
    else:
        hwcheck["overall"] = "pass"
    return {
        "schema": "wcos-hw-report-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "pii_scrubbed": True,
        "note": extra_note,
        "sections": {
            "hwcheck": hwcheck,
            "sleep": {"status": "supported"},
            "display": {"connected_count": 1, "outputs": [{"name": "DP-1"}]},
            "ab_rollback": {"active_slot": "A", "rollback_available": True},
            "firmware": {"blob_count": 12},
        },
    }


class TestCompatTesterBundleTriageAndReportBaremetalEdgeCasesStrictParityContract(unittest.TestCase):
    def setUp(self) -> None:
        self.cr = _load_mod("_bm_compat_report", COMPAT_REPORT)
        self.tb = _load_mod("_bm_triage_bridge", TRIAGE_BRIDGE)
        self.ft = _load_mod("_bm_feedback_triage", FEEDBACK_TRIAGE)
        self.bnd = _load_mod("_bm_tester_bundle", TESTER_BUNDLE)

    def test_pii_scrubbing_and_fail_closed_rejection_across_report_bridge_and_triage(self) -> None:
        dirty_comment = (
            "Launched from /run/media/alice/WCOS USB/app.exe and /media/bob/DRV, "
            "checked /home/carol/.wine and C:\\Users\\dave\\AppData; "
            "mac 00:11:22:33:44:55 ip 10.20.30.40 email alice@example.com "
            "board_serial=MB998877 nvme_serial=NVME12345"
        )
        payload = self.cr.build_report_preview(
            app_id="putty-0.85",
            app_version="0.85",
            wcos_version="0.1.0",
            wine_version="10.0",
            observed_status="works",
            gpu_tier="Full",
            comment=dirty_comment,
        )
        blob = json.dumps(payload)
        for leak in (
            "alice",
            "bob",
            "carol",
            "dave",
            "00:11:22:33:44:55",
            "10.20.30.40",
            "example.com",
            "MB998877",
            "NVME12345",
        ):
            self.assertNotIn(leak, blob)
        self.assertEqual(self.cr.verify_report_privacy(payload), [])

        # Unscrubbed /run/media or board_serial must fail closed in verify_report_privacy and triage_bridge
        leaked = dict(payload)
        leaked["comment"] = "raw /run/media/alice/USB/app.exe"
        self.assertTrue(self.cr.verify_report_privacy(leaked))

        leaked_serial = dict(payload)
        leaked_serial["comment"] = "board_serial=SN12345678"
        self.assertTrue(self.cr.verify_report_privacy(leaked_serial))

        # triage_bridge accepts preflight_status and rejects unredacted /run/media or board_serial in hw_report
        hw_ok = _sample_hw_report(use_preflight_status=True)
        hw_sum = self.tb.validate_hw_report(hw_ok)
        self.assertEqual(hw_sum["hwcheck_overall"], "pass")

        hw_bad_media = _sample_hw_report(extra_note="/run/media/alice/USB")
        with self.assertRaises(self.tb.BridgeError):
            self.tb.validate_hw_report(hw_bad_media)

        hw_bad_serial = _sample_hw_report(extra_note="nvme_serial=NVME998877")
        with self.assertRaises(self.tb.BridgeError):
            self.tb.validate_hw_report(hw_bad_serial)

    def test_truncated_corrupt_json_and_win1252_bytes_fail_closed_zero_traceback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-corrupt-") as td:
            root = pathlib.Path(td)
            trunc = root / "truncated.json"
            trunc.write_text('{"schema": "wcos-compat-report-v1", "app_id": "putty', encoding="utf-8")

            win1252 = root / "win1252.json"
            # Raw Windows-1252 smart quotes, euro sign, and accented bytes (invalid UTF-8)
            win1252.write_bytes(b'{"schema":"wcos-compat-report-v1","comment":"\x93App\x94 \x80 \xe9"}')

            # 1. compat_report verify fails closed on both
            for bad in (trunc, win1252):
                p = subprocess.run(
                    [sys.executable, str(COMPAT_REPORT), "verify", str(bad)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(p.returncode, 1)
                self.assertNotIn("Traceback", p.stderr)

            # 2. feedback_triage fails closed exit 2 on both
            for bad in (trunc, win1252):
                p = subprocess.run(
                    [sys.executable, str(FEEDBACK_TRIAGE), str(bad)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(p.returncode, 2)
                self.assertNotIn("Traceback", p.stderr)

            # 3. triage_bridge fails closed exit 2 on corrupt compat-report and corrupt hw-report
            valid_rep = root / "valid.json"
            payload = self.cr.build_report_preview(
                app_id="putty-0.85",
                app_version="0.85",
                wcos_version="0.1.0",
                wine_version="10.0",
                observed_status="works",
                gpu_tier="Full",
                comment=b"Win1252 \x93ok\x94 \x07\x1b[31m".decode("cp1252", errors="replace"),
            )
            self.cr.export_opt_in_report(payload, valid_rep, opt_in=True)

            for bad_hw in (trunc, win1252):
                p = subprocess.run(
                    [
                        sys.executable,
                        str(TRIAGE_BRIDGE),
                        "--compat-report",
                        str(valid_rep),
                        "--hw-report",
                        str(bad_hw),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(p.returncode, 2)
                self.assertNotIn("Traceback", p.stderr)

            # 4. tester_bundle verify fails closed on truncated/corrupt directory
            bad_bnd = root / "bad-bundle"
            bad_bnd.mkdir()
            (bad_bnd / "MANIFEST.sha256").write_bytes(b"\x93\x94\xffcorrupt")
            res = self.bnd.verify_tester_bundle(bad_bnd)
            self.assertFalse(res["ok"])

    def test_readonly_usb_output_paths_fail_closed_exit_2_zero_partial_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-bm-ro-") as td:
            root = pathlib.Path(td)
            ro_usb = root / "ro-usb"
            ro_usb.mkdir()
            valid_rep = root / "valid.json"
            payload = self.cr.build_report_preview(
                app_id="putty-0.85",
                app_version="0.85",
                wcos_version="0.1.0",
                wine_version="10.0",
                observed_status="works",
                gpu_tier="Full",
                comment="clean live usb run",
            )
            self.cr.export_opt_in_report(payload, valid_rep, opt_in=True)

            os.chmod(ro_usb, 0o555)
            try:
                cmds = [
                    [
                        sys.executable,
                        str(COMPAT_REPORT),
                        "preview",
                        "--app-id",
                        "putty-0.85",
                        "--status",
                        "works",
                        "--opt-in",
                        "--write",
                        str(ro_usb / "out.json"),
                    ],
                    [sys.executable, str(TESTER_BUNDLE), "stage", str(ro_usb / "bundle")],
                    [
                        sys.executable,
                        str(TRIAGE_BRIDGE),
                        "--compat-report",
                        str(valid_rep),
                        "--out",
                        str(ro_usb / "bridge.json"),
                    ],
                    [
                        sys.executable,
                        str(FEEDBACK_TRIAGE),
                        str(valid_rep),
                        "--out-json",
                        str(ro_usb / "triage.json"),
                    ],
                ]
                for cmd in cmds:
                    p = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
                    self.assertEqual(p.returncode, 2, f"cmd={cmd} stderr={p.stderr}")
                    self.assertNotIn("Traceback", p.stderr, f"cmd={cmd} stderr={p.stderr}")
                self.assertEqual(list(ro_usb.iterdir()), [])
            finally:
                os.chmod(ro_usb, 0o755)

    def test_self_spdx_and_zero_network_ast(self) -> None:
        src = SELF_PATH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
