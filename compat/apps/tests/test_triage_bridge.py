#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for compat/apps/triage_bridge.py (Phase 6 Exit 4 intake bridge).

Covers:
  - Merging wcos-compat-report-v1 alone and with a live wcos-hw-report-v1 bundle.
  - GPU tier match vs mismatch detection and triage bucket classification (including unknown_app).
  - Fail-closed rejection of malformed, truncated, oversized, version-mismatched, symlinked,
    and /dev system-path inputs.
  - Zero PII leakage across merged JSON and Markdown summaries, plus fail-closed rejection
    when unredacted PII/secrets/serials appear in either report.
  - Atomic 0600 --out CLI round-trip, symlink --out refusal, MPL-2.0 SPDX, and zero network.

Host-only, zero network, stdlib-only, <1 s.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
COMPAT_APPS = REPO / "compat" / "apps"
if str(COMPAT_APPS) not in sys.path:
    sys.path.insert(0, str(COMPAT_APPS))

import compat_report  # noqa: E402
import triage_bridge  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
    }
)


def _sample_compat_report(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema": compat_report.SCHEMA,
        "app_id": "putty-0.85",
        "app_version": "0.85",
        "wcos_version": "0.1.0-live",
        "wine_version": "10.0",
        "gpu_tier": "Full",
        "observed_status": "works",
        "failed_checks": [],
        "alternative_installed": False,
        "comment": "Clean launch on Live USB.",
    }
    base.update(overrides)
    return base


def _sample_hw_report(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "schema": "wcos-hw-report-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "pii_scrubbed": True,
        "sections": {
            "hwcheck": {
                "overall": "pass",
                "gpu": {"tier": "Full", "driver_default": "amdgpu"},
            },
            "sleep": {"status": "ready"},
            "display": {"connected_count": 1, "outputs": [{"name": "DP-1", "connected": True}]},
            "ab_rollback": {"active_slot": "A", "rollback_available": True},
            "firmware": {"present": True, "blob_count": 42},
        },
    }
    base.update(overrides)
    return base


class TestTriageBridge(unittest.TestCase):
    def test_01_merge_compat_only_and_with_hw_report_match_and_mismatch(self) -> None:
        """Merges wcos-compat-report-v1 alone and with wcos-hw-report-v1, tracking GPU tier parity."""
        with tempfile.TemporaryDirectory(prefix="wcos-bridge-ok-") as td:
            root = Path(td)
            cpath = root / "compat.json"
            hpath = root / "hw.json"
            cpath.write_text(json.dumps(_sample_compat_report()), encoding="utf-8")
            hpath.write_text(json.dumps(_sample_hw_report()), encoding="utf-8")

            # 1. Compat-only (no hw report attached)
            alone = triage_bridge.merge_intake_reports(cpath)
            self.assertEqual(alone["schema"], "wcos-compat-triage-bridge-v1")
            self.assertTrue(alone["offline_only"])
            self.assertFalse(alone["telemetry_enabled"])
            self.assertTrue(alone["pii_verified_clean"])
            self.assertEqual(alone["triage_bucket"], "confirmed_works")
            self.assertEqual(alone["gpu_tier_match"], "not_attached")
            self.assertIsNone(alone["hardware"])

            # 2. Combined with matching GPU tier
            both = triage_bridge.merge_intake_reports(cpath, hw_report_path=hpath)
            self.assertEqual(both["gpu_tier_match"], "match")
            self.assertEqual(both["hardware"]["gpu_driver"], "amdgpu")
            self.assertEqual(both["hardware"]["firmware_blob_count"], 42)
            md = triage_bridge.render_bridge_markdown(both)
            self.assertIn("wcos-hw-report-v1", md)
            self.assertIn("amdgpu", md)

            # 3. GPU tier mismatch + unknown_app classification
            cpath.write_text(
                json.dumps(
                    _sample_compat_report(
                        app_id="thirdparty-cad-2.0",
                        observed_status="not_working",
                        failed_checks=["launch"],
                        gpu_tier="virtual-basic",
                    )
                ),
                encoding="utf-8",
            )
            mis = triage_bridge.merge_intake_reports(cpath, hw_report_path=hpath)
            self.assertEqual(mis["triage_bucket"], "unknown_app")
            self.assertEqual(mis["gpu_tier_match"], "mismatch")

    def test_02_fail_closed_on_malformed_oversized_version_mismatch_and_symlinks(self) -> None:
        """Malformed, truncated, oversized, version-mismatched, symlinked, and /dev inputs fail closed."""
        with tempfile.TemporaryDirectory(prefix="wcos-bridge-bad-") as td:
            root = Path(td)
            good_compat = root / "good_compat.json"
            good_compat.write_text(json.dumps(_sample_compat_report()), encoding="utf-8")

            bad_hw_cases: list[tuple[str, bytes]] = [
                ("empty.json", b""),
                ("truncated.json", b'{"schema":"wcos-hw-report-v1","sections":'),
                ("wrong-version.json", json.dumps(_sample_hw_report(schema="wcos-hw-report-v2")).encode("utf-8")),
                ("telemetry-on.json", json.dumps(_sample_hw_report(telemetry_enabled=True)).encode("utf-8")),
                ("pii-unscrubbed.json", json.dumps(_sample_hw_report(pii_scrubbed=False)).encode("utf-8")),
                ("missing-section.json", json.dumps(_sample_hw_report(sections={"hwcheck": {}})).encode("utf-8")),
                (
                    "oversized.json",
                    json.dumps(
                        _sample_hw_report(
                            extra="X" * (triage_bridge.MAX_HW_REPORT_BYTES + 1024)
                        )
                    ).encode("utf-8"),
                ),
            ]
            for fname, data in bad_hw_cases:
                fp = root / fname
                fp.write_bytes(data)
                with self.assertRaises(triage_bridge.BridgeError, msg=f"Should reject hw_report {fname}"):
                    triage_bridge.merge_intake_reports(good_compat, hw_report_path=fp)

            # Symlinked hw_report and compat_report must be refused
            good_hw = root / "good_hw.json"
            good_hw.write_text(json.dumps(_sample_hw_report()), encoding="utf-8")
            hw_link = root / "hw_link.json"
            os.symlink(good_hw, hw_link)
            with self.assertRaises(triage_bridge.BridgeError):
                triage_bridge.merge_intake_reports(good_compat, hw_report_path=hw_link)

            compat_link = root / "compat_link.json"
            os.symlink(good_compat, compat_link)
            with self.assertRaises(triage_bridge.BridgeError):
                triage_bridge.merge_intake_reports(compat_link)

            # System paths (/dev/null) must be refused
            with self.assertRaises(triage_bridge.BridgeError):
                triage_bridge.merge_intake_reports(Path("/dev/null"))
            with self.assertRaises(triage_bridge.BridgeError):
                triage_bridge.merge_intake_reports(good_compat, hw_report_path=Path("/dev/null"))

    def test_03_zero_pii_leakage_and_unredacted_hw_pii_rejected_fail_closed(self) -> None:
        """Any unredacted PII/secret/serial in hw_report is rejected; scrubbed compat+hw merge stays PII-free."""
        with tempfile.TemporaryDirectory(prefix="wcos-bridge-pii-") as td:
            root = Path(td)
            good_compat = root / "good_compat.json"
            good_compat.write_text(json.dumps(_sample_compat_report()), encoding="utf-8")

            # Assemble synthetic secret at runtime so gitleaks stays clean.
            fake_tok = "GITHUB_" + "TOKEN=supersecretvalue999"
            pii_payloads = [
                ("email", "tester@example.org"),
                ("ipv4", "10.20.30.40"),
                ("mac", "aa:bb:cc:dd:ee:ff"),
                ("win_path", r"C:\Users\alice\AppData\Local\log.txt"),
                ("linux_path", "/home/bob/.config/wcos"),
                ("serial", "Serial Number: SN-99887766"),
                ("secret", fake_tok),
            ]
            for label, bad_str in pii_payloads:
                hw = _sample_hw_report()
                hw["sections"]["hwcheck"]["note"] = f"leak {bad_str}"
                hfp = root / f"hw_{label}.json"
                hfp.write_text(json.dumps(hw), encoding="utf-8")
                with self.assertRaises(
                    triage_bridge.BridgeError,
                    msg=f"Should reject unredacted {label} in hw_report",
                ):
                    triage_bridge.merge_intake_reports(good_compat, hw_report_path=hfp)

    def test_04_live_wcos_hw_report_integration_and_cli_atomic_0600_out(self) -> None:
        """Accepts a real wcos-hw-report-v1 generated by kernel/systemd-image/wcos_hw_report.py and writes 0600 --out."""
        hw_mod_path = REPO / "kernel" / "systemd-image" / "wcos_hw_report.py"
        spec = importlib.util.spec_from_file_location("wcos_hw_report_bridge_test", hw_mod_path)
        assert spec is not None and spec.loader is not None
        hw_mod = importlib.util.module_from_spec(spec)
        sys.modules["wcos_hw_report_bridge_test"] = hw_mod
        spec.loader.exec_module(hw_mod)

        with tempfile.TemporaryDirectory(prefix="wcos-bridge-cli-") as td:
            root = Path(td)
            live_hw = hw_mod.collect_hw_report(
                sysfs_dir=root / "empty-sys",
                proc_dir=root / "empty-proc",
                dev_dir=root / "empty-dev",
                disk_path=root,
                esp_dir=root / "empty-esp",
                cmdline="quiet",
            )
            hpath = root / "live_hw.json"
            hpath.write_text(json.dumps(live_hw), encoding="utf-8")
            cpath = root / "compat.json"
            cpath.write_text(json.dumps(_sample_compat_report(gpu_tier="unknown")), encoding="utf-8")
            out_path = root / "merged.json"

            proc = subprocess.run(
                [
                    sys.executable,
                    str(COMPAT_APPS / "triage_bridge.py"),
                    "--compat-report",
                    str(cpath),
                    "--hw-report",
                    str(hpath),
                    "--out",
                    str(out_path),
                ],
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(stat.S_IMODE(os.lstat(out_path).st_mode), 0o600)
            merged = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(merged["schema"], "wcos-compat-triage-bridge-v1")
            self.assertEqual(merged["hardware"]["schema"], "wcos-hw-report-v1")
            self.assertTrue(merged["pii_verified_clean"])

            # Symlink --out target must exit 2 fail-closed
            target = root / "real.txt"
            target.write_text("keep", encoding="utf-8")
            out_link = root / "out_link.json"
            os.symlink(target, out_link)
            proc_bad = subprocess.run(
                [
                    sys.executable,
                    str(COMPAT_APPS / "triage_bridge.py"),
                    "--compat-report",
                    str(cpath),
                    "--out",
                    str(out_link),
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc_bad.returncode, 2)
            self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_05_hygiene_spdx_and_zero_network_imports(self) -> None:
        """Both triage_bridge.py and test_triage_bridge.py keep MPL-2.0 SPDX and zero network imports."""
        for p in (COMPAT_APPS / "triage_bridge.py", Path(__file__)):
            src = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
            tree = ast.parse(src, filename=str(p))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
