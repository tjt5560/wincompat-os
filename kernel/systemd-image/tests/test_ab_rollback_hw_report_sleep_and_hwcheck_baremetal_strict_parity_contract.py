#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
wcos_ab_rollback.py, wcos_hw_report.py, wcos_sleep_check.py, and wcos-hwcheck.py."""

from __future__ import annotations

import json
import os
import pathlib
import py_compile
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
IMG_DIR = REPO / "kernel" / "systemd-image"
AB_ROLLBACK = IMG_DIR / "wcos_ab_rollback.py"
HW_REPORT = IMG_DIR / "wcos_hw_report.py"
SLEEP_CHECK = IMG_DIR / "wcos_sleep_check.py"
HWCHECK = IMG_DIR / "wcos-hwcheck.py"
MODULES = (AB_ROLLBACK, HW_REPORT, SLEEP_CHECK, HWCHECK)


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


class TestStaticSpdxAndSyntax(unittest.TestCase):
    def test_all_four_modules_have_mpl2_spdx_and_clean_syntax(self) -> None:
        for mod in MODULES:
            text = mod.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:400], str(mod))
            py_compile.compile(str(mod), doraise=True)


class TestAbRollbackFailClosed(unittest.TestCase):
    def test_readonly_ancestor_unreadable_entry_backslash_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ab-parity-") as td:
            root = pathlib.Path(td)
            ro = root / "ro_esp"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                res_ro = _run([
                    sys.executable, str(AB_ROLLBACK),
                    "--esp", str(ro / "nested" / "esp"),
                    "--state-file", str(ro / "nested" / "state.json"),
                    "rollback", "--confirm",
                ])
                self.assertNotEqual(res_ro.returncode, 0, res_ro.stdout + res_ro.stderr)
                self.assertFalse((ro / "nested").exists(), "must not create dirs under 0o555 ancestor")
                self.assertEqual(list(ro.iterdir()), [], "must not leave .tmp residue under 0o555 dir")
            finally:
                os.chmod(ro, 0o755)

            # 0o000 unreadable loader.conf refused cleanly
            esp = root / "esp"
            (esp / "loader" / "entries").mkdir(parents=True)
            loader_conf = esp / "loader" / "loader.conf"
            loader_conf.write_text("default wcos-slot-a.conf\n", encoding="utf-8")
            os.chmod(loader_conf, 0o000)
            try:
                res_unr = _run([
                    sys.executable, str(AB_ROLLBACK),
                    "--esp", str(esp),
                    "--state-file", str(root / "state.json"),
                    "status",
                ])
                self.assertNotEqual(res_unr.returncode, 0, res_unr.stdout + res_unr.stderr)
            finally:
                os.chmod(loader_conf, 0o644)

            # Backslash traversal + Windows/macOS/Linux PII scrubbing
            for bad in (
                r"C:\Users\SecretBob\..\esp",
                "/Users/SecretAlice/..\\esp",
                "/home/SecretCarol/..\\esp",
            ):
                res_t = _run([
                    sys.executable, str(AB_ROLLBACK),
                    "--esp", bad,
                    "--state-file", str(root / "state.json"),
                    "status",
                ])
                self.assertNotEqual(res_t.returncode, 0, res_t.stdout + res_t.stderr)
                combined = res_t.stdout + res_t.stderr
                for leak in ("SecretBob", "SecretAlice", "SecretCarol"):
                    self.assertNotIn(leak, combined)


class TestHwReportFailClosed(unittest.TestCase):
    def test_readonly_outdir_unreadable_manifest_backslash_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwrep-parity-") as td:
            root = pathlib.Path(td)
            ro = root / "ro_out"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                res_ro = _run([
                    sys.executable, str(HW_REPORT),
                    "--out", str(ro / "nested" / "report.json"),
                ])
                self.assertNotEqual(res_ro.returncode, 0, res_ro.stdout + res_ro.stderr)
                self.assertFalse((ro / "nested").exists(), "must not create dirs under 0o555 ancestor")
                self.assertEqual(list(ro.iterdir()), [], "must not leave .tmp residue under 0o555 dir")
            finally:
                os.chmod(ro, 0o755)

            # 0o000 unreadable firmware manifest fails closed to present=False
            manifest = root / "firmware-manifest.json"
            manifest.write_text('{"schema": "wcos-fw-1"}\n', encoding="utf-8")
            os.chmod(manifest, 0o000)
            try:
                out_json = root / "out.json"
                res_m = _run([
                    sys.executable, str(HW_REPORT),
                    "--firmware-manifest", str(manifest),
                    "--out", str(out_json),
                ])
                self.assertEqual(res_m.returncode, 0, res_m.stdout + res_m.stderr)
                doc = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertFalse(doc["sections"]["firmware"]["present"])
            finally:
                os.chmod(manifest, 0o644)

            # Backslash traversal + PII scrubbing
            for bad in (
                r"C:\Users\SecretBob\..\report.json",
                "/Users/SecretAlice/..\\report.json",
                "/home/SecretCarol/..\\report.json",
            ):
                res_t = _run([
                    sys.executable, str(HW_REPORT),
                    "--out", bad,
                ])
                self.assertNotEqual(res_t.returncode, 0, res_t.stdout + res_t.stderr)
                combined = res_t.stdout + res_t.stderr
                for leak in ("SecretBob", "SecretAlice", "SecretCarol"):
                    self.assertNotIn(leak, combined)


class TestSleepCheckFailClosed(unittest.TestCase):
    def test_unreadable_sysfs_backslash_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sleep-parity-") as td:
            root = pathlib.Path(td)
            sysfs = root / "sys"
            (sysfs / "power").mkdir(parents=True)
            state = sysfs / "power" / "state"
            state.write_text("freeze mem\n", encoding="utf-8")
            os.chmod(state, 0o000)
            try:
                res = _run([
                    sys.executable, str(SLEEP_CHECK),
                    "--sysfs-root", str(sysfs),
                    "--json", "probe",
                ])
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                doc = json.loads(res.stdout)
                self.assertEqual(doc["power_states"], [])
            finally:
                os.chmod(state, 0o644)

            for bad in (
                r"C:\Users\SecretBob\..\sys",
                "/Users/SecretAlice/..\\sys",
                "/home/SecretCarol/..\\sys",
            ):
                res_t = _run([
                    sys.executable, str(SLEEP_CHECK),
                    "--sysfs-root", bad,
                    "probe",
                ])
                self.assertNotEqual(res_t.returncode, 0, res_t.stdout + res_t.stderr)
                combined = res_t.stdout + res_t.stderr
                for leak in ("SecretBob", "SecretAlice", "SecretCarol"):
                    self.assertNotIn(leak, combined)


class TestHwcheckFailClosed(unittest.TestCase):
    def test_unreadable_proc_backslash_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwcheck-parity-") as td:
            root = pathlib.Path(td)
            sysfs = root / "sys"
            proc = root / "proc"
            dev = root / "dev"
            sysfs.mkdir()
            proc.mkdir()
            dev.mkdir()
            cpuinfo = proc / "cpuinfo"
            cpuinfo.write_text("flags : sse4_2\n", encoding="utf-8")
            os.chmod(cpuinfo, 0o000)
            try:
                res = _run([
                    sys.executable, str(HWCHECK),
                    "--sysfs", str(sysfs),
                    "--proc", str(proc),
                    "--dev", str(dev),
                    "--disk-path", str(root),
                    "--json",
                ])
                # Unreadable cpuinfo fails closed cleanly (no traceback)
                self.assertNotIn("Traceback", res.stderr)
                doc = json.loads(res.stdout)
                self.assertEqual(doc["cpu"].get("flags_found", []), [])
            finally:
                os.chmod(cpuinfo, 0o644)

            for bad in (
                r"C:\Users\SecretBob\..\sys",
                "/Users/SecretAlice/..\\sys",
                "/home/SecretCarol/..\\sys",
            ):
                res_t = _run([
                    sys.executable, str(HWCHECK),
                    "--sysfs", bad,
                    "--proc", str(proc),
                    "--dev", str(dev),
                    "--disk-path", str(root),
                ])
                self.assertNotEqual(res_t.returncode, 0, res_t.stdout + res_t.stderr)
                combined = res_t.stdout + res_t.stderr
                for leak in ("SecretBob", "SecretAlice", "SecretCarol"):
                    self.assertNotIn(leak, combined)


if __name__ == "__main__":
    unittest.main()
