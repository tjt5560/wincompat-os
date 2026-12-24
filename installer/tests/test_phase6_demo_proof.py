#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit tests for installer/phase6_demo_proof.py and kernel/+installer/ SPDX coverage."""

from __future__ import annotations

import ast
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "installer"))
sys.path.insert(0, str(REPO_ROOT / "testing" / "phase6"))

import phase6_demo_proof as p6  # noqa: E402
import check_phase6_exits as c6  # noqa: E402

FORBIDDEN_NET_IMPORTS = {
    "socket",
    "urllib",
    "http",
    "requests",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "ssl",
    "aiohttp",
    "httpx",
}


class TestPhase6DemoProof(unittest.TestCase):
    def _write_sample_logs(self, tmp: pathlib.Path, *, fail_app: bool = False, app_id: str = "7zip-7zr-26.06") -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
        iso_log = tmp / "live-iso-boot.log"
        iso_log.write_text("Linux version 7.3.9-wcos\nWCOS-BOOT-OK\n", encoding="utf-8")
        wine_log = tmp / "wine-demo-kvm.log"
        status = "FAIL" if fail_app else "PASS"
        passed = 0 if fail_app else 2
        failed = 1 if fail_app else 0
        lines = [
            "PHASE6-DEMO-GUEST: uname=7.3.9-wcos uid=1001 wine=wine-10.0",
            "PHASE6-DEMO-NET: PASS offline loopback-only",
            "PHASE6-DEMO-WINEBOOT: PASS template-copy",
            f"PHASE6-DEMO-APP {app_id} {status} 500ms",
        ]
        if not fail_app:
            lines.append("PHASE6-DEMO-APP putty-0.85 PASS 4000ms")
        lines.extend([
            f"PHASE6-DEMO-SUMMARY: passed={passed} failed={failed}",
            "PHASE6-DEMO-DONE: rc=0",
        ])
        wine_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        meta = tmp / "run-meta.json"
        meta.write_text(
            json.dumps(
                {
                    "iso_sha256": "a" * 64,
                    "iso_boot_rc": 0,
                    "iso_boot_ms": 7000,
                    "kernel_version": "7.3.9",
                    "bzimage_sha256": "b" * 64,
                    "wine_boot_rc": 0,
                    "wine_boot_ms": 12000,
                }
            ),
            encoding="utf-8",
        )
        return iso_log, wine_log, meta

    def test_valid_logs_pass_check_phase6_exit2(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            iso_log, wine_log, meta = self._write_sample_logs(tmp)
            out = tmp / "phase6_demo_evidence.json"
            rc = p6.main(
                [
                    "--iso-log",
                    str(iso_log),
                    "--wine-log",
                    str(wine_log),
                    "--meta",
                    str(meta),
                    "--out",
                    str(out),
                ]
            )
            self.assertEqual(rc, 0)
            mode = stat.S_IMODE(out.stat().st_mode)
            self.assertEqual(mode, 0o600)
            ex2 = c6.check_exit2_demo(REPO_ROOT, out, dry_run=False)
            self.assertTrue(ex2["passed"], ex2)

    def test_failed_app_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            iso_log, wine_log, meta = self._write_sample_logs(tmp, fail_app=True)
            out = tmp / "phase6_demo_evidence.json"
            rc = p6.main(
                [
                    "--iso-log",
                    str(iso_log),
                    "--wine-log",
                    str(wine_log),
                    "--meta",
                    str(meta),
                    "--out",
                    str(out),
                ]
            )
            self.assertEqual(rc, 1)
            ex2 = c6.check_exit2_demo(REPO_ROOT, out, dry_run=False)
            self.assertFalse(ex2["passed"])

    def test_unknown_app_and_unsafe_paths_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            iso_log, wine_log, meta = self._write_sample_logs(tmp, app_id="unknown-unverified-app")
            with self.assertRaises(ValueError):
                p6.parse_demo_logs(iso_log_path=iso_log, wine_log_path=wine_log, meta_path=meta)

            link = tmp / "sym.log"
            link.symlink_to(iso_log)
            with self.assertRaises(ValueError):
                p6.parse_demo_logs(iso_log_path=link, wine_log_path=wine_log, meta_path=meta)

            with self.assertRaises(ValueError):
                p6.parse_demo_logs(iso_log_path=pathlib.Path("/dev/null"), wine_log_path=wine_log, meta_path=meta)

    def test_zero_network_imports(self) -> None:
        src = (REPO_ROOT / "installer" / "phase6_demo_proof.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & FORBIDDEN_NET_IMPORTS, set())

    def test_kernel_and_installer_spdx_headers(self) -> None:
        cp = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "kernel/", "installer/"],
            capture_output=True,
            text=True,
            check=True,
        )
        exts = {".py", ".sh", ".c", ".h", ".rs"}
        missing: list[str] = []
        for rel in cp.stdout.splitlines():
            p = REPO_ROOT / rel
            if p.suffix.lower() not in exts or not p.is_file():
                continue
            head = p.read_text(encoding="utf-8", errors="replace").splitlines()[:10]
            if not any("SPDX-License-Identifier:" in ln for ln in head):
                missing.append(rel)
        self.assertEqual(missing, [], f"Missing SPDX headers: {missing}")


if __name__ == "__main__":
    unittest.main()
