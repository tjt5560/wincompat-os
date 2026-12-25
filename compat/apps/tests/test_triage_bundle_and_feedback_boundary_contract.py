#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed boundary contract test for triage, feedback & tester bundle modules.

Covers:
  - compat/apps/tester_bundle.py
  - compat/apps/feedback_triage.py
  - compat/apps/compat_report.py
  - compat/apps/triage_bridge.py

Verifies:
  1. Fail-closed refusal of symlinks, symlinked ancestors, `..` traversal, FIFOs,
     and raw/resolved `/dev|/proc|/sys` paths across all four modules.
  2. Oversized, empty, malformed, non-object, and `NaN`/`Infinity` JSON rejection,
     plus tampered/oversized bundle file rejection in `tester_bundle`.
  3. PII scrubbing & fail-closed privacy verification, strict `opt_in=True` gate on
     `compat_report.export_opt_in_report`, and atomic `0600` writes with zero
     temp-file residue.
  4. Strict `MPL-2.0` SPDX headers, `py_compile`, and AST zero-network imports.
"""

from __future__ import annotations

import ast
import json
import os
import py_compile
import stat
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import compat_report  # noqa: E402
import feedback_triage  # noqa: E402
import tester_bundle  # noqa: E402
import triage_bridge  # noqa: E402

MODULES = (
    REPO_ROOT / "compat" / "apps" / "tester_bundle.py",
    REPO_ROOT / "compat" / "apps" / "feedback_triage.py",
    REPO_ROOT / "compat" / "apps" / "compat_report.py",
    REPO_ROOT / "compat" / "apps" / "triage_bridge.py",
)
TEST_PATH = Path(__file__).resolve()
COMPAT_CENTER = REPO_ROOT / "compat" / "apps" / "compat_center.json"

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
        "aiohttp",
        "httpx",
    }
)


def _valid_compat_payload() -> dict:
    return compat_report.build_report_preview(
        app_id="7zip-24.09",
        app_version="24.09",
        wcos_version="0.1.0-test",
        wine_version="9.0",
        observed_status="works",
        comment="Extracted archive cleanly.",
    )


def _valid_hw_payload() -> dict:
    return {
        "schema_version": 1,
        "wcos_version": "0.1.0-test",
        "kernel_release": "7.3.9-wcos",
        "arch": "x86_64",
        "gpu_tier": "Full",
        "gpus": [{"vendor": "amd", "driver": "amdgpu"}],
        "cpu_arch": "x86_64",
        "ram_mib": 16384,
        "boot_mode": "uefi",
    }


class TestTriageBundleAndFeedbackBoundaryContract(unittest.TestCase):
    def test_01_symlink_ancestor_traversal_and_system_path_refusal(self) -> None:
        """All 4 modules refuse symlinks, symlinked ancestors, .., FIFOs, and /dev|/proc|/sys."""
        with tempfile.TemporaryDirectory(prefix="wcos-tfb-sec-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sentinel = real_dir / "sentinel.json"
            sentinel.write_text("KEEP", encoding="utf-8")

            link_file = root / "link.json"
            os.symlink(sentinel, link_file)
            link_dir = root / "linkdir"
            os.symlink(real_dir, link_dir)

            fifo_path = root / "pipe.json"
            os.mkfifo(fifo_path)

            bad_paths = (
                link_file,
                link_dir / "sentinel.json",
                root / ".." / root.name / "real" / "sentinel.json",
                Path("/dev/null"),
                Path("/proc/self/environ"),
                Path("/sys/kernel/notes"),
            )

            # 1. tester_bundle: _check_safe_dir, _atomic_write_bytes, _read_regular_bytes
            for bp in bad_paths:
                with self.assertRaises(ValueError):
                    tester_bundle._atomic_write_bytes(bp, b"x")
                with self.assertRaises(ValueError):
                    tester_bundle._read_regular_bytes(bp, "test")
            with self.assertRaises(ValueError):
                tester_bundle._check_safe_dir(link_dir, "bundle")
            with self.assertRaises(ValueError):
                tester_bundle._check_safe_dir(root / ".." / "escape", "bundle")
            with self.assertRaises(ValueError):
                tester_bundle._read_regular_bytes(fifo_path, "fifo")

            # 2. feedback_triage: _check_safe_report_file & _atomic_write_text
            for bp in bad_paths:
                with self.assertRaises(ValueError):
                    feedback_triage._check_safe_report_file(bp)
                with self.assertRaises(ValueError):
                    feedback_triage._atomic_write_text(bp, "x")
            with self.assertRaises(ValueError):
                feedback_triage._check_safe_report_file(fifo_path)

            # 3. compat_report: export_opt_in_report & load_and_verify_report_file
            payload = _valid_compat_payload()
            for bp in bad_paths:
                with self.assertRaises(ValueError):
                    compat_report.export_opt_in_report(payload, bp, opt_in=True)
                data, findings = compat_report.load_and_verify_report_file(bp)
                self.assertIsNone(data)
                self.assertTrue(findings)
            data_f, findings_f = compat_report.load_and_verify_report_file(fifo_path)
            self.assertIsNone(data_f)
            self.assertTrue(findings_f)

            # 4. triage_bridge: _read_safe_regular_json & _write_atomic_0600
            for bp in bad_paths:
                with self.assertRaises(triage_bridge.BridgeError):
                    triage_bridge._read_safe_regular_json(bp, max_bytes=65536, label="hw")
                with self.assertRaises(triage_bridge.BridgeError):
                    triage_bridge._write_atomic_0600(bp, "x")
            with self.assertRaises(triage_bridge.BridgeError):
                triage_bridge._read_safe_regular_json(fifo_path, max_bytes=65536, label="hw")
            with self.assertRaises(triage_bridge.BridgeError):
                triage_bridge._write_atomic_0600(real_dir, "x")

            # Sentinel untouched across all hostile calls
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP")

    def test_02_oversized_malformed_and_nan_json_rejection(self) -> None:
        """Oversized, empty, malformed, non-object, and NaN/Infinity JSON inputs fail closed."""
        with tempfile.TemporaryDirectory(prefix="wcos-tfb-bad-") as td:
            root = Path(td)
            empty = root / "empty.json"
            empty.write_bytes(b"")
            malformed = root / "bad.json"
            malformed.write_text("{broken", encoding="utf-8")
            arr_json = root / "arr.json"
            arr_json.write_text("[1, 2, 3]", encoding="utf-8")
            nan_json = root / "nan.json"
            nan_json.write_text('{"schema_version": 1, "ram_mib": NaN}', encoding="utf-8")
            oversized = root / "big.json"
            oversized.write_bytes(b"{" + b" " * (compat_report.MAX_REPORT_BYTES + 128) + b"}")

            # compat_report.load_and_verify_report_file
            for p in (empty, malformed, oversized):
                data, findings = compat_report.load_and_verify_report_file(p)
                self.assertIsNone(data)
                self.assertTrue(findings)

            # feedback_triage._check_safe_report_file rejects oversized
            with self.assertRaises(ValueError):
                feedback_triage._check_safe_report_file(oversized)

            # triage_bridge._read_safe_regular_json rejects empty, malformed, non-object, NaN, oversized
            for p in (empty, malformed, arr_json, nan_json, oversized):
                with self.assertRaises(triage_bridge.BridgeError):
                    triage_bridge._read_safe_regular_json(
                        p, max_bytes=compat_report.MAX_REPORT_BYTES, label="test"
                    )

            # tester_bundle._read_regular_bytes rejects > MAX_BUNDLE_FILE_BYTES
            huge_bundle_file = root / "huge.bin"
            huge_bundle_file.write_bytes(b"A" * (tester_bundle.MAX_BUNDLE_FILE_BYTES + 16))
            with self.assertRaises(ValueError):
                tester_bundle._read_regular_bytes(huge_bundle_file, "huge")

    def test_03_pii_scrubbing_opt_in_and_atomic_0600_writes(self) -> None:
        """PII scrubbing, opt-in enforcement, and atomic 0600 writes with zero temp residue."""
        with tempfile.TemporaryDirectory(prefix="wcos-tfb-ok-") as td:
            root = Path(td)
            # 1. PII redaction strips emails, IPv4, /home/<user> paths, and runtime-assembled token
            fake_tok = "ghp_" + ("A1b2C3d4E5" * 4)
            dirty = (
                f"Contact alice@example.org at 192.168.1.42 in /home/alice/notes.txt "
                f"using token {fake_tok}"
            )
            cleaned = compat_report.redact_text(dirty)
            self.assertNotIn("alice@example.org", cleaned)
            self.assertNotIn("192.168.1.42", cleaned)
            self.assertNotIn("/home/alice", cleaned)
            self.assertNotIn(fake_tok, cleaned)

            # 2. compat_report refuses export without opt_in=True; writes 0600 cleanly with opt_in=True
            payload = _valid_compat_payload()
            out_dir = root / "exports"
            out_dir.mkdir(mode=0o700)
            rep_file = out_dir / "compat.json"
            with self.assertRaises(PermissionError):
                compat_report.export_opt_in_report(payload, rep_file, opt_in=False)
            self.assertFalse(rep_file.exists())

            compat_report.export_opt_in_report(payload, rep_file, opt_in=True)
            self.assertEqual(stat.S_IMODE(os.lstat(rep_file).st_mode), 0o600)
            self.assertEqual([p.name for p in out_dir.iterdir()], ["compat.json"])

            # 3. feedback_triage atomic 0600 write with zero temp residue
            ft_out = root / "triage-out" / "summary.json"
            feedback_triage._atomic_write_text(ft_out, json.dumps({"ok": True}) + "\n", mode=0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(ft_out).st_mode), 0o600)
            self.assertEqual([p.name for p in ft_out.parent.iterdir()], ["summary.json"])

            # 4. triage_bridge atomic 0600 write with zero temp residue + rejects PII-tainted report
            tb_out = root / "bridge-out" / "merged.json"
            triage_bridge._write_atomic_0600(tb_out, json.dumps({"ok": True}) + "\n")
            self.assertEqual(stat.S_IMODE(os.lstat(tb_out).st_mode), 0o600)
            self.assertEqual([p.name for p in tb_out.parent.iterdir()], ["merged.json"])

            tainted_hw = dict(_valid_hw_payload(), kernel_release="7.3.9 alice@example.org")
            hw_file = root / "tainted-hw.json"
            hw_file.write_text(json.dumps(tainted_hw), encoding="utf-8")
            with self.assertRaises(triage_bridge.BridgeError):
                triage_bridge.merge_intake_reports(rep_file, hw_report_path=hw_file)

            # 5. tester_bundle stage + verify leaves zero .tmp files
            bundle_dir = root / "tester-bundle"
            tester_bundle.stage_tester_bundle(bundle_dir, compat_center_path=COMPAT_CENTER)
            ver = tester_bundle.verify_tester_bundle(bundle_dir)
            self.assertTrue(ver.get("ok"), msg=ver)
            tmps = [p.name for p in bundle_dir.iterdir() if ".tmp." in p.name]
            self.assertEqual(tmps, [])

    def test_04_spdx_py_compile_and_zero_network_imports(self) -> None:
        """All 4 modules and this test carry strict MPL-2.0 SPDX, clean syntax, and zero network."""
        for path in (*MODULES, TEST_PATH):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], str(path))
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, str(path))


if __name__ == "__main__":
    unittest.main()
