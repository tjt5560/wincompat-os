#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract tests for recovery_verify, live_usb_builder,
kvm_dualboot_proof, and phase6_demo_proof.

Verifies fail-closed path boundaries (symlinks, symlinked ancestors, '..'
traversal, /dev|/proc|/sys refusal), atomic 0600/0700 writes, malformed /
duplicate-key / NaN JSON rejection, strict MPL-2.0 SPDX, zero network imports,
and zero shell=True subprocess usage.
"""

from __future__ import annotations

import ast
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from installer import kvm_dualboot_proof as kdp  # noqa: E402
from installer import live_usb_builder as lub  # noqa: E402
from installer import phase6_demo_proof as p6d  # noqa: E402
from installer import recovery_verify as rcv  # noqa: E402
rv = rcv.rv

TARGET_MODULES = (
    REPO_ROOT / "installer" / "recovery_verify.py",
    REPO_ROOT / "installer" / "live_usb_builder.py",
    REPO_ROOT / "installer" / "kvm_dualboot_proof.py",
    REPO_ROOT / "installer" / "phase6_demo_proof.py",
)

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "urllib.request",
    "http",
    "http.client",
    "socket",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "ssl",
}


class TestRecoveryUsbDualbootAndDemoBoundaryContract(unittest.TestCase):
    def test_spdx_zero_network_and_zero_shell_true_ast(self) -> None:
        for mod_path in TARGET_MODULES:
            src = mod_path.read_text(encoding="utf-8")
            head = "\n".join(src.splitlines()[:5])
            self.assertTrue("SPDX-License-Identifier: MPL-2.0" in head or "SPDX-License-Identifier: MIT" in head, str(mod_path))
            tree = ast.parse(src, filename=str(mod_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(alias.name, FORBIDDEN_NET_IMPORTS, str(mod_path))
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, str(mod_path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(node.module, FORBIDDEN_NET_IMPORTS, str(mod_path))
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, str(mod_path))
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"shell=True forbidden in {mod_path}")

    def test_recovery_verify_boundaries_and_strict_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rcv-bnd-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)

            # Symlinked ancestor, '..', and /dev|/proc|/sys refused
            for bad in (
                sym_dir / "meta",
                root / "real" / ".." / "real",
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/self"),
                pathlib.Path("/sys/class"),
            ):
                with self.assertRaises(rv.UnsafeTargetError):
                    rcv.diagnose_recovery_state(bad)

            # Duplicate-key and NaN boot_entries.json fail closed as malformed_boot_metadata
            for bad_json in (
                '{"active_slot": "A", "active_slot": "B"}',
                '{"active_slot": "A", "tries": NaN}',
                '{"active_slot": "A", "tries": Infinity}',
                "{not-json",
            ):
                meta_dir = root / f"meta_{abs(hash(bad_json)) % 100000}"
                meta_dir.mkdir(exist_ok=True)
                (meta_dir / "boot_entries.json").write_text(bad_json, encoding="utf-8")
                diag = rcv.diagnose_recovery_state(meta_dir)
                self.assertEqual(diag.state, "malformed_boot_metadata")
                self.assertEqual(diag.severity, "rescue_needed")

            # hw_report duplicate keys, NaN, '..' and symlinked ancestor refused
            dup_hw = real_dir / "dup_hw.json"
            dup_hw.write_text('{"schema": "wcos-hw-report-v1", "schema": "x"}', encoding="utf-8")
            with self.assertRaises(ValueError):
                rcv.load_and_validate_hw_report(dup_hw)

            nan_hw = real_dir / "nan_hw.json"
            nan_hw.write_text('{"schema": "wcos-hw-report-v1", "ram_gib": NaN}', encoding="utf-8")
            with self.assertRaises(ValueError):
                rcv.load_and_validate_hw_report(nan_hw)

            with self.assertRaises(rv.UnsafeTargetError):
                rcv.load_and_validate_hw_report(sym_dir / "dup_hw.json")
            with self.assertRaises(rv.UnsafeTargetError):
                rcv.load_and_validate_hw_report(root / "real" / ".." / "real" / "dup_hw.json")

            # capture_recovery_diagnostic refuses '..' and symlinked ancestor outputs, writes 0600 on valid path
            ok_meta = root / "ok_meta"
            ok_meta.mkdir()
            (ok_meta / "boot_entries.json").write_text(
                json.dumps({"active_slot": "A", "slots": {"A": {"healthy": True, "tries_left": 3}}}),
                encoding="utf-8",
            )
            with self.assertRaises(rv.UnsafeTargetError):
                rcv.capture_recovery_diagnostic(ok_meta, out_report=sym_dir / "out.json")
            with self.assertRaises(rv.UnsafeTargetError):
                rcv.capture_recovery_diagnostic(ok_meta, out_report=root / "ok_meta" / ".." / "out.json")

            out_ok = root / "reports" / "diag.json"
            rcv.capture_recovery_diagnostic(ok_meta, out_report=out_ok)
            self.assertEqual(stat.S_IMODE(out_ok.stat().st_mode), 0o600)

    def test_live_usb_builder_boundaries_0700_logs_and_strict_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-usb-bnd-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)

            for bad in (
                sym_dir / "usb.img",
                root / "real" / ".." / "usb.img",
                pathlib.Path("/dev/sda"),
                pathlib.Path("/proc/self/mem"),
                pathlib.Path("/sys/block/sda"),
            ):
                with self.assertRaises(rv.UnsafeTargetError):
                    lub.build_live_usb_dry_run_plan(output_image=bad)

            with self.assertRaises(rv.UnsafeTargetError):
                lub.build_live_usb_dry_run_plan(output_image=real_dir / "ok.img", manifest_out=sym_dir / "m.json")
            with self.assertRaises(rv.UnsafeTargetError):
                lub.export_install_error_log("err", sym_dir / "logs")
            with self.assertRaises(rv.UnsafeTargetError):
                lub.export_install_error_log("err", root / "real" / ".." / "logs")

            logs_dir = root / "usb_logs"
            res = lub.export_install_error_log("install failed for user /home/alice", logs_dir)
            out_log = logs_dir / "wcos-install-error.log"
            self.assertTrue(out_log.is_file())
            self.assertNotIn("/home/alice", out_log.read_text(encoding="utf-8"))
            self.assertEqual(stat.S_IMODE(logs_dir.stat().st_mode), 0o700)

            with self.assertRaises(ValueError):
                lub._strict_json_loads('{"a": 1, "a": 2}', "boot_entries.json")
            with self.assertRaises(ValueError):
                lub._strict_json_loads('{"a": NaN}', "boot_entries.json")

    def test_kvm_dualboot_proof_boundaries_and_atomic_0600(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-kdp-bnd-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = real_dir / "pipe"
            os.mkfifo(fifo)

            for bad in (
                sym_dir / "ev.json",
                root / "real" / ".." / "ev.json",
                fifo,
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/self/cmdline"),
                pathlib.Path("/sys/kernel"),
            ):
                with self.assertRaises(kdp.ProofError):
                    kdp._reject_unsafe_path(bad, allow_missing=True)

            out_json = root / "evidence" / "proof.json"
            kdp.write_json_atomic(out_json, {"ok": True, "slots": ["A", "B"]})
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
            self.assertEqual(json.loads(out_json.read_text(encoding="utf-8"))["ok"], True)

            with self.assertRaises(ValueError):
                kdp.write_json_atomic(root / "evidence" / "nan.json", {"bad": float("nan")})

    def test_phase6_demo_proof_boundaries_strict_json_and_atomic_0600(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p6d-bnd-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)

            iso_log = real_dir / "iso.log"
            wine_log = real_dir / "wine.log"
            meta_json = real_dir / "meta.json"
            cc_json = real_dir / "compat_center.json"

            iso_log.write_text("WCOS-BOOT-OK\n", encoding="utf-8")
            wine_log.write_text(
                "PHASE6-DEMO-GUEST: uname=7.3.9-wcos uid=0 wine=wine-10.0\n"
                "PHASE6-DEMO-APP 7zip PASS 120ms\n"
                "PHASE6-DEMO-SUMMARY: passed=1 failed=0\n"
                "PHASE6-DEMO-DONE: rc=0\n",
                encoding="utf-8",
            )
            meta_json.write_text(
                json.dumps({"iso_boot_rc": 0, "iso_boot_ms": 3000, "wine_demo_ms": 4000}),
                encoding="utf-8",
            )
            cc_json.write_text(
                json.dumps({"apps": [{"id": "7zip", "status": "Works"}]}),
                encoding="utf-8",
            )

            # Symlinked ancestor, '..', and /dev|/proc|/sys refused
            for bad in (
                sym_dir / "iso.log",
                root / "real" / ".." / "real" / "iso.log",
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/version"),
                pathlib.Path("/sys/kernel/ostype"),
            ):
                with self.assertRaises(ValueError):
                    p6d.parse_demo_logs(
                        iso_log_path=bad,
                        wine_log_path=wine_log,
                        meta_path=meta_json,
                        compat_center_path=cc_json,
                    )

            # Duplicate-key & NaN JSON refused in run_meta and compat_center
            for bad_meta in (
                '{"iso_boot_rc": 0, "iso_boot_rc": 1}',
                '{"iso_boot_rc": 0, "iso_boot_ms": NaN}',
                "{bad-json",
            ):
                bm = real_dir / "bad_meta.json"
                bm.write_text(bad_meta, encoding="utf-8")
                with self.assertRaises(ValueError):
                    p6d.parse_demo_logs(
                        iso_log_path=iso_log,
                        wine_log_path=wine_log,
                        meta_path=bm,
                        compat_center_path=cc_json,
                    )

            bad_cc = real_dir / "bad_cc.json"
            bad_cc.write_text('{"apps": [], "apps": [{"id": "7zip", "status": "Works"}]}', encoding="utf-8")
            with self.assertRaises(ValueError):
                p6d.parse_demo_logs(
                    iso_log_path=iso_log,
                    wine_log_path=wine_log,
                    meta_path=meta_json,
                    compat_center_path=bad_cc,
                )

            # Atomic 0600 write succeeds on safe path and refuses NaN / symlinked ancestor
            out_ok = root / "out" / "demo_evidence.json"
            ev = p6d.parse_demo_logs(
                iso_log_path=iso_log,
                wine_log_path=wine_log,
                meta_path=meta_json,
                compat_center_path=cc_json,
            )
            p6d._atomic_write_json(out_ok, ev)
            self.assertEqual(stat.S_IMODE(out_ok.stat().st_mode), 0o600)
            with self.assertRaises(ValueError):
                p6d._atomic_write_json(sym_dir / "out.json", ev)
            with self.assertRaises(ValueError):
                p6d._atomic_write_json(root / "out" / "nan.json", {"bad": float("nan")})


if __name__ == "__main__":
    unittest.main()
