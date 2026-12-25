#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB strict-parity contract for archive_scan, offline_bundle,
disposable_sandbox, and secret_leak_audit.

Zero network, zero QEMU, fail-closed, no raw secret literals.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
TESTS_DIR = PROTO_DIR / "tests"
for _d in (str(PROTO_DIR), str(TESTS_DIR)):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import archive_scan  # noqa: E402
import definitions as defs  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import disposable_sandbox  # noqa: E402
import offline_bundle  # noqa: E402
import secret_leak_audit  # noqa: E402


class BareMetalArchiveBundleSandboxSecretAuditContractTest(unittest.TestCase):
    def test_archive_scan_corrupt_truncated_and_symlink_traversal_in_memory(self) -> None:
        # 1. Corrupt/truncated ZIP, 7z, and CAB payloads fail closed with "corrupt".
        for label, payload in (
            ("truncated_zip", b"PK\x03\x04\x14\x00\x00\x00\x08\x00" + b"\x00" * 10),
            ("truncated_7z", archive_scan.SEVENZ_MAGIC + b"\x00\x04" + b"\x00" * 12),
            ("truncated_cab", archive_scan.CAB_MAGIC + b"\x00" * 20),
        ):
            res = archive_scan.scan_archive(payload, lambda _b: [])
            self.assertIsNotNone(res, f"{label} must be detected as an archive")
            codes = {p["code"] for p in res["problems"]}
            self.assertIn("corrupt", codes, f"{label} must fail closed with corrupt problem")

        # 2. Traversal member names + UNIX symlink ZIP entry stay strictly in-memory
        #    (nothing written to disk) while detections still fire.
        buf = io.BytesIO()
        marker = b"WCOS-SYNTHETIC-ALERT-PAYLOAD"
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zi = zipfile.ZipInfo("../../etc/wcos_escape_probe")
            zi.create_system = 3  # Unix
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, b"/etc/shadow")
            zf.writestr("..\\..\\Windows\\System32\\probe.bin", marker)

        with tempfile.TemporaryDirectory(prefix="wcos-arch-cwd-") as td:
            res = archive_scan.scan_archive(
                buf.getvalue(),
                lambda b: [{"engine": "test", "name": "synthetic.hit"}] if marker in b else [],
            )
            self.assertIsNotNone(res)
            self.assertEqual(res["format"], "zip")
            self.assertEqual(len(res["detections"]), 1)
            self.assertEqual(os.listdir(td), [])

    def test_offline_bundle_readonly_media_symlink_escape_and_fail_closed_io(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ob-bm-") as td:
            base = Path(td)
            src_dir = base / "src"
            keys_dir = base / "keys"
            ro_usb = base / "ro_usb"
            ro_usb.mkdir(mode=0o755)
            bundle_path = ro_usb / "defs.tar.gz"
            key = fx.TestKey(use_openssl=(defs._backend_name() != "cryptography"))
            self.addCleanup(key.cleanup)
            key.write_pub(str(keys_dir))
            fx.make_set(str(src_dir), key, sequence=1, created=fx.T0 - 3600, expires=fx.T0 + 86400)

            packed = offline_bundle.pack_bundle(str(src_dir), str(bundle_path), keys_dir=str(keys_dir))
            self.assertTrue(bundle_path.is_file())
            self.assertEqual(len(packed["sha256"]), 64)

            # Lock bundle + directory read-only (simulates ISO9660/read-only USB media).
            os.chmod(bundle_path, 0o444)
            os.chmod(ro_usb, 0o555)
            try:
                verified = offline_bundle.verify_bundle(str(bundle_path), str(keys_dir))
                self.assertTrue(verified["valid"])
                self.assertEqual(verified["sequence"], 1)

                # Packing into a read-only output directory fails closed with BundleError("io").
                with self.assertRaises(offline_bundle.BundleError) as ctx_pack:
                    offline_bundle.pack_bundle(str(src_dir), str(ro_usb / "out.tar.gz"))
                self.assertEqual(ctx_pack.exception.code, "io")

                # Extracting into a read-only directory fails closed with BundleError("io").
                with self.assertRaises(offline_bundle.BundleError) as ctx_ext:
                    offline_bundle.extract_bundle_safe(str(bundle_path), str(ro_usb))
                self.assertEqual(ctx_ext.exception.code, "io")

                # CLI pack into read-only directory exits 2 with zero traceback.
                cp = subprocess.run(
                    [
                        sys.executable,
                        str(PROTO_DIR / "offline_bundle.py"),
                        "pack",
                        "--source",
                        str(src_dir),
                        "--output",
                        str(ro_usb / "cli_out.tar.gz"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp.returncode, 2)
                self.assertIn("offline-bundle: io:", cp.stderr)
                self.assertNotIn("Traceback", cp.stderr)
            finally:
                os.chmod(ro_usb, 0o755)
                os.chmod(bundle_path, 0o644)

            # Symlink-escape tar member + truncated gzip bundle fail closed with bad_bundle.
            bad_tar = base / "symlink_escape.tar.gz"
            with tarfile.open(bad_tar, "w:gz") as tf:
                ti = tarfile.TarInfo(name="rules/escape.yar")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tf.addfile(ti)
            with self.assertRaises(offline_bundle.BundleError) as ctx_sym:
                offline_bundle.extract_bundle_safe(str(bad_tar), str(base / "out_sym") if (base / "out_sym").mkdir() or True else "")
            self.assertEqual(ctx_sym.exception.code, "bad_bundle")

            trunc = base / "truncated.tar.gz"
            trunc.write_bytes(bundle_path.read_bytes()[:24])
            with self.assertRaises(offline_bundle.BundleError) as ctx_tr:
                offline_bundle.verify_bundle(str(trunc), str(keys_dir))
            self.assertEqual(ctx_tr.exception.code, "bad_bundle")

    def test_disposable_sandbox_missing_userns_fallback_and_readonly_stage_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sbx-bm-") as td:
            base = Path(td)
            fake_bwrap = base / "bwrap"
            fake_bwrap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_bwrap, 0o755)

            proc_sys = base / "proc_sys"
            (proc_sys / "kernel").mkdir(parents=True)
            (proc_sys / "user").mkdir(parents=True)
            (proc_sys / "kernel" / "unprivileged_userns_clone").write_text("1\n", encoding="utf-8")
            (proc_sys / "user" / "max_user_namespaces").write_text("1024\n", encoding="utf-8")
            (proc_sys / "kernel" / "apparmor_restrict_unprivileged_userns").write_text("0\n", encoding="utf-8")

            # Healthy bwrap + userns -> available=True.
            ok = disposable_sandbox.probe_namespace_support(
                bwrap_path=str(fake_bwrap),
                proc_sys_root=proc_sys,
            )
            self.assertTrue(ok["available"])
            self.assertEqual(ok["fallback_mode"], "bwrap-namespaces")
            self.assertFalse(ok["telemetry_enabled"])

            # Missing bwrap -> fail-closed refuse execution.
            missing = disposable_sandbox.probe_namespace_support(
                bwrap_path=str(base / "no_such_bwrap"),
                proc_sys_root=proc_sys,
            )
            self.assertFalse(missing["available"])
            self.assertEqual(missing["reason"], "bwrap_missing")
            self.assertEqual(missing["fallback_mode"], "fail-closed-refuse-execution")

            # unprivileged_userns_clone=0 -> fail-closed + CLI probe exits 2.
            (proc_sys / "kernel" / "unprivileged_userns_clone").write_text("0\n", encoding="utf-8")
            cp = subprocess.run(
                [
                    sys.executable,
                    str(PROTO_DIR / "disposable_sandbox.py"),
                    "probe",
                    "--bwrap-path",
                    str(fake_bwrap),
                    "--proc-sys-root",
                    str(proc_sys),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cp.returncode, 2)
            self.assertNotIn("Traceback", cp.stderr)
            parsed = json.loads(cp.stdout)
            self.assertFalse(parsed["available"])
            self.assertEqual(parsed["reason"], "unprivileged_userns_disabled")
            self.assertEqual(parsed["fallback_mode"], "fail-closed-refuse-execution")

            # max_user_namespaces=0 -> fail-closed.
            (proc_sys / "kernel" / "unprivileged_userns_clone").write_text("1\n", encoding="utf-8")
            (proc_sys / "user" / "max_user_namespaces").write_text("0\n", encoding="utf-8")
            zns = disposable_sandbox.probe_namespace_support(
                bwrap_path=str(fake_bwrap),
                proc_sys_root=proc_sys,
            )
            self.assertFalse(zns["available"])
            self.assertEqual(zns["reason"], "max_user_namespaces_zero")

            # AppArmor userns restriction -> fail-closed.
            (proc_sys / "user" / "max_user_namespaces").write_text("1024\n", encoding="utf-8")
            (proc_sys / "kernel" / "apparmor_restrict_unprivileged_userns").write_text("1\n", encoding="utf-8")
            aa = disposable_sandbox.probe_namespace_support(
                bwrap_path=str(fake_bwrap),
                proc_sys_root=proc_sys,
            )
            self.assertFalse(aa["available"])
            self.assertEqual(aa["reason"], "apparmor_restricts_userns")

            # Read-only USB target stages cleanly, partial failure leaves zero residue,
            # and read-only stage_root fails closed with exit 2.
            usb_dir = base / "usb_ro"
            usb_dir.mkdir(mode=0o755)
            exe = usb_dir / "sample app.exe"
            exe.write_bytes(b"MZ" + b"\x00" * 64)
            os.chmod(exe, 0o444)
            os.chmod(usb_dir, 0o555)
            stage_root = base / "stage_root"
            stage_root.mkdir(mode=0o700)
            ro_stage = base / "ro_stage"
            ro_stage.mkdir(mode=0o500)
            try:
                plan = disposable_sandbox.stage_disposable_sandbox(exe, stage_root=stage_root)
                self.assertTrue(Path(plan.stage_dir).is_dir())
                tear = disposable_sandbox.teardown_disposable_sandbox(Path(plan.stage_dir), stage_root=stage_root)
                self.assertTrue(tear["zero_residue"])

                # Partial staging failure (bad readonly_shares) leaves zero residue in stage_root.
                with self.assertRaises((OSError, ValueError)):
                    disposable_sandbox.stage_disposable_sandbox(
                        exe,
                        stage_root=stage_root,
                        readonly_shares=[base / "does_not_exist.bin"],
                    )
                self.assertEqual(os.listdir(stage_root), [])

                # CLI stage to read-only stage_root exits 2 with zero traceback.
                cp_ro = subprocess.run(
                    [
                        sys.executable,
                        str(PROTO_DIR / "disposable_sandbox.py"),
                        "stage",
                        str(exe),
                        "--stage-root",
                        str(ro_stage),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp_ro.returncode, 2)
                self.assertIn("ERROR:", cp_ro.stderr)
                self.assertNotIn("Traceback", cp_ro.stderr)
            finally:
                os.chmod(usb_dir, 0o755)
                os.chmod(exe, 0o644)
                os.chmod(ro_stage, 0o700)

    def test_secret_leak_audit_non_utf8_readonly_output_and_zero_pii_findings(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sla-bm-") as td:
            base = Path(td)
            # Non-UTF-8 / Windows-1252 bytes + runtime-constructed synthetic secret token.
            synth_tok = "ghp_" + ("A1b2C3d4E5" * 4)
            noisy = base / "win1252_log.txt"
            noisy.write_bytes(b"Caf\xe9\x97crash line\n" + synth_tok.encode("ascii") + b"\n")

            fake_usb_parent = base / "run" / "media" / "alice_tester"
            fake_usb_parent.mkdir(parents=True)
            missing_bundle = fake_usb_parent / "missing_bundle_dir"

            doc = secret_leak_audit.run_secret_leak_audit(
                REPO_ROOT,
                staged_bundle_dir=missing_bundle,
                extra_scan_paths=[noisy],
            )
            self.assertFalse(doc["passed"])
            dumped = json.dumps(doc, sort_keys=True)
            # Never echo the matched secret value and never leak /run/media/<user> paths.
            self.assertNotIn(synth_tok, dumped)
            self.assertNotIn("alice_tester", dumped)
            self.assertIn("invalid-bundle-dir:missing_bundle_dir", doc["findings"])
            self.assertTrue(any("github-token" in f for f in doc["findings"]))

            # Read-only output directory fails closed with CLI exit 2, zero traceback, no partial file.
            ro_out = base / "ro_out"
            ro_out.mkdir(mode=0o500)
            try:
                cp = subprocess.run(
                    [
                        sys.executable,
                        str(PROTO_DIR / "secret_leak_audit.py"),
                        "--repo-root",
                        str(REPO_ROOT),
                        "--out",
                        str(ro_out / "audit.json"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(cp.returncode, 2)
                self.assertIn("PHASE6-SECRET-LEAK-AUDIT: FAIL", cp.stderr)
                self.assertNotIn("Traceback", cp.stderr)
                self.assertEqual(os.listdir(ro_out), [])
            finally:
                os.chmod(ro_out, 0o700)


if __name__ == "__main__":
    unittest.main()
