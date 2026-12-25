#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed boundary contract test for archive-scan hook, app-receipts & status.

Covers ``archive_scan.py``, ``archive_scan_hook.py``, ``app_receipts.py``,
``security_center_status.py``, and ``privacy_indicators.py``:
1. Zip-slip, symlink, and decompression-bomb refusal (in-memory & scan-before-open hook).
2. Tampered-receipt rejection, PII/token redaction, ``0700``/non-world-readable permissions,
   and symlink + ``/dev|/proc|/sys`` refusal in ``app_receipts.py``.
3. Offline fail-closed status reporting, ``telemetry_enabled: false``, ``0600`` snapshot
   permissions, and symlink/system-path socket & file refusal in ``security_center_status.py``
   and ``privacy_indicators.py``.
4. Strict ``MPL-2.0`` SPDX headers and zero remote-network imports.
"""
from __future__ import annotations

import ast
import io
import json
import os
import shutil
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent

for p in (str(SCANNER_DIR), str(TESTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import app_receipts as ar  # noqa: E402
import archive_scan as ascan  # noqa: E402
import archive_scan_hook as ahook  # noqa: E402
import privacy_indicators as pi  # noqa: E402
import security_center_status as scs  # noqa: E402

FORBIDDEN_REMOTE_NET_MODULES = frozenset({
    "http",
    "urllib",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
})


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


def _make_zip_bytes(entries: list[tuple[str, bytes, int]], compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress) as zf:
        for name, data, ext_attr in entries:
            zi = zipfile.ZipInfo(name)
            zi.compress_type = compress
            if ext_attr:
                zi.external_attr = ext_attr
            zf.writestr(zi, data)
    return buf.getvalue()


class ArchiveHookReceiptsAndStatusBoundaryContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-arch-stat-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_archive_zip_slip_symlink_and_decompression_bomb_refusal(self) -> None:
        # 1. In-memory archive_scan enforces decompression-bomb ratio/expanded & depth limits.
        bomb_zip = _make_zip_bytes([("zeros.bin", b"\x00" * (256 * 1024), 0)])
        tight = ascan.Limits(max_total_expanded=64 * 1024, max_ratio=20, ratio_floor=1024)
        res = ascan.scan_archive(bomb_zip, lambda _b: [], limits=tight)
        self.assertIsNotNone(res)
        codes = {p["code"] for p in res["problems"]}
        self.assertTrue(codes & {"limit_ratio", "limit_expanded"}, f"expected limit_* code, got {codes}")

        # Nested zip exceeds max_depth=1.
        inner = _make_zip_bytes([("leaf.txt", b"hello", 0)])
        mid = _make_zip_bytes([("inner.zip", inner, 0)])
        outer = _make_zip_bytes([("mid.zip", mid, 0)])
        res_depth = ascan.scan_archive(outer, lambda _b: [], limits=ascan.Limits(max_depth=1))
        self.assertIsNotNone(res_depth)
        self.assertIn("limit_depth", {p["code"] for p in res_depth["problems"]})

        # 2. archive_scan_hook rejects zip-slip, drive prefixes, NUL bytes, symlinks & bombs.
        for bad_name in ("../escape.txt", "/etc/passwd", "a/../../escape.txt", "C:evil.txt", "C:/evil.txt", "a\x00b"):
            with self.assertRaises(ValueError, msg=bad_name):
                ahook.validate_member_name(bad_name)

        # Symlink member in zip rejected.
        sym_zip = self.tmp / "sym.zip"
        sym_zip.write_bytes(_make_zip_bytes([("link.txt", b"/etc/passwd", (stat.S_IFLNK | 0o777) << 16)]))
        with self.assertRaises(ValueError):
            ahook.inspect_archive_readonly(sym_zip)

        # Zip-bomb (> 100:1 ratio) rejected by inspect_archive_readonly.
        ratio_zip = self.tmp / "bomb.zip"
        ratio_zip.write_bytes(_make_zip_bytes([("bomb.bin", b"\x00" * (2 * 1024 * 1024), 0)]))
        with self.assertRaises(ValueError):
            ahook.inspect_archive_readonly(ratio_zip)

        # Symlink & FIFO members in tar rejected.
        bad_tar = self.tmp / "sym.tar"
        with tarfile.open(bad_tar, "w") as tf:
            ti = tarfile.TarInfo("evil_link")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        with self.assertRaises(ValueError):
            ahook.inspect_archive_readonly(bad_tar)

        # Symlinked archive, symlinked parent dir, and /dev/null refused.
        good_zip = self.tmp / "good.zip"
        good_zip.write_bytes(_make_zip_bytes([("docs/readme.txt", b"safe content", 0)]))
        link_zip = self.tmp / "link.zip"
        link_zip.symlink_to(good_zip)
        with self.assertRaises(ValueError):
            ahook.inspect_archive_readonly(link_zip)
        with self.assertRaises(ValueError):
            ahook.inspect_archive_readonly(Path("/dev/null"))

        # extract_and_scan_member creates 0700 staging + 0400 file, purges on non-clean verdict.
        staging = self.tmp / "staging"
        with self.assertRaises(PermissionError):
            ahook.extract_and_scan_member(
                good_zip,
                "docs/readme.txt",
                staging_root=staging,
                scanner_fn=lambda _p: "malicious",
            )
        self.assertEqual(list(staging.iterdir()), [], "blocked member staging dir must be purged")

        ok = ahook.extract_and_scan_member(
            good_zip,
            "docs/readme.txt",
            staging_root=staging,
            scanner_fn=lambda _p: "clean",
        )
        extracted = Path(ok["extracted_path"])
        self.assertEqual(stat.S_IMODE(extracted.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(extracted.stat().st_mode), 0o400)
        os.chmod(extracted, 0o600)

        # Symlinked staging_root refused.
        link_stage = self.tmp / "link-stage"
        link_stage.symlink_to(staging)
        with self.assertRaises(ValueError):
            ahook.extract_and_scan_member(good_zip, "docs/readme.txt", staging_root=link_stage, scanner_fn=lambda _p: "clean")

    def test_app_receipts_tampered_rejection_permissions_and_symlinks(self) -> None:
        base = ar.build_receipt(
            app_id="demo-app",
            app_name="Demo App",
            event_type="scan_verdict",
            resource="app.exe",
            outcome="clean",
            summary="Scanned /home/alice/file.exe for alice@example.test " + ("ghp_" + "AbCdEf0123456789"),
            timestamp_unix=1766600000,
        )
        self.assertFalse(base["telemetry_enabled"])
        self.assertNotIn("/home/alice", base["summary"])
        self.assertNotIn("alice@example.test", base["summary"])
        self.assertNotIn("AbCdEf0123456789", base["summary"])

        # Tampered receipts rejected fail-closed.
        tampered_cases = [
            {**base, "telemetry_enabled": True},
            {**base, "timestamp_unix": True},
            {**base, "timestamp_unix": -5},
            {**base, "event_type": "keystroke_capture"},
            {**base, "outcome": "uploaded"},
            {**base, "app_id": "../escape"},
            {**base, "summary": 12345},
            {**base, "injected": "evil"},
        ]
        rpath = self.tmp / "receipts-dir" / "receipts.jsonl"
        for bad in tampered_cases:
            self.assertTrue(ar.validate_receipt(bad), f"expected validation error for {bad!r}")
            with self.assertRaises(ValueError):
                ar.append_receipt(rpath, bad)

        # Valid write creates 0700 parent dir and non-world-readable 0640 file.
        ar.append_receipt(rpath, base)
        self.assertEqual(stat.S_IMODE(rpath.parent.stat().st_mode), 0o700)
        mode = stat.S_IMODE(rpath.stat().st_mode)
        self.assertEqual(mode & 0o007, 0, f"receipts file must not be world-accessible: {oct(mode)}")

        # Tampered line appended directly to disk is ignored by query_receipts.
        with open(rpath, "ab") as f:
            f.write(b'{"schema":"wcos-app-receipt-v1","telemetry_enabled":true}\n')
            f.write(b"not-json\n")
        rows = ar.query_receipts(rpath)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["app_id"], "demo-app")

        # Symlinks and /dev|/proc|/sys paths refused without touching sentinel.
        sentinel = self.tmp / "sentinel.txt"
        sentinel.write_text("KEEP", encoding="utf-8")
        sym_file = self.tmp / "sym-receipts.jsonl"
        sym_file.symlink_to(sentinel)
        with self.assertRaises(ValueError):
            ar.append_receipt(sym_file, base)
        with self.assertRaises(ValueError):
            ar.clear_receipts(sym_file)
        with self.assertRaises(ValueError):
            ar.append_receipt(Path("/dev/null"), base)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP")

    def test_security_center_and_privacy_indicators_offline_fail_closed(self) -> None:
        # 1. security_center_status fails closed on missing/symlinked/malformed inputs.
        st = scs.build_status(
            broker_status_path=str(self.tmp / "missing-broker.json"),
            defs_dir=str(self.tmp / "missing-defs"),
            quarantine_dir=str(self.tmp / "missing-quar"),
            alerts_log_path=str(self.tmp / "missing-alerts.jsonl"),
        )
        self.assertEqual(st["schema"], scs.SCHEMA_NAME)
        self.assertIs(st["telemetry_enabled"], False)
        self.assertEqual(st["overall"], "degraded")
        self.assertTrue(st["protection"]["degraded"])
        self.assertTrue(st["protection"]["fail_closed"])

        real_broker = self.tmp / "broker.json"
        real_broker.write_text('{"state":"ready","degraded":false,"fail_closed":true}\n', encoding="utf-8")
        sym_broker = self.tmp / "sym-broker.json"
        sym_broker.symlink_to(real_broker)
        prot_sym = scs.summarize_protection(broker_status_path=str(sym_broker))
        self.assertTrue(prot_sym["degraded"])
        self.assertEqual(prot_sym["degraded_reason"], "broker_status_unreadable")

        nan_broker = self.tmp / "nan-broker.json"
        nan_broker.write_text('{"state":"ready","score":NaN}\n', encoding="utf-8")
        prot_nan = scs.summarize_protection(broker_status_path=str(nan_broker))
        self.assertTrue(prot_nan["degraded"])
        self.assertEqual(prot_nan["degraded_reason"], "broker_status_invalid")

        # 2. privacy_indicators fails closed, sets telemetry_enabled=false, enforces 0600 & symlink refusal.
        sym_pw = self.tmp / "sym-pw.json"
        sym_pw.symlink_to(real_broker)
        pw_res = pi.probe_pipewire(sym_pw)
        self.assertEqual(pw_res.status, "degraded")

        portal_res = pi.probe_portal_sessions(self.tmp / "missing-portal-dir")
        snap = pi.build_snapshot(pw_res, portal_res)
        self.assertEqual(snap["schema"], pi.SCHEMA_ID)
        self.assertIs(snap["telemetry_enabled"], False)
        self.assertEqual(pi.validate_snapshot(snap), [])

        snap_out = self.tmp / "priv-state" / "indicators.json"
        pi.write_snapshot_atomic(snap_out, snap, mode=0o600)
        self.assertEqual(stat.S_IMODE(snap_out.stat().st_mode), 0o600)

        sentinel = self.tmp / "priv-sentinel.txt"
        sentinel.write_text("KEEP", encoding="utf-8")
        sym_out = self.tmp / "sym-out.json"
        sym_out.symlink_to(sentinel)
        with self.assertRaises(ValueError):
            pi.write_snapshot_atomic(sym_out, snap)
        with self.assertRaises(ValueError):
            pi.write_snapshot_atomic(Path("/dev/null"), snap)

        sym_sock = self.tmp / "sym.sock"
        sym_sock.symlink_to(sentinel)
        with self.assertRaises(ValueError):
            pi.serve_unix_snapshot(sym_sock, snap)
        with self.assertRaises(ValueError):
            pi.serve_unix_snapshot(sentinel, snap)
        link_dir = self.tmp / "link-dir"
        link_dir.symlink_to(snap_out.parent)
        with self.assertRaises(ValueError):
            pi.serve_unix_snapshot(link_dir / "priv.sock", snap)
        self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP")

    def test_spdx_and_zero_network_invariants(self) -> None:
        targets = [
            SCANNER_DIR / "archive_scan.py",
            SCANNER_DIR / "archive_scan_hook.py",
            SCANNER_DIR / "app_receipts.py",
            SCANNER_DIR / "security_center_status.py",
            SCANNER_DIR / "privacy_indicators.py",
            Path(__file__).resolve(),
        ]
        for path in targets:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            bad = _imported_roots(path) & FORBIDDEN_REMOTE_NET_MODULES
            self.assertEqual(bad, set(), f"unexpected remote-network imports in {path}: {sorted(bad)}")

        for name in ("archive_scan.py", "archive_scan_hook.py", "app_receipts.py", "security_center_status.py"):
            self.assertNotIn("socket", _imported_roots(SCANNER_DIR / name), f"unexpected socket import in {name}")

        pi_src = (SCANNER_DIR / "privacy_indicators.py").read_text(encoding="utf-8")
        self.assertNotIn("AF_INET", pi_src)


if __name__ == "__main__":
    unittest.main()
