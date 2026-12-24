#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Phase 6 Areas 2 & 5 test: quarantine restore & archive-scan bounds (ADR-0006 #1).

Verifies:
1. Bounded archive-scan fail-closed limits in archive_scan.py: zip-bomb compression
   ratio (limit_ratio), total expanded byte cap (limit_expanded), deep archive
   nesting (limit_depth), and safe in-memory handling of symlink and path-traversal
   members without filesystem escape.
2. Quarantine isolation in quarantine.py: store permissions (0700), non-executable
   scrambled .qbin blobs (0600), symlink refusal, and zero impact on unrelated user
   files.
3. Explicit-confirmation restore/delete semantics without user-data loss: no-clobber
   default (overwrite=False) preserves existing user files and retains the quarantine
   entry, refuses restoring into the quarantine store, verifies SHA-256 on restore,
   strips special mode bits, and cleanly deletes entries on explicit delete_file().
4. Plain-language blocked-file and quarantine guidance (security_center_status.py)
   with zero secret or personal-path leakage (secret_leak_audit.py).
5. Static AST zero-network imports across this test, archive_scan.py, and quarantine.py.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent

if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import archive_scan  # noqa: E402
import quarantine  # noqa: E402
import secret_leak_audit as sla  # noqa: E402
import security_center_status as scs  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({
    "http",
    "urllib",
    "socket",
    "ssl",
    "ftplib",
    "smtplib",
    "xmlrpc",
    "requests",
    "httpx",
    "aiohttp",
})

FORBIDDEN_JARGON = (
    "nftables",
    "cgroupv2",
    "fanotify",
    "d-bus",
    "dbus",
    "errno",
    "traceback",
    "sha256",
    "json",
)


def _make_zip_bytes(entries: list[tuple[str | zipfile.ZipInfo, bytes]], *, compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress) as zf:
        for name_or_info, payload in entries:
            zf.writestr(name_or_info, payload)
    return buf.getvalue()


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class QuarantineRestoreAndArchiveBoundsTests(unittest.TestCase):
    def test_archive_scan_bounds_fail_closed_on_zip_bomb_deep_nesting_and_symlinks(self) -> None:
        clean_cb = lambda _blob: []

        # 1. Zip-bomb: high compression ratio triggers limit_ratio fail-closed
        bomb_zip = _make_zip_bytes([("bomb.bin", b"\x00" * (256 * 1024))])
        ratio_res = archive_scan.scan_archive(
            bomb_zip,
            clean_cb,
            limits=archive_scan.Limits(
                max_ratio=10,
                ratio_floor=1024,
                max_total_expanded=512 * 1024,
                max_member_size=512 * 1024,
            ),
        )
        self.assertIsNotNone(ratio_res)
        ratio_codes = {p["code"] for p in ratio_res["problems"]}
        self.assertIn("limit_ratio", ratio_codes)

        # 2. Expanded byte cap triggers limit_expanded fail-closed
        exp_res = archive_scan.scan_archive(
            bomb_zip,
            clean_cb,
            limits=archive_scan.Limits(
                max_total_expanded=32 * 1024,
                max_member_size=512 * 1024,
                max_ratio=10_000,
            ),
        )
        self.assertIsNotNone(exp_res)
        exp_codes = {p["code"] for p in exp_res["problems"]}
        self.assertIn("limit_expanded", exp_codes)
        self.assertLessEqual(exp_res["expanded_bytes"], 32 * 1024 + archive_scan.CHUNK)

        # 3. Deep nesting (> max_depth=3) triggers limit_depth fail-closed
        nested = _make_zip_bytes([("leaf.txt", b"hello-leaf")])
        for level in range(5):
            nested = _make_zip_bytes([(f"layer_{level}.zip", nested)])
        depth_res = archive_scan.scan_archive(
            nested,
            clean_cb,
            limits=archive_scan.Limits(max_depth=3),
        )
        self.assertIsNotNone(depth_res)
        depth_codes = {p["code"] for p in depth_res["problems"]}
        self.assertIn("limit_depth", depth_codes)
        self.assertLessEqual(depth_res["max_depth"], 3)

        # 4. Symlink + path-traversal entries stay purely in memory with zero filesystem writes
        with tempfile.TemporaryDirectory() as tmp:
            escape_probe = Path(tmp) / "wcos_archive_escape_probe.txt"
            sym_info = zipfile.ZipInfo("evil_link")
            sym_info.create_system = 3  # Unix
            sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
            traversal_zip = _make_zip_bytes([
                (sym_info, b"/etc/passwd"),
                ("../../wcos_archive_escape_probe.txt", b"should-not-write"),
            ])
            seen: list[bytes] = []
            trav_res = archive_scan.scan_archive(
                traversal_zip,
                lambda b: (seen.append(b), [])[1],
            )
            self.assertIsNotNone(trav_res)
            self.assertFalse(escape_probe.exists(), "archive scan must never extract traversal entries to disk")
            # Control characters and long member names are sanitized by clean_name()
            cleaned = archive_scan.clean_name("bad\x00\nname/" + ("a" * 2000), limit=128)
            self.assertNotIn("\x00", cleaned)
            self.assertNotIn("\n", cleaned)
            self.assertLessEqual(len(cleaned), 131)
            self.assertTrue(cleaned.endswith('...'))

    def test_quarantine_isolation_scrambles_bytes_and_preserves_unrelated_user_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            user_dir = tmp_path / "user-docs"
            user_dir.mkdir()
            store_dir = tmp_path / "qstore"

            unrelated = user_dir / "important_notes.txt"
            unrelated.write_bytes(b"user-important-document-v1\n")
            unrelated_sha = _sha256_file(unrelated)

            payload = b"SYNTHETIC-QUARANTINE-SAMPLE-PAYLOAD-0123456789"
            flagged = user_dir / "flagged_sample.bin"
            flagged.write_bytes(payload)
            flagged.chmod(0o755)
            flagged_sha = _sha256_file(flagged)

            meta = quarantine.quarantine_file(
                str(flagged),
                str(store_dir),
                detections=[{"name": "WCOS.Test.Synthetic"}],
                expect_sha256=flagged_sha,
            )
            qid = meta["id"]

            # Original file isolated; unrelated user file untouched
            self.assertFalse(flagged.exists())
            self.assertTrue(unrelated.exists())
            self.assertEqual(_sha256_file(unrelated), unrelated_sha)

            # Store is 0700, blob is 0600 (non-executable) and scrambled (raw payload not present)
            self.assertEqual(stat.S_IMODE(store_dir.stat().st_mode), 0o700)
            qbin = store_dir / f"{qid}.qbin"
            self.assertTrue(qbin.exists())
            self.assertEqual(stat.S_IMODE(qbin.stat().st_mode), 0o600)
            self.assertNotIn(payload, qbin.read_bytes())

            # Listing reports the quarantined item accurately
            items = quarantine.list_quarantine(str(store_dir))
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["id"], qid)
            self.assertEqual(items[0]["sha256"], flagged_sha)

            # Symlinks are refused without touching their targets
            symlink_path = user_dir / "link_to_notes.txt"
            symlink_path.symlink_to(unrelated)
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.quarantine_file(str(symlink_path), str(store_dir), detections=[{"name": "SYM"}])
            self.assertTrue(unrelated.exists())
            self.assertEqual(_sha256_file(unrelated), unrelated_sha)

    def test_quarantine_restore_no_clobber_overwrite_and_permanent_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            user_dir = tmp_path / "user-docs"
            user_dir.mkdir()
            store_dir = tmp_path / "qstore"

            orig_payload = b"ORIGINAL-RECOVERABLE-USER-CONTENT-ABC"
            orig_file = user_dir / "sample.exe"
            orig_file.write_bytes(orig_payload)
            orig_sha = _sha256_file(orig_file)

            meta = quarantine.quarantine_file(
                str(orig_file),
                str(store_dir),
                detections=[{"name": "WCOS.Test.Restore"}],
            )
            qid = meta["id"]

            # 1. No-clobber default: existing file at original path is NEVER overwritten
            replacement = b"NEW-USER-FILE-DO-NOT-CLOBBER"
            orig_file.write_bytes(replacement)
            replacement_sha = _sha256_file(orig_file)
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.restore_file(str(store_dir), qid, overwrite=False)
            self.assertEqual(_sha256_file(orig_file), replacement_sha)
            self.assertEqual(len(quarantine.list_quarantine(str(store_dir))), 1)

            # 2. Refuses restoring inside the quarantine store
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.restore_file(str(store_dir), qid, dest=str(store_dir / "inside.bin"))
            self.assertEqual(len(quarantine.list_quarantine(str(store_dir))), 1)

            # 3. Explicit restore to a chosen destination succeeds bit-for-bit and clears store entry
            restored_dest = user_dir / "restored_sample.exe"
            out_path = quarantine.restore_file(str(store_dir), qid, dest=str(restored_dest))
            self.assertEqual(Path(out_path), restored_dest)
            self.assertEqual(_sha256_file(restored_dest), orig_sha)
            self.assertEqual(stat.S_IMODE(restored_dest.stat().st_mode) & 0o7000, 0)
            self.assertEqual(quarantine.list_quarantine(str(store_dir)), [])
            # Replacement file at original path still untouched
            self.assertEqual(_sha256_file(orig_file), replacement_sha)

            # 4. Corrupt .qbin fails closed on restore without writing to dest; explicit delete cleans up
            second = user_dir / "second.bin"
            second.write_bytes(b"SECOND-SAMPLE-BYTES")
            meta2 = quarantine.quarantine_file(
                str(second),
                str(store_dir),
                detections=[{"name": "WCOS.Test.Delete"}],
            )
            qid2 = meta2["id"]
            qbin2 = store_dir / f"{qid2}.qbin"
            tampered = bytearray(qbin2.read_bytes())
            tampered[0] ^= 0xFF
            qbin2.write_bytes(bytes(tampered))

            bad_dest = user_dir / "should_not_exist.bin"
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.restore_file(str(store_dir), qid2, dest=str(bad_dest))
            self.assertFalse(bad_dest.exists())

            quarantine.delete_file(str(store_dir), qid2)
            self.assertEqual(quarantine.list_quarantine(str(store_dir)), [])
            self.assertEqual(_sha256_file(orig_file), replacement_sha)
            with self.assertRaises(quarantine.QuarantineError):
                quarantine.delete_file(str(store_dir), qid2)

    def test_blocked_file_and_quarantine_guidance_plain_language_zero_secret_leaks(self) -> None:
        synth_ghp = "ghp_" + ("Ab12Cd34Ef56" * 3)
        synth_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        cases = (
            (f"/home/alice/Downloads/setup_{synth_ghp}.exe", "malicious", f"RULE_{synth_aws}", True),
            (r"C:\Users\bob\Desktop\nested_bomb.zip", "unscannable", "archive:limit_depth", False),
            (f"/Users/carol/alice@example.com/tool.exe", "blocked", "policy:deny", False),
        )
        for path_str, verdict, rule, quarantined in cases:
            exp = scs.explain_blocked_file(path_str, verdict, rule_name=rule, quarantined=quarantined)
            self.assertTrue(exp["file_stays_blocked"])
            self.assertTrue(exp["offline_only"])
            self.assertFalse(exp["telemetry_enabled"])
            self.assertFalse(exp["network_io"])
            self.assertTrue(exp["headline"])
            self.assertTrue(exp["explanation"])
            self.assertTrue(exp["next_action"])
            prose_l = (exp["headline"] + " " + exp["explanation"] + " " + exp["next_action"]).lower()
            for word in FORBIDDEN_JARGON:
                self.assertNotIn(word, prose_l, f"jargon {word!r} in blocked-file guidance for {verdict}")
            serialized = json.dumps(exp, sort_keys=True)
            for forbidden in ("/home/alice", r"C:\Users\bob", "/Users/carol", "alice@example.com", synth_ghp, synth_aws):
                self.assertNotIn(forbidden, serialized)
            self.assertEqual(sla.scan_text_for_secrets(f"blocked_{verdict}", serialized), [])

    def test_zero_network_imports_ast(self) -> None:
        for mod_path in (
            Path(__file__),
            SCANNER_DIR / "archive_scan.py",
            SCANNER_DIR / "quarantine.py",
        ):
            tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=str(mod_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{mod_path}: forbidden import {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{mod_path}: forbidden from-import {node.module}")


if __name__ == "__main__":
    unittest.main()
