#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed boundary contract test for ab_slot_policy, app_receipts, privacy_indicators, precompiled_rules & live_usb_trust.

Covers:
1. Symlink, symlinked ancestor, ``..`` traversal, FIFO, and raw/resolved ``/dev|/proc|/sys`` refusal.
2. Bounded reads and malformed / duplicate-key / ``NaN`` / ``Infinity`` JSON rejection.
3. ``0700`` parent directory, ``0600``/non-world-readable atomic writes, and directory-target refusal.
4. Compressed multi-group IPv6 (``2001:db8::cafe:1``) and ``%iface`` zone-suffix redaction/audit in ``live_usb_trust.py``.
5. Strict ``MPL-2.0`` SPDX headers and offline zero-IP-network AST invariants.
"""
from __future__ import annotations

import ast
import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import ab_slot_policy as ab  # noqa: E402
import app_receipts as ar  # noqa: E402
import live_usb_trust as lut  # noqa: E402
import precompiled_rules as pr  # noqa: E402
import privacy_indicators as pi  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({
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


class AbSlotReceiptsPrivacyPrecompiledBoundaryContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-ab-priv-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_ab_slot_policy_boundaries_strict_json_and_0700_0600_save(self) -> None:
        real_dir = self.tmp / "ab"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-ab"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "state.fifo"
        os.mkfifo(fifo)

        for bad in (
            str(sym_dir / "state.json"),
            str(fifo),
            "/dev/null",
            "/proc/version",
            "/sys/kernel/notes",
            str(self.tmp / ".." / "state.json"),
            "/tmp/a\x00b",
        ):
            with self.assertRaises(ab.ABSlotPolicyError, msg=bad):
                ab.load_state_file(bad)

        # Duplicate key and NaN/Infinity JSON rejected fail-closed.
        for name, payload in (
            ("dup.json", b'{"format":1,"format":2}'),
            ("nan.json", b'{"format":1,"active_slot":"a","x":NaN}'),
            ("inf.json", b'{"format":1,"active_slot":"a","x":Infinity}'),
        ):
            p = real_dir / name
            p.write_bytes(payload)
            with self.assertRaises(ab.ABSlotPolicyError, msg=name):
                ab.load_state_file(str(p))

        # Valid save creates 0700 parent dir and 0600 file, refuses symlinked ancestor & dir target.
        manifest = {
            "format": ab.iiv.IMAGE_MANIFEST_FORMAT,
            "type": ab.iiv.IMAGE_MANIFEST_TYPE,
            "security_epoch": 1,
            "image_sha256": "a" * 64,
            "image_version": "0.1.0",
            "privacy_defaults": {**ab.iiv.REQUIRED_PRIVACY_EXACT, "anonymous_update_checks_default": True},
        }
        state = ab.initial_state_from_verified_manifest(manifest)
        out = self.tmp / "saved-ab" / "ab-state.json"
        ab.save_state_file(str(out), state)
        self.assertEqual(stat.S_IMODE(out.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.save_state_file(str(out.parent), state)
        with self.assertRaises(ab.ABSlotPolicyError):
            ab.save_state_file(str(sym_dir / "ab-state.json"), state)

    def test_app_receipts_boundaries_fifo_and_strict_json(self) -> None:
        real_dir = self.tmp / "rec"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-rec"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "rec.fifo"
        os.mkfifo(fifo)

        for bad in (
            sym_dir / "receipts.jsonl",
            fifo,
            Path("/dev/null"),
            Path("/proc/version"),
            Path("/sys/kernel/notes"),
            self.tmp / ".." / "receipts.jsonl",
        ):
            with self.assertRaises((OSError, ValueError), msg=str(bad)):
                ar._read_lines_no_follow(bad, 4096)

        # Duplicate-key & NaN lines are rejected during query/prune.
        rpath = real_dir / "receipts.jsonl"
        rpath.write_text(
            '{"schema":"wcos-app-receipt-v1","schema":"wcos-app-receipt-v1","app_id":"demo"}\n'
            '{"schema":"wcos-app-receipt-v1","timestamp_unix":NaN}\n',
            encoding="utf-8",
        )
        self.assertEqual(ar.query_receipts(rpath), [])
        self.assertEqual(ar.prune_receipts(rpath), 2)

        # Directory target & symlinked ancestor refused on write.
        with self.assertRaises(ValueError):
            ar._write_lines_atomic(real_dir, [])
        with self.assertRaises(ValueError):
            ar._write_lines_atomic(sym_dir / "out.jsonl", [])

    def test_privacy_indicators_boundaries_fifo_strict_json_and_0700_0600(self) -> None:
        real_dir = self.tmp / "priv"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-priv"
        sym_dir.symlink_to(real_dir)
        fifo = self.tmp / "pw.fifo"
        os.mkfifo(fifo)

        for bad in (
            sym_dir / "pw.json",
            fifo,
            Path("/dev/null"),
            Path("/proc/version"),
            Path("/sys/kernel/notes"),
            self.tmp / ".." / "pw.json",
        ):
            with self.assertRaises((OSError, ValueError), msg=str(bad)):
                pi._read_regular_bounded(bad, 4096)

        # Symlinked portal_dir ancestor degrades fail-closed.
        res = pi.probe_portal_sessions(sym_dir / "portal")
        self.assertEqual(res.status, "degraded")

        # Duplicate keys and NaN/Infinity fail closed to degraded.
        for bad_payload in (
            b'[{"id":1,"id":2}]',
            b'[{"id":NaN}]',
            b'[{"id":Infinity}]',
        ):
            pr_res = pi.parse_pipewire_dump(bad_payload)
            self.assertEqual(pr_res.status, "degraded")

        # write_snapshot_atomic creates 0700 parent dir and respects 0600 mode, refuses dir & symlinked ancestor.
        snap = pi.build_snapshot(pi.ProbeResult(), pi.ProbeResult())
        out = self.tmp / "snap-out" / "priv.json"
        pi.write_snapshot_atomic(out, snap, mode=0o600)
        self.assertEqual(stat.S_IMODE(out.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
        with self.assertRaises(ValueError):
            pi.write_snapshot_atomic(out.parent, snap, mode=0o600)
        with self.assertRaises(ValueError):
            pi.write_snapshot_atomic(sym_dir / "priv.json", snap, mode=0o600)

    def test_precompiled_rules_boundaries_strict_json_and_tracker(self) -> None:
        real_dir = self.tmp / "pack"
        real_dir.mkdir(mode=0o700)
        sym_dir = self.tmp / "sym-pack"
        sym_dir.symlink_to(real_dir)

        for bad in (
            str(sym_dir),
            str(sym_dir / "nested"),
            "/dev",
            "/proc",
            "/sys",
            str(self.tmp / ".." / "pack"),
            "/tmp/a\x00b",
        ):
            with self.assertRaises(pr.PrecompiledRulesError, msg=bad):
                pr._open_dir_nofollow(bad)

        # Duplicate-key & NaN/Infinity pack.json rejected fail-closed.
        for bad_json in (
            b'{"format":1,"format":2}',
            b'{"format":1,"size":NaN}',
            b'{"format":1,"size":Infinity}',
        ):
            with self.assertRaises(pr.PrecompiledRulesError, msg=bad_json):
                pr._parse_pack_json(bad_json)

        # Directory target refused on _atomic_write_file; BadPackTracker writes 0600 and fails closed on symlinked ancestor.
        sub = real_dir / "subdir"
        sub.mkdir(mode=0o700)
        with self.assertRaises(pr.PrecompiledRulesError):
            pr._atomic_write_file(str(real_dir), "subdir", b"x")

        tracker_bad = pr.BadPackGuard(str(sym_dir / "bad-pack.json"))
        self.assertTrue(tracker_bad.is_skipped("a" * 64, "b" * 64, "x86_64:" + "c" * 64))

        tracker_ok = pr.BadPackGuard(str(real_dir / "bad-pack.json"))
        tracker_ok.mark_trying("a" * 64, "b" * 64, "x86_64:" + "c" * 64)
        self.assertEqual(stat.S_IMODE((real_dir / "bad-pack.json").stat().st_mode), 0o600)

    def test_live_usb_trust_compressed_ipv6_and_zone_suffix(self) -> None:
        raw = (
            "pci 0000:00:02.0: i915\n"
            "route 2001:db8::cafe:1 dev eth0\n"
            "link fe80::1a2b:3c4d:5e6f:7890%eth0 up\n"
        )
        redacted, counts = lut.redact_usb_log_text(raw)
        self.assertIn("0000:00:02.0", redacted)
        self.assertNotIn("2001:db8::cafe:1", redacted)
        self.assertNotIn("fe80::1a2b:3c4d:5e6f:7890", redacted)
        self.assertNotIn("%eth0", redacted)
        self.assertEqual(counts.get("ipv6"), 2)
        lut.audit_redacted_log(redacted)

        with self.assertRaises(lut.LiveUsbTrustError):
            lut.audit_redacted_log("leaked fe80::1a2b:3c4d:5e6f:7890%eth0\n")

    def test_spdx_and_offline_network_invariants(self) -> None:
        targets = [
            SCANNER_DIR / "ab_slot_policy.py",
            SCANNER_DIR / "app_receipts.py",
            SCANNER_DIR / "privacy_indicators.py",
            SCANNER_DIR / "precompiled_rules.py",
            SCANNER_DIR / "live_usb_trust.py",
            Path(__file__).resolve(),
        ]
        for path in targets:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            imports = _imported_roots(path)
            bad = imports & FORBIDDEN_NET_MODULES
            self.assertEqual(bad, set(), f"unexpected network imports in {path}: {sorted(bad)}")
            if path.name != "privacy_indicators.py":
                self.assertNotIn("socket", imports, f"unexpected socket import in {path}")
            else:
                src = path.read_text(encoding="utf-8")
                self.assertNotIn("AF_INET", src)
                self.assertNotIn("AF_INET6", src)


if __name__ == "__main__":
    unittest.main()
