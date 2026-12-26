#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed boundary contract test for sharing, guest session & disposable sandbox.

Covers ``nearby_drop.py``, ``phone_link.py``, ``guest_session.py``, and
``disposable_sandbox.py``:
1. Symlink, symlinked ancestor, ``..`` traversal, and raw/resolved ``/dev|/proc|/sys`` refusal.
2. Default-off consent & offline invariants (``enabled: false``, ``telemetry_enabled: false``,
   ``cloud_relay_enabled: false``, LAN-only bind, ``--unshare-net`` default, non-privileged guest).
3. Bounded payloads, strict JSON (duplicate keys & ``NaN`` rejected), and ``0700``/``0600`` state permissions.
4. Strict ``MPL-2.0`` SPDX headers and AST zero-network/socket imports.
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

import disposable_sandbox as ds  # noqa: E402
import guest_session as gs  # noqa: E402
import nearby_drop as nd  # noqa: E402
import phone_link as pl  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset({
    "socket",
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


class SharingSessionAndSandboxBoundaryContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-share-sbx-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_nearby_drop_default_off_consent_bounds_0600_and_symlinks(self) -> None:
        st = nd.default_state(now_unix=1_700_000_000)
        self.assertFalse(st["enabled"])
        self.assertFalse(st["telemetry_enabled"])
        self.assertFalse(nd.is_receive_active(st, now_unix=1_700_000_000))

        # Wildcard / public WAN bind refused; RFC1918 LAN allowed.
        for bad_ip in ("0.0.0.0", "::", "8.8.8.8", "127.0.0.1"):
            with self.assertRaises(ValueError, msg=bad_ip):
                nd.enable_receive_window(st, bind_address=bad_ip, now_unix=1_700_000_000)
        nd.enable_receive_window(st, bind_address="192.168.1.50", timeout_secs=60, now_unix=1_700_000_000)

        # Bounded payload cap and empty payload refused.
        st["max_file_bytes"] = 16
        staging = self.tmp / "drop-stage"
        with self.assertRaises(ValueError):
            nd.stage_incoming_transfer(st, sender_label="Peer", filename="a.txt", payload_bytes=b"", staging_root=staging, now_unix=1_700_000_001)
        with self.assertRaises(ValueError):
            nd.stage_incoming_transfer(st, sender_label="Peer", filename="a.txt", payload_bytes=b"X" * 17, staging_root=staging, now_unix=1_700_000_001)

        # Atomic state save creates 0700 parent dir and 0600 file.
        state_file = self.tmp / "drop-state" / "state.json"
        nd.save_state_atomic(state_file, st)
        self.assertEqual(stat.S_IMODE(state_file.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)

        # Symlink, symlinked parent, '..', /dev|/proc|/sys, duplicate JSON keys & NaN refused.
        sym_parent = self.tmp / "sym-drop-parent"
        sym_parent.symlink_to(state_file.parent)
        for bad_path in (
            sym_parent / "state.json",
            Path("/dev/null"),
            Path("/proc/version"),
            self.tmp / ".." / "drop-state" / "state.json",
        ):
            with self.assertRaises(ValueError, msg=str(bad_path)):
                nd.save_state_atomic(bad_path, st)
            with self.assertRaises(ValueError, msg=str(bad_path)):
                nd.load_state(bad_path)

        dup = self.tmp / "dup.json"
        dup.write_text('{"schema":"wcos-nearby-drop-v1","a":1,"a":2}\n', encoding="utf-8")
        with self.assertRaises(ValueError):
            nd.load_state(dup)
        nan = self.tmp / "nan.json"
        nan.write_text('{"schema":"wcos-nearby-drop-v1","x":NaN}\n', encoding="utf-8")
        with self.assertRaises(ValueError):
            nd.load_state(nan)

    def test_phone_link_default_off_lan_only_deny_by_default_0600_and_symlinks(self) -> None:
        st = pl.default_state(now_unix=1_700_000_000)
        self.assertFalse(st["enabled"])
        self.assertFalse(st["telemetry_enabled"])
        self.assertFalse(st["cloud_relay_enabled"])

        for bad_ip in ("0.0.0.0", "::", "1.1.1.1", "127.0.0.1"):
            with self.assertRaises(ValueError, msg=bad_ip):
                pl.enable_service(st, bind_address=bad_ip, now_unix=1_700_000_000)

        pl.enable_service(st, bind_address="10.0.0.20", now_unix=1_700_000_000)
        sess = pl.start_pairing_session(st, ttl_secs=60, now_unix=1_700_000_001)
        dev = pl.complete_pairing(
            st,
            session_id=sess["session_id"],
            confirmed_pin=sess["sas_pin"],
            device_name="Phone",
            peer_pubkey_sha256="a" * 64,
            now_unix=1_700_000_005,
        )
        # Every capability starts False (deny-by-default).
        for cap in pl.CAPABILITIES:
            self.assertFalse(pl.check_capability(st, device_id=dev["device_id"], capability=cap))

        # Atomic state save enforces 0700 parent dir and 0600 file.
        state_file = self.tmp / "plink-state" / "state.json"
        pl.save_state_atomic(state_file, st)
        self.assertEqual(stat.S_IMODE(state_file.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(state_file.stat().st_mode), 0o600)

        # Symlinks, '..', /dev|/proc|/sys, duplicate JSON keys & NaN refused.
        sym_parent = self.tmp / "sym-plink-parent"
        sym_parent.symlink_to(state_file.parent)
        for bad_path in (
            sym_parent / "state.json",
            Path("/dev/null"),
            Path("/sys/kernel/notes"),
            self.tmp / ".." / "plink-state" / "state.json",
        ):
            with self.assertRaises(ValueError, msg=str(bad_path)):
                pl.save_state_atomic(bad_path, st)
            with self.assertRaises(ValueError, msg=str(bad_path)):
                pl.load_state(bad_path)

        dup = self.tmp / "plink-dup.json"
        dup.write_text('{"schema":"wcos-phone-link-v1","a":1,"a":2}\n', encoding="utf-8")
        with self.assertRaises(ValueError):
            pl.load_state(dup)
        nan = self.tmp / "plink-nan.json"
        nan.write_text('{"schema":"wcos-phone-link-v1","x":Infinity}\n', encoding="utf-8")
        with self.assertRaises(ValueError):
            pl.load_state(nan)

    def test_guest_session_unprivileged_0700_0600_zero_residue_and_symlinks(self) -> None:
        sessions_root = self.tmp / "guest-sessions"
        prof = gs.create_guest_session(sessions_root=sessions_root, timestamp_unix=1_700_000_000)
        home_dir = Path(prof["home_dir"])
        prof_file = home_dir / ".wcos-guest-profile.json"

        self.assertFalse(prof["privileged"])
        self.assertFalse(prof["telemetry_enabled"])
        self.assertEqual(stat.S_IMODE(sessions_root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(home_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(prof_file.stat().st_mode), 0o600)

        # Symlinked root, '..', and /dev|/proc|/sys refused.
        sym_root = self.tmp / "sym-guest-root"
        sym_root.symlink_to(sessions_root)
        for bad_root in (sym_root, Path("/dev"), Path("/proc"), Path("/sys"), self.tmp / ".." / "guest-sessions"):
            with self.assertRaises(ValueError, msg=str(bad_root)):
                gs.create_guest_session(sessions_root=bad_root)

        # CLI validate rejects duplicate keys, NaN, symlinks, and /dev/null with exit 2.
        dup = self.tmp / "gs-dup.json"
        dup.write_text('{"schema":"wcos-guest-session-v1","a":1,"a":2}\n', encoding="utf-8")
        self.assertEqual(gs.main(["validate", str(dup)]), 2)
        nan = self.tmp / "gs-nan.json"
        nan.write_text('{"schema":"wcos-guest-session-v1","x":NaN}\n', encoding="utf-8")
        self.assertEqual(gs.main(["validate", str(nan)]), 2)
        self.assertEqual(gs.main(["validate", "/dev/null"]), 2)

        # Zero-residue reset.
        res = gs.reset_guest_session(home_dir, sessions_root=sessions_root)
        self.assertTrue(res["zero_residue"])
        self.assertFalse(home_dir.exists())

    def test_disposable_sandbox_unshared_net_env_strip_bounds_0700_and_symlinks(self) -> None:
        target = self.tmp / "sample.exe"
        target.write_bytes(b"MZ" + b"\x00" * 64)
        stage_root = self.tmp / "sbx-root"

        plan = ds.stage_disposable_sandbox(
            target,
            stage_root=stage_root,
            base_env={"DISPLAY": ":0", "LD_PRELOAD": "/evil.so", "LANG": "C.UTF-8"},
            timestamp_unix=1_700_000_000,
        )
        self.assertFalse(plan.allow_network)
        self.assertIn("--unshare-net", plan.bwrap_argv)
        self.assertIn("--clearenv", plan.bwrap_argv)
        self.assertNotIn("DISPLAY", plan.sanitized_env)
        self.assertNotIn("LD_PRELOAD", plan.sanitized_env)
        self.assertEqual(stat.S_IMODE(stage_root.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((Path(plan.stage_dir) / "plan.json").stat().st_mode), 0o600)

        # Non-clean verdict fails closed.
        with self.assertRaises(PermissionError):
            ds.stage_disposable_sandbox(target, stage_root=stage_root, scan_verdict="malware")

        # Symlink target, '..' traversal into /dev/null, /proc, /sys refused.
        sym_target = self.tmp / "sym.exe"
        sym_target.symlink_to(target)
        for bad_target in (sym_target, Path("/dev/null"), Path("/proc/version"), self.tmp / ".." / ".." / ".." / "dev" / "null"):
            with self.assertRaises(ValueError, msg=str(bad_target)):
                ds.validate_target_file(bad_target)

        # Teardown leaves zero residue.
        tear = ds.teardown_disposable_sandbox(Path(plan.stage_dir), stage_root=stage_root)
        self.assertTrue(tear["zero_residue"])
        self.assertFalse(Path(plan.stage_dir).exists())

    def test_spdx_and_zero_network_invariants(self) -> None:
        targets = [
            SCANNER_DIR / "nearby_drop.py",
            SCANNER_DIR / "phone_link.py",
            SCANNER_DIR / "guest_session.py",
            SCANNER_DIR / "disposable_sandbox.py",
            Path(__file__).resolve(),
        ]
        for path in targets:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            bad = _imported_roots(path) & FORBIDDEN_NET_MODULES
            self.assertEqual(bad, set(), f"unexpected network/socket imports in {path}: {sorted(bad)}")


if __name__ == "__main__":
    unittest.main()
