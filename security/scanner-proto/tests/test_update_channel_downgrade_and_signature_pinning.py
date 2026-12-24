#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Phase 6 update-channel security test: downgrade rejection & signature pinning.

Verifies:
1. Fail-closed Ed25519 signature pinning in definitions.py: unpinned signing keys,
   tampered signatures, tampered manifests, and tampered payload files are all
   rejected without modifying the active DefinitionStore slot.
2. Monotonic sequence/epoch downgrade and replay rejection: older (seq < highest)
   and replayed (seq == highest) signed sets fail closed both before and after an
   A/B rollback, keeping the active slot and highest_sequence intact.
3. Offline and expired metadata handling: OFFICIAL_SOURCE stays empty (offline
   default, zero network calls), expired manifests and future-dated manifests
   (> CLOCK_SKEW) fail closed in DefinitionStore, offline_bundle, and
   wcos_update_check.
4. Secret-redaction and quiet offline status invariants across update error paths
   and Security Center status views (0 hits in secret_leak_audit).
5. Static AST zero-network imports across this test, definitions.py,
   offline_bundle.py, and security_center_status.py.
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent

for d in (str(SCANNER_DIR), str(TESTS_DIR)):
    if d not in sys.path:
        sys.path.insert(0, d)

import definitions as defs  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import offline_bundle as ob  # noqa: E402
import secret_leak_audit as sla  # noqa: E402
import security_center_status as scs  # noqa: E402
import wcos_update_check as uc  # noqa: E402

HAVE_CRYPTO = defs._backend_name() == "cryptography"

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


class UpdateChannelDowngradeAndSignaturePinningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="wcos-update-pin-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

        self.keys_dir = os.path.join(self.tmp, "keys")
        self.store_dir = os.path.join(self.tmp, "store")
        self.setting_dir = os.path.join(self.tmp, "setting")
        os.makedirs(self.setting_dir, exist_ok=True)

        self.trusted_key = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.untrusted_key = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(self.trusted_key.cleanup)
        self.addCleanup(self.untrusted_key.cleanup)
        self.trusted_key.write_pub(self.keys_dir)
        self.keys = defs.load_keys(self.keys_dir)

    def _make_signed_set(
        self,
        name: str,
        key: fx.TestKey,
        *,
        sequence: int,
        created: int = fx.T0 - 3600,
        expires: int = fx.T0 + 86400,
    ) -> str:
        dst = os.path.join(self.tmp, name)
        fx.make_set(dst, key, sequence=sequence, created=created, expires=expires)
        return dst

    def test_signature_pinning_fails_closed_on_unpinned_key_tampered_sig_and_tampered_file(self) -> None:
        good_dir = self._make_signed_set("good_seq1", self.trusted_key, sequence=1)
        verified = defs.verify_set(good_dir, self.keys)
        self.assertEqual(verified["sequence"], 1)

        store = defs.DefinitionStore(self.store_dir, self.keys, now=lambda: fx.T0, validator=lambda _d: None)
        res = store.apply(good_dir)
        self.assertEqual(res["slot"], "A")
        before_state = store.load_state()

        # 1. Unpinned signing key fails closed
        unpinned_dir = self._make_signed_set("unpinned_seq2", self.untrusted_key, sequence=2)
        with self.assertRaises(defs.DefinitionsError):
            defs.verify_set(unpinned_dir, self.keys)
        with self.assertRaises(defs.DefinitionsError):
            store.apply(unpinned_dir)
        self.assertEqual(store.load_state(), before_state)

        # 2. Tampered signature fails closed
        bad_sig_dir = self._make_signed_set("bad_sig_seq2", self.trusted_key, sequence=2)
        sig_path = Path(bad_sig_dir) / "manifest.sig"
        sig_text = sig_path.read_text(encoding="utf-8")
        # Flip one base64 character in the signature line
        lines = sig_text.splitlines()
        mutated = False
        for i, ln in enumerate(lines):
            if ln and not ln.startswith("wcos-") and "=" not in ln[:4]:
                ch = "B" if ln[0] != "B" else "C"
                lines[i] = ch + ln[1:]
                mutated = True
                break
        if not mutated:
            lines[-1] = "AAAA"
        sig_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(defs.DefinitionsError):
            defs.verify_set(bad_sig_dir, self.keys)

        # 3. Tampered manifest fails closed
        bad_manifest_dir = self._make_signed_set("bad_manifest_seq2", self.trusted_key, sequence=2)
        mpath = Path(bad_manifest_dir) / "manifest.json"
        mpath.write_bytes(mpath.read_bytes() + b" ")
        with self.assertRaises(defs.DefinitionsError):
            defs.verify_set(bad_manifest_dir, self.keys)

        # 4. Tampered payload file fails closed (SHA-256 mismatch)
        bad_file_dir = self._make_signed_set("bad_file_seq2", self.trusted_key, sequence=2)
        manifest_obj = json.loads((Path(bad_file_dir) / "manifest.json").read_text(encoding="utf-8"))
        first_rel = manifest_obj["files"][0]["path"]
        target_file = Path(bad_file_dir) / first_rel
        target_file.write_bytes(target_file.read_bytes() + b"\n// tampered\n")
        with self.assertRaises(defs.DefinitionsError):
            defs.verify_set(bad_file_dir, self.keys)
        self.assertEqual(store.load_state(), before_state)

    def test_monotonic_sequence_downgrade_and_replay_rejected_preserving_active_slot(self) -> None:
        store = defs.DefinitionStore(self.store_dir, self.keys, now=lambda: fx.T0, validator=lambda _d: None)

        s5 = self._make_signed_set("seq5", self.trusted_key, sequence=5)
        r5 = store.apply(s5)
        self.assertEqual(r5["slot"], "A")
        self.assertEqual(store.load_state()["highest_sequence"], 5)

        # Downgrade (seq 4 < 5) and replay (seq 5 == 5) both rejected fail-closed
        s4 = self._make_signed_set("seq4", self.trusted_key, sequence=4)
        s5_replay = self._make_signed_set("seq5_replay", self.trusted_key, sequence=5)
        for bad_set in (s4, s5_replay):
            with self.assertRaises(defs.DefinitionsError):
                store.apply(bad_set)
            st = store.load_state()
            self.assertEqual(st["active"], "A")
            self.assertEqual(st["highest_sequence"], 5)

        # Upgrade to seq 6 -> slot B, then rollback to slot A: highest_sequence stays 6
        s6 = self._make_signed_set("seq6", self.trusted_key, sequence=6)
        r6 = store.apply(s6)
        self.assertEqual(r6["slot"], "B")
        self.assertEqual(store.load_state()["highest_sequence"], 6)

        store.rollback()
        st_after_rb = store.load_state()
        self.assertEqual(st_after_rb["active"], "A")
        self.assertEqual(st_after_rb["highest_sequence"], 6)

        # After rollback, replaying seq 5 or seq 6 still fails closed; only seq 7 succeeds
        with self.assertRaises(defs.DefinitionsError):
            store.apply(s5_replay)
        with self.assertRaises(defs.DefinitionsError):
            store.apply(s6)

        s7 = self._make_signed_set("seq7", self.trusted_key, sequence=7)
        r7 = store.apply(s7)
        self.assertEqual(r7["slot"], "B")
        self.assertEqual(store.load_state()["highest_sequence"], 7)

    def test_offline_and_expired_metadata_handling_fails_closed(self) -> None:
        # 1. Offline-safe default: OFFICIAL_SOURCE is empty and check() makes zero network calls
        self.assertEqual(uc.OFFICIAL_SOURCE, "")

        def _forbid_get(*_args, **_kwargs):
            raise AssertionError("network fetch must never run when OFFICIAL_SOURCE is empty")

        res = uc.check(
            setting_dir=self.setting_dir,
            store=self.store_dir,
            keys_dir=self.keys_dir,
            pressed=False,
            now=lambda: fx.T0,
            get=_forbid_get,
        )
        self.assertEqual(res["state"], "no_server_chosen")

        # 2. Expired manifest fails closed in DefinitionStore and offline_bundle
        expired_dir = self._make_signed_set(
            "expired_seq1",
            self.trusted_key,
            sequence=1,
            created=fx.T0 - 7200,
            expires=fx.T0 - 60,
        )
        store = defs.DefinitionStore(self.store_dir, self.keys, now=lambda: fx.T0, validator=lambda _d: None)
        with self.assertRaises(defs.DefinitionsError):
            store.apply(expired_dir)

        expired_bundle = os.path.join(self.tmp, "expired.wcosdefs.tar.gz")
        ob.pack_bundle(expired_dir, expired_bundle, keys_dir=self.keys_dir)
        with self.assertRaises(defs.DefinitionsError):
            ob.import_bundle(expired_bundle, self.store_dir, self.keys_dir, now_fn=lambda: fx.T0)

        # 3. Future-dated manifest beyond CLOCK_SKEW fails closed
        future_dir = self._make_signed_set(
            "future_seq2",
            self.trusted_key,
            sequence=2,
            created=fx.T0 + defs.CLOCK_SKEW + 3600,
            expires=fx.T0 + defs.CLOCK_SKEW + 86400,
        )
        with self.assertRaises(defs.DefinitionsError):
            store.apply(future_dir)

    def test_update_channel_error_and_status_redaction_zero_secret_leaks(self) -> None:
        synth_ghp = "ghp_" + ("Ab12Cd34Ef56" * 3)
        synth_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        bad_urls = (
            f"https://alice:{synth_ghp}@mirror.internal.example/defs?key={synth_aws}",
            f"http://bob:hunter2@192.168.1.50/updates?token={synth_ghp}",
            "file:///home/alice/private-defs",
            "ftp://carol@example.org/defs",
        )
        for bad_url in bad_urls:
            with self.assertRaises(uc.CheckError) as cm:
                uc.parse_source(bad_url)
            err_text = str(cm.exception)
            for secret_piece in ("alice", "bob", "carol", "hunter2", "mirror.internal.example", "/home/alice", synth_ghp, synth_aws):
                self.assertNotIn(secret_piece, err_text)
            self.assertEqual(sla.scan_text_for_secrets("parse_source_err", err_text), [])

        # Calm offline status when definitions are expired/out-of-date
        st = scs.build_status(
            broker_status={
                "engine": "ready",
                "defs_version": "2026.12.01",
                "defs_source": "signed",
                "defs_expires": fx.T0 - 3600,
            },
            now_fn=lambda: float(fx.T0),
        )
        self.assertFalse(st["telemetry_enabled"])
        self.assertFalse(st["network_io"])
        views = scs.build_progressive_views(st)
        serialized = json.dumps(views, sort_keys=True)
        self.assertFalse(views["telemetry_enabled"])
        self.assertTrue(views["offline_only"])
        self.assertFalse(views["network_io"])
        self.assertEqual(sla.scan_text_for_secrets("expired_status_views", serialized), [])

    def test_zero_network_imports_ast(self) -> None:
        for mod_path in (
            Path(__file__),
            SCANNER_DIR / "definitions.py",
            SCANNER_DIR / "offline_bundle.py",
            SCANNER_DIR / "security_center_status.py",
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
