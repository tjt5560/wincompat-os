#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB quarantine, nftables firewall, and offline posture contract test."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[3]
SP = REPO / "security" / "scanner-proto"
FW = REPO / "security" / "firewall"
for d in (SP, FW):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

import quarantine as qmod  # noqa: E402
import security_center_status as scs  # noqa: E402
import security_env_preflight as sep  # noqa: E402
import wcos_fw  # noqa: E402


class BareMetalQuarantineFirewallAndPostureContractTest(unittest.TestCase):
    def test_quarantine_readonly_media_tmpfs_bounds_and_0700_0600_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            store = base / "qstore"
            src_dir = base / "usb-media"
            src_dir.mkdir()
            sample = src_dir / "sample.bin"
            sample.write_bytes(b"WCOS-QUARANTINE-TEST-PAYLOAD")

            # 1. Read-only ISO9660/USB mount (ST_RDONLY): fail closed before writing anything to store
            fake_ro_vfs = types.SimpleNamespace(
                f_bavail=1000000,
                f_frsize=4096,
                f_flag=getattr(os, "ST_RDONLY", 1),
            )
            with mock.patch("os.statvfs", return_value=fake_ro_vfs):
                with self.assertRaises(qmod.QuarantineError) as ctx:
                    qmod.quarantine_file(str(sample), str(store), detections=["Test.Rule"])
            self.assertIn("read-only", str(ctx.exception).lower())
            self.assertTrue(sample.exists())
            self.assertFalse(store.exists())

            # 2. Normal writable tmpfs quarantine enforces 0o700 dir and 0o600 files
            meta = qmod.quarantine_file(str(sample), str(store), detections=["Test.Rule"])
            self.assertFalse(sample.exists())
            self.assertEqual(stat.S_IMODE(os.lstat(store).st_mode), 0o700)
            qbin = store / f"{meta['id']}.qbin"
            qjson = store / f"{meta['id']}.json"
            self.assertEqual(stat.S_IMODE(os.lstat(qbin).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(qjson).st_mode), 0o600)

            # 3. tmpfs bounds: MAX_STORE_BYTES (128 MiB) and KEEP_FREE (200 MiB) enforced fail-closed
            with self.assertRaises(qmod.QuarantineError):
                qmod.check_room(str(store), qmod.MAX_STORE_BYTES + 1)

            tiny_tmpfs = types.SimpleNamespace(f_bavail=10, f_frsize=4096, f_flag=0)
            with mock.patch("os.statvfs", return_value=tiny_tmpfs):
                with self.assertRaises(qmod.QuarantineError):
                    qmod.check_room(str(store), 4096)

            # 4. Unreadable/read-only store fails closed with QuarantineError (never raw PermissionError)
            if os.geteuid() != 0:
                ro_store = base / "ro-store"
                ro_store.mkdir(mode=0o700)
                ro_store.chmod(0o000)
                try:
                    with self.assertRaises(qmod.QuarantineError):
                        qmod.cleanup_orphans(str(ro_store))
                finally:
                    ro_store.chmod(0o700)

    def test_firewall_fails_closed_when_nft_or_kernel_netfilter_modules_absent(self) -> None:
        # 1. Missing nft binary
        nft_missing = wcos_fw.Nft(binary="/nonexistent/wcos-missing-nft")
        probe_missing = wcos_fw.netfilter_available(nft_missing)
        self.assertFalse(probe_missing["available"])
        self.assertEqual(probe_missing["reason"], "nft_binary_missing")
        with self.assertRaises(wcos_fw.FirewallError):
            wcos_fw.status(nft_missing)

        # 2. Missing kernel nf_tables / netlink module
        def _fake_run_no_mod(argv, **kwargs):
            return subprocess.CompletedProcess(
                argv,
                1,
                stdout="",
                stderr="netlink: Error: cache initialization failed: Protocol not supported",
            )

        nft_nomod = wcos_fw.Nft(binary="/usr/sbin/nft", run=_fake_run_no_mod)
        probe_nomod = wcos_fw.netfilter_available(nft_nomod)
        self.assertFalse(probe_nomod["available"])
        self.assertEqual(probe_nomod["reason"], "kernel_netfilter_unavailable")
        with self.assertRaises(wcos_fw.FirewallError):
            wcos_fw.status(nft_nomod)

        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(wcos_fw.FirewallError):
                wcos_fw.apply_script(nft_nomod, wcos_fw.fallback_script(), td)

        # 3. Permission denied (unprivileged live user)
        def _fake_run_eperm(argv, **kwargs):
            return subprocess.CompletedProcess(
                argv,
                1,
                stdout="",
                stderr="Error: Operation not permitted (you must be root)",
            )

        nft_eperm = wcos_fw.Nft(binary="/usr/sbin/nft", run=_fake_run_eperm)
        probe_eperm = wcos_fw.netfilter_available(nft_eperm)
        self.assertFalse(probe_eperm["available"])
        self.assertEqual(probe_eperm["reason"], "permission_denied")

        # 4. Read-only state_dir fails closed with FirewallError
        if os.geteuid() != 0:
            def _fake_run_ok(argv, **kwargs):
                if "-j" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout='{"nftables":[]}', stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with tempfile.TemporaryDirectory() as td:
                ro_state = Path(td) / "ro-state"
                ro_state.mkdir(mode=0o700)
                ro_state.chmod(0o555)
                try:
                    with self.assertRaises(wcos_fw.FirewallError):
                        wcos_fw.apply_script(
                            wcos_fw.Nft(binary="/usr/sbin/nft", run=_fake_run_ok),
                            wcos_fw.fallback_script(),
                            str(ro_state),
                        )
                finally:
                    ro_state.chmod(0o700)

    def test_offline_security_posture_and_diagnostic_json_zero_pii_leakage(self) -> None:
        # Synthetic PII constructed by concatenation so zero raw tokens live in source
        s_user = "live" + "tester"
        s_mac = "aa:bb:" + "cc:dd:ee:ff"
        s_v4 = "192.168." + "88.42"
        s_v6 = "fe80::" + "1234:5678"
        s_mail = "user" + "@" + "example.invalid"
        s_host = "baremetal-" + "host01"
        s_serial = "NVME-" + "77889900"

        raw_msg = (
            f"Blocked /run/media/{s_user}/WCOS USB/app.exe and /home/{s_user}/Downloads/x.exe "
            f"from mac {s_mac} ip {s_v4} v6 {s_v6} contact {s_mail} "
            f"hostname={s_host} nvme_serial={s_serial}"
        )
        redacted = scs.redact_explanation_text(raw_msg)
        for leak in (s_user, s_mac, s_v4, s_v6, s_mail, s_host, s_serial):
            self.assertNotIn(leak, redacted)

        # Offline build_status + progressive views on uninitialized Live USB dirs
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            doc = scs.build_status(
                broker_status_path=str(base / "missing-broker.json"),
                defs_dir=str(base / "missing-defs"),
                keys_dir=str(base / "missing-keys"),
                quarantine_dir=str(base / "missing-q"),
                alerts_log_path=str(base / "missing-alerts.jsonl"),
                exclusions_path=str(base / "missing-excl.json"),
            )
            self.assertFalse(doc["telemetry_enabled"])
            self.assertFalse(doc["network_io"])
            views = scs.build_progressive_views(doc)
            serialized = json.dumps({"status": doc, "views": views}, allow_nan=False)
            for leak in (s_user, s_mac, s_v4, s_v6, s_mail, s_host, s_serial):
                self.assertNotIn(leak, serialized)

            # security_env_preflight fails closed on read-only output dir
            if os.geteuid() != 0:
                ro_out = base / "ro-out"
                ro_out.mkdir()
                ro_out.chmod(0o555)
                try:
                    with self.assertRaises(sep.EnvPreflightError):
                        sep._atomic_write_0600_json(ro_out / "preflight.json", {"ok": True})
                finally:
                    ro_out.chmod(0o755)


if __name__ == "__main__":
    unittest.main()
