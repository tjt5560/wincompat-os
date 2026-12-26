#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary contract for disposable_sandbox, event_consumer, guest_session, and installer_security_gate.

Verifies fail-closed path guards (empty, NUL, control chars < 0x20 / 0x7F, '..',
symlinks, symlinked ancestors, FIFOs/special files, raw/resolved /dev|/proc|/sys),
bounded O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | O_NOCTTY regular-file opens,
strict duplicate-key and non-finite JSON rejection + allow_nan=False outputs,
0700/0600 atomic writes, and clean CLI exit 2 on unsafe arguments.
Zero network, zero QEMU.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

PROTO_DIR = Path(__file__).resolve().parent.parent
if str(PROTO_DIR) not in sys.path:
    sys.path.insert(0, str(PROTO_DIR))

import disposable_sandbox as ds  # noqa: E402
import event_consumer as ec  # noqa: E402
import guest_session as gs  # noqa: E402
import installer_security_gate as gate  # noqa: E402


class TestDisposableSandboxStrictBoundary(unittest.TestCase):
    def test_control_chars_traversal_symlink_ancestor_fifo_and_cli_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ds-bnd-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            target = real_dir / "sample.exe"
            target.write_bytes(b"MZ" + b"\x00" * 64)

            sym_dir = root / "symdir"
            os.symlink(real_dir, sym_dir)
            fifo = root / "pipe.exe"
            os.mkfifo(fifo)

            for bad in (
                "",
                Path(f"{td}/bad\x07.exe"),
                Path(f"{td}/bad\n.exe"),
                Path(f"{td}/bad\x7f.exe"),
                Path(f"{td}/../escape.exe"),
                sym_dir / "sample.exe",
                Path("/dev/null"),
                Path("/proc/self/cmdline"),
                Path("/sys/kernel/notes"),
            ):
                with self.assertRaises(ValueError):
                    ds._assert_safe_path(bad, label="target")

            with self.assertRaises(ValueError):
                ds.validate_target_file(fifo)

            with self.assertRaises(ValueError):
                ds.stage_disposable_sandbox(target, stage_root=root / "sbx", pids_max=True)
            with self.assertRaises(ValueError):
                ds.stage_disposable_sandbox(target, stage_root=root / "sbx", timestamp_unix=True)

            # Valid stage produces 0400 staged target inside 0500 dir and 0600 plan.json.
            plan = ds.stage_disposable_sandbox(target, stage_root=root / "sbx", timestamp_unix=1700000000)
            stage_dir = Path(plan.stage_dir)
            plan_json = stage_dir / "plan.json"
            self.assertEqual(stat.S_IMODE(os.stat(plan_json).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(stage_dir / "in" / "sample.exe").st_mode), 0o400)
            self.assertTrue(ds.teardown_disposable_sandbox(stage_dir, stage_root=root / "sbx")["zero_residue"])

            # CLI fail-closed exit 2 on unsafe paths and non-clean verdict.
            for argv in (
                ["stage", f"{td}/bad\x07.exe", "--stage-root", str(root / "sbx")],
                ["stage", str(fifo), "--stage-root", str(root / "sbx")],
                ["stage", str(sym_dir / "sample.exe"), "--stage-root", str(root / "sbx")],
                ["stage", "/dev/null", "--stage-root", str(root / "sbx")],
                ["stage", str(target), "--stage-root", str(root / "sbx"), "--scan-verdict", "malicious"],
                ["teardown", f"{td}/../escape", "--stage-root", str(root / "sbx")],
                ["teardown", f"{td}/bad\x7f", "--stage-root", str(root / "sbx")],
            ):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = ds.main(argv)
                self.assertEqual(rc, 2, f"expected exit 2 for {argv}, got {rc}")


class TestEventConsumerStrictBoundary(unittest.TestCase):
    def test_control_chars_rejected_in_producer_and_wine_fields(self) -> None:
        base = {
            "schema": ec.SCHEMA_V1,
            "ts": 1.0,
            "source": "bpf_lsm",
            "kind": "exec",
            "pid": 42,
            "app_id": "ok-app",
            "exe": "/usr/bin/true",
            "path": "/tmp/ok",
            "dst_path": "",
        }
        self.assertEqual(ec.parse_producer_record(base)["pid"], 42)

        for field in ("app_id", "exe", "path", "dst_path"):
            for bad_val in ("a\x07b", "a\nb", "a\x7fb", "a\x00b"):
                rec = dict(base)
                rec[field] = bad_val
                with self.assertRaises(ValueError):
                    ec.parse_producer_record(rec)

        for wine_field in ("prefix", "pe_path"):
            for bad_val in ("/tmp/p\x07x", "/tmp/p\nx", "/tmp/p\x7fx"):
                rec = dict(base)
                rec["wine"] = {
                    "pid": 42,
                    "wineserver_pid": 40,
                    "prefix": "/tmp/pfx",
                    "pe_path": "C:\\app.exe",
                }
                rec["wine"][wine_field] = bad_val
                with self.assertRaises(ValueError):
                    ec.parse_producer_record(rec)

    def test_stream_output_paths_and_strict_json_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ec-bnd-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            sym_dir = root / "symdir"
            os.symlink(real_dir, sym_dir)
            fifo = root / "out.fifo"
            os.mkfifo(fifo)

            good_line = json.dumps({
                "schema": ec.SCHEMA_V1,
                "ts": 10.0,
                "source": "bpf_lsm",
                "kind": "exec",
                "pid": 100,
                "app_id": "app1",
                "exe": "/usr/bin/demo",
            }).encode("utf-8") + b"\n"

            for bad_out in (
                "",
                f"{td}/bad\x07.jsonl",
                f"{td}/../escape.jsonl",
                str(sym_dir / "events.jsonl"),
                str(fifo),
                "/dev/null",
            ):
                with self.assertRaises((OSError, ValueError)):
                    ec.EventConsumer().consume_jsonl_stream(io.BytesIO(good_line), events_out_path=bad_out)
                with self.assertRaises((OSError, ValueError)):
                    ec.EventConsumer().consume_jsonl_stream(io.BytesIO(good_line), alerts_out_path=bad_out)

            # Duplicate-key and NaN lines are counted as malformed; valid line writes 0600 JSONL.
            stream = io.BytesIO(
                b'{"schema":"wcos.security.event.v1","ts":1,"ts":2,"source":"bpf_lsm","kind":"exec","pid":1}\n'
                b'{"schema":"wcos.security.event.v1","ts":Infinity,"source":"bpf_lsm","kind":"exec","pid":2}\n'
                + good_line
            )
            ev_out = str(real_dir / "events.jsonl")
            al_out = str(real_dir / "alerts.jsonl")
            summary = ec.EventConsumer().consume_jsonl_stream(
                stream, events_out_path=ev_out, alerts_out_path=al_out
            )
            self.assertEqual(summary["records"], 1)
            self.assertEqual(summary["malformed_lines"], 2)
            self.assertEqual(stat.S_IMODE(os.stat(ev_out).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(al_out).st_mode), 0o600)


class TestGuestSessionStrictBoundary(unittest.TestCase):
    def test_control_chars_fifo_and_cli_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-gs-bnd-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            sym_dir = root / "symdir"
            os.symlink(real_dir, sym_dir)
            fifo = root / "profile.fifo"
            os.mkfifo(fifo)

            for bad in (
                "",
                Path(f"{td}/bad\x07"),
                Path(f"{td}/bad\n"),
                Path(f"{td}/bad\x7f"),
                Path(f"{td}/../escape"),
                sym_dir / "guest",
                Path("/dev/null"),
                Path("/proc/self"),
                Path("/sys/class"),
            ):
                with self.assertRaises(ValueError):
                    gs._assert_safe_path(bad, label="sessions_root")

            with self.assertRaises(ValueError):
                gs.create_guest_session(sessions_root=real_dir, timestamp_unix=True)

            # Valid start writes 0600 profile inside 0700 home.
            prof = gs.create_guest_session(sessions_root=real_dir, timestamp_unix=1700000000)
            home = Path(prof["home_dir"])
            self.assertEqual(stat.S_IMODE(os.stat(home).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(home / ".wcos-guest-profile.json").st_mode), 0o600)
            self.assertTrue(gs.reset_guest_session(home, sessions_root=real_dir)["zero_residue"])

            # CLI start / reset exit 2 cleanly on unsafe paths.
            for argv in (
                ["start", "--sessions-root", f"{td}/bad\x07"],
                ["start", "--sessions-root", f"{td}/../escape"],
                ["start", "--sessions-root", str(sym_dir / "s")],
                ["start", "--sessions-root", "/dev/null"],
                ["reset", f"{td}/bad\x7f", "--sessions-root", str(real_dir)],
                ["reset", str(real_dir), "--sessions-root", str(real_dir)],
            ):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = gs.main(argv)
                self.assertEqual(rc, 2, f"expected exit 2 for {argv}, got {rc}")

            # CLI validate rejects FIFO (non-blocking), control-char path, and symlinked ancestor cleanly.
            for bad_val in (str(fifo), f"{td}/bad\x07.json", str(sym_dir / "p.json")):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = gs.main(["validate", bad_val])
                self.assertEqual(rc, 2)


class TestInstallerSecurityGateStrictBoundary(unittest.TestCase):
    def test_paths_symlinks_fifo_strict_json_and_cli_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-isg-bnd-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir(mode=0o700)
            sym_dir = root / "symdir"
            os.symlink(real_dir, sym_dir)
            fifo = root / "pipe.json"
            os.mkfifo(fifo)

            for bad in (
                "",
                f"{td}/bad\x07.json",
                f"{td}/bad\n.json",
                f"{td}/bad\x7f.json",
                f"{td}/../escape.json",
                str(sym_dir / "policy.json"),
                "/dev/null",
                "/proc/self/environ",
                "/sys/kernel/notes",
            ):
                with self.assertRaises(gate.InstallerSecurityGateError):
                    gate._assert_safe_path(bad, label="test")

            with self.assertRaises(gate.InstallerSecurityGateError):
                gate._read_regular_file_nofollow(str(fifo), 4096)
            with self.assertRaises(gate.InstallerSecurityGateError):
                gate._hash_regular_file_nofollow(str(fifo))
            with self.assertRaises(gate.InstallerSecurityGateError):
                gate._atomic_write_nofollow(str(real_dir), "bad\x07name.txt", b"x")
            with self.assertRaises(gate.InstallerSecurityGateError):
                gate._atomic_write_nofollow(str(sym_dir), "ok.txt", b"x")

            # Strict JSON: duplicate keys and NaN/Infinity rejected in policy file.
            dup_pol = real_dir / "dup.json"
            dup_pol.write_text('{"schema":"wcos-installer-security-policy-v1","schema":"x"}\n', encoding="utf-8")
            with self.assertRaises(gate.InstallerSecurityGateError):
                gate.load_and_validate_policy_file(str(dup_pol))

            nan_pol = real_dir / "nan.json"
            nan_pol.write_text('{"schema":"wcos-installer-security-policy-v1","x":NaN}\n', encoding="utf-8")
            with self.assertRaises(gate.InstallerSecurityGateError):
                gate.load_and_validate_policy_file(str(nan_pol))

            # CLI exit 2 on unsafe paths across subcommands.
            for argv in (
                ["validate-policy", "--policy", f"{td}/bad\x07.json"],
                ["validate-policy", "--policy", str(fifo)],
                ["validate-policy", "--policy", str(sym_dir / "dup.json")],
                ["validate-policy", "--policy", str(nan_pol)],
                ["export-recovery-key", "--out-dir", str(sym_dir)],
                ["export-recovery-key", "--out-dir", str(real_dir), "--filename", "rk\x7f.txt"],
                ["audit-log", "--log", str(fifo)],
                ["audit-log", "--log", f"{td}/../escape.log"],
                ["audit-log", "--log", "/dev/null"],
            ):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    rc = gate.main(argv)
                self.assertEqual(rc, 2, f"expected exit 2 for {argv}, got {rc}")

    def test_source_parity_invariants_and_zero_network_imports(self) -> None:
        for name in (
            "disposable_sandbox.py",
            "event_consumer.py",
            "guest_session.py",
            "installer_security_gate.py",
        ):
            src = (PROTO_DIR / name).read_text(encoding="utf-8")
            self.assertIn("allow_nan=False", src, f"{name} missing allow_nan=False")
            for net in ("import urllib", "import requests", "import http.client", "import socket"):
                self.assertNotIn(net, src, f"{name} must not import {net}")
        for name in ("disposable_sandbox.py", "guest_session.py", "installer_security_gate.py"):
            src = (PROTO_DIR / name).read_text(encoding="utf-8")
            self.assertIn("O_NOCTTY", src, f"{name} missing O_NOCTTY")
            self.assertIn("O_NONBLOCK", src, f"{name} missing O_NONBLOCK")


if __name__ == "__main__":
    unittest.main()
