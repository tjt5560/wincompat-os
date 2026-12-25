#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560 and WCOS contributors.
"""Strict boundary-hardening contract tests for security_center_status,
ab_slot_policy, app_receipts, and archive_scan_hook (host-only, zero network,
zero QEMU).
"""

from __future__ import annotations

import ast
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import ab_slot_policy  # noqa: E402
import app_receipts  # noqa: E402
import archive_scan_hook  # noqa: E402
import security_center_status  # noqa: E402


class TestStrictJsonAndOpenFlagsContract(unittest.TestCase):
    MODULES = (
        ROOT / "security_center_status.py",
        ROOT / "ab_slot_policy.py",
        ROOT / "app_receipts.py",
        ROOT / "archive_scan_hook.py",
    )

    def test_all_json_dumps_enforce_allow_nan_false(self) -> None:
        for mod_path in self.MODULES:
            tree = ast.parse(mod_path.read_text(encoding="utf-8"), filename=str(mod_path))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "dumps"
                ):
                    kw = {k.arg: k.value for k in node.keywords}
                    self.assertIn(
                        "allow_nan",
                        kw,
                        f"{mod_path.name}:{node.lineno} json.dumps() missing allow_nan=False",
                    )
                    self.assertIsInstance(kw["allow_nan"], ast.Constant)
                    self.assertIs(kw["allow_nan"].value, False)

    def test_file_readers_include_noctty_nofollow_nonblock_cloexec(self) -> None:
        for mod_path in self.MODULES:
            src = mod_path.read_text(encoding="utf-8")
            for flag in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY"):
                self.assertIn(flag, src, f"{mod_path.name} missing {flag}")


class TestSecurityCenterStatusBoundary(unittest.TestCase):
    def test_check_safe_path_rejects_unsafe_inputs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-scs-bound-") as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            sym_dir = Path(td) / "symdir"
            os.symlink(real_dir, sym_dir)
            real_file = real_dir / "f.json"
            real_file.write_text("{}", encoding="utf-8")
            sym_file = Path(td) / "sym.json"
            os.symlink(real_file, sym_file)

            for bad in (
                "",
                "bad\x00path",
                "bad\x07path",
                "bad\npath",
                "bad\x7fpath",
                f"{td}/../etc/passwd",
                "/dev/null",
                "/proc/self/environ",
                "/sys/kernel/notes",
                str(sym_file),
                str(sym_dir / "f.json"),
            ):
                with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                    security_center_status._check_safe_path(bad, "test", check_final_symlink=True)

    def test_open_regular_nofollow_rejects_fifo_and_cli_exits_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-scs-fifo-") as td:
            fifo = Path(td) / "pipe.json"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                security_center_status._open_regular_nofollow(str(fifo))

            err = io.StringIO()
            with redirect_stderr(err):
                rc = security_center_status.main(["--broker-status", "/proc/self/environ"])
            self.assertEqual(rc, 2)

            err = io.StringIO()
            with redirect_stderr(err):
                rc = security_center_status.main(["--exclusions-file", f"{td}/bad\x07.json"])
            self.assertEqual(rc, 2)

            err = io.StringIO()
            with redirect_stderr(err):
                rc = security_center_status.main(["--defs-dir", f"{td}/../defs"])
            self.assertEqual(rc, 2)


class TestABSlotPolicyBoundary(unittest.TestCase):
    def test_check_safe_path_rejects_control_chars_and_traversal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ab-bound-") as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            sym_dir = Path(td) / "sym"
            os.symlink(real_dir, sym_dir)
            for bad in (
                "",
                "bad\x00.json",
                "bad\x07.json",
                "bad\n.json",
                "bad\x7f.json",
                f"{td}/../state.json",
                "/dev/null",
                "/proc/self/environ",
                "/sys/kernel/notes",
                str(sym_dir / "state.json"),
            ):
                with self.assertRaises(ab_slot_policy.ABSlotPolicyError, msg=f"expected rejection for {bad!r}"):
                    ab_slot_policy._check_safe_path(bad)

    def test_load_state_file_rejects_fifo_and_cli_exits_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ab-fifo-") as td:
            fifo = Path(td) / "state.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ab_slot_policy.ABSlotPolicyError):
                ab_slot_policy.load_state_file(str(fifo))

            nan_file = Path(td) / "nan.json"
            nan_file.write_text('{"schema_version": NaN}', encoding="utf-8")
            with self.assertRaises(ab_slot_policy.ABSlotPolicyError):
                ab_slot_policy.load_state_file(str(nan_file))

            err = io.StringIO()
            with redirect_stderr(err):
                rc = ab_slot_policy.main(["validate-state", "--state", f"{td}/bad\x07.json"])
            self.assertEqual(rc, 2)

            err = io.StringIO()
            with redirect_stderr(err):
                rc = ab_slot_policy.main(["validate-state", "--state", "/proc/self/environ"])
            self.assertEqual(rc, 2)


class TestAppReceiptsBoundary(unittest.TestCase):
    def test_rejects_control_chars_fifo_and_cli_exits_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-rec-bound-") as td:
            fifo = Path(td) / "receipts.fifo"
            os.mkfifo(fifo)
            with self.assertRaises(ValueError):
                app_receipts._read_lines_no_follow(fifo, 4096)

            for bad in (
                Path("bad\x07.jsonl"),
                Path("bad\n.jsonl"),
                Path("bad\x7f.jsonl"),
                Path(f"{td}/../escape.jsonl"),
                Path("/dev/null"),
                Path("/proc/self/environ"),
                Path("/sys/kernel/notes"),
            ):
                with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                    app_receipts._reject_system_path(bad)

            for argv in (
                ["--path", f"{td}/bad\x07.jsonl", "query"],
                ["--path", "/dev/null", "query"],
                ["--path", f"{td}/ok.jsonl", "--max-bytes", "0", "query"],
                ["--path", f"{td}/ok.jsonl", "query", "--limit", "0"],
                ["--path", f"{td}/ok.jsonl", "prune", "--retention-days", "-1"],
            ):
                err = io.StringIO()
                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = app_receipts.main(argv)
                self.assertEqual(rc, 2, f"expected exit 2 for argv={argv!r}")


class TestArchiveScanHookBoundary(unittest.TestCase):
    def test_member_name_and_path_guards(self) -> None:
        for bad_name in ("", "a\x00b", "a\x07b", "a\nb", "a\x7fb", "../evil.txt", "/etc/passwd"):
            with self.assertRaises(ValueError, msg=f"expected member rejection for {bad_name!r}"):
                archive_scan_hook.validate_member_name(bad_name)

        with tempfile.TemporaryDirectory(prefix="wcos-arch-bound-") as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            sym_dir = Path(td) / "symdir"
            os.symlink(real_dir, sym_dir)
            fifo = Path(td) / "pipe.zip"
            os.mkfifo(fifo)

            for bad in (
                Path(f"{td}/bad\x07.zip"),
                Path(f"{td}/../escape.zip"),
                Path("/dev/null"),
                Path("/proc/self/environ"),
                Path("/sys/kernel/notes"),
                sym_dir / "a.zip",
                fifo,
            ):
                with self.assertRaises(ValueError, msg=f"expected archive rejection for {bad!r}"):
                    archive_scan_hook._check_archive_path(bad)

            for bad_cli in (f"{td}/bad\x07.zip", "/dev/null", str(fifo), f"{td}/../escape.zip"):
                err = io.StringIO()
                out = io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = archive_scan_hook.main(["inspect", bad_cli])
                self.assertEqual(rc, 2, f"expected exit 2 for inspect {bad_cli!r}")


if __name__ == "__main__":
    unittest.main()
