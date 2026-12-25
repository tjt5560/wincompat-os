#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Strict boundary-parity contract tests for the 4 WCOS security guest harness drivers:

- security/scanner-proto/guest_phase4_exits/phase4_exits_guest_test.py
- security/scanner-proto/guest_phase4_exits/phase4_exit3_guest_test.py
- security/scanner-proto/guest_update_check/update_privacy_test.py
- security/scanner-proto/guest_desktop_status/desktop_status_guest_test.py

Host-only, zero network, zero QEMU.
"""
from __future__ import annotations

import importlib.util
import io
import json
import os
import pathlib
import stat
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
SCANNER_PROTO = REPO_ROOT / "security" / "scanner-proto"

DRIVERS = (
    (
        "phase4_exits",
        SCANNER_PROTO / "guest_phase4_exits" / "phase4_exits_guest_test.py",
        "PHASE4-EXITS: CHECK",
        "PHASE4-EXITS: SUMMARY",
        "phase4_exits_1_2_4",
        False,
    ),
    (
        "phase4_exit3",
        SCANNER_PROTO / "guest_phase4_exits" / "phase4_exit3_guest_test.py",
        "PHASE4-EXIT3: CHECK",
        "PHASE4-EXIT3: SUMMARY",
        "phase4_exit3",
        False,
    ),
    (
        "update_privacy",
        SCANNER_PROTO / "guest_update_check" / "update_privacy_test.py",
        "UPDATE-PRIVACY: CHECK",
        "UPDATE-PRIVACY: SUMMARY",
        "phase4_exit6",
        True,
    ),
    (
        "desktop_status",
        SCANNER_PROTO / "guest_desktop_status" / "desktop_status_guest_test.py",
        "DESKTOP-STATUS: CHECK",
        "DESKTOP-STATUS: SUMMARY",
        "desktop_status_guest",
        False,
    ),
)


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(f"wcos_strict_driver_{name}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_cli(mod, argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = mod.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _passing_serial_log(mod, check_prefix: str, summary_prefix: str, summary_key: str, has_guest_only: bool) -> str:
    checks = list(mod.guest.REQUIRED_CHECKS)
    if has_guest_only:
        checks.extend(mod.guest.GUEST_ONLY_CHECKS)
    lines = [f"{check_prefix} {name} PASS - ok" for name in checks]
    summary = {summary_key: True, "passed": len(checks), "failed": 0}
    lines.append(f"{summary_prefix} {json.dumps(summary, sort_keys=True)}")
    return "\n".join(lines) + "\n"


class GuestHarnessStrictParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mods = {}
        for name, path, *_ in DRIVERS:
            cls.mods[name] = _load_module(name, path)

    def test_source_hygiene_no_shutil_copy2_and_strict_flags(self) -> None:
        for name, path, *_ in DRIVERS:
            with self.subTest(driver=name):
                src = path.read_text(encoding="utf-8")
                self.assertNotIn("shutil.copy2", src)
                self.assertIn("O_NOFOLLOW", src)
                self.assertIn("O_NONBLOCK", src)
                self.assertIn("O_CLOEXEC", src)
                self.assertIn("O_NOCTTY", src)
                self.assertIn("allow_nan=False", src)
                self.assertIn("_no_dups", src)
                self.assertIn("_reject_constant", src)

    def test_assert_safe_host_path_rejects_unsafe_inputs(self) -> None:
        for name, *_ in DRIVERS:
            mod = self.mods[name]
            with self.subTest(driver=name), tempfile.TemporaryDirectory() as td:
                base = pathlib.Path(td)
                real_dir = base / "real"
                real_dir.mkdir()
                link_dir = base / "link"
                link_dir.symlink_to(real_dir)
                fifo = base / "pipe.fifo"
                os.mkfifo(fifo)

                bad_paths = [
                    "",
                    "bad\x00path",
                    "bad\npath",
                    "bad\x07path",
                    "bad\x7fpath",
                    str(base / ".." / "escape"),
                    "/dev/null",
                    "/proc/self/environ",
                    "/sys/kernel/notes",
                    str(link_dir),
                    str(link_dir / "nested" / "serial.log"),
                    str(fifo),
                ]
                for bad in bad_paths:
                    with self.assertRaises(ValueError, msg=f"{name} accepted {bad!r}"):
                        mod._assert_safe_host_path(bad)

    def test_judge_serial_log_rejects_duplicate_keys_non_finite_and_oversized(self) -> None:
        for name, _, check_prefix, summary_prefix, summary_key, has_guest_only in DRIVERS:
            mod = self.mods[name]
            with self.subTest(driver=name):
                good_log = _passing_serial_log(mod, check_prefix, summary_prefix, summary_key, has_guest_only)
                good_verdict = mod.judge_serial_log(good_log)
                self.assertTrue(good_verdict["passed"], good_verdict)

                checks = list(mod.guest.REQUIRED_CHECKS)
                if has_guest_only:
                    checks.extend(mod.guest.GUEST_ONLY_CHECKS)
                check_lines = "\n".join(f"{check_prefix} {c} PASS - ok" for c in checks) + "\n"

                dup_log = (
                    check_lines
                    + f'{summary_prefix} {{"{summary_key}": true, "{summary_key}": true, "passed": {len(checks)}, "failed": 0}}\n'
                )
                self.assertFalse(mod.judge_serial_log(dup_log)["passed"])
                self.assertIsNone(mod.judge_serial_log(dup_log)["summary"])

                nan_log = (
                    check_lines
                    + f'{summary_prefix} {{"{summary_key}": true, "passed": {len(checks)}, "failed": 0, "score": NaN}}\n'
                )
                self.assertFalse(mod.judge_serial_log(nan_log)["passed"])
                self.assertIsNone(mod.judge_serial_log(nan_log)["summary"])

                inf_log = (
                    check_lines
                    + f'{summary_prefix} {{"{summary_key}": true, "passed": {len(checks)}, "failed": 0, "score": Infinity}}\n'
                )
                self.assertFalse(mod.judge_serial_log(inf_log)["passed"])
                self.assertIsNone(mod.judge_serial_log(inf_log)["summary"])

                list_log = check_lines + f"{summary_prefix} [1, 2, 3]\n"
                self.assertFalse(mod.judge_serial_log(list_log)["passed"])
                self.assertIsNone(mod.judge_serial_log(list_log)["summary"])

    def test_verdict_only_atomic_0600_and_refuses_fifo_symlink_and_bad_cli(self) -> None:
        for name, _, check_prefix, summary_prefix, summary_key, has_guest_only in DRIVERS:
            mod = self.mods[name]
            with self.subTest(driver=name), tempfile.TemporaryDirectory() as td:
                base = pathlib.Path(td)

                # Valid --verdict-only writes 0o600 verdict.json atomically.
                ok_dir = base / "ok"
                ok_dir.mkdir()
                (ok_dir / "serial.log").write_text(
                    _passing_serial_log(mod, check_prefix, summary_prefix, summary_key, has_guest_only),
                    encoding="utf-8",
                )
                rc, out, err = _run_cli(mod, ["--verdict-only", str(ok_dir)])
                self.assertEqual(rc, 0, f"{name}: err={err!r} out={out!r}")
                verdict_path = ok_dir / "verdict.json"
                self.assertTrue(verdict_path.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(verdict_path).st_mode), 0o600)
                parsed = json.loads(out)
                self.assertTrue(parsed["passed"])

                # FIFO serial.log must fail closed with CLI exit 2 (never block).
                fifo_dir = base / "fifo_case"
                fifo_dir.mkdir()
                os.mkfifo(fifo_dir / "serial.log")
                rc, _, _ = _run_cli(mod, ["--verdict-only", str(fifo_dir)])
                self.assertEqual(rc, 2)

                # Symlink serial.log must fail closed with CLI exit 2.
                sym_dir = base / "sym_log"
                sym_dir.mkdir()
                (sym_dir / "serial.log").symlink_to(ok_dir / "serial.log")
                rc, _, _ = _run_cli(mod, ["--verdict-only", str(sym_dir)])
                self.assertEqual(rc, 2)

                # Symlinked verdict.json target must fail closed with CLI exit 2.
                sym_out = base / "sym_verdict"
                sym_out.mkdir()
                (sym_out / "serial.log").write_text(
                    _passing_serial_log(mod, check_prefix, summary_prefix, summary_key, has_guest_only),
                    encoding="utf-8",
                )
                target = base / "do_not_clobber.txt"
                target.write_text("KEEP", encoding="utf-8")
                (sym_out / "verdict.json").symlink_to(target)
                rc, _, _ = _run_cli(mod, ["--verdict-only", str(sym_out)])
                self.assertEqual(rc, 2)
                self.assertEqual(target.read_text(encoding="utf-8"), "KEEP")

                # Empty / control-char / traversal / system paths / bad timeout all return CLI exit 2.
                for bad_argv in (
                    ["--verdict-only", ""],
                    ["--verdict-only", "/proc/self"],
                    ["--verdict-only", str(base / ".." / "escape")],
                    ["--verdict-only", f"{base}/bad\x1fdir"],
                    ["--stage-only", ""],
                    ["--stage-only", "/dev/shm/../../etc"],
                    ["--stage-only", f"{base}/bad\ndir"],
                    ["--timeout", "0"],
                    ["--timeout", "-5"],
                    ["--timeout", "999999"],
                    ["--image", "/dev/null"],
                    ["--image", str(fifo_dir / "serial.log")],
                ):
                    rc, _, _ = _run_cli(mod, bad_argv)
                    self.assertEqual(rc, 2, f"{name} expected exit 2 for {bad_argv!r}, got {rc}")

                # Missing --image still returns 77 (skip).
                rc, _, _ = _run_cli(mod, [])
                self.assertEqual(rc, 77)

    def test_stage_only_succeeds_and_writes_expected_tree(self) -> None:
        for name, *_ in DRIVERS:
            mod = self.mods[name]
            with self.subTest(driver=name), tempfile.TemporaryDirectory() as td:
                dest = pathlib.Path(td) / "staged"
                rc, out, err = _run_cli(mod, ["--stage-only", str(dest)])
                self.assertEqual(rc, 0, f"{name}: err={err!r} out={out!r}")
                self.assertTrue((dest / "usr" / "local" / "sbin").is_dir())
                self.assertTrue((dest / "etc" / "systemd" / "system" / "multi-user.target.wants").is_dir())


if __name__ == "__main__":
    unittest.main()
