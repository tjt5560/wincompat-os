#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560 and WCOS contributors.
"""Strict boundary-hardening contract tests for behavioural_cli,
behavioural_rules, crash_rollback, and definitions (host-only, zero network,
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

import behavioural_cli  # noqa: E402
import behavioural_rules  # noqa: E402
import crash_rollback  # noqa: E402
import definitions  # noqa: E402


class TestAstJsonAndOpenFlagsContract(unittest.TestCase):
    ALL_MODULES = (
        ROOT / "behavioural_cli.py",
        ROOT / "behavioural_rules.py",
        ROOT / "crash_rollback.py",
        ROOT / "definitions.py",
    )
    IO_MODULES = (
        ROOT / "behavioural_cli.py",
        ROOT / "crash_rollback.py",
        ROOT / "definitions.py",
    )

    def test_all_json_dumps_enforce_allow_nan_false(self) -> None:
        for mod_path in self.ALL_MODULES:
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
        for mod_path in self.IO_MODULES:
            src = mod_path.read_text(encoding="utf-8")
            for flag in ("O_NOFOLLOW", "O_NONBLOCK", "O_CLOEXEC", "O_NOCTTY"):
                self.assertIn(flag, src, f"{mod_path.name} missing {flag}")


class TestBehaviouralCliAndRulesBoundary(unittest.TestCase):
    def test_behavioural_cli_path_and_fifo_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-beh-bound-") as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            sym_dir = Path(td) / "sym"
            os.symlink(real_dir, sym_dir)
            fifo = Path(td) / "events.fifo"
            os.mkfifo(fifo)

            for bad in (
                "",
                "bad\x00.jsonl",
                "bad\x07.jsonl",
                "bad\n.jsonl",
                "bad\x7f.jsonl",
                f"{td}/../escape.jsonl",
                "/dev/null",
                "/proc/self/environ",
                "/sys/kernel/notes",
                str(sym_dir / "events.jsonl"),
            ):
                with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                    behavioural_cli._assert_safe_path(bad)

            with self.assertRaises(ValueError):
                behavioural_cli._open_input_nosymlink(str(fifo))

            for argv in (
                ["replay", f"{td}/bad\x07.jsonl"],
                ["replay", "/proc/self/environ"],
                ["replay", str(fifo)],
                ["alerts", f"{td}/../escape.jsonl"],
            ):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = behavioural_cli.main(argv)
                self.assertEqual(rc, 2, f"expected exit 2 for argv={argv!r}")

    def test_behavioural_rules_config_and_norm_path_guards(self) -> None:
        with self.assertRaises(ValueError):
            behavioural_rules.RuleConfig(doc_window_s=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            behavioural_rules.RuleConfig(doc_threshold=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            behavioural_rules.RuleConfig(doc_window_s=float("nan"))
        with self.assertRaises(ValueError):
            behavioural_rules.RuleConfig(max_tracked_pids=False)  # type: ignore[arg-type]

        for bad_raw in ("", "a\x00b", "a\x07b", "a\nb", "a\x7fb"):
            self.assertEqual(behavioural_rules._norm_path(bad_raw), "")


class TestCrashRollbackBoundary(unittest.TestCase):
    def test_path_fifo_json_and_cli_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cr-bound-") as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            sym_dir = Path(td) / "sym"
            os.symlink(real_dir, sym_dir)
            fifo = Path(td) / "state.fifo"
            os.mkfifo(fifo)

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
                str(sym_dir / "crash_guard.json"),
            ):
                with self.assertRaises(ValueError, msg=f"expected rejection for {bad!r}"):
                    crash_rollback._check_safe_path(bad)
                with self.assertRaises(OSError, msg=f"expected write refusal for {bad!r}"):
                    crash_rollback._write_json_atomic(bad, {"schema": crash_rollback.SCHEMA_VERSION})

            self.assertIsNone(crash_rollback._read_json_nofollow(str(fifo)))
            dup = Path(td) / "dup.json"
            dup.write_text('{"schema": "a", "schema": "b"}', encoding="utf-8")
            self.assertIsNone(crash_rollback._read_json_nofollow(str(dup)))
            nan = Path(td) / "nan.json"
            nan.write_text('{"schema": NaN}', encoding="utf-8")
            self.assertIsNone(crash_rollback._read_json_nofollow(str(nan)))

            for argv in (
                ["status", "--store", f"{td}/bad\x07", "--keys-dir", str(real_dir)],
                ["status", "--store", "/proc/self/environ", "--keys-dir", str(real_dir)],
                ["status", "--store", str(real_dir), "--keys-dir", f"{td}/../keys"],
            ):
                out, err = io.StringIO(), io.StringIO()
                with redirect_stdout(out), redirect_stderr(err):
                    rc = crash_rollback.main(argv)
                self.assertEqual(rc, 2, f"expected exit 2 for argv={argv!r}")


class TestDefinitionsBoundary(unittest.TestCase):
    def test_check_safe_path_and_strict_manifest_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-defs-bound-") as td:
            real_dir = Path(td) / "real"
            real_dir.mkdir()
            sym_dir = Path(td) / "sym"
            os.symlink(real_dir, sym_dir)

            for bad in (
                "",
                "bad\x00dir",
                "bad\x07dir",
                "bad\ndir",
                "bad\x7fdir",
                f"{td}/../keys",
                "/dev/null",
                "/proc/self/environ",
                "/sys/kernel/notes",
                str(sym_dir / "keys"),
            ):
                with self.assertRaises(definitions.DefinitionsError, msg=f"expected rejection for {bad!r}"):
                    definitions._check_safe_path(bad)
                with self.assertRaises(definitions.DefinitionsError, msg=f"expected load_keys refusal for {bad!r}"):
                    definitions.load_keys(bad)

        with self.assertRaises(definitions.DefinitionsError):
            definitions.parse_manifest(b'{"format": 1, "format": 1}')
        with self.assertRaises(definitions.DefinitionsError):
            definitions.parse_manifest(b'{"format": NaN}')


if __name__ == "__main__":
    unittest.main()
