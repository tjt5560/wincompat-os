#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Host-only fail-closed boundary contract test for behavioural CLI, rules, event consumer & engine worker.

Covers ``behavioural_cli.py``, ``behavioural_rules.py``, ``event_consumer.py``, and
``engine_worker.py``:
1. Symlink, symlinked ancestor, ``..`` traversal, FIFO, and raw/resolved ``/dev|/proc|/sys`` refusal.
2. Bounded rule/event/payload/line/FD sizes and bounded LRU process tracking.
3. Malformed, duplicate-key, NUL-byte, and ``NaN``/``Infinity`` JSON rejection.
4. ``0700`` parent directory and ``0600`` output file permissions.
5. Strict ``MPL-2.0`` SPDX headers and AST offline/zero-network invariants.
"""
from __future__ import annotations

import ast
import io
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

import behavioural_cli as bcli  # noqa: E402
import behavioural_rules as br  # noqa: E402
import engine_worker as ew  # noqa: E402
import event_consumer as ec  # noqa: E402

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


class BehaviouralEventConsumerAndWorkerBoundaryContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-beh-ew-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_behavioural_cli_strict_json_bounds_0700_0600_and_path_refusal(self) -> None:
        # Duplicate JSON keys, NaN, Infinity, NUL bytes, and oversized lines rejected.
        for bad_raw in (
            b'{"ts":1,"kind":"exec","pid":10,"pid":11}',
            b'{"ts":NaN,"kind":"exec","pid":10}',
            b'{"ts":Infinity,"kind":"exec","pid":10}',
            b'{"ts":1,"kind":"exec","pid":10,"exe":"a\x00b"}',
            b"[" + b"1," * 10 + b"1]",
        ):
            with self.assertRaises(ValueError, msg=bad_raw):
                bcli.parse_event_line(bad_raw)

        with self.assertRaises(bcli.LineTooLongError):
            bcli.parse_event_line(b'{"ts":1,"kind":"exec","pid":10,"exe":"' + b"A" * 200 + b'"}', max_line_bytes=64)

        # Output file creates 0700 parent dir and 0600 regular file.
        out_path = self.tmp / "alert-dir" / "alerts.jsonl"
        line = b'{"ts":100.0,"kind":"exec","pid":42,"path":"/tmp/drop.exe"}\n'
        summary, alerts = bcli.replay_stream(io.BytesIO(line), out_path=str(out_path))
        self.assertEqual(summary["alerts_emitted"], 1)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(stat.S_IMODE(out_path.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(out_path.stat().st_mode), 0o600)

        # Symlink target, symlinked parent, '..', /dev|/proc|/sys, and FIFO refused on input & output.
        sym_parent = self.tmp / "sym-parent"
        sym_parent.symlink_to(out_path.parent)
        sym_file = self.tmp / "sym-file.jsonl"
        sym_file.symlink_to(out_path)
        fifo = self.tmp / "events.fifo"
        os.mkfifo(fifo)

        for bad in (
            str(sym_parent / "alerts.jsonl"),
            str(sym_file),
            str(fifo),
            "/dev/null",
            "/proc/version",
            "/sys/kernel/notes",
            str(self.tmp / ".." / "alerts.jsonl"),
        ):
            with self.assertRaises((OSError, ValueError), msg=bad):
                bcli._open_input_nosymlink(bad)
            with self.assertRaises((OSError, ValueError), msg=bad):
                bcli._open_output_nosymlink(bad)

        # CLI returns exit 2 on unsafe input/output paths.
        self.assertEqual(bcli.main(["replay", "/dev/null"]), 2)
        self.assertEqual(bcli.main(["alerts", str(sym_file)]), 2)

    def test_behavioural_rules_validation_and_bounded_state(self) -> None:
        # NUL bytes, bools, negative ints, and non-finite timestamps fail closed.
        with self.assertRaises(ValueError):
            br.ProcessEvent(ts=float("nan"), kind="exec", pid=1)
        with self.assertRaises(ValueError):
            br.ProcessEvent(ts=1.0, kind="exec", pid=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            br.ProcessEvent(ts=1.0, kind="exec", pid=1, uid=-1)
        with self.assertRaises(ValueError):
            br.ProcessEvent(ts=1.0, kind="exec", pid=1, path=123)  # type: ignore[arg-type]
        self.assertEqual(br.BehaviouralEvaluator().process(br.ProcessEvent(ts=1.0, kind="exec", pid=1, path="/tmp/a\x00b")), [])

        # LRU PID tracking remains strictly bounded under flood.
        ev = br.BehaviouralEvaluator(br.RuleConfig(max_tracked_pids=8))
        for pid in range(1, 40):
            ev.process(br.ProcessEvent(ts=float(pid), kind="write", pid=pid, path="/home/u/a.txt"))
        self.assertLessEqual(ev.tracked_pid_count, 8)
        self.assertGreater(ev.stats["pids_evicted"], 0)

    def test_event_consumer_bounds_strict_json_and_symlink_safe_outputs(self) -> None:
        for bad_cap in (0, -5, True, 999_999):
            with self.assertRaises(ValueError, msg=str(bad_cap)):
                ec.WineProcessMap(max_entries=bad_cap)  # type: ignore[arg-type]

        consumer = ec.EventConsumer(max_wine_entries=16)
        stream = io.BytesIO(
            b'{"schema":"wcos.security.event.v1","ts":1.0,"source":"bpf_lsm","kind":"exec","pid":5,"pid":6}\n'
            b'{"schema":"wcos.security.event.v1","ts":NaN,"source":"bpf_lsm","kind":"exec","pid":5}\n'
            b'{"schema":"wcos.security.event.v1","ts":2.0,"source":"bpf_lsm","kind":"exec","pid":7,"path":"/tmp/x.exe"}\n'
        )
        ev_out = self.tmp / "ec-out" / "events.jsonl"
        al_out = self.tmp / "ec-out" / "alerts.jsonl"
        stats = consumer.consume_jsonl_stream(stream, events_out_path=str(ev_out), alerts_out_path=str(al_out))
        self.assertEqual(stats["malformed_lines"], 2)
        self.assertEqual(stats["records"], 1)
        self.assertEqual(stats["alerts_emitted"], 1)
        self.assertEqual(stat.S_IMODE(ev_out.parent.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(ev_out.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(al_out.stat().st_mode), 0o600)

        # Symlinked output refused.
        sym_out = self.tmp / "sym-ec.jsonl"
        sym_out.symlink_to(ev_out)
        with self.assertRaises((OSError, ValueError)):
            consumer.consume_jsonl_stream(io.BytesIO(b""), events_out_path=str(sym_out))

    def test_engine_worker_path_and_fd_boundaries(self) -> None:
        # Non-regular fd (pipe) refused by read_fd.
        r_fd, w_fd = os.pipe()
        try:
            data, why = ew.read_fd(r_fd, 1024)
            self.assertIsNone(data)
            self.assertEqual(why, "not a regular file")
        finally:
            os.close(r_fd)
            os.close(w_fd)

        # Regular file bounded by max_bytes; invalid max_bytes refused.
        sample = self.tmp / "sample.bin"
        sample.write_bytes(b"A" * 64)
        fd = os.open(str(sample), os.O_RDONLY)
        try:
            data, why = ew.read_fd(fd, 32)
            self.assertIsNone(data)
            self.assertEqual(why, "larger than size limit")
            os.lseek(fd, 0, os.SEEK_SET)
            data2, why2 = ew.read_fd(fd, 0)
            self.assertIsNone(data2)
            self.assertEqual(why2, "invalid size limit")
        finally:
            os.close(fd)

        # Symlinks, '..', NUL, and /dev|/proc|/sys refused for worker rule/hash paths.
        sym = self.tmp / "sym-rules.yar"
        sym.symlink_to(sample)
        for bad in (
            str(sym),
            "/dev/null",
            "/proc/self/cmdline",
            "/sys/kernel/notes",
            str(self.tmp / ".." / "sample.bin"),
            "/tmp/a\x00b",
        ):
            with self.assertRaises(ValueError, msg=bad):
                ew._validate_worker_path(bad, "rules")

        # Out-of-range CLI bounds exit 2 cleanly.
        with self.assertRaises(SystemExit) as cm:
            ew.main(["--fd", "-1"])
        self.assertEqual(cm.exception.code, 2)

    def test_spdx_and_offline_invariants(self) -> None:
        targets = [
            SCANNER_DIR / "behavioural_cli.py",
            SCANNER_DIR / "behavioural_rules.py",
            SCANNER_DIR / "event_consumer.py",
            SCANNER_DIR / "engine_worker.py",
            Path(__file__).resolve(),
        ]
        for path in targets:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
            roots = _imported_roots(path)
            bad = roots & FORBIDDEN_NET_MODULES
            self.assertEqual(bad, set(), f"unexpected network imports in {path}: {sorted(bad)}")
            if path.name != "engine_worker.py":
                self.assertNotIn("socket", roots, f"unexpected socket import in {path}")


if __name__ == "__main__":
    unittest.main()
