#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract for check_change_ships_test.py, pc_queue.py, and check_docs_consistency.py."""
from __future__ import annotations

import ast
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SHIP_SCRIPT = REPO / "testing/ci/check_change_ships_test.py"
QUEUE_SCRIPT = REPO / "testing/ci/pc_queue.py"
DOCS_SCRIPT = REPO / "testing/docs/check_docs_consistency.py"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "urllib3",
    "http",
    "requests",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "xmlrpc",
    "aiohttp",
    "httpx",
}


def _offline_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
    }
    if extra:
        env.update(extra)
    return env


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run(script: pathlib.Path, *args: str, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        cwd=str(REPO),
        env=_offline_env(extra_env),
        capture_output=True,
        text=True,
        timeout=30,
    )


class TestShipTestPcQueueAndDocsConsistencyFailClosedContract(unittest.TestCase):
    def test_01_spdx_zero_network_imports_and_json_rs_parity(self) -> None:
        for script in (SHIP_SCRIPT, QUEUE_SCRIPT, DOCS_SCRIPT):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", text[:300], script.name)
            tree = ast.parse(text, filename=str(script))
            imports: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imports.add(node.module.split(".")[0])
            self.assertFalse(
                imports & FORBIDDEN_NET_IMPORTS,
                f"{script.name} imported forbidden network modules: {imports & FORBIDDEN_NET_IMPORTS}",
            )
        self.assertEqual(
            (REPO / "security/rust-verifier/src/json.rs").read_bytes(),
            (REPO / "shell/native/src/json.rs").read_bytes(),
        )

    def test_02_check_change_ships_test_fail_closed_negative(self) -> None:
        mod = _load_module("wcos_ship_neg", SHIP_SCRIPT)
        with tempfile.TemporaryDirectory(prefix="wcos-ship-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "regular.txt"
            reg.write_text("sentinel\n", encoding="utf-8")
            real_dir = root / "repo"
            real_dir.mkdir()
            sym = root / "sym_repo"
            sym.symlink_to(real_dir)
            fifo = root / "fifo"
            os.mkfifo(fifo)

            # Invalid refs fail closed with rc=2 (no traceback)
            for bad_ref in ("", "--exec=evil", "HEAD..MAIN", "a\x01b", "bad ref", "x" * 300):
                r = _run(SHIP_SCRIPT, "--head", bad_ref)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for --head {bad_ref!r}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # Oversized PR_BODY fails closed with rc=2
            r_big = _run(SHIP_SCRIPT, "--base", "HEAD~1", "--head", "HEAD", extra_env={"PR_BODY": "A" * 70000})
            self.assertEqual(r_big.returncode, 2)
            self.assertNotIn("Traceback", r_big.stderr)

            # Invalid root paths fail closed inside _validate_root
            for bad_root in ("", "   ", "a\x07b", str(root / "../escape"), "/proc/self", "/dev/null", "/sys/kernel", str(sym), str(reg / "sub"), str(fifo)):
                with self.assertRaises(RuntimeError):
                    mod._validate_root(bad_root)

            # Case-insensitive PII scrubbing
            win_sample = "c:" + "\\" + "users" + "\\alice\\repo"
            self.assertNotIn("alice", mod._scrub_pii("/users/alice/repo"))
            self.assertNotIn("alice", mod._scrub_pii(win_sample))
            self.assertEqual(reg.read_text(encoding="utf-8"), "sentinel\n")

    def test_03_pc_queue_fail_closed_negative(self) -> None:
        mod = _load_module("wcos_pcq_neg", QUEUE_SCRIPT)
        with tempfile.TemporaryDirectory(prefix="wcos-pcq-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "regular.txt"
            reg.write_text("sentinel\n", encoding="utf-8")
            real_dir = root / "qdir"
            real_dir.mkdir()
            sym = root / "sym_q"
            sym.symlink_to(reg)
            fifo = root / "fifo_q"
            os.mkfifo(fifo)

            for bp in (
                "",
                "   ",
                "bad\x01q",
                str(root / "../escape"),
                "/proc/self/environ",
                "/dev/null",
                "/sys/class",
                str(sym),
                str(reg / "nested/QUEUE.md"),
                str(fifo),
            ):
                r = _run(QUEUE_SCRIPT, "status", "--queue", bp)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for --queue {bp!r}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # prune-cmd rejects DEL (0x7f), control chars, traversal, system roots, bool/out-of-range days
            for bad_jdir in ("", "  ", "dir\x7fname", "dir\x01name", "/proc/self", "../escape"):
                r_p = _run(QUEUE_SCRIPT, "prune-cmd", "--jobs-dir", bad_jdir)
                self.assertEqual(r_p.returncode, 2)
                self.assertNotIn("Traceback", r_p.stderr)
            self.assertEqual(_run(QUEUE_SCRIPT, "prune-cmd", "--days", "0").returncode, 2)
            self.assertEqual(_run(QUEUE_SCRIPT, "prune-cmd", "--days", "9999").returncode, 2)

            # Malformed / NaN / duplicate-key manifest fails closed in record
            for name, body in (
                ("nan.json", '{"commit": "abc", "short_sha": "abc", "team": "T", "job": "J", "n": NaN}'),
                ("dup.json", '{"commit": "abc", "commit": "def", "short_sha": "abc", "team": "T", "job": "J"}'),
                ("missing.json", '{"commit": "abc"}'),
            ):
                mp = root / name
                mp.write_text(body, encoding="utf-8")
                r_rec = _run(QUEUE_SCRIPT, "record", "--manifest", str(mp), "--status", "pass")
                self.assertEqual(r_rec.returncode, 2)
                self.assertNotIn("Traceback", r_rec.stderr)

            win_sample = "c:" + "\\" + "users" + "\\bob\\QUEUE.md"
            self.assertNotIn("bob", mod._scrub_pii("/users/bob/QUEUE.md"))
            self.assertNotIn("bob", mod._scrub_pii(win_sample))
            self.assertEqual(reg.read_text(encoding="utf-8"), "sentinel\n")

    def test_04_check_docs_consistency_fail_closed_negative(self) -> None:
        mod = _load_module("wcos_docs_neg", DOCS_SCRIPT)
        with tempfile.TemporaryDirectory(prefix="wcos-docs-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "regular.txt"
            reg.write_text("sentinel\n", encoding="utf-8")
            real_dir = root / "repo"
            real_dir.mkdir()
            sym = root / "sym_repo"
            sym.symlink_to(real_dir)
            fifo = root / "fifo_repo"
            os.mkfifo(fifo)

            for bp in (
                "",
                "   ",
                "x\x1fy",
                str(root / "../escape"),
                "/proc/version",
                "/dev/zero",
                "/sys/devices",
                str(sym),
                str(reg / "nested/repo"),
                str(fifo),
            ):
                r = _run(DOCS_SCRIPT, "--repo", bp, "--strict")
                self.assertEqual(r.returncode, 2, f"expected rc=2 for --repo {bp!r}: {r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

            # Unreadable mode-0000 --repo fails closed with rc=2 (never silent 0 findings)
            noread = root / "noread_repo"
            noread.mkdir()
            noread.chmod(0o000)
            try:
                r_nr = _run(DOCS_SCRIPT, "--repo", str(noread), "--strict")
                self.assertEqual(r_nr.returncode, 2)
                self.assertNotIn("Traceback", r_nr.stderr)
            finally:
                noread.chmod(0o700)

            win_sample = "c:" + "\\" + "users" + "\\carol\\docs"
            self.assertNotIn("carol", mod._scrub_pii("/users/carol/docs"))
            self.assertNotIn("carol", mod._scrub_pii(win_sample))
            self.assertEqual(reg.read_text(encoding="utf-8"), "sentinel\n")


if __name__ == "__main__":
    unittest.main()
