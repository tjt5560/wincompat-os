#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline non-root negative contract test for:
- testing/smoke/network_quiet.py
- testing/smoke/shell_live.py
- testing/smoke/shell_scroll.py
- testing/smoke/shell_session.py
- testing/smoke/shell_themes.py

Verifies fail-closed path/arg/verdict/JSON validation, symlink/special-file/
non-directory ancestor/traversal/unreadable-dir guards, and case-insensitive
PII scrubbing (including /root and Windows user paths) under HOME=/nonexistent,
zero PYTHONPATH, temp dirs only, and zero QEMU.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
NET_PY = REPO / "testing/smoke/network_quiet.py"
LIVE_PY = REPO / "testing/smoke/shell_live.py"
SCROLL_PY = REPO / "testing/smoke/shell_scroll.py"
SESS_PY = REPO / "testing/smoke/shell_session.py"
THEMES_PY = REPO / "testing/smoke/shell_themes.py"


def _load(path: pathlib.Path, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _base_env(**extra: str) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env.update(extra)
    return env


def _win_user_path(name: str, drive: str = "c") -> str:
    bs = chr(92)
    return f"{drive}:{bs}users{bs}{name}{bs}secret"


class NetworkQuietAndShellSmokeScriptsFailClosedNegativeContractTest(unittest.TestCase):
    def _assert_pii_scrubs(self, scrub_fn) -> None:
        for sample in (
            "/root/secret/file",
            "/ROOT/secret/file",
            "/Home/alice/file",
            "d:/users/alice/file",
            _win_user_path("alice"),
        ):
            out = scrub_fn(f"bad {sample}")
            self.assertNotIn("alice", out.lower(), (sample, out))
            self.assertNotIn("/root/", out.lower(), (sample, out))
            self.assertIn("/<user-dir>", out, (sample, out))

    def test_01_network_quiet_fail_closed_and_pii_scrub(self) -> None:
        mod = _load(NET_PY, "_test_nq_neg")
        self._assert_pii_scrubs(mod._scrub_pii)

        with tempfile.TemporaryDirectory(prefix="wcos-nq-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_bytes(b"x")
            sub = root / "adir"
            sub.mkdir()
            sym = root / "sym_dir"
            sym.symlink_to(sub)
            fifo = root / "fifo_node"
            os.mkfifo(fifo)
            unreadable = root / "no_read"
            unreadable.mkdir(mode=0o700)
            os.chmod(unreadable, 0o000)
            try:
                for args in (
                    ["--verdict-only", str(reg)],
                    ["--verdict-only", str(root / "missing")],
                    ["--verdict-only", str(unreadable)],
                    ["--verdict-only", str(sym)],
                    ["--verdict-only", str(fifo)],
                    ["--verdict-only", str(reg / "nested")],
                    ["--verdict-only", "foo/../bar"],
                    ["--verdict-only", "/proc/self/cmdline"],
                    ["--timeout", "0", "--verdict-only", str(sub)],
                    ["--image", str(sub)],
                ):
                    r = subprocess.run(
                        [sys.executable, str(NET_PY), *args],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
                    self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(unreadable, 0o700)

            r = subprocess.run(
                [sys.executable, str(NET_PY), "--image", "/Home/alice/missing-wcos.img"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 1, (r.stdout, r.stderr))
            self.assertNotIn("alice", (r.stdout + r.stderr).lower(), (r.stdout, r.stderr))
            self.assertIn("/<user-dir>", r.stdout, r.stdout)

    def test_02_shell_live_fail_closed_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-slive-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_bytes(b"x")
            sub = root / "adir"
            sub.mkdir()
            sym = root / "sym_dir"
            sym.symlink_to(sub)
            fifo = root / "fifo_node"
            os.mkfifo(fifo)
            unreadable = root / "no_read"
            unreadable.mkdir(mode=0o700)
            os.chmod(unreadable, 0o000)
            try:
                for args in (
                    ["--verdict-only", str(reg)],
                    ["--verdict-only", str(root / "missing")],
                    ["--verdict-only", str(unreadable)],
                    ["--verdict-only", str(sym)],
                    ["--verdict-only", str(fifo)],
                    ["--verdict-only", str(reg / "nested")],
                    ["--verdict-only", "foo/../bar"],
                    ["--verdict-only", "/dev/null"],
                    ["--seconds", "0"],
                    ["--timeout", "0"],
                    ["--image", str(sub)],
                ):
                    r = subprocess.run(
                        [sys.executable, str(LIVE_PY), *args],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
                    self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(unreadable, 0o700)

            r = subprocess.run(
                [sys.executable, str(LIVE_PY), "--image", "/ROOT/secret/missing-wcos.img"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 1, (r.stdout, r.stderr))
            self.assertNotIn("/root/", (r.stdout + r.stderr).lower(), (r.stdout, r.stderr))
            self.assertIn("/<user-dir>", r.stdout, r.stdout)

    def test_03_shell_scroll_fail_closed_json_and_pii_scrub(self) -> None:
        mod = _load(SCROLL_PY, "_test_sscroll_neg")
        self._assert_pii_scrubs(mod._scrub_pii)

        with tempfile.TemporaryDirectory(prefix="wcos-sscroll-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_bytes(b"x")
            sub = root / "adir"
            sub.mkdir()
            sym = root / "sym_dir"
            sym.symlink_to(sub)
            fifo = root / "fifo_node"
            os.mkfifo(fifo)
            unreadable = root / "no_read"
            unreadable.mkdir(mode=0o700)
            os.chmod(unreadable, 0o000)
            bad_json_dir = root / "bad_json"
            bad_json_dir.mkdir()
            (bad_json_dir / "results.json").write_text('{"a": 1, "a": 2}', encoding="utf-8")
            try:
                for args in (
                    ["--seconds", "0"],
                    ["--seconds", "999999"],
                    ["--verdict-only", str(reg)],
                    ["--verdict-only", str(root / "missing")],
                    ["--verdict-only", str(unreadable)],
                    ["--verdict-only", str(sym)],
                    ["--verdict-only", str(fifo)],
                    ["--verdict-only", str(reg / "nested")],
                    ["--verdict-only", "foo/../bar"],
                    ["--verdict-only", str(bad_json_dir)],
                    ["--bin", str(sub)],
                ):
                    r = subprocess.run(
                        [sys.executable, str(SCROLL_PY), *args],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
                    self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(unreadable, 0o700)

            r = subprocess.run(
                [sys.executable, str(SCROLL_PY), "--bin", "/Home/alice/missing-shell"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 77, (r.stdout, r.stderr))
            self.assertNotIn("alice", (r.stdout + r.stderr).lower(), (r.stdout, r.stderr))

    def test_04_shell_session_fail_closed_and_pii_scrub(self) -> None:
        mod = _load(SESS_PY, "_test_ssess_neg")
        self._assert_pii_scrubs(mod._scrub_pii)

        with tempfile.TemporaryDirectory(prefix="wcos-ssess-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_bytes(b"x")
            sym = root / "sym_target"
            sym.symlink_to(reg)
            fifo = root / "fifo_node"
            os.mkfifo(fifo)
            for bad in ("", "   ", "a/../b", "/proc/self/cmdline", str(sym), str(fifo), str(reg / "nested")):
                with self.assertRaises(ValueError, msg=bad):
                    mod._assert_safe_path(bad, label="test-path")

            # Unsafe session name with user path must scrub in exception
            with self.assertRaises(ValueError) as ctx:
                mod.Session(str(reg), str(root), name="/Home/alice/../evil")
            self.assertNotIn("alice", str(ctx.exception).lower())
            self.assertIn("/<user-dir>", str(ctx.exception))

    def test_05_shell_themes_fail_closed_json_and_pii_scrub(self) -> None:
        mod = _load(THEMES_PY, "_test_sthemes_neg")
        self._assert_pii_scrubs(mod._scrub_pii)

        with tempfile.TemporaryDirectory(prefix="wcos-sthemes-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_bytes(b"x")
            sub = root / "adir"
            sub.mkdir()
            sym = root / "sym_dir"
            sym.symlink_to(sub)
            fifo = root / "fifo_node"
            os.mkfifo(fifo)
            unreadable = root / "no_read"
            unreadable.mkdir(mode=0o700)
            os.chmod(unreadable, 0o000)
            bad_json_dir = root / "bad_json"
            bad_json_dir.mkdir()
            (bad_json_dir / "facts.json").write_text('{"x": NaN}', encoding="utf-8")
            try:
                for args in (
                    ["--verdict-only", str(reg)],
                    ["--verdict-only", str(root / "missing")],
                    ["--verdict-only", str(unreadable)],
                    ["--verdict-only", str(sym)],
                    ["--verdict-only", str(fifo)],
                    ["--verdict-only", str(reg / "nested")],
                    ["--verdict-only", "foo/../bar"],
                    ["--verdict-only", str(bad_json_dir)],
                    ["--bin", str(sub)],
                ):
                    r = subprocess.run(
                        [sys.executable, str(THEMES_PY), *args],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
                    self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(unreadable, 0o700)

            r = subprocess.run(
                [sys.executable, str(THEMES_PY), "--bin", "/ROOT/secret/missing-shell"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 77, (r.stdout, r.stderr))
            self.assertNotIn("/root/", (r.stdout + r.stderr).lower(), (r.stdout, r.stderr))


if __name__ == "__main__":
    unittest.main()
