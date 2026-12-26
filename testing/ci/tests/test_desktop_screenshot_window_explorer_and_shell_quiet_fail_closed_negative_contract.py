#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline non-root negative contract test for:
- testing/smoke/desktop_screenshot.py
- testing/smoke/desktop_window.py
- testing/smoke/explorer_desktop.py
- testing/smoke/shell_quiet.py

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
SHOT_PY = REPO / "testing/smoke/desktop_screenshot.py"
WIN_PY = REPO / "testing/smoke/desktop_window.py"
EXP_PY = REPO / "testing/smoke/explorer_desktop.py"
QUIET_PY = REPO / "testing/smoke/shell_quiet.py"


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


class DesktopScreenshotWindowExplorerAndShellQuietFailClosedTest(unittest.TestCase):
    def test_01_desktop_screenshot_fail_closed_and_pii_scrub(self) -> None:
        mod = _load(SHOT_PY, "_test_dshot_neg")
        for sample in (
            "/root/secret/disk.img",
            "/ROOT/secret/disk.img",
            "/Home/alice/disk.img",
            "d:/users/alice/disk.img",
            _win_user_path("alice"),
        ):
            out = mod._scrub_pii(f"bad {sample}")
            self.assertNotIn("alice", out.lower(), (sample, out))
            self.assertNotIn("/root/", out.lower(), (sample, out))
            self.assertIn("/<user-dir>", out, (sample, out))

        with tempfile.TemporaryDirectory(prefix="wcos-dshot-neg-") as td:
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
                    ["--verdict-only", "   "],
                    ["--timeout", "0", "--verdict-only", str(sub)],
                    ["--timeout", "999999", "--verdict-only", str(sub)],
                    ["--image", str(sub)],
                ):
                    r = subprocess.run(
                        [sys.executable, str(SHOT_PY), *args],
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
                [sys.executable, str(SHOT_PY), "--image", "/Home/alice/missing-wcos.img"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 1, (r.stdout, r.stderr))
            self.assertNotIn("alice", (r.stdout + r.stderr).lower(), (r.stdout, r.stderr))
            self.assertIn("/<user-dir>", r.stdout, r.stdout)

    def test_02_desktop_window_fail_closed_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-dwin-neg-") as td:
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
                    ["--timeout", "0", "--verdict-only", str(sub)],
                    ["--image", str(sub)],
                ):
                    r = subprocess.run(
                        [sys.executable, str(WIN_PY), *args],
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
                [sys.executable, str(WIN_PY), "--image", "/Home/alice/missing-wcos.img"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 1, (r.stdout, r.stderr))
            self.assertNotIn("alice", (r.stdout + r.stderr).lower(), (r.stdout, r.stderr))
            self.assertIn("/<user-dir>", r.stdout, r.stdout)

    def test_03_explorer_desktop_fail_closed_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-exp-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_bytes(b"x")
            unreadable_img = root / "noread.img"
            unreadable_img.write_bytes(b"x")
            os.chmod(unreadable_img, 0o000)
            sub = root / "adir"
            sub.mkdir()
            sym = root / "sym_dir"
            sym.symlink_to(sub)
            fifo = root / "fifo_node"
            os.mkfifo(fifo)
            unreadable_dir = root / "no_read"
            unreadable_dir.mkdir(mode=0o700)
            os.chmod(unreadable_dir, 0o000)
            try:
                for args in (
                    ["--verdict-only", str(reg)],
                    ["--verdict-only", str(root / "missing")],
                    ["--verdict-only", str(unreadable_dir)],
                    ["--verdict-only", str(sym)],
                    ["--verdict-only", str(fifo)],
                    ["--verdict-only", str(reg / "nested")],
                    ["--verdict-only", "foo/../bar"],
                    ["--verdict-only", "/sys/kernel"],
                    ["--timeout", "0", "--verdict-only", str(sub)],
                    ["--image", str(sub)],
                    ["--image", str(unreadable_img)],
                ):
                    r = subprocess.run(
                        [sys.executable, str(EXP_PY), *args],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
                    self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(unreadable_img, 0o600)
                os.chmod(unreadable_dir, 0o700)

            r = subprocess.run(
                [sys.executable, str(EXP_PY), "--image", "/ROOT/secret/missing-wcos.img"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 2, (r.stdout, r.stderr))
            self.assertNotIn("/root/", (r.stdout + r.stderr).lower(), (r.stdout, r.stderr))
            self.assertIn("/<user-dir>", r.stderr, r.stderr)

    def test_04_shell_quiet_fail_closed_json_and_pii_scrub(self) -> None:
        mod = _load(QUIET_PY, "_test_squiet_neg")
        for sample in (
            "/root/secret/bin",
            "/ROOT/secret/bin",
            "/Home/alice/bin",
            "d:/users/alice/bin",
            _win_user_path("alice"),
        ):
            out = mod._scrub_pii(f"bad {sample}")
            self.assertNotIn("alice", out.lower(), (sample, out))
            self.assertNotIn("/root/", out.lower(), (sample, out))
            self.assertIn("/<user-dir>", out, (sample, out))

        # Strict JSON rejects duplicate keys and non-finite numbers
        with self.assertRaises(ValueError):
            mod._strict_json_loads('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            mod._strict_json_loads('{"x": NaN}')

        with tempfile.TemporaryDirectory(prefix="wcos-squiet-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_bytes(b"x")
            sub = root / "adir"
            sub.mkdir()
            sym = root / "sym_bin"
            sym.symlink_to(reg)
            fifo = root / "fifo_node"
            os.mkfifo(fifo)

            for args in (
                ["--idle", "-1", "--scan-only"],
                ["--idle", "999999", "--scan-only"],
                ["--bin", "foo/../bar", "--scan-only"],
                ["--bin", str(sym), "--scan-only"],
                ["--bin", str(fifo), "--scan-only"],
                ["--bin", str(reg / "nested"), "--scan-only"],
                ["--bin", "/proc/self/exe", "--scan-only"],
                ["--bin", str(sub)],
                ["--out", "foo/../bar", "--scan-only"],
                ["--out", str(sym), "--scan-only"],
                ["--out", str(fifo), "--scan-only"],
                ["--out", str(reg / "nested"), "--scan-only"],
            ):
                r = subprocess.run(
                    [sys.executable, str(QUIET_PY), *args],
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=20,
                )
                self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
                self.assertNotIn("Traceback", r.stderr)

            # --inside with non-dir --out fails closed with deterministic non-zero exit and zero traceback
            r_in = subprocess.run(
                [sys.executable, str(QUIET_PY), "--inside", str(reg), "--out", str(reg)],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertIn(r_in.returncode, (1, 2), (r_in.stdout, r_in.stderr))
            self.assertNotIn("Traceback", r_in.stderr)

            # Missing --bin with user path must scrub path in SKIP output
            r = subprocess.run(
                [sys.executable, str(QUIET_PY), "--bin", "/Home/alice/missing-shell-bin"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(r.returncode, 77, (r.stdout, r.stderr))
            self.assertNotIn("alice", (r.stdout + r.stderr).lower(), (r.stdout, r.stderr))


if __name__ == "__main__":
    unittest.main()
