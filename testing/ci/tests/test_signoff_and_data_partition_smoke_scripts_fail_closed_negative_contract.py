#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline non-root negative contract test for:
- testing/smoke/corpus_signoff.py
- testing/smoke/data_partition_guest.py
- testing/smoke/data_partition_layout.py
- testing/smoke/phase3_signoff_check.py
- testing/smoke/phase4_signoff_check.py

Verifies fail-closed path/symlink/FIFO/non-directory-ancestor/traversal/
unreadable-dir/arg/JSON validation and case-insensitive PII scrubbing
(including /root and Windows user paths) under HOME=/nonexistent,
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
CORPUS_PY = REPO / "testing/smoke/corpus_signoff.py"
GUEST_PY = REPO / "testing/smoke/data_partition_guest.py"
LAYOUT_PY = REPO / "testing/smoke/data_partition_layout.py"
P3_PY = REPO / "testing/smoke/phase3_signoff_check.py"
P4_PY = REPO / "testing/smoke/phase4_signoff_check.py"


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


class SignoffAndDataPartitionSmokeScriptsFailClosedNegativeContractTest(unittest.TestCase):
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

    def test_01_corpus_signoff_fail_closed_and_pii_scrub(self) -> None:
        mod = _load(CORPUS_PY, "_test_corpus_neg")
        self._assert_pii_scrubs(mod._scrub_pii)

        with tempfile.TemporaryDirectory(prefix="wcos-corpus-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_bytes(b"x")
            sub = root / "adir"
            sub.mkdir()
            sym = root / "sym_file"
            sym.symlink_to(reg)
            fifo = root / "fifo_node"
            os.mkfifo(fifo)
            unreadable = root / "no_read"
            unreadable.mkdir(mode=0o700)
            os.chmod(unreadable, 0o000)
            try:
                for args in (
                    ["--verdict-only", str(sub)],
                    ["--verdict-only", str(sym)],
                    ["--verdict-only", str(fifo)],
                    ["--verdict-only", str(reg / "nested")],
                    ["--verdict-only", "foo/../bar"],
                    ["--verdict-only", "/proc/self/cmdline"],
                    ["--criterion2", str(reg)],
                    ["--criterion2", str(unreadable)],
                    ["--criterion2", str(root / "missing")],
                    ["--image", str(sub)],
                    ["--image-sha256", "not-a-sha256"],
                ):
                    r = subprocess.run(
                        [sys.executable, str(CORPUS_PY), *args],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
                    self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(unreadable, 0o700)

            with self.assertRaises(ValueError) as ctx:
                mod._assert_safe_path("/Home/alice/../evil", label="test")
            self.assertNotIn("alice", str(ctx.exception).lower())
            self.assertIn("/<user-dir>", str(ctx.exception))

    def test_02_data_partition_guest_fail_closed_and_pii_scrub(self) -> None:
        mod = _load(GUEST_PY, "_test_dpguest_neg")
        self._assert_pii_scrubs(mod._scrub_pii)

        with tempfile.TemporaryDirectory(prefix="wcos-dpguest-neg-") as td:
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
                    ["--timeout", "0", "--list"],
                    ["--verdict-only", str(reg)],
                    ["--verdict-only", str(root / "missing")],
                    ["--verdict-only", str(unreadable)],
                    ["--verdict-only", str(sym)],
                    ["--verdict-only", str(fifo)],
                    ["--verdict-only", str(reg / "nested")],
                    ["--verdict-only", "foo/../bar"],
                    ["--verdict-only", "/dev/null"],
                    ["--image", str(sub)],
                    ["--stage-only", str(reg)],
                    ["--stage-only", str(sym)],
                ):
                    r = subprocess.run(
                        [sys.executable, str(GUEST_PY), *args],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
                    self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(unreadable, 0o700)

    def test_03_data_partition_layout_fail_closed_and_pii_scrub(self) -> None:
        mod = _load(LAYOUT_PY, "_test_dplayout_neg")
        self._assert_pii_scrubs(mod._scrub_pii)

        with tempfile.TemporaryDirectory(prefix="wcos-dplayout-neg-") as td:
            root = pathlib.Path(td)
            sub = root / "adir"
            sub.mkdir()
            tiny = root / "tiny.img"
            tiny.write_bytes(b"not-a-gpt")
            sym = root / "sym.img"
            sym.symlink_to(tiny)
            fifo = root / "fifo.img"
            os.mkfifo(fifo)
            for args in (
                ["--image", str(sub)],
                ["--image", str(sym)],
                ["--image", str(fifo)],
                ["--image", str(tiny / "nested")],
                ["--image", "foo/../bar.img"],
                ["--image", "/proc/self/cmdline"],
                ["--image", str(tiny), "--min-free-mib", "nan"],
                ["--image", str(tiny), "--min-free-mib", "-1"],
                ["--image", str(tiny), "--data-uuid", "not-a-uuid"],
            ):
                r = subprocess.run(
                    [sys.executable, str(LAYOUT_PY), *args],
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
                self.assertNotIn("Traceback", r.stderr)

            r = subprocess.run(
                [sys.executable, str(LAYOUT_PY), "--image", "/ROOT/secret/missing.img"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 1, (r.stdout, r.stderr))
            self.assertNotIn("/root/", (r.stdout + r.stderr).lower(), (r.stdout, r.stderr))
            self.assertIn("/<user-dir>", r.stdout, r.stdout)

    def test_04_phase3_signoff_check_fail_closed_and_pii_scrub(self) -> None:
        mod = _load(P3_PY, "_test_p3_neg")
        self._assert_pii_scrubs(mod._scrub_pii)

        with tempfile.TemporaryDirectory(prefix="wcos-p3-neg-") as td:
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
                    ["--ref-dir", str(reg)],
                    ["--ref-dir", str(root / "missing")],
                    ["--ref-dir", str(unreadable)],
                    ["--ref-dir", str(sym)],
                    ["--ref-dir", str(fifo)],
                    ["--ref-dir", str(reg / "nested")],
                    ["--ref-dir", "foo/../bar"],
                    ["--ref-dir", "/dev/null"],
                    ["--box-dir", str(reg)],
                    ["--box-dir", str(unreadable)],
                    ["--box-dir", str(root / "missing")],
                ):
                    r = subprocess.run(
                        [sys.executable, str(P3_PY), *args],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
                    self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(unreadable, 0o700)

    def test_05_phase4_signoff_check_fail_closed_and_pii_scrub(self) -> None:
        mod = _load(P4_PY, "_test_p4_neg")
        self._assert_pii_scrubs(mod._scrub_pii)

        with tempfile.TemporaryDirectory(prefix="wcos-p4-neg-") as td:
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
                    ["--run-dir", str(reg)],
                    ["--run-dir", str(root / "missing")],
                    ["--run-dir", str(unreadable)],
                    ["--run-dir", str(sym)],
                    ["--run-dir", str(fifo)],
                    ["--run-dir", str(reg / "nested")],
                    ["--run-dir", "foo/../bar"],
                    ["--run-dir", "/proc/self/cmdline"],
                ):
                    r = subprocess.run(
                        [sys.executable, str(P4_PY), *args],
                        env=_base_env(),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(r.returncode, 2, (args, r.stdout, r.stderr))
                    self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(unreadable, 0o700)


if __name__ == "__main__":
    unittest.main()
