#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline non-root negative contract test for:
- testing/ci/hypothesis_check.py
- testing/ci/pc_queue.py
- testing/phase7/generate_phase7_signoff.py

Verifies case-insensitive /root (including bare /root and /root/<subpath>),
/home, /Users, and Windows user-path PII scrubbing plus fail-closed path,
symlink, FIFO, non-directory-ancestor, traversal, and malformed-arg/JSON
rejection under HOME=/nonexistent, zero PYTHONPATH, temp dirs only, and
zero QEMU.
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
HYP_PY = REPO / "testing/ci/hypothesis_check.py"
PCQ_PY = REPO / "testing/ci/pc_queue.py"
P7G_PY = REPO / "testing/phase7/generate_phase7_signoff.py"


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


class HypothesisPcQueueAndPhase7SignoffPiiFailClosedNegativeContractTest(unittest.TestCase):
    def _assert_pii_scrubs(self, scrub_fn) -> None:
        for sample in (
            "/root",
            "/ROOT",
            "/root/secret/file",
            "/ROOT/secret/file",
            "/Home/alice/file",
            "d:/users/alice/file",
            _win_user_path("alice"),
        ):
            out = scrub_fn(f"bad {sample}")
            self.assertNotIn("alice", out.lower(), (sample, out))
            self.assertNotIn("/root", out.lower(), (sample, out))
            self.assertIn("/<user-dir>", out, (sample, out))

    def test_01_hypothesis_check_root_pii_and_bad_args(self) -> None:
        mod = _load(HYP_PY, "_test_hyp_neg")
        self._assert_pii_scrubs(mod._scrub_pii)

        for bad_val in ("/ROOT/secret", "/Home/alice/bad", "0", "-5", "9999999"):
            r = subprocess.run(
                [sys.executable, str(HYP_PY), "--max-examples", bad_val],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 2, (bad_val, r.stdout, r.stderr))
            self.assertNotIn("Traceback", r.stderr)
            self.assertNotIn("/root", (r.stdout + r.stderr).lower())
            self.assertNotIn("alice", (r.stdout + r.stderr).lower())

    def test_02_pc_queue_root_pii_and_fail_closed(self) -> None:
        mod = _load(PCQ_PY, "_test_pcq_neg")
        self._assert_pii_scrubs(mod._scrub_pii)

        with tempfile.TemporaryDirectory(prefix="wcos-pcq-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_bytes(b"x")
            sym = root / "sym_q"
            sym.symlink_to(reg)
            fifo = root / "fifo_q"
            os.mkfifo(fifo)
            for bad_q in (str(sym), str(fifo), str(reg / "nested"), "foo/../bar", "/proc/self/cmdline"):
                r = subprocess.run(
                    [sys.executable, str(PCQ_PY), "status", "--queue", bad_q],
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (bad_q, r.stdout, r.stderr))
                self.assertNotIn("Traceback", r.stderr)

            r = subprocess.run(
                [sys.executable, str(PCQ_PY), "status", "--queue", "/ROOT/secret/QUEUE.md"],
                env=_base_env(),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r.returncode, 2, (r.stdout, r.stderr))
            self.assertNotIn("/root", (r.stdout + r.stderr).lower())
            self.assertIn("/<user-dir>", r.stderr)

            with self.assertRaises(ValueError) as ctx:
                mod.build_prune_command("/ROOT/secret/../evil", 7)
            self.assertNotIn("/root", str(ctx.exception).lower())
            self.assertIn("/<user-dir>", str(ctx.exception))

    def test_03_generate_phase7_signoff_root_pii_and_fail_closed(self) -> None:
        mod = _load(P7G_PY, "_test_p7g_neg")
        self._assert_pii_scrubs(mod._scrub_user_path)

        with tempfile.TemporaryDirectory(prefix="wcos-p7g-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_bytes(b"x")
            sub = root / "adir"
            sub.mkdir()
            sym = root / "sym_ev"
            sym.symlink_to(reg)
            fifo = root / "fifo_ev"
            os.mkfifo(fifo)
            bad_json = root / "bad.json"
            bad_json.write_text('{"schema": "wcos-phase7-exit-evidence-v1", "schema": "dup"}', encoding="utf-8")
            out_md = root / "out.md"

            for args in (
                ["--evidence", str(sub), "--out", str(out_md)],
                ["--evidence", str(sym), "--out", str(out_md)],
                ["--evidence", str(fifo), "--out", str(out_md)],
                ["--evidence", str(reg / "nested"), "--out", str(out_md)],
                ["--evidence", "foo/../bar.json", "--out", str(out_md)],
                ["--evidence", "/proc/self/cmdline", "--out", str(out_md)],
                ["--evidence", str(bad_json), "--out", str(out_md)],
                ["--evidence", "/ROOT/secret/ev.json", "--out", str(out_md)],
            ):
                r = subprocess.run(
                    [sys.executable, str(P7G_PY), *args],
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertIn(r.returncode, (1, 2), (args, r.stdout, r.stderr))
                self.assertNotIn("Traceback", r.stderr)
                self.assertNotIn("/root", (r.stdout + r.stderr).lower())
            self.assertFalse(out_md.exists(), "must not write output on failure")


if __name__ == "__main__":
    unittest.main()
