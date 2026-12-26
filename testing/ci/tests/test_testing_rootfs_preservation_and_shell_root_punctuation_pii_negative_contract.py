#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: /rootfs preservation across 6 Python scrubbers and /root punctuation/case scrubbing across 9 shell scripts."""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]

PY_TARGETS = (
    "testing/appdb/gen_list.py",
    "testing/hooks/commit_guard.py",
    "testing/preview/check_image_contents.py",
    "testing/privacy/privacy_lint.py",
    "testing/smoke/smoke.py",
    "testing/smoke/trend_report.py",
)

SH_TARGETS = (
    "testing/ci/ci_local.sh",
    "testing/ci/fuzz.sh",
    "testing/ci/fuzz_tools.sh",
    "testing/ci/python_fuzz.sh",
    "testing/ci/tsan.sh",
    "testing/smoke/desktop_reference.sh",
    "testing/ci_local.sh",
    "testing/ci/container/run-job.sh",
    "testing/smoke/phase1/pending.sh",
)


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _load_module(idx: int, rel: str):
    path = REPO / rel
    spec = importlib.util.spec_from_file_location(f"_wcos_rootfs_py_{idx}", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _extract_scrub_fn(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    m = re.search(r"(^_scrub_pii\s*\(\)\s*\{(?:.|\n)*?^\})", text, re.MULTILINE)
    assert m is not None, f"_scrub_pii() not found in {path}"
    return m.group(1)


def _win_user_path(sep: str) -> str:
    return "C:" + sep + "Users" + sep + "alice" + sep + "secret.txt"


class TestingRootfsPreservationAndShellRootPunctuationPiiContractTest(unittest.TestCase):
    def test_01_python_scrubbers_preserve_rootfs_and_scrub_bare_root_punctuation(self) -> None:
        win_bs = _win_user_path(chr(92))
        win_fs = _win_user_path("/")
        cases = (
            ("/root", ("/root",)),
            ("/root ", ("/root",)),
            ("/root.", ("/root",)),
            ("failed at /root.", ("/root",)),
            ("(/root)", ("/root",)),
            ("/root]", ("/root",)),
            ("/ROOT/secret/file", ("/ROOT", "secret")),
            ("/home/alice/work", ("/home/alice", "alice")),
            (win_bs, ("alice",)),
            (win_fs, ("alice",)),
        )
        preserved = (
            "/rootfs",
            "/rootfs/etc/os-release",
            "mount /rootfs/var/log ok",
            "/root-cert.pem",
        )
        for idx, rel in enumerate(PY_TARGETS):
            with self.subTest(module=rel):
                mod = _load_module(idx, rel)
                scrub = getattr(mod, "_scrub_pii")
                for sample, forbidden in cases:
                    out = scrub(sample)
                    self.assertIn("<user-", out, (rel, sample, out))
                    for tok in forbidden:
                        self.assertNotIn(tok, out, (rel, sample, out))
                for safe in preserved:
                    self.assertEqual(scrub(safe), safe, (rel, safe))

    def test_02_shell_scrubbers_scrub_space_case_period_root_and_preserve_rootfs(self) -> None:
        env = _clean_env()
        win_bs = _win_user_path(chr(92))
        win_fs = _win_user_path("/")
        cases = (
            ("/root", ("/root",)),
            ("/root ", ("/root",)),
            ("cannot open /root now", ("/root",)),
            ("cannot open /root.", ("/root",)),
            ("(/root)", ("/root",)),
            ("/root]", ("/root",)),
            ("/ROOT/secret/file", ("/ROOT", "secret")),
            ("/root/secret/file", ("/root", "secret")),
            ("/home/alice/work", ("/home/alice", "alice")),
            (win_bs, ("alice",)),
            (win_fs, ("alice",)),
        )
        preserved = (
            "/rootfs",
            "/rootfs/etc/os-release",
            "mount /rootfs ok",
            "/root-cert.pem",
        )
        with tempfile.TemporaryDirectory(prefix="wcos-sh-root-") as td:
            for rel in SH_TARGETS:
                with self.subTest(script=rel):
                    fn_body = _extract_scrub_fn(REPO / rel)
                    for sample, forbidden in cases:
                        r = subprocess.run(
                            ["bash", "-c", fn_body + '\n_scrub_pii "$1"\n', "_", sample],
                            cwd=td,
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=15,
                        )
                        self.assertEqual(r.returncode, 0, (rel, sample, r.stderr))
                        out = r.stdout
                        self.assertIn("<user-dir>", out, (rel, sample, out))
                        for tok in forbidden:
                            self.assertNotIn(tok, out, (rel, sample, out))
                    for safe in preserved:
                        r = subprocess.run(
                            ["bash", "-c", fn_body + '\n_scrub_pii "$1"\n', "_", safe],
                            cwd=td,
                            env=env,
                            capture_output=True,
                            text=True,
                            timeout=15,
                        )
                        self.assertEqual(r.returncode, 0, (rel, safe, r.stderr))
                        self.assertEqual(r.stdout, safe, (rel, safe, r.stdout))


if __name__ == "__main__":
    unittest.main()
