#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone negative contract: case-insensitive /root PII scrubbing in Testing shell scripts."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]

SCRIPTS = (
    ("ci_local.sh", REPO / "testing/ci_local.sh", "bash"),
    ("run-job.sh", REPO / "testing/ci/container/run-job.sh", "bash"),
    ("pending.sh", REPO / "testing/smoke/phase1/pending.sh", "sh"),
)


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _extract_scrub_pii(path: Path) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith("_scrub_pii()"))
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "}")
    return "\n".join(lines[start : end + 1])


def _win_user_path(sep: str) -> str:
    return "C:" + sep + "Users" + sep + "alice" + sep + "secret.txt"


class ShellScriptsRootPiiScrubFailClosedNegativeContractTest(unittest.TestCase):
    def test_01_syntax_and_scrub_pii_function_redacts_bare_and_subpath_root(self) -> None:
        env = _clean_env()
        win_bs = _win_user_path(chr(92))
        win_fs = _win_user_path("/")
        cases = (
            ("/root", ("/root",)),
            ("/root/", ("/root",)),
            ("/ROOT", ("/ROOT", "/root")),
            ("/ROOT/", ("/ROOT", "/root")),
            ("error on /root now", ("/root",)),
            ("error on '/ROOT' and (/root)", ("/ROOT", "/root")),
            ("/root/secret/file.txt", ("/root", "secret")),
            ("/ROOT/secret/file.txt", ("/ROOT", "secret")),
            ("/root /ROOT", ("/root", "/ROOT")),
            ("/home/alice/work", ("/home/alice", "alice")),
            ("/Users/alice/work", ("/Users/alice", "alice")),
            (win_bs, ("alice",)),
            (win_fs, ("alice",)),
        )
        with tempfile.TemporaryDirectory(prefix="wcos-sh-pii-") as td:
            for name, path, shell_bin in SCRIPTS:
                with self.subTest(script=name):
                    syn = subprocess.run([shell_bin, "-n", str(path)], cwd=td, env=env, capture_output=True, text=True, timeout=15)
                    self.assertEqual(syn.returncode, 0, (name, syn.stderr))
                    fn_src = _extract_scrub_pii(path)
                    for sample, forbidden in cases:
                        cmd = [shell_bin, "-eu", "-c", f"{fn_src}\n_scrub_pii \"$1\"\n", "_", sample]
                        r = subprocess.run(cmd, cwd=td, env=env, capture_output=True, text=True, timeout=15)
                        self.assertEqual(r.returncode, 0, (name, sample, r.stderr))
                        out = r.stdout
                        self.assertIn("/<user-dir>", out, (name, sample, out))
                        for tok in forbidden:
                            self.assertNotIn(tok, out, (name, sample, out))
                    keep = subprocess.run(
                        [shell_bin, "-eu", "-c", f"{fn_src}\n_scrub_pii \"$1\"\n", "_", "/rootfs/etc/fstab"],
                        cwd=td,
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(keep.returncode, 0, (name, keep.stderr))
                    self.assertEqual(keep.stdout, "/rootfs/etc/fstab", name)

    def test_02_cli_error_paths_scrub_root_and_fail_closed(self) -> None:
        env = _clean_env()
        with tempfile.TemporaryDirectory(prefix="wcos-sh-cli-") as td:
            cli_cases = (
                ("ci_local_bare_root", ["bash", str(REPO / "testing/ci_local.sh"), "/root"], env),
                ("ci_local_root_subpath", ["bash", str(REPO / "testing/ci_local.sh"), "/ROOT/secret/arg"], env),
                ("run_job_bare_root", ["bash", str(REPO / "testing/ci/container/run-job.sh"), "/root"], env),
                ("run_job_root_subpath", ["bash", str(REPO / "testing/ci/container/run-job.sh"), "/ROOT/secret/job"], env),
                ("pending_bare_root", ["sh", str(REPO / "testing/smoke/phase1/pending.sh"), "/root"], env),
                ("pending_root_subpath", ["sh", str(REPO / "testing/smoke/phase1/pending.sh"), "/ROOT/secret/check"], env),
            )
            for label, cmd, case_env in cli_cases:
                with self.subTest(cli=label):
                    r = subprocess.run(cmd, cwd=td, env=case_env, capture_output=True, text=True, timeout=15)
                    combined = (r.stdout or "") + "\n" + (r.stderr or "")
                    self.assertNotEqual(r.returncode, 0, (label, r.returncode, combined))
                    self.assertNotIn("/ROOT", combined, (label, combined))
                    self.assertNotIn("/root", combined, (label, combined))
                    self.assertNotIn("secret", combined, (label, combined))


if __name__ == "__main__":
    unittest.main()
