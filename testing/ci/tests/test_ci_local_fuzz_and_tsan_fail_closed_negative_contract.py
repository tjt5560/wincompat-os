#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline non-root negative contract test for:
- testing/ci/ci_local.sh
- testing/ci/fuzz.sh
- testing/ci/tsan.sh

Verifies fail-closed arg/path/env validation, symlink/special-file/non-directory
ancestor/traversal guards, tar archive hygiene, and case-insensitive PII scrubbing
with HOME=/nonexistent, zero PYTHONPATH, and temp dirs only.
"""
from __future__ import annotations

import io
import os
import pathlib
import subprocess
import tarfile
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
CI_LOCAL = REPO / "testing/ci/ci_local.sh"
FUZZ_SH = REPO / "testing/ci/fuzz.sh"
TSAN_SH = REPO / "testing/ci/tsan.sh"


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


def _make_tgz(dest: pathlib.Path, members: list[tuple[str, bytes | None, str | None]]) -> None:
    with tarfile.open(dest, "w:gz") as tf:
        for name, data, linkname in members:
            info = tarfile.TarInfo(name=name)
            if linkname is not None:
                info.type = tarfile.SYMTYPE
                info.linkname = linkname
                tf.addfile(info)
            else:
                payload = data if data is not None else b""
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))


class CiLocalFuzzAndTsanFailClosedNegativeContractTest(unittest.TestCase):
    def test_01_ci_local_fail_closed_paths_engine_pc_job_fetch_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cilocal-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_text("x\n", encoding="utf-8")
            sym_engine = root / "podman"
            sym_engine.symlink_to(reg)
            dir_engine = root / "engdir" / "podman"
            dir_engine.mkdir(parents=True)

            # Mixed-case PII scrubbing on error output
            for sample in (
                "/Home/alice/subcmd",
                "/ROOT/secret/subcmd",
                "d:/users/alice/subcmd",
                _win_user_path("alice"),
            ):
                r = subprocess.run(
                    ["bash", str(CI_LOCAL), sample],
                    cwd=str(REPO),
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (sample, r.stderr))
                self.assertNotIn("alice", r.stderr.lower(), (sample, r.stderr))
                self.assertNotIn("/root/", r.stderr.lower(), (sample, r.stderr))
                self.assertIn("/<user-dir>", r.stderr, (sample, r.stderr))

            # Non-directory ancestor rejection on --out and --kernel-cache
            for flag in ("--out", "--kernel-cache"):
                r = subprocess.run(
                    ["bash", str(CI_LOCAL), "run", flag, str(reg / "nested")],
                    cwd=str(REPO),
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (flag, r.stderr))
                self.assertIn("non-directory ancestor", r.stderr, (flag, r.stderr))

            # Symlinked or directory --engine rejected
            for bad_eng in (str(sym_engine), str(dir_engine)):
                r = subprocess.run(
                    ["bash", str(CI_LOCAL), "run", "--engine", bad_eng],
                    cwd=str(REPO),
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (bad_eng, r.stderr))

            # pc-job: regular-file --jobs-dir, non-dir ancestor --jobs-dir, bad --sha, symlink --bundle
            bundle = root / "test.bundle"
            bundle.write_bytes(b"not a real bundle\n")
            sym_bundle = root / "sym.bundle"
            sym_bundle.symlink_to(bundle)

            for args in (
                ["pc-job", "--bundle", str(bundle), "--sha", "abcdef1", "--jobs-dir", str(reg)],
                ["pc-job", "--bundle", str(bundle), "--sha", "abcdef1", "--jobs-dir", str(reg / "sub")],
                ["pc-job", "--bundle", str(bundle), "--sha", "not-a-sha", "--jobs-dir", str(root / "jobs")],
                ["pc-job", "--bundle", str(sym_bundle), "--sha", "abcdef1", "--jobs-dir", str(root / "jobs")],
            ):
                r = subprocess.run(
                    ["bash", str(CI_LOCAL), *args],
                    cwd=str(REPO),
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (args, r.stderr))

            # fetch: reject symlink member, traversal member, and backslash member
            bad_sym_tgz = root / "sym.tar.gz"
            _make_tgz(bad_sym_tgz, [("ci-local-0123456789ab/summary.txt", None, "/etc/passwd")])
            bad_bs_tgz = root / "bs.tar.gz"
            _make_tgz(bad_bs_tgz, [(f"ci-local-0123456789ab/a{chr(92)}..{chr(92)}evil", b"x", None)])
            bad_trav_tgz = root / "trav.tar.gz"
            _make_tgz(bad_trav_tgz, [("ci-local-0123456789ab/../evil", b"x", None)])

            for tgz in (bad_sym_tgz, bad_bs_tgz, bad_trav_tgz):
                r = subprocess.run(
                    ["bash", str(CI_LOCAL), "fetch", str(tgz)],
                    cwd=str(REPO),
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (tgz, r.stderr))

    def test_02_fuzz_sh_fail_closed_args_paths_non_dir_ancestor_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fuzz-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_text("x\n", encoding="utf-8")
            sym = root / "sym_art"
            sym.symlink_to(root)
            fifo = root / "fifo_art"
            os.mkfifo(fifo)

            # Mixed-case PII scrubbing on bad seconds arg
            for bad_sec in (
                "/Home/alice/10",
                "/ROOT/10",
                "d:/users/alice/10",
                _win_user_path("alice"),
            ):
                r = subprocess.run(
                    ["bash", str(FUZZ_SH), bad_sec],
                    cwd=str(REPO),
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (bad_sec, r.stderr))
                self.assertNotIn("alice", r.stderr.lower(), (bad_sec, r.stderr))
                self.assertNotIn("/root/", r.stderr.lower(), (bad_sec, r.stderr))
                self.assertIn("/<user-dir>", r.stderr, (bad_sec, r.stderr))

            # Extra args and out-of-range seconds
            for args in (["1", "2"], ["86401"], ["-1"]):
                r = subprocess.run(
                    ["bash", str(FUZZ_SH), *args],
                    cwd=str(REPO),
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (args, r.stderr))

            # Non-directory ancestor, symlink, FIFO, regular-file, whitespace FUZZ_ARTIFACT_DIR
            for bad_dir in (
                str(reg / "nested"),
                str(reg),
                str(sym),
                str(fifo),
                "   ",
                "",
            ):
                r = subprocess.run(
                    ["bash", str(FUZZ_SH), "1"],
                    cwd=str(REPO),
                    env=_base_env(FUZZ_ARTIFACT_DIR=bad_dir),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (bad_dir, r.stderr))

    def test_03_tsan_sh_fail_closed_args_cc_tsan_paths_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-tsan-neg-") as td:
            root = pathlib.Path(td)
            reg = root / "blocker"
            reg.write_text("x\n", encoding="utf-8")
            sym = root / "sym_out"
            sym.symlink_to(root)
            cc_dir = root / "cc_dir"
            cc_dir.mkdir()

            # Unknown args / extra args
            for args in (["--unknown"], ["--probe", "extra"]):
                r = subprocess.run(
                    ["bash", str(TSAN_SH), *args],
                    cwd=str(REPO),
                    env=_base_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (args, r.stderr))

            # Mixed-case PII scrubbing on unsafe CC_TSAN
            for bad_cc in (
                "/Home/alice/bad!cc",
                "/ROOT/bad!cc",
                "d:/users/alice/bad!cc",
                _win_user_path("alice") + "!cc",
            ):
                r = subprocess.run(
                    ["bash", str(TSAN_SH), "--probe"],
                    cwd=str(REPO),
                    env=_base_env(CC_TSAN=bad_cc, TSAN_OUT=str(root / "out")),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (bad_cc, r.stderr))
                self.assertNotIn("alice", r.stderr.lower(), (bad_cc, r.stderr))
                self.assertNotIn("/root/", r.stderr.lower(), (bad_cc, r.stderr))
                self.assertIn("/<user-dir>", r.stderr, (bad_cc, r.stderr))

            # Unsafe CC_TSAN path: non-dir ancestor, directory, symlink
            sym_cc = root / "sym_cc"
            sym_cc.symlink_to(reg)
            for bad_cc in (str(reg / "clang"), str(cc_dir), str(sym_cc), "   "):
                r = subprocess.run(
                    ["bash", str(TSAN_SH), "--probe"],
                    cwd=str(REPO),
                    env=_base_env(CC_TSAN=bad_cc, TSAN_OUT=str(root / "out")),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (bad_cc, r.stderr))

            # Unsafe TSAN_OUT: non-dir ancestor, regular file, symlink, whitespace
            for bad_out in (str(reg / "nested"), str(reg), str(sym), "   ", ""):
                r = subprocess.run(
                    ["bash", str(TSAN_SH), "--probe"],
                    cwd=str(REPO),
                    env=_base_env(TSAN_OUT=bad_out),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(r.returncode, 2, (bad_out, r.stderr))


if __name__ == "__main__":
    unittest.main()
