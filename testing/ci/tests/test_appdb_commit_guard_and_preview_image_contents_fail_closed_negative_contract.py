#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract tests for:
- testing/appdb/gen_list.py
- testing/hooks/commit_guard.py
- testing/preview/check_image_contents.py
"""
from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
GEN_LIST = ROOT / "testing" / "appdb" / "gen_list.py"
COMMIT_GUARD = ROOT / "testing" / "hooks" / "commit_guard.py"
CHECK_IMAGE = ROOT / "testing" / "preview" / "check_image_contents.py"

WIN_USER_TOKEN = "C:" + "\\" + "Users" + "\\" + "alice" + "\\" + "secret.txt"


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _run(script: pathlib.Path, args: list[str], cwd: pathlib.Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(cwd or ROOT),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


class AppdbCommitGuardAndPreviewImageContentsFailClosedContract(unittest.TestCase):
    def test_gen_list_fail_closed_paths_schema_and_pii_scrubbing(self) -> None:
        mod = _load_module("wcos_gen_list_test", GEN_LIST)
        self.assertEqual(mod._scrub_pii("/HOME/alice/work"), "/<user-dir>/work")
        self.assertEqual(mod._scrub_pii("/root/private/x"), "/<user-dir>/x")
        self.assertNotIn("alice", mod._scrub_pii(WIN_USER_TOKEN))

        with tempfile.TemporaryDirectory(prefix="wcos-appdb-neg-") as td:
            tmp = pathlib.Path(td)
            corpus = tmp / "corpus.toml"
            corpus.write_text('[[app]]\nid = "demo"\nname = "Demo"\narch = "x64"\nkind = "app"\n', encoding="utf-8")
            cmap = tmp / "checks.toml"
            cmap.write_text('[map]\ndemo = ["demo_ok"]\n', encoding="utf-8")
            results_dir = tmp / "results"
            results_dir.mkdir()

            # Non-directory ancestor fails closed with ValueError (not unhandled NotADirectoryError)
            blocker = tmp / "blocker"
            blocker.write_text("x", encoding="utf-8")
            with self.assertRaises(ValueError):
                mod._assert_safe_path(blocker / "child", label="--corpus")

            # Symlink, traversal, system path, control chars, and regular-file --results-dir rejected (exit 2)
            sym = tmp / "sym.toml"
            sym.symlink_to(corpus)
            for bad_args in (
                ["--corpus", str(sym), "--map", str(cmap), "--results-dir", str(results_dir)],
                ["--corpus", str(tmp / ".." / "corpus.toml"), "--map", str(cmap), "--results-dir", str(results_dir)],
                ["--corpus", "/proc/self/cmdline", "--map", str(cmap), "--results-dir", str(results_dir)],
                ["--corpus", "bad\npath", "--map", str(cmap), "--results-dir", str(results_dir)],
                ["--corpus", str(blocker / "child"), "--map", str(cmap), "--results-dir", str(results_dir)],
                ["--corpus", str(corpus), "--map", str(cmap), "--results-dir", str(blocker)],
                ["--corpus", str(corpus), "--map", str(cmap), "--results-dir", str(results_dir), "--run", "../evil"],
            ):
                r = _run(GEN_LIST, bad_args)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {bad_args}: {r.stderr}")

            # Malformed corpus/map schema fails closed with exit 2 (not unhandled TypeError/AttributeError)
            bad_corpus = tmp / "bad_corpus.toml"
            bad_corpus.write_text('app = "not-a-list"\n', encoding="utf-8")
            r = _run(GEN_LIST, ["--corpus", str(bad_corpus), "--map", str(cmap), "--results-dir", str(results_dir)])
            self.assertEqual(r.returncode, 2, r.stderr)

            bad_map = tmp / "bad_map.toml"
            bad_map.write_text('map = "not-a-table"\n', encoding="utf-8")
            r = _run(GEN_LIST, ["--corpus", str(corpus), "--map", str(bad_map), "--results-dir", str(results_dir)])
            self.assertEqual(r.returncode, 2, r.stderr)

            # Non-list summary.json results ignored cleanly; non-dict build_artifacts handled safely
            run_sub = results_dir / "20261226-000000-test"
            run_sub.mkdir()
            (run_sub / "boot.qemu.wine-7zip.log").write_text("WCOS-WINE: CHECK demo_ok PASS\n", encoding="utf-8")
            (run_sub / "summary.json").write_text(json.dumps({"results": "bad"}), encoding="utf-8")
            d, s = mod.latest_run(results_dir, None)
            self.assertIsNone(d)
            self.assertIsNone(s)

            (run_sub / "summary.json").write_text(
                json.dumps({"results": [{"name": "boot.qemu.wine-7zip"}], "build_artifacts": None}),
                encoding="utf-8",
            )
            out_md = tmp / "out.md"
            r = _run(GEN_LIST, ["--corpus", str(corpus), "--map", str(cmap), "--results-dir", str(results_dir), "--out", str(out_md)])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertTrue(out_md.is_file())
            r_chk = _run(GEN_LIST, ["--corpus", str(corpus), "--map", str(cmap), "--results-dir", str(results_dir), "--check", str(out_md)])
            self.assertEqual(r_chk.returncode, 0, r_chk.stderr)

            # Unreadable mode-0000 input & read-only --out parent fail closed (non-root)
            if os.geteuid() != 0:
                unreadable = tmp / "unreadable.toml"
                unreadable.write_text("app = []\n", encoding="utf-8")
                unreadable.chmod(0o000)
                ro_dir = tmp / "ro_out"
                ro_dir.mkdir()
                ro_dir.chmod(0o500)
                try:
                    r1 = _run(GEN_LIST, ["--corpus", str(unreadable), "--map", str(cmap), "--results-dir", str(results_dir)])
                    self.assertEqual(r1.returncode, 2, r1.stderr)
                    r2 = _run(GEN_LIST, ["--corpus", str(corpus), "--map", str(cmap), "--results-dir", str(results_dir), "--out", str(ro_dir / "x.md")])
                    self.assertEqual(r2.returncode, 2, r2.stderr)
                finally:
                    unreadable.chmod(0o600)
                    ro_dir.chmod(0o700)

    def test_commit_guard_fail_closed_paths_pii_and_advisory_cli(self) -> None:
        mod = _load_module("wcos_commit_guard_test", COMMIT_GUARD)
        self.assertEqual(mod._scrub_pii("/HOME/alice/msg"), "/<user-dir>/msg")
        self.assertEqual(mod._scrub_pii("/root/msg"), "/<user-dir>")
        self.assertNotIn("alice", mod._scrub_pii(WIN_USER_TOKEN))

        with tempfile.TemporaryDirectory(prefix="wcos-cguard-neg-") as td:
            tmp = pathlib.Path(td)
            real = tmp / "COMMIT_EDITMSG"
            real.write_text("docs: test\n", encoding="utf-8")
            sym = tmp / "sym_msg"
            sym.symlink_to(real)
            fifo = tmp / "msg.fifo"
            os.mkfifo(fifo)
            blocker = tmp / "file_parent"
            blocker.write_text("x", encoding="utf-8")

            for bad in ("", "   ", "bad\nmsg", str(tmp / ".." / "x"), "/proc/self/cmdline", sym, fifo, blocker / "child"):
                with self.assertRaises(ValueError):
                    mod._assert_safe_path(bad, label="commit message")

            # Direct staged_files rejects unsafe repo paths
            for bad_repo in (sym, pathlib.Path("/proc/self"), blocker / "repo"):
                with self.assertRaises(ValueError):
                    mod.staged_files(bad_repo)

            # Direct oversized file rejected
            big = tmp / "big_msg"
            big.write_bytes(b"a" * 128)
            with self.assertRaises(ValueError):
                mod._read_regular_text(big, max_bytes=64)

            # Direct unreadable mode-0000 rejected (non-root)
            if os.geteuid() != 0:
                unreadable = tmp / "no_read"
                unreadable.write_text("msg\n", encoding="utf-8")
                unreadable.chmod(0o000)
                try:
                    with self.assertRaises((PermissionError, OSError)):
                        mod._read_regular_text(unreadable)
                finally:
                    unreadable.chmod(0o600)

            # CLI remains advisory (exit 0) on unsafe message paths and prints skipped notice
            for bad_cli in (str(sym), "/proc/self/cmdline", str(blocker / "child")):
                r = _run(COMMIT_GUARD, [bad_cli])
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("commit-guard: skipped", r.stderr)

    def test_check_image_contents_fail_closed_paths_gpt_broker_and_manifest(self) -> None:
        mod = _load_module("wcos_check_image_test", CHECK_IMAGE)
        self.assertEqual(mod._scrub_pii("/HOME/alice/img"), "/<user-dir>/img")
        self.assertEqual(mod._scrub_pii("/root/img"), "/<user-dir>")
        self.assertNotIn("alice", mod._scrub_pii(WIN_USER_TOKEN))

        with tempfile.TemporaryDirectory(prefix="wcos-imgchk-neg-") as td:
            tmp = pathlib.Path(td)
            blocker = tmp / "blocker"
            blocker.write_text("x", encoding="utf-8")
            sym = tmp / "sym_target"
            sym.symlink_to(blocker)
            fifo = tmp / "target.fifo"
            os.mkfifo(fifo)

            # Path guards reject traversal, system path, symlink, FIFO, control chars, non-directory ancestor
            for bad in ("", " ", "bad\npath", str(tmp / ".." / "x"), "/proc/self/cmdline", str(sym), str(fifo), str(blocker / "child")):
                with self.assertRaises(mod.CheckError):
                    mod._assert_safe_raw_path(bad, label="target")

            # Commit ref validation rejects leading dash, control chars, whitespace, overly long refs
            for bad_ref in ("", "-HEAD", "--all", "HEAD\n1", "HEAD 1", "a" * 257):
                with self.assertRaises(mod.CheckError):
                    mod._validate_commit_ref(bad_ref)

            # Truncated/non-GPT disk image raises CheckError (never struct.error)
            tiny = tmp / "tiny.raw"
            tiny.write_bytes(b"\x00" * 520)
            with self.assertRaises(mod.CheckError):
                mod.root_offset(tiny)

            # broker_config_problem rejects bool status_gids ([True] == [1] trap), NaN, duplicate keys, non-object
            groups = b"wcos-users:x:1:\n"
            want = b'{"mode": "enforce"}'
            self.assertIsNotNone(mod.broker_config_problem(b'{"mode": "enforce", "status_gids": [true]}', want, groups, True))
            self.assertIsNotNone(mod.broker_config_problem(b'{"mode": "enforce", "mode": "audit"}', want, groups, False))
            self.assertIsNotNone(mod.broker_config_problem(b'{"mode": NaN}', want, groups, False))
            self.assertIsNotNone(mod.broker_config_problem(b'[]', want, groups, False))
            self.assertIsNone(mod.broker_config_problem(b'{"mode": "enforce", "status_gids": [1]}', want, groups, True))

            # check_target rejects non-directory repo, unsafe commit override, and unsafe MANIFEST.json fields
            bundle = tmp / "bundle"
            bundle.mkdir()
            with self.assertRaises(mod.CheckError):
                mod.check_target(bundle, blocker)

            for bad_manifest in (
                {"variant": "", "git_commit": "abcdef1", "packaged_image": {"name": "disk.qcow2"}},
                {"variant": "wine", "git_commit": "not-a-hash", "packaged_image": {"name": "disk.qcow2"}},
                {"variant": "wine", "git_commit": "abcdef1", "packaged_image": {"name": ".."}},
                {"variant": "wine", "git_commit": "abcdef1", "packaged_image": {"name": "."}},
                {"variant": "wine", "git_commit": "abcdef1", "packaged_image": {"name": ""}},
                {"variant": "wine", "git_commit": "abcdef1", "packaged_image": {"name": "sub\\disk.qcow2"}},
                {"variant": "wine", "git_commit": "abcdef1", "packaged_image": {"name": "bad\n.qcow2"}},
            ):
                (bundle / "MANIFEST.json").write_text(json.dumps(bad_manifest), encoding="utf-8")
                with self.assertRaises(mod.CheckError):
                    mod.check_target(bundle, ROOT)

            # CLI returns exit 2 on unsafe --commit, non-directory --repo, or symlink target
            for bad_cli in (
                ["--repo", str(ROOT), "--commit", "--bad", str(bundle)],
                ["--repo", str(blocker), str(bundle)],
                ["--repo", str(ROOT), str(sym)],
                ["--repo", str(ROOT), str(blocker / "child")],
            ):
                r = _run(CHECK_IMAGE, bad_cli)
                self.assertEqual(r.returncode, 2, f"expected exit 2 for {bad_cli}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
