#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline fail-closed negative/edge-case contract test for check_change_ships_test.py and pc_queue.py."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
SHIP_TEST_SCRIPT = ROOT / "testing" / "ci" / "check_change_ships_test.py"
PC_QUEUE_SCRIPT = ROOT / "testing" / "ci" / "pc_queue.py"
RUST_JSON = ROOT / "security" / "rust-verifier" / "src" / "json.rs"
SHELL_JSON = ROOT / "shell" / "native" / "src" / "json.rs"

VALID_QUEUE_TEMPLATE = (
    "# Test PC Queue\n\n"
    "| Team | Job | Est. minutes | Start (America/Toronto) |\n"
    "|---|---|---|---|\n"
)


def _clean_env(tmpdir: pathlib.Path | None = None, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    if tmpdir is not None:
        env["TMPDIR"] = str(tmpdir)
    if extra:
        env.update(extra)
    return env


def _run_py(
    script: pathlib.Path,
    args: list[str],
    *,
    cwd: pathlib.Path,
    tmpdir: pathlib.Path | None = None,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(script), *args],
        cwd=str(cwd),
        env=_clean_env(tmpdir=tmpdir, extra=extra_env),
        capture_output=True,
        text=True,
        timeout=30,
    )


def _git(repo: pathlib.Path, *args: str) -> str:
    env = _clean_env()
    env.update(
        {
            "GIT_AUTHOR_NAME": "tjt5560",
            "GIT_AUTHOR_EMAIL": "wcos-dev@localhost",
            "GIT_COMMITTER_NAME": "tjt5560",
            "GIT_COMMITTER_EMAIL": "wcos-dev@localhost",
        }
    )
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return proc.stdout.strip()


def _init_temp_repo(repo: pathlib.Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    (repo / "README.md").write_text("seed\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_seed.py").write_text("def test_ok(): pass\n", encoding="utf-8")
    _git(repo, "add", "README.md", "tests/test_seed.py")
    _git(repo, "commit", "-q", "-m", "seed repo")
    return _git(repo, "rev-parse", "HEAD")


class ChangeShipsTestAndPcQueueFailClosedNegativeContractTest(unittest.TestCase):
    def test_check_change_ships_test_fail_closed_negative_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base_dir = pathlib.Path(td)
            repo = base_dir / "repo"
            seed_sha = _init_temp_repo(repo)

            # 1. Source change without test or No-Test trailer -> exit 1
            (repo / "src").mkdir()
            (repo / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
            _git(repo, "add", "src/app.py")
            _git(repo, "commit", "-q", "-m", "add source without test")
            no_test_sha = _git(repo, "rev-parse", "HEAD")

            res = _run_py(
                SHIP_TEST_SCRIPT,
                ["--base", seed_sha, "--head", no_test_sha, "--json"],
                cwd=repo,
            )
            self.assertEqual(res.returncode, 1, res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["overall"], "fail")
            self.assertEqual(payload["results"][0]["status"], "fail")
            self.assertEqual(payload["results"][0]["source"], ["src/app.py"])

            # 2. Short or single-word No-Test trailers must still fail closed (exit 1)
            for idx, bad_trailer in enumerate(("No-Test: x", "No-Test: onewordonly", "No-Test: a b")):
                f = repo / "src" / f"bad_{idx}.py"
                f.write_text(f"v = {idx}\n", encoding="utf-8")
                _git(repo, "add", str(f.relative_to(repo)))
                _git(repo, "commit", "-q", "-m", f"bad trailer {idx}\n\n{bad_trailer}")
                bad_sha = _git(repo, "rev-parse", "HEAD")
                r_bad = _run_py(
                    SHIP_TEST_SCRIPT,
                    ["--base", f"{bad_sha}~1", "--head", bad_sha, "--per-commit", "--json"],
                    cwd=repo,
                )
                self.assertEqual(r_bad.returncode, 1, f"trailer {bad_trailer!r} should fail: {r_bad.stdout}")

            # 3. Deleting a test file while adding source must NOT satisfy the test requirement
            (repo / "tests" / "test_seed.py").unlink()
            (repo / "src" / "after_del.py").write_text("y = 2\n", encoding="utf-8")
            _git(repo, "add", "-u", "tests/test_seed.py")
            _git(repo, "add", "src/after_del.py")
            _git(repo, "commit", "-q", "-m", "delete test and add source")
            del_sha = _git(repo, "rev-parse", "HEAD")
            r_del = _run_py(
                SHIP_TEST_SCRIPT,
                ["--base", f"{del_sha}~1", "--head", del_sha, "--per-commit"],
                cwd=repo,
            )
            self.assertEqual(r_del.returncode, 1, r_del.stdout + r_del.stderr)

            # 4. Valid No-Test trailer (>= 8 chars, >= 2 words) passes
            (repo / "src" / "exempted.py").write_text("z = 3\n", encoding="utf-8")
            _git(repo, "add", "src/exempted.py")
            _git(repo, "commit", "-q", "-m", "valid escape\n\nNo-Test: pure wiring refactor")
            ok_sha = _git(repo, "rev-parse", "HEAD")
            r_ok = _run_py(
                SHIP_TEST_SCRIPT,
                ["--base", f"{ok_sha}~1", "--head", ok_sha, "--per-commit"],
                cwd=repo,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)

            # 5. Unsafe git refs and oversized PR_BODY fail closed with exit 2
            for bad_args in (
                ["--head", "-evil"],
                ["--base", "a..b", "--head", ok_sha],
                ["--head", "bad ref"],
            ):
                r_ref = _run_py(SHIP_TEST_SCRIPT, bad_args, cwd=repo)
                self.assertEqual(r_ref.returncode, 2, f"{bad_args}: {r_ref.stdout}{r_ref.stderr}")

            r_pr = _run_py(
                SHIP_TEST_SCRIPT,
                ["--base", f"{ok_sha}~1", "--head", ok_sha],
                cwd=repo,
                extra_env={"PR_BODY": "A" * (65 * 1024)},
            )
            self.assertEqual(r_pr.returncode, 2, r_pr.stdout + r_pr.stderr)

            # 6. Symlinked or /dev repo root rejected by main(root=...) with exit 2
            spec = importlib.util.spec_from_file_location("check_change_ships_test_mod", SHIP_TEST_SCRIPT)
            self.assertIsNotNone(spec)
            assert spec is not None and spec.loader is not None
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            link_repo = base_dir / "repo-link"
            link_repo.symlink_to(repo)
            self.assertEqual(mod.main(["--base", seed_sha, "--head", ok_sha, "--quiet"], root=str(link_repo)), 2)
            self.assertEqual(mod.main(["--base", seed_sha, "--head", ok_sha, "--quiet"], root="/dev/null"), 2)

    def test_pc_queue_malformed_files_symlink_lock_and_corrupted_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td)
            tmp_lock_dir = base / "tmp"
            tmp_lock_dir.mkdir()

            # 1. Malformed queue files (missing header, truncated row, wrong column count) -> exit 2, untouched
            bad_queues = {
                "missing_header.md": "# Queue without table\nNothing here.\n",
                "truncated_row.md": VALID_QUEUE_TEMPLATE + "| Testing | job-a | 15 | 2026-12-26 08:10 EST\n",
                "bad_cols.md": VALID_QUEUE_TEMPLATE + "| Testing | only-three | 15 |\n",
            }
            for name, content in bad_queues.items():
                qp = base / name
                qp.write_text(content, encoding="utf-8")
                for subcmd in (
                    ["status", "--queue", str(qp)],
                    ["check", "--queue", str(qp)],
                    ["claim", "--queue", str(qp), "--team", "Testing", "--job", "smoke", "--est-min", "10"],
                    ["release", "--queue", str(qp), "--team", "Testing"],
                ):
                    r = _run_py(PC_QUEUE_SCRIPT, subcmd, cwd=base, tmpdir=tmp_lock_dir)
                    self.assertEqual(r.returncode, 2, f"{name} {subcmd}: {r.stdout}{r.stderr}")
                    self.assertEqual(qp.read_text(encoding="utf-8"), content)

            # 2. Symlinked lock file in TMPDIR -> claim & release fail closed with exit 2 and leave queue intact
            valid_q = base / "QUEUE.md"
            valid_q.write_text(VALID_QUEUE_TEMPLATE, encoding="utf-8")
            key = hashlib.sha256(str(valid_q.resolve()).encode()).hexdigest()[:16]
            lock_path = tmp_lock_dir / f"wcos-pc-queue-{key}.lock"
            decoy = base / "decoy.txt"
            decoy.write_text("do-not-touch\n", encoding="utf-8")
            lock_path.symlink_to(decoy)

            r_lock = _run_py(
                PC_QUEUE_SCRIPT,
                ["claim", "--queue", str(valid_q), "--team", "Testing", "--job", "smoke", "--est-min", "10"],
                cwd=base,
                tmpdir=tmp_lock_dir,
            )
            self.assertEqual(r_lock.returncode, 2, r_lock.stdout + r_lock.stderr)
            self.assertIn("symlink", r_lock.stderr.lower())
            self.assertEqual(valid_q.read_text(encoding="utf-8"), VALID_QUEUE_TEMPLATE)
            lock_path.unlink()

            # 3. Slot contention & stale/wrong-team release -> exit 1 without corrupting active claim
            r_claim = _run_py(
                PC_QUEUE_SCRIPT,
                [
                    "claim",
                    "--queue",
                    str(valid_q),
                    "--team",
                    "Kernel",
                    "--job",
                    "rebuild",
                    "--est-min",
                    "20",
                    "--now",
                    "2026-12-26T08:10:00-05:00",
                ],
                cwd=base,
                tmpdir=tmp_lock_dir,
            )
            self.assertEqual(r_claim.returncode, 0, r_claim.stdout + r_claim.stderr)
            claimed_snapshot = valid_q.read_text(encoding="utf-8")

            r_busy = _run_py(
                PC_QUEUE_SCRIPT,
                ["claim", "--queue", str(valid_q), "--team", "Testing", "--job", "smoke", "--est-min", "5"],
                cwd=base,
                tmpdir=tmp_lock_dir,
            )
            self.assertEqual(r_busy.returncode, 1, r_busy.stdout + r_busy.stderr)
            self.assertEqual(valid_q.read_text(encoding="utf-8"), claimed_snapshot)

            r_wrong_rel = _run_py(
                PC_QUEUE_SCRIPT,
                ["release", "--queue", str(valid_q), "--team", "Testing"],
                cwd=base,
                tmpdir=tmp_lock_dir,
            )
            self.assertEqual(r_wrong_rel.returncode, 1, r_wrong_rel.stdout + r_wrong_rel.stderr)
            self.assertEqual(valid_q.read_text(encoding="utf-8"), claimed_snapshot)

            # 4. Corrupted / malformed / mismatched job manifests -> fail closed with no result.json written
            bad_manifests = {
                "truncated.json": '{"commit": "abc',
                "dup_keys.json": '{"commit": "a", "commit": "b", "short_sha": "a", "team": "t", "job": "j"}',
                "nan_const.json": '{"commit": "a", "short_sha": "a", "team": "t", "job": "j", "x": NaN}',
                "missing_fields.json": '{"commit": "a", "team": "t"}',
            }
            for idx, (mname, raw) in enumerate(bad_manifests.items()):
                mdir = base / f"m_{idx}"
                mdir.mkdir()
                mp = mdir / mname
                mp.write_text(raw, encoding="utf-8")
                r_rec = _run_py(
                    PC_QUEUE_SCRIPT,
                    ["record", "--manifest", str(mp), "--status", "pass"],
                    cwd=base,
                    tmpdir=tmp_lock_dir,
                )
                self.assertEqual(r_rec.returncode, 2, f"{mname}: {r_rec.stdout}{r_rec.stderr}")
                self.assertFalse((mdir / "result.json").exists())

            mismatch_dir = base / "m_mismatch"
            mismatch_dir.mkdir()
            mismatch_mp = mismatch_dir / "job-manifest.json"
            mismatch_mp.write_text(
                json.dumps(
                    {
                        "schema": 1,
                        "commit": "1111111111111111111111111111111111111111",
                        "short_sha": "111111111111",
                        "team": "testing",
                        "job": "smoke",
                    }
                ),
                encoding="utf-8",
            )
            r_mm = _run_py(
                PC_QUEUE_SCRIPT,
                [
                    "record",
                    "--manifest",
                    str(mismatch_mp),
                    "--status",
                    "pass",
                    "--commit",
                    "2222222222222222222222222222222222222222",
                ],
                cwd=base,
                tmpdir=tmp_lock_dir,
            )
            self.assertEqual(r_mm.returncode, 1, r_mm.stdout + r_mm.stderr)
            self.assertFalse((mismatch_dir / "result.json").exists())

            # 5. Unsafe cell inputs, traversal paths, and invalid prune-cmd arguments -> exit 2
            bad_cli_cases = (
                ["claim", "--queue", str(valid_q), "--team", "Bad|Team", "--job", "x", "--est-min", "5"],
                ["claim", "--queue", str(valid_q), "--team", "Testing", "--job", "x", "--est-min", "0"],
                ["status", "--queue", str(base / ".." / "QUEUE.md")],
                ["prune-cmd", "--jobs-dir", "../escape", "--days", "7"],
                ["prune-cmd", "--jobs-dir", "$HOME/wcos-jobs", "--days", "0"],
            )
            for argv in bad_cli_cases:
                r_bad = _run_py(PC_QUEUE_SCRIPT, argv, cwd=base, tmpdir=tmp_lock_dir)
                self.assertEqual(r_bad.returncode, 2, f"{argv}: {r_bad.stdout}{r_bad.stderr}")

    def test_scripts_hygiene_and_shared_json_rs_parity(self) -> None:
        for script in (SHIP_TEST_SCRIPT, PC_QUEUE_SCRIPT):
            self.assertTrue(script.is_file(), f"missing {script}")
            mode = stat.S_IMODE(script.stat().st_mode)
            self.assertTrue(mode & stat.S_IXUSR, f"{script} must be executable")
            head = script.read_text(encoding="utf-8").splitlines()[:5]
            self.assertTrue(any("SPDX-License-Identifier:" in line for line in head), f"missing SPDX in {script}")
            py_compile.compile(str(script), doraise=True)

        self.assertEqual(RUST_JSON.read_bytes(), SHELL_JSON.read_bytes())


if __name__ == "__main__":
    unittest.main()
