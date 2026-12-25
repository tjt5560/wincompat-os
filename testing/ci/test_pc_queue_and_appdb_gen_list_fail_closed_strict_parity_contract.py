# SPDX-License-Identifier: MPL-2.0
"""Host-only fail-closed strict-parity contract for pc_queue.py and gen_list.py.

Exercises testing/ci/pc_queue.py and testing/appdb/gen_list.py via subprocess
against corrupt/truncated fixtures and read-only (0o555) output directories,
verifying fail-closed exit codes, zero Python tracebacks, and zero partial
or leftover temp files, plus clean round-trip execution on valid fixtures.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
PC_QUEUE = REPO_ROOT / "testing" / "ci" / "pc_queue.py"
GEN_LIST = REPO_ROOT / "testing" / "appdb" / "gen_list.py"

VALID_QUEUE_MD = """# Test PC job queue

## Queue

| Team | Job | Est. minutes | Start (America/Toronto) |
|---|---|---|---|
"""

VALID_CORPUS_TOML = """[[app]]
id = "sample-app"
name = "Sample App"
category = "utilities"
arch = "x86_64"
"""

VALID_MAP_TOML = """[map]
"sample-app" = ["sample"]
"""


def _run(script: pathlib.Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class PcQueueAndAppdbGenListFailClosedStrictParityContractTest(unittest.TestCase):
    def test_pc_queue_corrupt_fixtures_readonly_dir_and_clean_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)

            # 1. Corrupt/truncated JSON manifest fails closed with zero partial files.
            bad_dir = root / "bad_manifest"
            bad_dir.mkdir()
            trunc_manifest = bad_dir / "manifest.json"
            trunc_manifest.write_text('{"team": "testing", "commit": ', encoding="utf-8")
            before = sorted(p.name for p in bad_dir.iterdir())
            res = _run(PC_QUEUE, "record", "--manifest", str(trunc_manifest), "--status", "pass")
            self.assertNotEqual(res.returncode, 0, f"Expected truncated manifest failure: {res.stdout} {res.stderr}")
            self.assertNotIn("Traceback", res.stdout + res.stderr)
            self.assertEqual(sorted(p.name for p in bad_dir.iterdir()), before)

            # 2. Duplicate-key JSON manifest fails closed.
            dup_manifest = bad_dir / "dup.json"
            dup_manifest.write_text('{"team": "testing", "team": "kernel", "commit": "abc1234"}', encoding="utf-8")
            res_dup = _run(PC_QUEUE, "record", "--manifest", str(dup_manifest), "--status", "pass")
            self.assertNotEqual(res_dup.returncode, 0)
            self.assertNotIn("Traceback", res_dup.stdout + res_dup.stderr)

            # 3. Corrupt/truncated QUEUE.md table fails closed.
            corrupt_q = root / "CORRUPT_QUEUE.md"
            corrupt_q.write_text("# Broken queue without any markdown table\n", encoding="utf-8")
            res_q = _run(PC_QUEUE, "status", "--queue", str(corrupt_q))
            self.assertNotEqual(res_q.returncode, 0)
            self.assertNotIn("Traceback", res_q.stdout + res_q.stderr)

            # 4. Read-only (0o555) directory fails closed on claim with zero partial files.
            ro_dir = root / "ro_queue"
            ro_dir.mkdir()
            ro_queue = ro_dir / "QUEUE.md"
            ro_queue.write_text(VALID_QUEUE_MD, encoding="utf-8")
            os.chmod(ro_queue, 0o444)
            os.chmod(ro_dir, 0o555)
            try:
                ro_before = sorted(p.name for p in ro_dir.iterdir())
                res_ro = _run(
                    PC_QUEUE,
                    "claim",
                    "--team",
                    "Testing",
                    "--job",
                    "smoke-check",
                    "--est-min",
                    "5",
                    "--queue",
                    str(ro_queue),
                    "--now",
                    "2026-12-25T11:20:00-05:00",
                )
                self.assertNotEqual(res_ro.returncode, 0, f"Expected read-only claim failure: {res_ro.stdout}")
                self.assertNotIn("Traceback", res_ro.stdout + res_ro.stderr)
                self.assertEqual(sorted(p.name for p in ro_dir.iterdir()), ro_before)
            finally:
                os.chmod(ro_dir, 0o755)
                os.chmod(ro_queue, 0o644)

            # 5. Clean claim -> status --json -> release round-trip passes.
            rw_dir = root / "rw_queue"
            rw_dir.mkdir()
            rw_queue = rw_dir / "QUEUE.md"
            rw_queue.write_text(VALID_QUEUE_MD, encoding="utf-8")
            c_res = _run(
                PC_QUEUE,
                "claim",
                "--team",
                "Testing",
                "--job",
                "host-contract",
                "--est-min",
                "5",
                "--queue",
                str(rw_queue),
                "--now",
                "2026-12-25T11:20:00-05:00",
            )
            self.assertEqual(c_res.returncode, 0, c_res.stderr)
            s_res = _run(
                PC_QUEUE,
                "status",
                "--queue",
                str(rw_queue),
                "--now",
                "2026-12-25T11:21:00-05:00",
                "--json",
            )
            self.assertEqual(s_res.returncode, 0, s_res.stderr)
            status_obj = json.loads(s_res.stdout)
            self.assertTrue(status_obj.get("busy"))
            r_res = _run(PC_QUEUE, "release", "--team", "Testing", "--queue", str(rw_queue))
            self.assertEqual(r_res.returncode, 0, r_res.stderr)

    def test_appdb_gen_list_corrupt_fixtures_readonly_out_and_clean_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            corpus = root / "corpus.toml"
            mapping = root / "map.toml"
            results = root / "results"
            run_dir = results / "20261225-112000-box-abcd"
            run_dir.mkdir(parents=True)
            corpus.write_text(VALID_CORPUS_TOML, encoding="utf-8")
            mapping.write_text(VALID_MAP_TOML, encoding="utf-8")
            (run_dir / "summary.json").write_text(
                json.dumps(
                    {
                        "run_id": run_dir.name,
                        "commit": "deadbeef",
                        "runner": "box",
                        "accel": "tcg",
                        "results": [{"name": "boot.qemu.wine-7zip", "status": "pass"}],
                    }
                ),
                encoding="utf-8",
            )
            (run_dir / "boot.qemu.wine-7zip.log").write_text("CHECK sample: PASS\n", encoding="utf-8")

            # 1. Corrupt/truncated corpus TOML fails closed.
            bad_corpus = root / "bad_corpus.toml"
            bad_corpus.write_text('[[app]\nid = "unterminated', encoding="utf-8")
            r_bc = _run(
                GEN_LIST,
                "--corpus",
                str(bad_corpus),
                "--map",
                str(mapping),
                "--results-dir",
                str(results),
                "--run",
                run_dir.name,
            )
            self.assertNotEqual(r_bc.returncode, 0)
            self.assertNotIn("Traceback", r_bc.stdout + r_bc.stderr)

            # 2. Corrupt/truncated map TOML fails closed.
            bad_map = root / "bad_map.toml"
            bad_map.write_text('[map\n"sample-app" = ', encoding="utf-8")
            r_bm = _run(
                GEN_LIST,
                "--corpus",
                str(corpus),
                "--map",
                str(bad_map),
                "--results-dir",
                str(results),
                "--run",
                run_dir.name,
            )
            self.assertNotEqual(r_bm.returncode, 0)
            self.assertNotIn("Traceback", r_bm.stdout + r_bm.stderr)

            # 3. Corrupt/truncated summary.json fails closed.
            bad_run = results / "20261225-112001-box-bad1"
            bad_run.mkdir()
            (bad_run / "summary.json").write_text('{"run_id": "bad", "results": [', encoding="utf-8")
            r_bs = _run(
                GEN_LIST,
                "--corpus",
                str(corpus),
                "--map",
                str(mapping),
                "--results-dir",
                str(results),
                "--run",
                bad_run.name,
            )
            self.assertNotEqual(r_bs.returncode, 0)
            self.assertNotIn("Traceback", r_bs.stdout + r_bs.stderr)

            # 4. Read-only (0o555) output directory fails closed with zero partial files.
            ro_out = root / "ro_out"
            ro_out.mkdir()
            os.chmod(ro_out, 0o555)
            try:
                r_ro = _run(
                    GEN_LIST,
                    "--corpus",
                    str(corpus),
                    "--map",
                    str(mapping),
                    "--results-dir",
                    str(results),
                    "--run",
                    run_dir.name,
                    "--out",
                    str(ro_out / "APPDB.md"),
                )
                self.assertNotEqual(r_ro.returncode, 0, f"Expected read-only --out failure: {r_ro.stdout}")
                self.assertNotIn("Traceback", r_ro.stdout + r_ro.stderr)
                self.assertEqual(list(ro_out.iterdir()), [])
            finally:
                os.chmod(ro_out, 0o755)

            # 5. Clean writable --out and --json succeed with zero leftover temp files.
            rw_out = root / "rw_out"
            rw_out.mkdir()
            out_md = rw_out / "APPDB.md"
            r_ok = _run(
                GEN_LIST,
                "--corpus",
                str(corpus),
                "--map",
                str(mapping),
                "--results-dir",
                str(results),
                "--run",
                run_dir.name,
                "--out",
                str(out_md),
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stderr)
            self.assertEqual(sorted(p.name for p in rw_out.iterdir()), ["APPDB.md"])
            self.assertIn("| sample-app |", out_md.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
