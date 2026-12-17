"""Unit tests for testing/ci/pc_queue.py and non-root jobs-dir support in ci_local.sh."""
import importlib.util
import io
import json
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[2]
PC_QUEUE_PATH = ROOT / "testing" / "ci" / "pc_queue.py"
CI_LOCAL_PATH = ROOT / "testing" / "ci" / "ci_local.sh"

_spec = importlib.util.spec_from_file_location("pc_queue", PC_QUEUE_PATH)
pc_queue = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pc_queue)

EMPTY_QUEUE = """# Test PC job queue

## Queue

| Team | Job | Est. minutes | Start (America/Toronto) |
|---|---|---|---|
"""


class QueueClaimAndCutoff(unittest.TestCase):
    def make_queue(self, content=EMPTY_QUEUE):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = pathlib.Path(tmp.name) / "QUEUE.md"
        p.write_text(content)
        return p

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            rc = pc_queue.main(list(argv))
        return rc, out.getvalue(), err.getvalue()

    def test_status_and_check_idle_before_cutoff(self):
        q = self.make_queue()
        rc, out, _ = self.run_cli("status", "--queue", str(q), "--now", "2026-12-17T18:30:00-05:00", "--json")
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertFalse(data["busy"])
        self.assertFalse(data["after_cutoff"])
        self.assertTrue(data["can_start"])

        rc, out, _ = self.run_cli("check", "--queue", str(q), "--now", "2026-12-17T21:15:00-05:00")
        self.assertEqual(rc, 0, out)

    def test_cutoff_blocks_after_2115_et(self):
        q = self.make_queue()
        rc, _, err = self.run_cli("check", "--queue", str(q), "--now", "2026-12-17T21:16:00-05:00")
        self.assertEqual(rc, 1)
        self.assertIn("21:15 ET", err)

        rc, _, err = self.run_cli(
            "claim", "--queue", str(q), "--team", "Testing", "--job", "ci-local",
            "--est-min", "20", "--now", "2026-12-17T21:16:00-05:00",
        )
        self.assertEqual(rc, 1)
        self.assertIn("21:15 ET", err)
        self.assertEqual(q.read_text(), EMPTY_QUEUE)

    def test_claim_conflict_and_release(self):
        q = self.make_queue()
        rc, out, _ = self.run_cli(
            "claim", "--queue", str(q), "--team", "Testing", "--job", "full suite non-root",
            "--est-min", "25", "--now", "2026-12-17T17:00:00-05:00",
        )
        self.assertEqual(rc, 0, out)
        self.assertIn("| Testing | full suite non-root | 25 | 2026-12-17 17:00 EST |", q.read_text())

        # Second claim is rejected while slot is held
        rc, _, err = self.run_cli(
            "claim", "--queue", str(q), "--team", "Security", "--job", "fwcheck kvm",
            "--est-min", "10", "--now", "2026-12-17T17:05:00-05:00",
        )
        self.assertEqual(rc, 1)
        self.assertIn("Testing", err)

        # Releasing wrong team fails
        rc, _, err = self.run_cli("release", "--queue", str(q), "--team", "Security")
        self.assertEqual(rc, 1)

        # Releasing holding team restores empty table
        rc, out, _ = self.run_cli("release", "--queue", str(q), "--team", "Testing")
        self.assertEqual(rc, 0, out)
        self.assertEqual(q.read_text(), EMPTY_QUEUE)


class PrepareRecordAndPrune(unittest.TestCase):
    def test_prepare_and_record_with_temp_repo(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = pathlib.Path(tmp.name)
        repo = d / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        (repo / "hello.txt").write_text("hi\n")
        subprocess.run(["git", "-C", str(repo), "add", "hello.txt"], check=True)
        subprocess.run(
            ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@localhost",
             "commit", "-q", "-m", "seed"],
            check=True,
        )
        sha = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
        ).stdout.strip()
        out_dir = d / "bundle-out"

        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            rc = pc_queue.main([
                "prepare", "--repo", str(repo), "--team", "Testing", "--job", "smoke-all",
                "--jobs-dir", "/home/wcos/wcos-jobs", "--stage", "/mnt/stage",
                "--out-dir", str(out_dir), "--now", "2026-12-17T17:10:00-05:00",
            ])
        self.assertEqual(rc, 0, err.getvalue())
        manifest_path = out_dir / "job-manifest.json"
        self.assertTrue(manifest_path.is_file())
        manifest = json.loads(manifest_path.read_text())
        self.assertEqual(manifest["commit"], sha)
        self.assertEqual(manifest["short_sha"], sha[:12])
        self.assertEqual(manifest["jobs_dir"], "/home/wcos/wcos-jobs")
        self.assertTrue(pathlib.Path(manifest["bundle_file"]).is_file())
        self.assertEqual(len(manifest["bundle_sha256"]), 64)

        # Record rejects mismatched commit
        out2, err2 = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out2), mock.patch("sys.stderr", err2):
            rc = pc_queue.main([
                "record", "--manifest", str(manifest_path), "--status", "pass",
                "--commit", "0" * 40,
            ])
        self.assertEqual(rc, 1)
        self.assertIn("commit mismatch", err2.getvalue())

        # Record succeeds with matching commit
        out3, err3 = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out3), mock.patch("sys.stderr", err3):
            rc = pc_queue.main([
                "record", "--manifest", str(manifest_path), "--status", "pass",
                "--commit", sha, "--results-dir", "testing/results/pc-run",
                "--summary", "all green", "--now", "2026-12-17T17:30:00-05:00",
            ])
        self.assertEqual(rc, 0, err3.getvalue())
        rec = json.loads((out_dir / "result.json").read_text())
        self.assertEqual(rec["commit"], sha)
        self.assertEqual(rec["status"], "pass")
        self.assertEqual(rec["results_dir"], "testing/results/pc-run")

    def test_prune_cmd_preserves_cache_and_supports_non_root_dir(self):
        dry = pc_queue.build_prune_command("/home/wcos/wcos-jobs", days=7, apply=False)
        self.assertIn("/home/wcos/wcos-jobs", dry)
        self.assertIn("! -name 'ci-local-cache'", dry)
        self.assertIn("-mtime +7", dry)
        self.assertTrue(dry.endswith("-print"))

        apply_cmd = pc_queue.build_prune_command("/home/wcos/wcos-jobs", days=7, apply=True)
        self.assertIn("-exec rm -rf -- {} +", apply_cmd)
        self.assertIn("! -name 'ci-local-cache'", apply_cmd)

    def test_ci_local_uses_wcos_jobs_dir_not_hardcoded_root(self):
        text = CI_LOCAL_PATH.read_text()
        self.assertIn('JOBS_DIR="${WCOS_JOBS_DIR:-$HOME/wcos-jobs}"', text)
        self.assertNotIn("/root/wcos-jobs", text)
        subprocess.run(["bash", "-n", str(CI_LOCAL_PATH)], check=True)


if __name__ == "__main__":
    unittest.main()
