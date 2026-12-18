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


BUSY_QUEUE = """# Test PC job queue

## Queue

| Team | Job | Est. minutes | Start (America/Toronto) |
|---|---|---|---|
| Kernel | preview bundle | 30 | 2026-12-17 18:00 EST |

## Notes

text after the table stays
"""


class QueueEdgeCases(QueueClaimAndCutoff):
    def rows(self, q):
        return pc_queue.parse_queue_table(q.read_text())[2]

    def test_concurrent_claims_only_one_wins(self):
        q = self.make_queue()
        procs = [
            subprocess.Popen(
                ["python3", str(PC_QUEUE_PATH), "claim", "--queue", str(q), "--team", f"Team{i}",
                 "--job", f"job {i}", "--est-min", "5", "--now", "2026-12-17T18:00:00-05:00"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for i in range(8)
        ]
        rcs = [p.wait(timeout=60) for p in procs]
        for p in procs:
            p.stdout.close()
            p.stderr.close()
        self.assertEqual(rcs.count(0), 1, rcs)
        self.assertEqual(rcs.count(1), 7, rcs)
        rows = self.rows(q)
        self.assertEqual(len(rows), 1)
        self.assertIn("text" if False else "## Queue", q.read_text())

    def test_concurrent_claim_waits_for_held_lock(self):
        import fcntl
        import hashlib
        import time
        q = self.make_queue()
        key = hashlib.sha256(str(q.resolve()).encode()).hexdigest()[:16]
        lock_path = pathlib.Path(tempfile.gettempdir()) / f"wcos-pc-queue-{key}.lock"
        with open(lock_path, "a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            p = subprocess.Popen(
                ["python3", str(PC_QUEUE_PATH), "claim", "--queue", str(q), "--team", "Testing",
                 "--job", "wait", "--est-min", "5", "--now", "2026-12-17T18:00:00-05:00"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            time.sleep(0.7)
            self.assertIsNone(p.poll(), "claim did not wait for the held lock")
            self.assertEqual(self.rows(q), [])
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        out, err = p.communicate(timeout=30)
        self.assertEqual(p.returncode, 0, err)
        self.assertEqual(len(self.rows(q)), 1)

    def test_same_team_cannot_claim_twice(self):
        q = self.make_queue()
        args = ("claim", "--queue", str(q), "--team", "Testing", "--job", "a", "--est-min", "5",
                "--now", "2026-12-17T18:00:00-05:00")
        self.assertEqual(self.run_cli(*args)[0], 0)
        rc, _, err = self.run_cli(*args)
        self.assertEqual(rc, 1)
        self.assertIn("already held by Testing", err)
        self.assertEqual(len(self.rows(q)), 1)

    def test_cross_team_release_refused_and_owner_release_keeps_rest(self):
        q = self.make_queue(BUSY_QUEUE)
        rc, _, err = self.run_cli("release", "--queue", str(q), "--team", "Security")
        self.assertEqual(rc, 1)
        self.assertIn("slot held by Kernel", err)
        self.assertEqual(q.read_text(), BUSY_QUEUE)
        rc, out, _ = self.run_cli("release", "--queue", str(q), "--team", "kernel")  # case-insensitive
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.rows(q), [])
        self.assertIn("## Notes\n\ntext after the table stays", q.read_text())

    def test_release_on_empty_queue(self):
        q = self.make_queue()
        rc, _, err = self.run_cli("release", "--queue", str(q), "--team", "Testing")
        self.assertEqual(rc, 1)
        self.assertIn("queue is empty", err)
        self.assertEqual(q.read_text(), EMPTY_QUEUE)

    def test_stale_claim_blocks_until_owner_releases(self):
        stale = EMPTY_QUEUE + "| Compat | old job | 10 | 2026-12-16 09:00 EST |\n"
        q = self.make_queue(stale)
        rc, _, err = self.run_cli("claim", "--queue", str(q), "--team", "Testing", "--job", "new",
                                  "--est-min", "5", "--now", "2026-12-17T18:00:00-05:00")
        self.assertEqual(rc, 1)
        self.assertIn("held by Compat", err)
        rc, _, err = self.run_cli("release", "--queue", str(q), "--team", "Testing")
        self.assertEqual(rc, 1)  # another team cannot clear a stale claim
        self.assertEqual(q.read_text(), stale)
        self.assertEqual(self.run_cli("release", "--queue", str(q), "--team", "Compat")[0], 0)
        rc, out, _ = self.run_cli("claim", "--queue", str(q), "--team", "Testing", "--job", "new",
                                  "--est-min", "5", "--now", "2026-12-17T18:00:00-05:00")
        self.assertEqual(rc, 0, out)

    def test_duplicate_rows_for_one_team_released_together(self):
        dup = EMPTY_QUEUE + ("| Testing | a | 5 | 2026-12-17 10:00 EST |\n"
                             "| Testing | b | 5 | 2026-12-17 10:01 EST |\n")
        q = self.make_queue(dup)
        rc, out, _ = self.run_cli("release", "--queue", str(q), "--team", "Testing")
        self.assertEqual(rc, 0, out)
        self.assertIn("released 2 claim(s)", out)
        self.assertEqual(q.read_text(), EMPTY_QUEUE)

    def test_malformed_queue_exits_2_without_traceback(self):
        cases = {
            "missing header": "# Test PC job queue\n\n## Queue\n\nno table here\n",
            "missing separator": EMPTY_QUEUE.replace("|---|---|---|---|\n", ""),
            "truncated row": EMPTY_QUEUE + "| Testing | job | 5\n",
            "truncated mid-write": EMPTY_QUEUE + "| Testing | job | 5 | 2026-12-17 10:0",
        }
        for label, content in cases.items():
            q = self.make_queue(content)
            for cmd in (("claim", "--team", "Testing", "--job", "x", "--est-min", "5"),
                        ("release", "--team", "Testing"), ("status",), ("check",)):
                r = subprocess.run(["python3", str(PC_QUEUE_PATH), cmd[0], "--queue", str(q), *cmd[1:],
                                    "--now", "2026-12-17T18:00:00-05:00"] if cmd[0] != "release" else
                                   ["python3", str(PC_QUEUE_PATH), "release", "--queue", str(q), "--team", "Testing"],
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 2, (label, cmd, r.stderr))
                self.assertIn("pc-queue:", r.stderr, (label, cmd))
                self.assertNotIn("Traceback", r.stderr, (label, cmd))
                self.assertEqual(q.read_text(), content, (label, cmd))
        r = subprocess.run(["python3", str(PC_QUEUE_PATH), "status", "--queue", "/nonexistent/QUEUE.md"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)

    def test_cutoff_boundaries(self):
        for stamp, allowed in (("21:14:59", True), ("21:15:00", True), ("21:15:59", True),
                               ("21:16:00", False), ("21:16:30", False)):
            q = self.make_queue()
            now = f"2026-12-17T{stamp}-05:00"
            rc_check = self.run_cli("check", "--queue", str(q), "--now", now)[0]
            rc_claim = self.run_cli("claim", "--queue", str(q), "--team", "Testing", "--job", "x",
                                    "--est-min", "5", "--now", now)[0]
            self.assertEqual(rc_check, 0 if allowed else 1, stamp)
            self.assertEqual(rc_claim, 0 if allowed else 1, stamp)
            self.assertEqual(len(self.rows(q)), 1 if allowed else 0, stamp)
        # UTC input is converted to ET: 02:16 UTC on Dec 18 is 21:16 EST.
        q = self.make_queue()
        self.assertEqual(self.run_cli("check", "--queue", str(q), "--now", "2026-12-18T02:16:00+00:00")[0], 1)
        self.assertEqual(self.run_cli("check", "--queue", str(q), "--now", "2026-12-18T02:15:00+00:00")[0], 0)
        # override still works after the cutoff
        q = self.make_queue()
        self.assertEqual(self.run_cli("claim", "--queue", str(q), "--team", "Testing", "--job", "x", "--est-min",
                                      "5", "--now", "2026-12-17T21:30:00-05:00", "--allow-after-cutoff")[0], 0)


class RecordEdgeCases(unittest.TestCase):
    def manifest(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = pathlib.Path(tmp.name)
        m = d / "job-manifest.json"
        m.write_text(json.dumps({"commit": "a" * 40, "short_sha": "a" * 12, "team": "Testing", "job": "j"}))
        return d, m

    def run_cli(self, *argv):
        return subprocess.run(["python3", str(PC_QUEUE_PATH), *argv], capture_output=True, text=True)

    def test_commit_mismatch_and_prefix(self):
        d, m = self.manifest()
        r = self.run_cli("record", "--manifest", str(m), "--status", "pass", "--commit", "b" * 40)
        self.assertEqual(r.returncode, 1)
        self.assertIn("commit mismatch", r.stderr)
        self.assertFalse((d / "result.json").exists())
        # documented behaviour: exact string match, so a short prefix is a mismatch too
        r = self.run_cli("record", "--manifest", str(m), "--status", "pass", "--commit", "a" * 12)
        self.assertEqual(r.returncode, 1)

    def test_missing_results_dir_warns_but_records(self):
        d, m = self.manifest()
        r = self.run_cli("record", "--manifest", str(m), "--status", "fail", "--results-dir", str(d / "nope"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("warning: results dir not found", r.stderr)
        self.assertEqual(json.loads((d / "result.json").read_text())["status"], "fail")
        r = self.run_cli("record", "--manifest", str(m), "--status", "pass", "--results-dir", str(d))
        self.assertEqual(r.returncode, 0)
        self.assertNotIn("warning", r.stderr)

    def test_missing_or_malformed_manifest(self):
        d, m = self.manifest()
        r = self.run_cli("record", "--manifest", str(d / "absent.json"), "--status", "pass")
        self.assertEqual(r.returncode, 2)
        m.write_text('{"commit": "aaa"')
        r = self.run_cli("record", "--manifest", str(m), "--status", "pass")
        self.assertEqual(r.returncode, 2)
        self.assertIn("not valid JSON", r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        m.write_text('{"team": "Testing"}')
        r = self.run_cli("record", "--manifest", str(m), "--status", "pass")
        self.assertEqual(r.returncode, 2)
        self.assertIn("short_sha", r.stderr)
