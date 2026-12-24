#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for the WCOS security-suite prototype scanner and quarantine.

The EICAR test string is assembled at run time from three pieces, written only into a
temporary directory, and deleted with that directory. It is never stored in the repo.
"""
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(PROTO))
SCAN = os.path.join(PROTO, "wcos_scan.py")
sys.path.insert(0, PROTO)
import quarantine as qmod  # noqa: E402
import wcos_scan  # noqa: E402

# EICAR standard anti-malware test string, split so the literal does not appear in source.
EICAR_PIECES = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*")
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def eicar_bytes() -> bytes:
    return b"".join(EICAR_PIECES)


def run_scan(*args):
    p = subprocess.run([sys.executable, SCAN, *args], capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout, p.stderr


def ws_yara_missing() -> bool:
    try:
        import yara  # noqa: F401
        return False
    except ImportError:
        return True


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-sec-test-")
        self.target = os.path.join(self.tmp, "target")
        self.store = os.path.join(self.tmp, "quarantine")
        os.makedirs(os.path.join(self.target, "sub"))
        self.eicar = os.path.join(self.target, "sub", "eicar.com")
        with open(self.eicar, "wb") as f:
            f.write(eicar_bytes())
        with open(os.path.join(self.target, "notes.txt"), "w") as f:
            f.write("just some clean notes\n")
        self.synthetic = os.path.join(self.target, "synthetic.bin")
        with open(self.synthetic, "wb") as f:
            f.write(b"xx " + b"WCOS-" + b"SYNTHETIC-MALWARE-" + b"MARKER-001 yy")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_eicar_pieces_are_correct(self):
        self.assertEqual(len(eicar_bytes()), 68)
        self.assertEqual(hashlib.sha256(eicar_bytes()).hexdigest(), EICAR_SHA256)

    def test_detects_eicar_and_synthetic_marker(self):
        code, out, err = run_scan("scan", self.target, "--json", "--store", self.store)
        self.assertEqual(code, 1, out + err)
        res = json.loads(out)
        by_name = {os.path.basename(r["path"]): r for r in res["results"]}
        self.assertEqual(res["summary"]["files_scanned"], 3)
        self.assertEqual(res["summary"]["detected"], 2)
        e = by_name["eicar.com"]
        self.assertEqual(e["verdict"], "malicious")
        engines = {(d["engine"], d["name"]) for d in e["detections"]}
        self.assertIn(("sha256", "EICAR-Test-File (sha256)"), engines)
        if res["summary"]["yara_available"]:
            self.assertIn(("yara", "WCOS_EICAR_Test_File"), engines)
        self.assertEqual(by_name["notes.txt"]["verdict"], "clean")
        self.assertIn("WCOS_Synthetic_Test_Marker",
                      [d["name"] for d in by_name["synthetic.bin"]["detections"]])

    def test_eicar_appended_to_pe_fixture_and_pe_info(self):
        fixture = os.path.join(REPO, "compat", "peloader", "fixtures", "bin", "hello_crt.exe")
        if not os.path.isfile(fixture):
            self.skipTest("PE fixture not built")
        infected = os.path.join(self.tmp, "hello_with_eicar.exe")
        with open(fixture, "rb") as f, open(infected, "wb") as g:
            g.write(f.read() + eicar_bytes())
        code, out, _ = run_scan("scan", fixture, infected, "--json", "--store", self.store)
        res = {os.path.basename(r["path"]): r for r in json.loads(out)["results"]}
        self.assertEqual(res["hello_crt.exe"]["verdict"], "clean")
        self.assertEqual(res["hello_crt.exe"]["pe"]["machine"], "x86-64")
        self.assertEqual(res["hello_with_eicar.exe"]["verdict"], "malicious")
        self.assertEqual(code, 1)

    def test_clean_directory_exit_zero(self):
        clean = os.path.join(self.tmp, "clean")
        os.makedirs(clean)
        for i in range(5):
            with open(os.path.join(clean, f"f{i}.txt"), "w") as f:
                f.write(f"clean file {i}\n")
        code, out, _ = run_scan("scan", clean, "--store", self.store)
        self.assertEqual(code, 0, out)
        self.assertIn("5 files, 0 detected", out)

    def _clean_corpus_paths(self):
        """Git-tracked files under the clean-corpus dirs, so untracked build or cache files
        (for example __pycache__/*.pyc written by a local Python run) are never scanned.
        Without git, fall back to a directory walk that skips __pycache__ and *.pyc."""
        dirs = [d for d in ("docs", "compat/peloader/src", "security", "testing/smoke")
                if os.path.exists(os.path.join(REPO, d))]
        try:
            p = subprocess.run(["git", "-C", REPO, "ls-files", "-z", "--", *dirs],
                               capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            p = None
        if p is not None and p.returncode == 0:
            tracked = [os.path.join(REPO, f) for f in p.stdout.decode("utf-8", "surrogateescape").split("\0") if f]
            return [f for f in tracked if os.path.isfile(f) and not f.endswith(".pyc")
                    and "__pycache__" not in f.split(os.sep)]
        out = []
        for d in dirs:
            for root, subdirs, files in os.walk(os.path.join(REPO, d)):
                subdirs[:] = [s for s in subdirs if s != "__pycache__"]
                out += [os.path.join(root, f) for f in files if not f.endswith(".pyc")]
        return out

    def test_repo_sources_have_no_false_positives(self):
        # Scan the project's own tracked source/docs (excluding build outputs) as a tiny clean corpus.
        paths = self._clean_corpus_paths()
        code, out, _ = run_scan("scan", *paths, "--json", "--store", self.store)
        res = json.loads(out)
        flagged = [r["path"] for r in res["results"] if r["verdict"] == "malicious"]
        self.assertEqual(flagged, [])
        self.assertEqual(code, 0)
        self.assertGreater(res["summary"]["files_scanned"], 10)

    def test_symlink_not_followed(self):
        link = os.path.join(self.target, "link_to_eicar")
        os.symlink(self.eicar, link)
        code, out, _ = run_scan("scan", self.target, "--json", "--store", self.store)
        paths = [os.path.basename(r["path"]) for r in json.loads(out)["results"]]
        self.assertNotIn("link_to_eicar", paths)

    def test_missing_path_is_error(self):
        code, _, err = run_scan("scan", os.path.join(self.tmp, "does-not-exist"))
        self.assertEqual(code, 2)
        self.assertIn("no such file", err)

    def test_quarantine_via_cli_and_restore(self):
        with open(self.eicar, "rb") as f:
            before = hashlib.sha256(f.read()).hexdigest()
        os.chmod(self.eicar, 0o744)
        code, out, err = run_scan("scan", self.target, "--quarantine", "--store", self.store)
        self.assertEqual(code, 1, out + err)
        self.assertFalse(os.path.exists(self.eicar), "detected file must be moved")
        self.assertFalse(os.path.exists(self.synthetic))
        code, out, _ = run_scan("quarantine", "list", "--json", "--store", self.store)
        items = json.loads(out)
        self.assertEqual(len(items), 2)
        item = [m for m in items if m["original_path"] == self.eicar][0]
        self.assertEqual(item["mode"], 0o744)
        blob = os.path.join(self.store, item["id"] + ".qbin")
        with open(blob, "rb") as f:
            stored = f.read()
        self.assertNotIn(eicar_bytes(), stored, "stored content must be scrambled")
        self.assertEqual(stat.S_IMODE(os.stat(blob).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.store).st_mode), 0o700)
        code, out, err = run_scan("quarantine", "restore", item["id"], "--store", self.store)
        self.assertEqual(code, 0, out + err)
        with open(self.eicar, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), before)
        self.assertEqual(stat.S_IMODE(os.stat(self.eicar).st_mode), 0o744)
        self.assertEqual(len(qmod.list_quarantine(self.store)), 1)


class QuarantineUnitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-sec-q-")
        self.store = os.path.join(self.tmp, "store")
        self.f = os.path.join(self.tmp, "victim.txt")
        with open(self.f, "w") as f:
            f.write("content")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_restore_refuses_overwrite(self):
        meta = qmod.quarantine_file(self.f, self.store)
        with open(self.f, "w") as f:
            f.write("new file at same path")
        with self.assertRaises(qmod.QuarantineError):
            qmod.restore_file(self.store, meta["id"])
        dest = os.path.join(self.tmp, "elsewhere.txt")
        self.assertEqual(qmod.restore_file(self.store, meta["id"], dest=dest), dest)
        with open(dest) as f:
            self.assertEqual(f.read(), "content")

    def test_delete(self):
        meta = qmod.quarantine_file(self.f, self.store)
        qmod.delete_file(self.store, meta["id"])
        self.assertEqual(qmod.list_quarantine(self.store), [])
        self.assertFalse(os.path.exists(self.f))

    def test_bad_ids_rejected(self):
        for bad in ("../../etc/passwd", "", ".hidden", "nope"):
            with self.assertRaises(qmod.QuarantineError):
                qmod.restore_file(self.store, bad)

    def test_corrupt_blob_detected(self):
        meta = qmod.quarantine_file(self.f, self.store)
        with open(os.path.join(self.store, meta["id"] + ".qbin"), "wb") as f:
            f.write(b"tampered")
        with self.assertRaises(qmod.QuarantineError):
            qmod.restore_file(self.store, meta["id"])

    def test_directory_rejected(self):
        with self.assertRaises(qmod.QuarantineError):
            qmod.quarantine_file(self.tmp, self.store)

    def test_mtime_preserved(self):
        os.utime(self.f, ns=(1_600_000_000_000_000_000, 1_600_000_000_123_456_789))
        meta = qmod.quarantine_file(self.f, self.store)
        qmod.restore_file(self.store, meta["id"])
        self.assertEqual(os.stat(self.f).st_mtime_ns, 1_600_000_000_123_456_789)


class CorruptRuleTests(unittest.TestCase):
    """Regression (found by tests/fuzz_rules.py): a corrupt rule or hash file used to crash with a
    traceback and exit code 1, which means "detections found". It must exit 2 with a clear message."""

    def _scan_with(self, flag, content):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bad")
            with open(p, "wb") as f:
                f.write(content)
            v = os.path.join(d, "v.txt")
            with open(v, "w") as f:
                f.write("clean\n")
            return run_scan("scan", v, flag, p, "--store", os.path.join(d, "q"))

    def test_corrupt_hash_list_exits_2(self):
        rc, out, err = self._scan_with("--hashes", b'{"sha256": [')
        self.assertEqual(rc, 2)
        self.assertNotIn("Traceback", err)
        self.assertIn("hash list", err)

    def test_hash_list_size_limit_both_sides(self):
        import offline_bundle
        import wcos_scan as ws
        self.assertLess(ws.MAX_HASH_LIST_BYTES, offline_bundle.MAX_TOTAL_EXTRACTED_BYTES)
        body = json.dumps({"sha256": {"ab" * 32: "last"}}).encode()
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "hashes.json")
            with open(p, "wb") as f:
                f.write(body + b" " * (ws.MAX_HASH_LIST_BYTES - len(body)))
            self.assertEqual(ws.load_hashes(p, required=True), {"ab" * 32: "last"})   # exactly at the limit
            with open(p, "ab") as f:
                f.write(b" ")
            with self.assertRaisesRegex(ws.RuleError, "hash list too large"):         # one byte over
                ws.load_hashes(p, required=True)

    def test_bad_hash_entry_exits_2(self):
        rc, _, err = self._scan_with("--hashes", b'{"sha256": {"abc": "x"}}')
        self.assertEqual(rc, 2)
        self.assertIn("bad entry", err)

    @unittest.skipIf(ws_yara_missing(), "yara not installed")
    def test_rule_file_with_include_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            other = os.path.join(d, "other.yar")
            with open(other, "w") as f:
                f.write("rule Other { condition: true }\n")
            import wcos_scan as ws
            self.assertEqual([r.identifier for r in ws.compile_rules([other], explicit=True)], ["Other"])   # control
            rc, out, err = self._scan_with("--rules", f'include "{other}"\n'.encode())
        self.assertEqual(rc, 2)
        self.assertIn("include", err)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("Other", out)

    @unittest.skipIf(ws_yara_missing(), "yara not installed")
    def test_corrupt_rules_exit_2(self):
        rc, _, err = self._scan_with("--rules", b"rule {")
        self.assertEqual(rc, 2)
        self.assertNotIn("Traceback", err)



class ScannerCliAndToctouTests(unittest.TestCase):
    def test_scan_file_refuses_symlink_and_fifo_without_blocking(self):
        with tempfile.TemporaryDirectory(prefix="wcos-scan-toctou-") as tmp:
            real = os.path.join(tmp, "real.txt")
            with open(real, "wb") as f:
                f.write(b"hello")
            link = os.path.join(tmp, "link.txt")
            os.symlink(real, link)
            r_link = wcos_scan.scan_file(link, None, {})
            self.assertEqual(r_link["verdict"], "skipped")
            self.assertEqual(r_link["reason"], "symlink")

            fifo = os.path.join(tmp, "pipe")
            os.mkfifo(fifo)
            r_fifo = wcos_scan.scan_file(fifo, None, {})
            self.assertEqual(r_fifo["verdict"], "skipped")
            self.assertEqual(r_fifo["reason"], "not a regular file")

    def test_cli_error_handling_archive_limits_and_quarantine_args(self):
        with tempfile.TemporaryDirectory(prefix="wcos-scan-cli-") as tmp:
            sample = os.path.join(tmp, "clean.txt")
            with open(sample, "wb") as f:
                f.write(b"clean")
            for bad_args in (
                ["scan", sample, "--max-archive-depth", "0"],
                ["scan", sample, "--max-archive-seconds", "-1"],
                ["scan", sample, "--definitions", tmp, "--rules", wcos_scan.DEFAULT_RULES],
                ["quarantine", "restore", "--store", tmp],
                ["quarantine", "delete", "--store", tmp],
            ):
                cp = subprocess.run(
                    [sys.executable, "-B", wcos_scan.__file__, *bad_args],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(cp.returncode, 2, f"{bad_args}: stdout={cp.stdout} stderr={cp.stderr}")
                self.assertTrue(cp.stderr.strip(), f"expected stderr for {bad_args}")

if __name__ == "__main__":
    unittest.main(verbosity=2)
