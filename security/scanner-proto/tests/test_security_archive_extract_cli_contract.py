#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone contract for the offline archive extract command."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO = REPO_ROOT / "security" / "scanner-proto"
HOOK = PROTO / "archive_scan_hook.py"
DOC = REPO_ROOT / "docs" / "security" / "ARCHIVE_SCAN_HOOK.md"


def _eicar() -> bytes:
    return b"".join([
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        b"EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!",
        b"$H+H*",
    ])


def _zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _load_hook():
    spec = importlib.util.spec_from_file_location("wcos_contract_archive_extract", HOOK)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestArchiveExtractCliContract(unittest.TestCase):
    def setUp(self) -> None:
        td = tempfile.TemporaryDirectory(prefix="wcos-archive-extract-")
        self.addCleanup(td.cleanup)
        self.tmp = Path(td.name).resolve()
        self.stage = self.tmp / "stage"
        self.stage.mkdir(mode=0o700)
        self.sentinel = self.stage / "keep.txt"
        self.sentinel.write_bytes(b"existing file")
        self.env = dict(os.environ)
        self.env.pop("PYTHONPATH", None)
        self.env["HOME"] = str(self.tmp / "home")
        self.env["XDG_STATE_HOME"] = str(self.tmp / "state")
        self.env["PYTHONDONTWRITEBYTECODE"] = "1"
        self.entries = {
            "docs/clean.txt": b"synthetic clean document",
            "-leading.txt": b"leading dash",
            "empty.txt": b"",
            "detected.com": _eicar(),
            "nested-detected.zip": _zip_bytes({"inner.com": _eicar()}),
            "nested-clean.zip": _zip_bytes({"inner.txt": b"inner clean document"}),
            "broken.zip": b"PK\x03\x04broken",
            "uninspected.gz": b"\x1f\x8b\x08\x00synthetic",
        }
        self.zip = self.tmp / "sample.zip"
        self.zip.write_bytes(_zip_bytes(self.entries))
        self.tar = self.tmp / "sample.tar"
        with tarfile.open(self.tar, "w") as tf:
            for name, data in self.entries.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))

    def _args(self, archive: Path, member: str, *extra: str) -> list[str]:
        return ["extract", "--staging-root", str(self.stage), *extra, "--", str(archive), member]

    def _run(self, args: list[str], hook: Path = HOOK) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", str(hook), *args],
            cwd=str(self.tmp), env=self.env, capture_output=True, text=True, timeout=60,
        )

    def _assert_blocked(self, result: subprocess.CompletedProcess, code: int) -> None:
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.strip())
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual(list(self.stage.iterdir()), [self.sentinel])
        self.assertEqual(self.sentinel.read_bytes(), b"existing file")

    def test_clean_zip_and_tar_members_are_returned(self) -> None:
        for archive in (self.zip, self.tar):
            before = archive.read_bytes()
            for member in ("docs/clean.txt", "-leading.txt", "empty.txt", "nested-clean.zip"):
                with self.subTest(archive=archive.name, member=member):
                    result = self._run(self._args(archive, member))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    doc = json.loads(result.stdout)
                    path = Path(doc["extracted_path"])
                    self.assertTrue(path.is_absolute())
                    self.assertEqual(path.parent.parent, self.stage)
                    self.assertTrue(path.parent.name.startswith("wcos-arc-"))
                    self.assertEqual(path.name, Path(member).name)
                    self.assertEqual(path.read_bytes(), self.entries[member])
                    self.assertEqual(doc["schema"], "wcos-archive-hook-v1")
                    self.assertEqual(doc["verdict"], "clean")
                    self.assertEqual(doc["member"], member)
                    self.assertEqual(doc["sha256"], hashlib.sha256(self.entries[member]).hexdigest())
                    self.assertEqual(doc["byte_size"], len(self.entries[member]))
                    self.assertIs(doc["telemetry_enabled"], False)
                    self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
                    self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                    shutil.rmtree(path.parent)
            self.assertEqual(archive.read_bytes(), before)
        self.assertFalse((self.tmp / "state").exists())

    def test_detections_are_removed(self) -> None:
        for archive in (self.zip, self.tar):
            for member in ("detected.com", "nested-detected.zip"):
                with self.subTest(archive=archive.name, member=member):
                    self._assert_blocked(self._run(self._args(archive, member)), 1)

    def test_custom_hash_detection_is_removed(self) -> None:
        hashes = self.tmp / "hashes.json"
        digest = hashlib.sha256(self.entries["docs/clean.txt"]).hexdigest()
        hashes.write_text(json.dumps({"sha256": {digest: "Synthetic-Test"}}), encoding="utf-8")
        self._assert_blocked(
            self._run(self._args(self.zip, "docs/clean.txt", "--hashes", str(hashes))), 1
        )

    def test_unscannable_members_are_removed(self) -> None:
        for archive in (self.zip, self.tar):
            for member in ("broken.zip", "uninspected.gz"):
                with self.subTest(archive=archive.name, member=member):
                    self._assert_blocked(self._run(self._args(archive, member)), 3)

    def test_scanner_configuration_errors_remove_member(self) -> None:
        bad = self.tmp / "bad.json"
        bad.write_text("{", encoding="utf-8")
        missing = str(self.tmp / "missing")
        cases = [
            ("--hashes", missing),
            ("--hashes", str(bad)),
            ("--hashes", ""),
            ("--rules", missing),
            ("--definitions", missing),
            ("--keys", missing),
            ("--definitions", missing, "--hashes", str(bad)),
        ]
        for extra in cases:
            with self.subTest(extra=extra):
                self._assert_blocked(self._run(self._args(self.zip, "docs/clean.txt", *extra)), 2)

    def test_missing_scanner_removes_member(self) -> None:
        isolated = self.tmp / "isolated"
        isolated.mkdir()
        copied = isolated / HOOK.name
        shutil.copy2(HOOK, copied)
        self._assert_blocked(self._run(self._args(self.zip, "docs/clean.txt"), hook=copied), 2)

    def test_unsafe_and_invalid_archives_are_rejected(self) -> None:
        traversal = self.tmp / "traversal.zip"
        traversal.write_bytes(_zip_bytes({"../escape.txt": b"escape"}))
        link = self.tmp / "link.zip"
        link.symlink_to(self.zip)
        invalid = self.tmp / "invalid.zip"
        invalid.write_bytes(b"not an archive")
        for archive, member in (
            (traversal, "../escape.txt"),
            (link, "docs/clean.txt"),
            (invalid, "docs/clean.txt"),
            (self.zip, "absent.txt"),
            (self.zip, "../escape.txt"),
        ):
            with self.subTest(archive=archive.name, member=member):
                self._assert_blocked(self._run(self._args(archive, member)), 2)
        self.assertFalse((self.tmp / "escape.txt").exists())

        stage_link = self.tmp / "stage-link"
        stage_link.symlink_to(self.stage, target_is_directory=True)
        result = self._run(["extract", "--staging-root", str(stage_link), "--", str(self.zip), "docs/clean.txt"])
        self._assert_blocked(result, 2)
        result = self._run(["extract", "--", str(self.zip), "docs/clean.txt"])
        self._assert_blocked(result, 2)

    def _in_process(self, fake) -> subprocess.CompletedProcess:
        hook = _load_hook()
        out, err = io.StringIO(), io.StringIO()
        old_umask = os.umask(0o077)
        try:
            def start(cmd, **kwargs):
                result = fake(cmd, **kwargs)
                process = mock.Mock()
                process.returncode = result.returncode
                process.stdout = io.StringIO()
                process.stderr = io.StringIO()
                process.communicate.return_value = (result.stdout, result.stderr)
                return process

            with mock.patch.object(hook.subprocess, "Popen", side_effect=start):
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = hook.main(self._args(self.zip, "docs/clean.txt"))
        finally:
            os.umask(old_umask)
        return subprocess.CompletedProcess([], rc, out.getvalue(), err.getvalue())

    def test_scanner_failures_and_inconsistent_results_remove_member(self) -> None:
        def response(change=None, code=0, raw=None):
            def fake(cmd, **kwargs):
                path = cmd[-1]
                self.assertEqual(Path(cmd[3]), PROTO / "wcos_scan.py")
                self.assertTrue(Path(path).is_file())
                doc = {
                    "schema_version": 1,
                    "summary": {"files_scanned": 1, "detected": 0, "unscannable": 0, "engines": ["sha256"]},
                    "results": [{
                        "path": path,
                        "verdict": "clean",
                        "detections": [],
                        "sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(),
                    }],
                }
                if change is not None:
                    change(doc, Path(path))
                return subprocess.CompletedProcess(cmd, code, json.dumps(doc) if raw is None else raw, "")
            return fake

        def modify(doc, path):
            path.chmod(0o600)
            path.write_bytes(b"changed")

        cases = [
            response(raw="not json"),
            response(raw="[]"),
            response(raw='{"schema_version":1,"schema_version":1}'),
            response(code=2),
            response(lambda d, p: d["results"].clear()),
            response(lambda d, p: d["results"][0].update(verdict="error")),
            response(lambda d, p: d["results"][0].update(verdict="skipped")),
            response(lambda d, p: d["results"][0].update(verdict="unknown")),
            response(lambda d, p: d["results"][0].update(sha256="0" * 64)),
            response(lambda d, p: d["results"][0].update(path=str(self.sentinel))),
            response(lambda d, p: d["results"][0].update(detections=[{"name": "Synthetic"}])),
            response(lambda d, p: d["summary"].update(engines=[])),
            response(modify),
        ]
        for index, fake in enumerate(cases):
            with self.subTest(case=index):
                self._assert_blocked(self._in_process(fake), 2)

        for error in (
            subprocess.TimeoutExpired(cmd="scanner", timeout=1),
            OSError("scanner could not start"),
        ):
            with self.subTest(error=type(error).__name__):
                def fail(cmd, **kwargs):
                    self.assertTrue(Path(cmd[-1]).is_file())
                    raise error
                self._assert_blocked(self._in_process(fail), 2)

    def test_installed_hook_uses_security_scanner(self) -> None:
        hook = _load_hook()
        self.assertEqual(hook._scanner_script(), PROTO / "wcos_scan.py")
        with mock.patch.object(hook, "__file__", "/usr/libexec/wcos/archive_scan_hook.py"):
            self.assertEqual(hook._scanner_script(), Path("/usr/lib/wcos/security/wcos_scan.py"))

    def test_inspect_remains_read_only_and_documentation_matches(self) -> None:
        result = self._run(["inspect", str(self.zip)])
        self.assertEqual(result.returncode, 0, result.stderr)
        doc = json.loads(result.stdout)
        self.assertEqual([e["name"] for e in doc["entries"]], list(self.entries))
        self.assertEqual(list(self.stage.iterdir()), [self.sentinel])
        text = DOC.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", text.splitlines()[1])
        for term in ("extract --staging-root", "wcos_scan.py", "extracted_path", "--definitions"):
            self.assertIn(term, text)
        help_result = self._run(["extract", "--help"])
        self.assertEqual(help_result.returncode, 0, help_result.stderr)
        self.assertIn("--staging-root", help_result.stdout)


if __name__ == "__main__":
    unittest.main()
