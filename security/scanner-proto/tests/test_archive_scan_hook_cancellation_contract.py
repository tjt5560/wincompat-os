#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone host-only contract for cancelling scan-before-open archive extraction."""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile

sys.dont_write_bytecode = True
HOOK = Path(__file__).resolve().parents[1] / "archive_scan_hook.py"
CLEAN = b"synthetic clean document\n"

WRAPPER = r"""
import importlib.util, json, os, signal, subprocess, sys
from pathlib import Path
sys.dont_write_bytecode = True
hook_path, mode, base = sys.argv[1:4]
base = Path(base)
spec = importlib.util.spec_from_file_location("archive_hook_under_test", hook_path)
hook = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = hook
spec.loader.exec_module(hook)

if mode not in ("real",):
    hook._scanner_script = lambda: base / "scanner.py"

if mode == "startup":
    original = subprocess.Popen
    class StartingPopen(original):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            os.kill(os.getpid(), signal.SIGTERM)
    subprocess.Popen = StartingPopen
elif mode == "staging":
    original_mkdtemp = hook.tempfile.mkdtemp
    def mkdtemp(*args, **kwargs):
        result = original_mkdtemp(*args, **kwargs)
        os.kill(os.getpid(), signal.SIGTERM)
        return result
    hook.tempfile.mkdtemp = mkdtemp
elif mode == "late":
    original_extract = hook.extract_and_scan_member
    def extract(*args, **kwargs):
        result = original_extract(*args, **kwargs)
        os.kill(os.getpid(), signal.SIGTERM)
        return result
    hook.extract_and_scan_member = extract
elif mode == "timeout":
    hook.SCANNER_TIMEOUT_SECONDS = 1

before = (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT))
code = hook.main(sys.argv[4:])
after = (signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT))
if before != after:
    raise SystemExit("signal handlers were not restored")
raise SystemExit(code)
"""

SCANNER = r"""
import hashlib, json, os, signal, subprocess, sys, time
from pathlib import Path
base = Path(__file__).resolve().parent
mode = (base / "mode").read_text().strip()
staged = Path(sys.argv[-1])

def publish(pids):
    pending = base / "ready.tmp"
    pending.write_text(json.dumps({"pids": pids, "staged": str(staged)}))
    pending.replace(base / "ready.json")

if mode in ("wait", "timeout"):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    child_code = (
        "import signal, subprocess, sys, time\n"
        "signal.signal(signal.SIGINT, signal.SIG_IGN)\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "print(p.pid, flush=True)\n"
        "time.sleep(60)\n"
    )
    child = subprocess.Popen([sys.executable, "-c", child_code], stdout=subprocess.PIPE, text=True)
    grandchild = int(child.stdout.readline())
    child.stdout.close()
    publish([os.getpid(), child.pid, grandchild])
    time.sleep(60)
else:
    data = staged.read_bytes()
    print(json.dumps({
        "schema_version": 1,
        "summary": {"files_scanned": 1, "detected": 0, "unscannable": 0, "engines": ["sha256"]},
        "results": [{"path": str(staged), "verdict": "clean", "detections": [],
                     "sha256": hashlib.sha256(data).hexdigest()}],
    }))
"""


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


def process_state(pid: int) -> str | None:
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except FileNotFoundError:
        return None


class ArchiveHookCancellationContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="wcos-cancel-")
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()
        self.stage = self.root / "stage"
        self.stage.mkdir(mode=0o700)
        self.sentinel = self.stage / "keep.txt"
        self.sentinel.write_bytes(b"existing")
        self.env = dict(os.environ)
        self.env.pop("PYTHONPATH", None)
        self.env["PYTHONDONTWRITEBYTECODE"] = "1"
        self.env["HOME"] = str(self.root / "home")
        (self.root / "scanner.py").write_text(SCANNER)
        self.set_mode("clean")
        self.addCleanup(self.stop_leftovers)

    def set_mode(self, mode):
        (self.root / "mode").write_text(mode)

    def archive(self, suffix, data=CLEAN):
        path = self.root / ("archive" + suffix)
        if suffix == ".zip":
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("clean.txt", data)
            return path
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            info = tarfile.TarInfo("clean.txt")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        raw = out.getvalue()
        if suffix == ".tar.gz":
            raw = gzip.compress(raw)
        elif suffix == ".tar.xz":
            raw = lzma.compress(raw)
        path.write_bytes(raw)
        return path

    def command(self, archive, mode="wrapped"):
        args = ["extract", str(archive), "clean.txt", "--staging-root", str(self.stage)]
        return [sys.executable, "-B", "-W", "error::ResourceWarning", "-c", WRAPPER,
                str(HOOK), mode, str(self.root), *args]

    def run_hook(self, archive, mode="wrapped"):
        return subprocess.run(self.command(archive, mode), cwd=self.root, env=self.env,
                              capture_output=True, text=True, timeout=20)

    def stop_leftovers(self):
        ready = self.root / "ready.json"
        if ready.exists():
            for pid in json.loads(ready.read_text())["pids"]:
                # Only kill processes that still belong to this test's process group.
                try:
                    if os.getpgid(pid) in getattr(self, "groups", set()):
                        os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

    def assert_unchanged(self, result, code=2):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(list(self.stage.iterdir()), [self.sentinel])
        self.assertEqual(self.sentinel.read_bytes(), b"existing")
        self.assertNotIn("ResourceWarning", result.stderr)

    def test_cancel_during_scan_stops_scanner_tree_and_removes_staging(self):
        unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        try:
            for suffix in (".zip", ".tar", ".tar.gz", ".tar.xz"):
                for signum in (signal.SIGTERM, signal.SIGINT):
                    with self.subTest(suffix=suffix, signal=signum.name):
                        self.set_mode("wait")
                        ready = self.root / "ready.json"
                        ready.unlink(missing_ok=True)
                        proc = subprocess.Popen(self.command(self.archive(suffix)), cwd=self.root,
                                                env=self.env, stdout=subprocess.PIPE,
                                                stderr=subprocess.PIPE, text=True,
                                                start_new_session=True)
                        self.groups = getattr(self, "groups", set()) | {proc.pid}
                        try:
                            deadline = time.monotonic() + 15
                            while not ready.exists():
                                if proc.poll() is not None or time.monotonic() > deadline:
                                    self.fail("extraction did not reach the scanner")
                                time.sleep(0.02)
                            state = json.loads(ready.read_text())
                            self.assertEqual(Path(state["staged"]).read_bytes(), CLEAN)
                            for pid in state["pids"]:
                                self.assertEqual(os.getpgid(pid), proc.pid)
                            proc.send_signal(signum)
                            stdout, stderr = proc.communicate(timeout=5)
                            result = subprocess.CompletedProcess(proc.args, proc.returncode, stdout, stderr)
                            self.assert_unchanged(result)
                            self.assertEqual(stderr, "archive-scan-hook: extraction interrupted\n")
                            self.assertIsNone(process_state(state["pids"][0]),
                                              "scanner was not reaped")
                            for pid in state["pids"][1:]:
                                self.assertIn(process_state(pid), (None, "Z", "X"))
                            self.assertIsNone(unrelated.poll())
                        finally:
                            try:
                                os.killpg(proc.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            proc.communicate()
                            ready.unlink(missing_ok=True)
        finally:
            unrelated.kill()
            unrelated.wait()

    def test_cancel_at_staging_startup_and_before_output(self):
        archive = self.archive(".tar.gz")
        for mode in ("staging", "startup", "late"):
            with self.subTest(mode=mode):
                result = self.run_hook(archive, mode)
                self.assert_unchanged(result)
                self.assertEqual(result.stderr, "archive-scan-hook: extraction interrupted\n")

    def test_repeated_cancellation_does_not_interrupt_cleanup(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("cancel_hook", HOOK)
        hook = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = hook
        spec.loader.exec_module(hook)
        cancellation = hook._CliCancellation()
        with self.assertRaises(hook._ExtractionCancelled):
            cancellation.handle(signal.SIGTERM, None)
        cancellation.handle(signal.SIGTERM, None)
        cancellation.handle(signal.SIGINT, None)

    def test_timeout_stops_scanner_tree(self):
        self.set_mode("timeout")
        proc = subprocess.Popen(self.command(self.archive(".zip"), "timeout"), cwd=self.root,
                                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, start_new_session=True)
        self.groups = {proc.pid}
        try:
            stdout, stderr = proc.communicate(timeout=15)
            result = subprocess.CompletedProcess(proc.args, proc.returncode, stdout, stderr)
            self.assert_unchanged(result)
            self.assertEqual(stderr, "archive-scan-hook: scanner timed out\n")
            state = json.loads((self.root / "ready.json").read_text())
            self.assertIsNone(process_state(state["pids"][0]))
            for pid in state["pids"][1:]:
                self.assertIn(process_state(pid), (None, "Z", "X"))
        finally:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate()

    def test_uncancelled_extraction_preserves_clean_and_blocked_results(self):
        for suffix in (".zip", ".tar", ".tar.gz", ".tar.xz"):
            with self.subTest(suffix=suffix):
                result = self.run_hook(self.archive(suffix), "real")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(result.stderr, "")
                doc = json.loads(result.stdout)
                extracted = Path(doc["extracted_path"])
                self.assertEqual(extracted.read_bytes(), CLEAN)
                self.assertEqual(doc["verdict"], "clean")
                self.assertEqual(doc["sha256"], hashlib.sha256(CLEAN).hexdigest())
                shutil.rmtree(extracted.parent)

                blocked = self.run_hook(self.archive(suffix, eicar()), "real")
                self.assertIn(blocked.returncode, (1, 3), blocked.stdout + blocked.stderr)
                self.assert_unchanged(blocked, blocked.returncode)

        damaged = self.root / "damaged.tar.gz"
        damaged.write_bytes(b"not an archive")
        self.assert_unchanged(self.run_hook(damaged, "real"))


if __name__ == "__main__":
    unittest.main()
