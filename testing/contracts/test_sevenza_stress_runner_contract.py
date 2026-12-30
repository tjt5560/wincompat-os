#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Contract for testing/stress/sevenza_stress.py (host 7za stress runner).

Uses a fake `wcos-peload` that stands in for the loader + 7za, so every outcome is
deterministic: clean runs, a SIGSEGV, a non-zero exit with stderr, and a bad
extract. Checks the per-run fields (exit code, signal, stderr tail, byte check),
the integer-only JSON summary, the exit codes, the pin refusal and the --out rule.
A last test runs one real decode when the pinned 7za is staged; it checks only the
summary's shape, because the real round trip is still intermittent.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "testing/stress/sevenza_stress.py"
PINNED = ROOT / "kernel/boot/work/apps/7za.exe"

FAKE = textwrap.dedent('''\
    #!/usr/bin/env python3
    # Fake loader: argv = --run <7za> <7za args>; "archive" = JSON of the input files.
    import json, os, signal, sys
    from pathlib import Path
    mode = Path(os.environ.get("PATH", "").split(":")[0], "fake_mode").read_text().strip()
    counter = Path(os.environ.get("PATH", "").split(":")[0], "count")
    n = int(counter.read_text()) + 1 if counter.exists() else 1
    counter.write_text(str(n))
    args = sys.argv[3:]
    if args[0] == "a":
        files = [a for a in args[1:] if not a.startswith("-")]
        arc, names = files[0], files[1:]
        Path(arc).write_text(json.dumps({x: Path(x).read_bytes().hex() for x in names}, sort_keys=True))
        sys.exit(0)
    if args[0] == "x":
        if mode == "flaky" and n % 3 == 0:
            print("Testing archive: reference.7z")
            os.kill(os.getpid(), signal.SIGSEGV)
        if mode == "flaky" and n % 4 == 0:
            print("ERROR: Data Error : #0", file=sys.stderr)
            sys.exit(2)
        out = next(a[2:] for a in args if a.startswith("-o"))
        arc = Path(args[-1])
        Path(out).mkdir(parents=True, exist_ok=True)
        for name, data in json.loads(arc.read_text()).items():
            raw = bytes.fromhex(data)
            if mode == "corrupt" and name == "big.bin":
                raw = b"X" + raw[1:]
            Path(out, name).write_bytes(raw)
        sys.exit(0)
    sys.exit(9)
''')


def floats(obj) -> bool:
    if isinstance(obj, float):
        return True
    if isinstance(obj, dict):
        return any(floats(v) for v in obj.values())
    if isinstance(obj, list):
        return any(floats(v) for v in obj)
    return False


class SevenzaStressRunnerContract(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-7za-stress-contract-")
        self.addCleanup(self._td.cleanup)
        self.base = Path(self._td.name)
        self.bin = self.base / "bin"
        self.bin.mkdir()
        self.peload = self.bin / "wcos-peload"
        self.peload.write_text(FAKE)
        self.peload.chmod(0o755)
        self.exe = self.base / "fake7za.exe"
        self.exe.write_bytes(b"MZ fake 7za")
        self.sha = hashlib.sha256(self.exe.read_bytes()).hexdigest()

    def run_runner(self, mode: str, *extra: str, runs: int = 6, phase: str = "decode",
                   threads: str = "mmt1", out: str = "out") -> tuple[subprocess.CompletedProcess[str], Path]:
        (self.bin / "fake_mode").write_text(mode)
        (self.bin / "count").unlink(missing_ok=True)
        o = self.base / out
        env = {"PATH": f"{self.bin}:{os.environ.get('PATH', '/usr/bin:/bin')}", "HOME": "/nonexistent"}
        res = subprocess.run([sys.executable, str(RUNNER), "--runs", str(runs), "--phase", phase, "--threads", threads,
                              "--out", str(o), "--peload", str(self.peload), "--sevenza", str(self.exe),
                              "--expect-sha256", self.sha, *extra],
                             capture_output=True, text=True, timeout=120, env=env)
        return res, o

    def summary(self, out: Path) -> dict:
        data = json.loads((out / "summary.json").read_text())
        self.assertEqual(data["schema"], "wcos.testing.sevenza_stress.v1")
        self.assertFalse(floats(data), "summary must be integers only")
        return data

    def test_clean_decode_batch_passes(self) -> None:
        res, out = self.run_runner("ok")
        self.assertEqual(res.returncode, 0, res.stderr)
        s = self.summary(out)
        self.assertEqual((s["passed"], s["failed"], s["failure_rate"]), (6, 0, "0/6"))
        self.assertTrue(all(r["byte_check"] == "match" and r["signal"] is None for r in s["results"]))
        self.assertTrue((out / "run001" / "stdout.log").is_file())
        mtimes = {int((out / "payload" / n).stat().st_mtime) for n in ("big.bin", "hello.txt", "lines.txt")}
        self.assertEqual(mtimes, {1767225600}, "payload mtimes must be fixed so encode output is comparable")
        self.assertEqual((out / "payload" / "big.bin").stat().st_size, 300 * 1024)
        self.assertEqual(oct(out.stat().st_mode & 0o777), "0o700")

    def test_flaky_decode_records_signal_exit_code_and_stderr(self) -> None:
        first, ref_out = self.run_runner("ok", runs=1, out="ref")
        self.assertEqual(first.returncode, 0, first.stderr)
        res, out = self.run_runner("flaky", "--reference", str(ref_out / "reference.7z"), runs=8)
        self.assertEqual(res.returncode, 1)
        s = self.summary(out)
        self.assertGreater(s["failed"], 0)
        segv = [r for r in s["results"] if r["signal"] == "SIGSEGV"]
        data_err = [r for r in s["results"] if r["exit_code"] == 2]
        self.assertTrue(segv and data_err, s["failure_kinds"])
        self.assertTrue(all(r["exit_code"] == -11 and r["byte_check"] == "skipped" for r in segv))
        self.assertIn("ERROR: Data Error : #0", data_err[0]["stderr_tail"])
        self.assertIn("SIGSEGV", s["failure_kinds"])
        self.assertIn("exit 2", s["failure_kinds"])
        self.assertEqual(s["failed_runs"], [r["run"] for r in s["results"] if not r["passed"]])
        self.assertIn(f"failures {s['failure_rate']}", res.stdout)

    def test_bad_extract_bytes_fail_even_with_exit_zero(self) -> None:
        first, ref_out = self.run_runner("ok", runs=1, out="ref")
        self.assertEqual(first.returncode, 0, first.stderr)
        res, out = self.run_runner("corrupt", "--reference", str(ref_out / "reference.7z"), runs=3)
        self.assertEqual(res.returncode, 1)
        s = self.summary(out)
        self.assertEqual(s["failure_kinds"], {"bytes mismatch": 3})
        self.assertEqual(s["results"][0]["mismatched_files"], ["big.bin"])

    def test_encode_mmt1_matches_reference_and_reference_is_reused(self) -> None:
        res, out = self.run_runner("ok", runs=2, out="first")
        self.assertEqual(res.returncode, 0, res.stderr)
        ref = out / "reference.7z"
        res2, out2 = self.run_runner("ok", "--reference", str(ref), runs=3, phase="encode", out="enc")
        self.assertEqual(res2.returncode, 0, res2.stderr)
        s = self.summary(out2)
        self.assertEqual(s["reference_sha256"], hashlib.sha256(ref.read_bytes()).hexdigest())
        self.assertTrue(all(r["byte_check"] == "match" for r in s["results"]))
        res3, out3 = self.run_runner("ok", "--reference", str(ref), runs=2, phase="encode", threads="default", out="encd")
        self.assertEqual(res3.returncode, 0, res3.stderr)
        self.assertTrue(all(r["byte_check"] == "not_compared" for r in self.summary(out3)["results"]))

    def test_refuses_pin_mismatch_and_non_empty_out(self) -> None:
        self.exe.write_bytes(b"MZ tampered")
        res, out = self.run_runner("ok")
        self.assertEqual(res.returncode, 2)
        self.assertIn("does not match the pinned SHA-256", res.stderr)
        self.assertFalse((out / "summary.json").exists())
        self.exe.write_bytes(b"MZ fake 7za")
        busy = self.base / "busy"
        busy.mkdir()
        (busy / "x").write_text("x")
        res2, _ = self.run_runner("ok", out="busy")
        self.assertEqual(res2.returncode, 2)
        self.assertIn("--out must be empty or new", res2.stderr)

    def test_runner_source_hygiene(self) -> None:
        text = RUNNER.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("#!/usr/bin/env python3\n# SPDX-License-Identifier: MPL-2.0"))
        for banned in ("import socket", "urllib", "http.client", "requests"):
            self.assertNotIn(banned, text)
        self.assertTrue(os.access(RUNNER, os.X_OK))

    def test_live_single_decode_when_pinned_binary_is_staged(self) -> None:
        if not PINNED.is_file():
            self.skipTest("pinned 7za.exe is not staged on this host")
        out = self.base / "live"
        res = subprocess.run([sys.executable, str(RUNNER), "--runs", "1", "--phase", "decode", "--threads", "mmt1",
                              "--out", str(out)], capture_output=True, text=True, timeout=600,
                             env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent"})
        if res.returncode == 2 and "does not match the pinned SHA-256" in res.stderr:
            self.skipTest("staged 7za.exe does not match the pinned SHA-256")
        self.assertIn(res.returncode, (0, 1), res.stderr)
        s = self.summary(out)
        self.assertEqual(s["runs"], 1)
        self.assertEqual(len(s["results"]), 1)
        self.assertIsInstance(s["peload_source_rev"], str)


if __name__ == "__main__":
    unittest.main()
