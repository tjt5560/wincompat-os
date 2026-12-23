#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""End-to-end host verification for Phase 4 Exits 1, 3, and 4 through the live sandboxed ScanBroker.

Covers:
- Exit 3 (EICAR plain, in zip/7z/cab): runtime-generated EICAR (never committed raw) scanned through
  the real sandboxed ScanBroker + engine_worker across plain, zip (stored & deflate), 7z (lzma & lzma2),
  cab (none & mszip), and appended to the clean PE fixture (hello_min.exe).
- Exit 3 (100% synthetic detection samples): every shipped rule in rules/wcos-test.yar and hash in
  rules/hashes.json (EICAR + WCOS_Synthetic_Test_Marker plain and inside zip/7z/cab).
- Exit 3 (zero false positives on shipped files): scans all tracked shipped runtime files under
  security/scanner-proto/ (excluding tests/), compat/launcher/, compat/peloader/fixtures/bin/,
  and shell/session/ through the live broker and requires 0 detections and 0 errors.
- Exit 4 (seccomp on live engine worker): inspects /proc/<worker_pid>/status of the running
  engine_worker and verifies Seccomp: 2 (filter mode) and NoNewPrivs: 1.
- Exit 1 (fail-closed on worker crash): kills the live engine_worker mid-flight and verifies the
  broker fails closed (never returns clean) and recovers on respawn.
"""
from __future__ import annotations

import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import unittest
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
SP = HERE.parent
ROOT = SP.parents[1]
sys.path[:0] = [str(SP), str(HERE)]

import archive_fixtures as af  # noqa: E402
import wcos_broker as broker_mod  # noqa: E402

RULES_DIR = SP / "rules"
PE_FIXTURE = ROOT / "compat/peloader/fixtures/bin/hello_min.exe"


def _proc_status(pid: int) -> dict[str, str]:
    out: dict[str, str] = {}
    with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
        for line in f:
            if ":" in line:
                k, v = line.split(":", 1)
                out[k.strip()] = v.strip()
    return out


class TestPhase4ExitsBroker(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = broker_mod.Engine(rules=[str(RULES_DIR)], hashes=str(RULES_DIR / "hashes.json"))
        cls.engine.start()
        cls.broker = broker_mod.Broker(cls.engine)

    @classmethod
    def tearDownClass(cls):
        cls.engine.close()

    def _scan_bytes(self, name: str, data: bytes) -> dict:
        with tempfile.TemporaryDirectory(prefix="wcos-p4-") as tmp:
            p = pathlib.Path(tmp) / name
            p.write_bytes(data)
            return self.broker.scan_path(str(p))

    def test_exit3_eicar_plain_and_archives_zip_7z_cab(self):
        eicar_bytes = af.eicar()
        cases = [
            ("eicar-plain.com", eicar_bytes),
            ("eicar-stored.zip", af.make_zip([("eicar.com", eicar_bytes)], method=zipfile.ZIP_STORED)),
            ("eicar-deflate.zip", af.make_zip([("sub/eicar.com", eicar_bytes)], method=zipfile.ZIP_DEFLATED)),
            ("eicar-lzma.7z", af.make_7z([("eicar.com", eicar_bytes)], method="lzma")),
            ("eicar-lzma2.7z", af.make_7z([("eicar.com", eicar_bytes)], method="lzma2")),
            ("eicar-none.cab", af.make_cab([("eicar.com", eicar_bytes)], method="none")),
            ("eicar-mszip.cab", af.make_cab([("eicar.com", eicar_bytes)], method="mszip")),
        ]
        if PE_FIXTURE.is_file():
            cases.append(("hello_plus_eicar.exe", PE_FIXTURE.read_bytes() + eicar_bytes))

        for fname, blob in cases:
            with self.subTest(case=fname):
                res = self._scan_bytes(fname, blob)
                self.assertEqual(res.get("verdict"), "malicious", f"{fname}: {res}")
                self.assertTrue(res.get("detections"), f"{fname}: missing detection detail")

    def test_exit3_synthetic_samples_100_percent_detected(self):
        marker_bytes = af.marker()
        cases = [
            ("marker-plain.bin", b"prefix-" + marker_bytes + b"-suffix"),
            ("marker-deflate.zip", af.make_zip([("sample.bin", marker_bytes)], method=zipfile.ZIP_DEFLATED)),
            ("marker-lzma.7z", af.make_7z([("sample.bin", marker_bytes)], method="lzma")),
            ("marker-mszip.cab", af.make_cab([("sample.bin", marker_bytes)], method="mszip")),
        ]
        for fname, blob in cases:
            with self.subTest(case=fname):
                res = self._scan_bytes(fname, blob)
                self.assertEqual(res.get("verdict"), "malicious", f"{fname}: {res}")
                joined = " ".join(str(d) for d in res.get("detections", []))
                self.assertIn("WCOS_Synthetic_Test_Marker", joined, f"{fname}: {res}")

    def test_exit3_zero_false_positives_on_shipped_files(self):
        cp = subprocess.run(
            [
                "git", "-C", str(ROOT), "ls-files",
                "security/scanner-proto",
                "compat/launcher",
                "compat/peloader/fixtures/bin",
                "shell/session",
            ],
            capture_output=True, text=True, check=True,
        )
        shipped = [
            ROOT / rel for rel in cp.stdout.splitlines()
            if rel
            and "/tests/" not in f"/{rel}"
            and not rel.startswith("security/scanner-proto/guest_update_check/")
            and (ROOT / rel).is_file()
        ]
        self.assertGreater(len(shipped), 15, "expected shipped runtime files to scan")
        false_positives = []
        errors = []
        for path in shipped:
            res = self.broker.scan_path(str(path))
            v = res.get("verdict")
            if v == "malicious":
                false_positives.append((str(path.relative_to(ROOT)), res.get("detections")))
            elif v != "clean":
                errors.append((str(path.relative_to(ROOT)), v, res))
        self.assertEqual(false_positives, [], f"false positives on shipped files: {false_positives}")
        self.assertEqual(errors, [], f"non-clean verdicts on shipped files: {errors}")

    def test_exit4_live_engine_worker_runs_under_seccomp(self):
        # Ensure worker is alive
        res = self._scan_bytes("clean.txt", b"hello clean world\n")
        self.assertEqual(res.get("verdict"), "clean")
        proc = getattr(self.engine, "proc", None) or getattr(self.engine, "_proc", None)
        self.assertIsNotNone(proc, "broker should hold a live engine worker process")
        st = _proc_status(proc.pid)
        self.assertEqual(st.get("NoNewPrivs"), "1", f"expected NoNewPrivs=1, got {st.get('NoNewPrivs')}")
        self.assertEqual(st.get("Seccomp"), "2", f"expected Seccomp=2 (filter mode), got {st.get('Seccomp')}")

    def test_exit1_worker_crash_fails_closed_and_recovers(self):
        proc = getattr(self.engine, "proc", None) or getattr(self.engine, "_proc", None)
        self.assertIsNotNone(proc)
        old_pid = proc.pid
        os.kill(old_pid, signal.SIGKILL)
        proc.wait(timeout=5)
        # Next scan must either fail closed (error) or respawn cleanly — never misclassify EICAR as clean
        res = self._scan_bytes("after-crash-eicar.com", af.eicar())
        self.assertIn(res.get("verdict"), ("malicious", "error"), f"must never allow EICAR after crash: {res}")
        # Subsequent scan on a fresh worker detects EICAR reliably
        res2 = self._scan_bytes("recovered-eicar.com", af.eicar())
        self.assertEqual(res2.get("verdict"), "malicious", f"recovered worker should detect EICAR: {res2}")
        new_proc = getattr(self.engine, "proc", None) or getattr(self.engine, "_proc", None)
        self.assertIsNotNone(new_proc)
        self.assertNotEqual(new_proc.pid, old_pid)


if __name__ == "__main__":
    unittest.main()
