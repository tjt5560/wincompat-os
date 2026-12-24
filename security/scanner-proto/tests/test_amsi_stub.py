#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit, live-sandbox, fail-closed, and fuzz tests for amsi_stub.py (M2 AMSI broker stub)."""
import os
import random
import sys
import tempfile
import unittest

PROTO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROTO_DIR)
import amsi_stub as amsi
import wcos_broker as wb


def _make_eicar() -> bytes:
    # Assembled at runtime only; never stored raw in the repository.
    return b"".join((
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}",
        b"$EICAR-STANDARD-",
        b"ANTIVIRUS-TEST-FILE!$H+H*",
    ))


class TestAmsiLiveSandboxedEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = wb.Engine()
        cls.engine.start()
        cls.broker = wb.Broker(cls.engine)
        cls.stub = amsi.AmsiBrokerStub.from_broker(cls.broker, max_buffer_bytes=64 * 1024)

    @classmethod
    def tearDownClass(cls):
        cls.engine.close()

    def test_clean_and_empty_buffers_return_amsi_clean(self):
        v = self.stub.scan_buffer(b"Write-Host 'hello wcos'\n", "PowerShell", "script.ps1", "sess-1")
        self.assertEqual(v.amsi_result, amsi.AMSI_RESULT_CLEAN)
        self.assertTrue(v.allowed)
        self.assertFalse(amsi.amsi_result_is_malware(v.amsi_result))
        self.assertFalse(amsi.amsi_result_is_blocked(v.amsi_result))
        self.assertEqual(v.verdict, "clean")
        self.assertFalse(v.degraded)
        self.assertEqual(len(v.sha256), 64)
        if hasattr(os, "memfd_create"):
            self.assertTrue(v.sealed_memfd)

        v_empty = self.stub.scan_buffer(b"", "PowerShell", "empty.ps1")
        self.assertEqual(v_empty.amsi_result, amsi.AMSI_RESULT_CLEAN)
        self.assertTrue(v_empty.allowed)

    def test_eicar_buffer_returns_amsi_detected(self):
        v = self.stub.scan_buffer(_make_eicar(), "PowerShell", "eicar.ps1", "sess-2")
        self.assertEqual(v.amsi_result, amsi.AMSI_RESULT_DETECTED)
        self.assertFalse(v.allowed)
        self.assertTrue(amsi.amsi_result_is_malware(v.amsi_result))
        self.assertTrue(amsi.amsi_result_is_blocked(v.amsi_result))
        self.assertEqual(v.verdict, "malicious")
        self.assertEqual(v.reason_code, "detected")
        self.assertGreaterEqual(len(v.detections), 1)
        self.assertFalse(v.degraded)

    def test_scan_memfd_clean_and_eicar_without_closing_caller_fd(self):
        with tempfile.TemporaryFile(mode="w+b") as tf:
            tf.write(_make_eicar())
            tf.flush()
            v = self.stub.scan_memfd(tf.fileno(), "WineScriptHost", "mem.js")
            self.assertEqual(v.amsi_result, amsi.AMSI_RESULT_DETECTED)
            self.assertFalse(v.allowed)
            # Caller's fd must still be open and usable.
            self.assertGreaterEqual(os.fstat(tf.fileno()).st_size, 1)


class TestAmsiFailClosedAndBoundaries(unittest.TestCase):
    def test_fail_closed_on_unavailable_crash_timeout_and_protocol_errors(self):
        # 1) Engine unavailable (None)
        s0 = amsi.AmsiBrokerStub(scan_fn=None)
        v0 = s0.scan_buffer(b"hello", "App")
        self.assertFalse(v0.allowed)
        self.assertEqual(v0.amsi_result, amsi.AMSI_RESULT_BLOCKED_BY_ADMIN_START)
        self.assertEqual(v0.reason_code, "engine_unavailable")
        self.assertTrue(s0.degraded)

        # 2) Timeout
        def _timeout(_fd, _label):
            raise TimeoutError("engine timed out")
        s1 = amsi.AmsiBrokerStub(scan_fn=_timeout)
        v1 = s1.scan_buffer(b"hello", "App")
        self.assertFalse(v1.allowed)
        self.assertEqual(v1.reason_code, "engine_timeout")
        self.assertTrue(s1.degraded)

        # 3) Crash / BrokerError
        def _crash(_fd, _label):
            raise RuntimeError("worker died with SIGSEGV")
        s2 = amsi.AmsiBrokerStub(scan_fn=_crash)
        v2 = s2.scan_buffer(b"hello", "App")
        self.assertFalse(v2.allowed)
        self.assertEqual(v2.reason_code, "engine_unavailable")
        self.assertTrue(s2.degraded)

        # 4) Protocol errors & unknown/skipped/error verdicts
        bad_replies = [
            (None, "protocol_error"),
            ([], "protocol_error"),
            ("clean", "protocol_error"),
            ({"verdict": 123}, "protocol_error"),
            ({"verdict": "clean", "detections": "not-a-list"}, "protocol_error"),
            ({"verdict": "allow", "detections": []}, "unknown_verdict"),
            ({"verdict": "error", "detections": []}, "engine_error"),
            ({"verdict": "skipped", "detections": []}, "skipped_fail_closed"),
        ]
        for reply, expected_code in bad_replies:
            st = amsi.AmsiBrokerStub(scan_fn=lambda _fd, _l, r=reply: r)
            v = st.scan_buffer(b"hello", "App")
            self.assertFalse(v.allowed, f"reply {reply!r} must fail closed")
            self.assertTrue(amsi.amsi_result_is_blocked(v.amsi_result))
            self.assertEqual(v.reason_code, expected_code)

        # 5) Recovery after degraded state
        state = {"ok": False}
        def _flaky(_fd, _l):
            if not state["ok"]:
                raise RuntimeError("down")
            return {"verdict": "clean", "detections": [], "sha256": "0" * 64}
        s3 = amsi.AmsiBrokerStub(scan_fn=_flaky)
        self.assertFalse(s3.scan_buffer(b"x", "App").allowed)
        self.assertTrue(s3.degraded)
        state["ok"] = True
        v_ok = s3.scan_buffer(b"x", "App")
        self.assertTrue(v_ok.allowed)
        self.assertFalse(s3.degraded)

    def test_buffer_size_cap_and_fd_validation(self):
        called = {"n": 0}
        def _ok(_fd, _l):
            called["n"] += 1
            return {"verdict": "clean", "detections": [], "sha256": "a" * 64}

        stub = amsi.AmsiBrokerStub(scan_fn=_ok, max_buffer_bytes=1024)
        # Exact cap passes
        self.assertTrue(stub.scan_buffer(b"A" * 1024, "App").allowed)
        self.assertEqual(called["n"], 1)
        # Cap + 1 blocked before touching engine
        v_big = stub.scan_buffer(b"A" * 1025, "App")
        self.assertFalse(v_big.allowed)
        self.assertEqual(v_big.reason_code, "buffer_too_large")
        self.assertEqual(called["n"], 1)

        # Invalid buffer type
        self.assertEqual(stub.scan_buffer("not-bytes", "App").reason_code, "invalid_buffer_type")

        # Invalid fds: negative, bool, pipe, oversized regular file
        self.assertEqual(stub.scan_memfd(-1, "App").reason_code, "invalid_fd")
        self.assertEqual(stub.scan_memfd(True, "App").reason_code, "invalid_fd")
        r_fd, w_fd = os.pipe()
        try:
            self.assertEqual(stub.scan_memfd(r_fd, "App").reason_code, "not_regular_file")
        finally:
            os.close(r_fd)
            os.close(w_fd)

        with tempfile.TemporaryFile(mode="w+b") as tf:
            tf.write(b"Z" * 1025)
            tf.flush()
            self.assertEqual(stub.scan_memfd(tf.fileno(), "App").reason_code, "buffer_too_large")

    def test_label_sanitization_and_deterministic_fuzz_never_allows_invalid_replies(self):
        stub = amsi.AmsiBrokerStub(
            scan_fn=lambda _fd, _l: {"verdict": "clean", "detections": [], "sha256": "b" * 64},
            max_buffer_bytes=4096,
        )
        v = stub.scan_buffer(b"ok", "Bad\x00\n\rApp" + ("X" * 500), "c\x07\x1bname")
        self.assertTrue(v.allowed)
        self.assertLessEqual(len(v.app_name), amsi.MAX_LABEL_LEN)
        self.assertNotIn("\x00", v.app_name)
        self.assertNotIn("\n", v.app_name)
        self.assertNotIn("\x1b", v.content_name)

        rng = random.Random(20261217)
        for _ in range(200):
            choice = rng.randrange(6)
            if choice == 0:
                reply = rng.choice([None, 0, True, "clean", [1, 2], {"v": "clean"}])
            elif choice == 1:
                reply = {"verdict": rng.choice(["", "ok", "CLEAN", "benign", None, 0]), "detections": []}
            elif choice == 2:
                reply = {"verdict": "clean", "detections": rng.choice([None, "x", [123]])}
            elif choice == 3:
                reply = {"verdict": "suspicious", "detections": ["rule.test"]}
            elif choice == 4:
                reply = {"verdict": "malicious", "detections": ["eicar"]}
            else:
                reply = {"verdict": "skipped", "detections": []}
            st = amsi.AmsiBrokerStub(scan_fn=lambda _fd, _l, r=reply: r, max_buffer_bytes=512)
            buf = bytes(rng.randrange(256) for _ in range(rng.randint(0, 600)))
            res = st.scan_buffer(buf, "FuzzApp", "fuzz.bin")
            self.assertFalse(res.allowed, f"invalid/non-clean reply {reply!r} must never allow")
            self.assertTrue(amsi.amsi_result_is_blocked(res.amsi_result))


if __name__ == "__main__":
    unittest.main()
