#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host unit tests for the Phase 4 Exit 6 update-check privacy & opt-out guest harness."""
from __future__ import annotations

import base64
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
SP = HERE.parent
GDIR = SP / "guest_update_check"
DRIVER = GDIR / "update_privacy_test.py"
GUEST = GDIR / "guest_update_privacy.py"

sys.path[:0] = [str(GDIR)]
import update_privacy_test as driver  # noqa: E402


class TestUpdatePrivacyHarness(unittest.TestCase):
    def test_no_image_skips_with_77(self):
        cp = subprocess.run([sys.executable, str(DRIVER)], capture_output=True, text=True, check=False)
        self.assertEqual(cp.returncode, 77, cp.stderr)

    def test_stage_only_creates_valid_extra_units_payload(self):
        with tempfile.TemporaryDirectory(prefix="wcos-stage-exit6-") as tmp:
            out = pathlib.Path(tmp) / "units"
            cp = subprocess.run(
                [sys.executable, str(DRIVER), "--stage-only", str(out)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(cp.returncode, 0, cp.stderr)
            py = out / "usr/local/sbin/wcos-update-privacy-guest"
            svc = out / "etc/systemd/system/wcos-update-privacy-test.service"
            link = out / "etc/systemd/system/multi-user.target.wants/wcos-update-privacy-test.service"
            self.assertTrue(py.is_file())
            self.assertTrue(svc.is_file())
            self.assertTrue(link.is_symlink())
            self.assertEqual(stat.S_IMODE(py.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(svc.stat().st_mode), 0o644)
            self.assertIn("/usr/local/sbin/wcos-update-privacy-guest", svc.read_text(encoding="utf-8"))

    def test_host_selftest_verifies_privacy_and_opt_out_end_to_end(self):
        cp = subprocess.run(
            [sys.executable, str(GUEST), "--host-selftest"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cp.returncode, 0, cp.stdout + "\n" + cp.stderr)
        verdict = driver.judge_serial_log(cp.stdout, require_guest_units=False)
        self.assertTrue(verdict["passed"], verdict)
        self.assertEqual(verdict["missing_checks"], [])
        self.assertEqual(verdict["failed_checks"], [])
        self.assertTrue(verdict["summary"]["phase4_exit6"])

    def test_verdict_only_judges_pass_fail_and_missing_logs(self):
        good_lines = [
            "UPDATE-PRIVACY: CHECK shipped-default-silent PASS - ok",
            "UPDATE-PRIVACY: CHECK anonymous-request-bytes PASS - ok",
            "UPDATE-PRIVACY: CHECK cross-environment-identical PASS - ok",
            "UPDATE-PRIVACY: CHECK opt-out-zero-requests PASS - ok",
            "UPDATE-PRIVACY: CHECK manual-timer-silent PASS - ok",
            "UPDATE-PRIVACY: CHECK setting-unreadable-fails-closed PASS - ok",
            "UPDATE-PRIVACY: CHECK systemd-units-present PASS - ok",
            'UPDATE-PRIVACY: SUMMARY {"failed": 0, "guest_mode": true, "passed": 7, "phase4_exit6": true}',
        ]
        with tempfile.TemporaryDirectory(prefix="wcos-verdict-") as tmp:
            d = pathlib.Path(tmp)
            (d / "serial.log").write_text("\n".join(good_lines) + "\n", encoding="utf-8")
            cp = subprocess.run([sys.executable, str(DRIVER), "--verdict-only", str(d)], capture_output=True, text=True)
            self.assertEqual(cp.returncode, 0, cp.stdout + cp.stderr)
            self.assertTrue(json.loads((d / "verdict.json").read_text(encoding="utf-8"))["passed"])

            # Fail when opt-out fails
            bad_lines = [
                l.replace("opt-out-zero-requests PASS", "opt-out-zero-requests FAIL")
                 .replace('"failed": 0', '"failed": 1')
                 .replace('"phase4_exit6": true', '"phase4_exit6": false')
                for l in good_lines
            ]
            (d / "serial.log").write_text("\n".join(bad_lines) + "\n", encoding="utf-8")
            cp2 = subprocess.run([sys.executable, str(DRIVER), "--verdict-only", str(d)], capture_output=True, text=True)
            self.assertEqual(cp2.returncode, 1)
            v2 = json.loads((d / "verdict.json").read_text(encoding="utf-8"))
            self.assertFalse(v2["passed"])
            self.assertIn("opt-out-zero-requests", v2["failed_checks"])

            # Fail when a required check is missing
            short_lines = [l for l in good_lines if "systemd-units-present" not in l]
            (d / "serial.log").write_text("\n".join(short_lines) + "\n", encoding="utf-8")
            cp3 = subprocess.run([sys.executable, str(DRIVER), "--verdict-only", str(d)], capture_output=True, text=True)
            self.assertEqual(cp3.returncode, 1)
            v3 = json.loads((d / "verdict.json").read_text(encoding="utf-8"))
            self.assertIn("systemd-units-present", v3["missing_checks"])


    def test_staged_fixtures_run_without_openssl(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage_dir = pathlib.Path(tmp) / "stage"
            driver.stage_extra_units(stage_dir)
            fixtures = stage_dir / "usr/local/share/wcos-update-privacy/fixtures"
            self.assertTrue((fixtures / "cert.pem").is_file())
            self.assertTrue((fixtures / "cert.key").is_file())
            self.assertTrue((fixtures / "files/manifest.json").is_file())
            self.assertTrue((fixtures / "files/manifest.sig").is_file())
            self.assertFalse((fixtures / "ed25519.priv").exists())
            svc = (stage_dir / "etc/systemd/system/wcos-update-privacy-test.service").read_text(encoding="utf-8")
            self.assertIn("--fixtures /usr/local/share/wcos-update-privacy/fixtures", svc)

            real_run = subprocess.run

            def forbid_openssl(cmd, *args, **kwargs):
                if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]) == "openssl":
                    raise FileNotFoundError(2, "No such file or directory", "openssl")
                return real_run(cmd, *args, **kwargs)

            prog = str(HERE.parent / "wcos_update_check.py")
            with mock.patch.dict(os.environ, {"WCOS_ED25519_BACKEND": "libcrypto"}), mock.patch("subprocess.run", side_effect=forbid_openssl):
                rc = driver.guest.run_suite(prog, guest_mode=False, fixtures_dir=fixtures)
            self.assertEqual(rc, 0)

    def test_libcrypto_ed25519_verify_valid_and_tampered(self):
        sys.path.insert(0, str(HERE.parent))
        import definitions as defs

        with tempfile.TemporaryDirectory() as tmp:
            stage_dir = pathlib.Path(tmp) / "stage"
            driver.stage_extra_units(stage_dir)
            fixtures = stage_dir / "usr/local/share/wcos-update-privacy/fixtures"
            keys = defs.load_keys(str(fixtures / "keys"))
            mb = (fixtures / "files/manifest.json").read_bytes()
            sb = (fixtures / "files/manifest.sig").read_bytes()
            m = defs.verify_and_parse(mb, sb, keys, backend="libcrypto")
            self.assertEqual(m["version"], "2026.12.22.1")

            _magic, kid, sig_b64 = sb.decode("ascii").strip().split()
            sig = base64.b64decode(sig_b64)
            pub = keys[kid]
            msg = defs.DOMAIN + mb
            self.assertTrue(defs.ed25519_verify(pub, sig, msg, backend="libcrypto"))
            self.assertFalse(defs.ed25519_verify(pub, sig, msg + b"x", backend="libcrypto"))
            bad_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
            self.assertFalse(defs.ed25519_verify(pub, bad_sig, msg, backend="libcrypto"))
            bad_pub = bytes([pub[0] ^ 0xFF]) + pub[1:]
            self.assertFalse(defs.ed25519_verify(bad_pub, sig, msg, backend="libcrypto"))
            self.assertFalse(defs.ed25519_verify(pub[:16], sig, msg, backend="libcrypto"))

if __name__ == "__main__":
    unittest.main()
