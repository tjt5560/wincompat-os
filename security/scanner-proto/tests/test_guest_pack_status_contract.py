#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract for the injectable compiled-pack status guest verification bundle."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[3]
BUNDLE_DIR = REPO_ROOT / "security" / "scanner-proto" / "guest_pack_status"
VERIFIER = BUNDLE_DIR / "verify_pack_status.py"
UNIT_FILE = BUNDLE_DIR / "wcos-pack-status-test.service"
DOC_FILE = REPO_ROOT / "docs" / "security" / "GUEST_PACK_STATUS.md"

_MOD = None


def _load_verifier():
    global _MOD
    if _MOD is not None:
        return _MOD
    spec = importlib.util.spec_from_file_location("_wcos_guest_pack_status_test", VERIFIER)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    _MOD = mod
    return mod


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", "-W", "error::ResourceWarning", *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )


class TestGuestPackStatusContract(unittest.TestCase):
    def test_unit_and_doc_structure(self) -> None:
        self.assertTrue(UNIT_FILE.is_file())
        unit_text = UNIT_FILE.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", unit_text)
        self.assertIn("Before=wcos-selftest.service", unit_text)
        self.assertNotIn("[Install]", unit_text)
        self.assertIn("/usr/local/lib/wcos-pack-status-test/verify_pack_status.py --guest", unit_text)

        self.assertTrue(DOC_FILE.is_file())
        doc_text = DOC_FILE.read_text(encoding="utf-8")
        self.assertIn("--stage", doc_text)
        self.assertIn("--extra-units", doc_text)
        self.assertIn("wcos-pack-status-test.service", doc_text)

    def test_stage_and_run_staged_host_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-guest-pack-test-") as td:
            stage_dir = Path(td) / "stage"
            p_stage = _run([str(VERIFIER), "--stage", str(stage_dir)])
            self.assertEqual(p_stage.returncode, 0, p_stage.stdout + p_stage.stderr)
            self.assertIn("PACK-STATUS: STAGED", p_stage.stdout)

            # Refuses existing destination
            p_again = _run([str(VERIFIER), "--stage", str(stage_dir)])
            self.assertNotEqual(p_again.returncode, 0)

            staged_verifier = stage_dir / "usr/local/lib/wcos-pack-status-test/verify_pack_status.py"
            staged_manifest = stage_dir / "usr/local/lib/wcos-pack-status-test/manifest.json"
            staged_unit = stage_dir / "etc/systemd/system/wcos-pack-status-test.service"
            staged_want = stage_dir / "etc/systemd/system/multi-user.target.wants/wcos-pack-status-test.service"

            self.assertTrue(staged_verifier.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(staged_verifier).st_mode), 0o755)
            self.assertTrue(staged_manifest.is_file())
            self.assertTrue(staged_unit.is_file())
            self.assertTrue(staged_want.is_symlink())
            self.assertEqual(os.readlink(staged_want), "/etc/systemd/system/wcos-pack-status-test.service")

            # Run staged verifier in host mode
            p_host = _run([str(staged_verifier)])
            self.assertEqual(p_host.returncode, 0, p_host.stdout + p_host.stderr)
            for check in (
                "CHECK bundle-integrity PASS",
                "CHECK default-omits-pack-status PASS",
                "CHECK absent-and-valid-readonly PASS",
                "CHECK mismatch-skipped-invalid-no-degrade PASS",
                "RESULT HOST PASS",
            ):
                self.assertIn(f"PACK-STATUS: {check}", p_host.stdout)

            # Tampering with a staged file must fail bundle-integrity
            wd_copy = stage_dir / "usr/local/lib/wcos-pack-status-test/wcos_defs.py"
            wd_copy.write_text(wd_copy.read_text(encoding="utf-8") + "\n# tampered\n", encoding="utf-8")
            p_tamper = _run([str(staged_verifier)])
            self.assertNotEqual(p_tamper.returncode, 0)
            self.assertIn("sha256 mismatch", p_tamper.stdout)

    def test_desktop_service_restrictions_check(self) -> None:
        mod = _load_verifier()
        good_props = "\n".join([
            "LoadState=loaded",
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateNetwork=yes",
            "RestrictAddressFamilies=AF_UNIX",
            "ProtectKernelTunables=yes",
            "ProtectKernelModules=yes",
            "ProtectControlGroups=yes",
            "LockPersonality=yes",
            "ExecStart={ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -B /usr/libexec/wcos/wcos_security_status_publisher.py run }",
            "DropInPaths=",
        ]) + "\n"
        with mock.patch.object(mod, "run_cmd", return_value=subprocess.CompletedProcess(["systemctl"], 0, good_props, "")):
            mod.check_desktop_service_restrictions()

        for bad_line in (
            ("PrivateNetwork=yes", "PrivateNetwork=no"),
            ("RestrictAddressFamilies=AF_UNIX", "RestrictAddressFamilies=AF_UNIX AF_NETLINK"),
            ("wcos_security_status_publisher.py run", "wcos_security_status_publisher.py run --pack-status"),
            ("DropInPaths=", "DropInPaths=/etc/systemd/system/wcos-security-status.service.d/override.conf"),
        ):
            mutated = good_props.replace(bad_line[0], bad_line[1], 1)
            with mock.patch.object(mod, "run_cmd", return_value=subprocess.CompletedProcess(["systemctl"], 0, mutated, "")):
                with self.assertRaises(mod.CheckFailed):
                    mod.check_desktop_service_restrictions()

    def test_live_status_untouched_check(self) -> None:
        mod = _load_verifier()
        with tempfile.TemporaryDirectory(prefix="wcos-pack-live-") as td:
            status_file = Path(td) / "status.json"
            base_doc = {
                "schema": "wcos.security_center.status.v1",
                "generated_at": 1000,
                "overall": "protected",
                "reasons": [],
            }
            status_file.write_text(json.dumps(base_doc), encoding="utf-8")
            with mock.patch.object(mod, "LIVE_STATUS_PATH", status_file):
                before = mod._snapshot_live_status()
                mod.check_live_status_untouched(before)

                ticked = {**base_doc, "generated_at": 1060}
                status_file.write_text(json.dumps(ticked), encoding="utf-8")
                mod.check_live_status_untouched(before)

                mutated = {**base_doc, "pack_status": {"status": "valid"}}
                status_file.write_text(json.dumps(mutated), encoding="utf-8")
                with self.assertRaises(mod.CheckFailed):
                    mod.check_live_status_untouched(before)


    def test_no_cryptography_fallbacks_and_staged_run(self) -> None:
        mod = _load_verifier()
        d, _ = mod._import_proto()

        # 1. Verify both non-cryptography backends (libcrypto and openssl CLI) produce
        #    valid Ed25519 signatures verified by definitions.py.
        orig_import = __import__

        def block_cryptography(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "cryptography" or name.startswith("cryptography."):
                raise ImportError("blocked cryptography for fallback test")
            return orig_import(name, globals, locals, fromlist, level)

        msg = b"wcos-pack-status-fallback-check"
        with mock.patch("builtins.__import__", side_effect=block_cryptography):
            key_lib = mod.EphemeralEd25519Key(d)
            try:
                self.assertIn(key_lib._backend, ("libcrypto", "openssl"))
                sig_lib = key_lib.sign(msg)
                self.assertEqual(len(sig_lib), 64)
                self.assertTrue(d.ed25519_verify(key_lib.pub, sig_lib, msg))
            finally:
                key_lib.cleanup()

            with mock.patch.object(mod.EphemeralEd25519Key, "_load_libcrypto", return_value=None):
                key_cli = mod.EphemeralEd25519Key(d)
                tmp_dir = key_cli._tmp_dir
                try:
                    self.assertEqual(key_cli._backend, "openssl")
                    sig_cli = key_cli.sign(msg)
                    self.assertEqual(len(sig_cli), 64)
                    self.assertTrue(d.ed25519_verify(key_cli.pub, sig_cli, msg))
                finally:
                    key_cli.cleanup()
                self.assertIsNotNone(tmp_dir)
                self.assertFalse(os.path.exists(tmp_dir))

        # 2. End-to-end staged verifier run in a subprocess where importing cryptography fails.
        with tempfile.TemporaryDirectory(prefix="wcos-guest-pack-nocrypto-") as td:
            stage_dir = Path(td) / "stage"
            p_stage = _run([str(VERIFIER), "--stage", str(stage_dir)])
            self.assertEqual(p_stage.returncode, 0, p_stage.stdout + p_stage.stderr)

            blocker = Path(td) / "block_crypto"
            blocker.mkdir()
            (blocker / "cryptography.py").write_text(
                'raise ImportError("blocked cryptography for guest fallback test")\n',
                encoding="utf-8",
            )
            staged_verifier = stage_dir / "usr/local/lib/wcos-pack-status-test/verify_pack_status.py"
            env = os.environ.copy()
            env["PYTHONPATH"] = str(blocker)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            p_nocrypto = subprocess.run(
                [sys.executable, "-B", "-W", "error::ResourceWarning", str(staged_verifier)],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
                check=False,
            )
            self.assertEqual(p_nocrypto.returncode, 0, p_nocrypto.stdout + p_nocrypto.stderr)
            self.assertIn("PACK-STATUS: RESULT HOST PASS", p_nocrypto.stdout)


    def test_staged_run_openssl_cli_only_without_cryptography_or_libcrypto(self) -> None:
        """End-to-end staged verifier must pass when both cryptography and libcrypto are unavailable."""
        with tempfile.TemporaryDirectory(prefix="wcos-guest-pack-openssl-only-") as td:
            stage_dir = Path(td) / "stage"
            p_stage = _run([str(VERIFIER), "--stage", str(stage_dir)])
            self.assertEqual(p_stage.returncode, 0, p_stage.stdout + p_stage.stderr)

            blocker = Path(td) / "block_crypto_and_libcrypto"
            blocker.mkdir()
            (blocker / "cryptography.py").write_text(
                'raise ImportError("blocked cryptography for openssl-only test")\n',
                encoding="utf-8",
            )
            marker_log = Path(td) / "blocked.log"
            (blocker / "sitecustomize.py").write_text(
                "import ctypes\n"
                "_orig_cdll = ctypes.CDLL\n"
                "def _blocked_cdll(name, *args, **kwargs):\n"
                "    if name and 'libcrypto' in str(name):\n"
                f"        with open({str(marker_log)!r}, 'a', encoding='utf-8') as _f:\n"
                "            _f.write(str(name) + '\\n')\n"
                "        raise OSError('blocked libcrypto for openssl-only test')\n"
                "    return _orig_cdll(name, *args, **kwargs)\n"
                "ctypes.CDLL = _blocked_cdll\n",
                encoding="utf-8",
            )

            staged_verifier = stage_dir / "usr/local/lib/wcos-pack-status-test/verify_pack_status.py"
            env = os.environ.copy()
            env["PYTHONPATH"] = str(blocker)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["HOME"] = "/nonexistent"
            p_openssl = subprocess.run(
                [sys.executable, "-B", "-W", "error::ResourceWarning", str(staged_verifier)],
                capture_output=True,
                text=True,
                env=env,
                timeout=90,
                check=False,
            )
            self.assertEqual(p_openssl.returncode, 0, p_openssl.stdout + p_openssl.stderr)
            for check in (
                "CHECK bundle-integrity PASS",
                "CHECK default-omits-pack-status PASS",
                "CHECK absent-and-valid-readonly PASS",
                "CHECK mismatch-skipped-invalid-no-degrade PASS",
                "RESULT HOST PASS",
            ):
                self.assertIn(f"PACK-STATUS: {check}", p_openssl.stdout)
            # Confirm libcrypto loads were actually intercepted so only the openssl CLI ran
            self.assertTrue(marker_log.is_file(), "expected libcrypto CDLL interception log")
            self.assertIn("libcrypto", marker_log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
