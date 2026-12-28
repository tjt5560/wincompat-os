#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract tests for the injectable precompiled YARA rules guest verification bundle."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
PROTO_DIR = TESTS_DIR.parent
REPO_ROOT = PROTO_DIR.parents[1]
BUNDLE_DIR = PROTO_DIR / "guest_precompiled_rules"
SCRIPT = BUNDLE_DIR / "verify_precompiled_rules.py"
UNIT = BUNDLE_DIR / "wcos-precompiled-rules-test.service"
BROKER_CFG = PROTO_DIR / "dbus" / "broker.guest.json"
DOC = REPO_ROOT / "docs" / "security" / "GUEST_PRECOMPILED_RULES.md"

EXPECTED_CHECKS = (
    "bundle-integrity",
    "default-disabled",
    "guest-yara-compile-and-sign",
    "valid-pack-sealed-memfd-worker",
    "tampered-rules-fallback",
    "tampered-signature-fallback",
    "mismatched-yara-build-fallback",
    "mismatched-definitions-fallback",
    "bad-pack-skip-record",
    "broker-config-unchanged",
)


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": "/nonexistent",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _eicar_runtime() -> bytes:
    return b"".join(
        (
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}",
            b"$EICAR-STANDARD-",
            b"ANTIVIRUS-TEST-FILE!$H+H*",
        )
    )


class GuestPrecompiledRulesContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-guest-precomp-test-"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, script: Path, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", "-B", str(script), *args],
            capture_output=True,
            text=True,
            env=_clean_env(),
            timeout=120,
            check=False,
        )

    def test_unit_file_is_injectable_and_not_enabled_by_default(self) -> None:
        self.assertTrue(UNIT.is_file() and not UNIT.is_symlink())
        text = UNIT.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", text)
        self.assertIn("Type=oneshot", text)
        self.assertIn("Before=wcos-selftest.service", text)
        self.assertIn(
            "ExecStart=/usr/bin/python3 -u -I -B "
            "/usr/local/lib/wcos-precompiled-rules-test/verify_precompiled_rules.py --guest",
            text,
        )
        self.assertIn("StandardOutput=journal+console", text)
        self.assertIn("KillMode=control-group", text)
        self.assertNotIn("[Install]", text)

    def test_default_broker_config_keeps_precompiled_packs_disabled(self) -> None:
        cfg = json.loads(BROKER_CFG.read_text(encoding="utf-8"))
        self.assertIsInstance(cfg, dict)
        self.assertFalse(cfg.get("compiled_pack_dir"))

    def test_stage_layout_permissions_and_manifest(self) -> None:
        stage_dir = self.tmp / "extra-units"
        cp = self._run(SCRIPT, "--stage", str(stage_dir))
        self.assertEqual(cp.returncode, 0, msg=cp.stdout + cp.stderr)
        self.assertIn("PRECOMPILED-RULES: STAGED ", cp.stdout)

        lib_dir = stage_dir / "usr" / "local" / "lib" / "wcos-precompiled-rules-test"
        unit_dst = stage_dir / "etc" / "systemd" / "system" / "wcos-precompiled-rules-test.service"
        manifest_path = lib_dir / "manifest.json"
        self.assertTrue(lib_dir.is_dir())
        self.assertTrue(unit_dst.is_file() and not unit_dst.is_symlink())
        self.assertEqual(stat.S_IMODE(os.lstat(unit_dst).st_mode), 0o644)
        self.assertTrue(manifest_path.is_file() and not manifest_path.is_symlink())
        self.assertEqual(stat.S_IMODE(os.lstat(manifest_path).st_mode), 0o644)

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for required in (
            "verify_precompiled_rules.py",
            "precompiled_rules.py",
            "definitions.py",
            "wcos_broker.py",
            "engine_worker.py",
            "wcos_scan.py",
            "sandbox.py",
            "ipc.py",
            "archive_scan.py",
            "quarantine.py",
            "broker.guest.json",
        ):
            self.assertIn(required, manifest)
            staged_file = lib_dir / required
            self.assertTrue(staged_file.is_file() and not staged_file.is_symlink())
            expected_mode = 0o755 if required == "verify_precompiled_rules.py" else 0o644
            self.assertEqual(stat.S_IMODE(os.lstat(staged_file).st_mode), expected_mode)
            actual_sha = hashlib.sha256(staged_file.read_bytes()).hexdigest()
            self.assertEqual(actual_sha, manifest[required])

    def test_stage_refuses_unsafe_paths_and_nonempty_or_symlink_dest(self) -> None:
        cp_dotdot = self._run(SCRIPT, "--stage", str(self.tmp / "a" / ".." / "b"))
        self.assertNotEqual(cp_dotdot.returncode, 0)

        cp_dev = self._run(SCRIPT, "--stage", "/dev/null")
        self.assertNotEqual(cp_dev.returncode, 0)

        target = self.tmp / "real-target"
        target.mkdir()
        link = self.tmp / "symlink-dest"
        link.symlink_to(target)
        cp_link = self._run(SCRIPT, "--stage", str(link))
        self.assertNotEqual(cp_link.returncode, 0)

        nonempty = self.tmp / "nonempty"
        nonempty.mkdir()
        (nonempty / "keep.txt").write_text("x", encoding="utf-8")
        cp_nonempty = self._run(SCRIPT, "--stage", str(nonempty))
        self.assertNotEqual(cp_nonempty.returncode, 0)

        cp_both = self._run(SCRIPT, "--stage", str(self.tmp / "both"), "--guest")
        self.assertEqual(cp_both.returncode, 2)

    def test_staged_bundle_rejects_tampered_file(self) -> None:
        stage_dir = self.tmp / "tamper-stage"
        self.assertEqual(self._run(SCRIPT, "--stage", str(stage_dir)).returncode, 0)
        lib_dir = stage_dir / "usr" / "local" / "lib" / "wcos-precompiled-rules-test"
        target = lib_dir / "precompiled_rules.py"
        target.write_bytes(target.read_bytes() + b"\n# tampered\n")

        cp = self._run(lib_dir / "verify_precompiled_rules.py")
        self.assertNotEqual(cp.returncode, 0)
        self.assertIn("bundle hash mismatch", cp.stdout)

    def test_guest_flag_refuses_unstaged_and_non_systemd_host(self) -> None:
        cp_unstaged = self._run(SCRIPT, "--guest")
        self.assertNotEqual(cp_unstaged.returncode, 0)
        self.assertIn("staged bundle", cp_unstaged.stdout)

        stage_dir = self.tmp / "guest-flag-stage"
        self.assertEqual(self._run(SCRIPT, "--stage", str(stage_dir)).returncode, 0)
        staged_script = stage_dir / "usr" / "local" / "lib" / "wcos-precompiled-rules-test" / "verify_precompiled_rules.py"
        cp_host_guest = self._run(staged_script, "--guest")
        self.assertNotEqual(cp_host_guest.returncode, 0)

    def test_staged_bundle_host_run_passes_all_checks(self) -> None:
        stage_dir = self.tmp / "host-run-stage"
        cp_stage = self._run(SCRIPT, "--stage", str(stage_dir))
        self.assertEqual(cp_stage.returncode, 0, msg=cp_stage.stdout + cp_stage.stderr)

        staged_script = stage_dir / "usr" / "local" / "lib" / "wcos-precompiled-rules-test" / "verify_precompiled_rules.py"
        cp = self._run(staged_script)
        self.assertEqual(cp.returncode, 0, msg=cp.stdout + cp.stderr)
        for check_name in EXPECTED_CHECKS:
            self.assertIn(f"PRECOMPILED-RULES: CHECK {check_name} PASS", cp.stdout)
        self.assertIn("PRECOMPILED-RULES: RESULT HOST PASS", cp.stdout)

    def test_no_raw_eicar_in_bundle_or_docs(self) -> None:
        raw_eicar = _eicar_runtime()
        for path in (SCRIPT, UNIT, Path(__file__).resolve(), DOC):
            self.assertTrue(path.is_file(), f"missing file: {path}")
            self.assertNotIn(raw_eicar, path.read_bytes(), f"raw EICAR found in {path}")

    def test_doc_exists_and_references_bundle_and_contract(self) -> None:
        self.assertTrue(DOC.is_file() and not DOC.is_symlink())
        text = DOC.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", text)
        self.assertIn("--stage", text)
        self.assertIn("--extra-units", text)
        self.assertIn("wcos-precompiled-rules-test.service", text)
        self.assertIn("test_guest_precompiled_rules_contract.py", text)
        for check_name in EXPECTED_CHECKS:
            self.assertIn(check_name, text)


if __name__ == "__main__":
    unittest.main()
