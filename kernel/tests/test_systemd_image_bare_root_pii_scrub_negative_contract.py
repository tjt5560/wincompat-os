#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline negative contract verifying bare /root, /root/, /ROOT,
and /root/<subpath> PII scrubbing across all 8 systemd-image Python modules."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
IMG_DIR = REPO / "kernel" / "systemd-image"

TARGET_MODULES = (
    "build_manifest.py",
    "host-watch.py",
    "set_status_gids.py",
    "stage_firmware.py",
    "stall-watch.py",
    "wcos-hwcheck.py",
    "wcos_ab_rollback.py",
    "wcos_sleep_check.py",
)

BARE_ROOT_LEAK_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])/root(?=/|$|[\s'\"\\,;:])")


def _load_module(filename: str):
    path = IMG_DIR / filename
    mod_name = "wcos_test_" + filename.replace("-", "_").replace(".", "_")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["HOME"] = "/nonexistent"
    return env


class TestSystemdImageBareRootPiiScrubNegativeContract(unittest.TestCase):
    def test_all_eight_modules_scrub_bare_root_and_user_paths_case_insensitively(self) -> None:
        samples = (
            "/root",
            "/root/",
            "/ROOT",
            "/Root/",
            "cannot open '/root': permission denied",
            "bad dir=/ROOT/ in config",
            "error at /root, aborting",
            "/root/SecretRootAcct/file.bin",
            "/ROOT/SecretRootAcct/file.bin",
            "/home/MixedCaseUser/file.bin",
            "/Home/MixedCaseUser/file.bin",
            "/Users/MacSecretUser/file.bin",
            r"C:\Users\WinSecretUser\file.bin",
        )
        for filename in TARGET_MODULES:
            with self.subTest(module=filename):
                mod = _load_module(filename)
                scrub = getattr(mod, "_redact_user_path", None) or getattr(mod, "_scrub_path")
                for sample in samples:
                    cleaned = scrub(sample)
                    self.assertIsNone(
                        BARE_ROOT_LEAK_RE.search(cleaned),
                        msg=f"{filename}: bare /root leaked for {sample!r} -> {cleaned!r}",
                    )
                    for token in ("SecretRootAcct", "MixedCaseUser", "MacSecretUser", "WinSecretUser"):
                        self.assertNotIn(token, cleaned, msg=f"{filename}: {token} leaked in {cleaned!r}")
                # Control: /rootfs/... must NOT be mangled by the /root rule.
                self.assertEqual(scrub("/rootfs/etc/fstab"), "/rootfs/etc/fstab")

    def test_cli_negative_errors_scrub_bare_root_and_root_subpaths(self) -> None:
        env = _clean_env()
        with tempfile.TemporaryDirectory() as td:
            cases = (
                ("build_manifest.py", ["--verify", "/ROOT/"]),
                ("host-watch.py", ["1", "/root/SecretRootAcct/..", str(Path(td) / "out.log")]),
                ("set_status_gids.py", ["/root/"]),
                ("stage_firmware.py", ["verify", "--firmware-dir", "/ROOT"]),
                ("stall-watch.py", ["/root/SecretRootAcct/.."]),
                ("wcos-hwcheck.py", ["--sysfs", "/ROOT/..", "--strict"]),
                ("wcos_ab_rollback.py", ["--esp-dir", "/root/", "status"]),
                ("wcos_sleep_check.py", ["--sysfs-root", "/ROOT/"]),
            )
            for filename, cli_args in cases:
                with self.subTest(cli=filename, args=cli_args):
                    res = subprocess.run(
                        [sys.executable, str(IMG_DIR / filename), *cli_args],
                        capture_output=True,
                        text=True,
                        env=env,
                        timeout=10,
                        check=False,
                    )
                    combined = res.stderr + res.stdout
                    self.assertNotEqual(res.returncode, 0, msg=f"{filename} unexpectedly exited 0")
                    self.assertIsNone(
                        BARE_ROOT_LEAK_RE.search(combined),
                        msg=f"{filename} CLI leaked /root: {combined!r}",
                    )
                    self.assertNotIn("SecretRootAcct", combined)


if __name__ == "__main__":
    unittest.main()
