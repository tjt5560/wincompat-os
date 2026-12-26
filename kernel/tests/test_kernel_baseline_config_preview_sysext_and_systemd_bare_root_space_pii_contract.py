#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline negative contract verifying space- and punctuation-terminated
bare /root PII scrubbing (while preserving /rootfs) across 13 kernel Python modules."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

REPO = Path(__file__).resolve().parents[2]

TARGET_MODULES = (
    "kernel/baseline/compare-baselines.py",
    "kernel/baseline/measure-hardware-baseline.py",
    "kernel/baseline/phase6_constrained_tuning.py",
    "kernel/config/check_verity_sig.py",
    "kernel/config/merge_hardware_config.py",
    "kernel/preview/check_test_only.py",
    "kernel/sysext/build-gpu-sysext.py",
    "kernel/sysext/verify-gpu-sysext.py",
    "kernel/systemd-image/wcos_display_caps.py",
    "kernel/systemd-image/wcos_file_history.py",
    "kernel/systemd-image/wcos_hw_report.py",
    "kernel/systemd-image/wcos_live_persistence.py",
    "kernel/systemd-image/wcos_system_check.py",
)

BARE_ROOT_LEAK_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])/root(?=/|$|[\s'\"\\,;:])")


def _load_module(relpath: str):
    path = REPO / relpath
    mod_name = "wcos_root_space_test_" + relpath.replace("/", "_").replace("-", "_").replace(".", "_")
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _get_scrubber(mod):
    for name in ("_scrub_user_path", "_scrub_path", "_redact_user_path", "scrub_pii", "scrub_text"):
        fn = getattr(mod, name, None)
        if callable(fn):
            return fn
    raise AssertionError(f"No PII scrubber function found in {mod.__name__}")


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["HOME"] = "/nonexistent"
    return env


class TestKernelBareRootSpacePiiContract(unittest.TestCase):
    def test_all_thirteen_modules_scrub_space_terminated_bare_root_and_preserve_rootfs(self) -> None:
        samples = (
            "/root",
            "/root/",
            "/ROOT",
            "/Root/",
            "cannot read /root in diagnostic output",
            "failed on /ROOT during preflight scan",
            "cannot open '/root': permission denied",
            "bad dir=/root, aborting",
            "bad dir=/ROOT; skipping",
            "/root/SecretRootAcct/file.bin",
            "/ROOT/SecretRootAcct/file.bin",
            "/home/MixedCaseUser/file.bin",
            "/Home/MixedCaseUser/file.bin",
            "/Users/MacSecretUser/file.bin",
            r"C:\Users\WinSecretUser\file.bin",
        )
        for relpath in TARGET_MODULES:
            with self.subTest(module=relpath):
                mod = _load_module(relpath)
                scrub = _get_scrubber(mod)
                for sample in samples:
                    cleaned = scrub(sample)
                    self.assertIsNone(
                        BARE_ROOT_LEAK_RE.search(cleaned),
                        msg=f"{relpath}: bare /root leaked for {sample!r} -> {cleaned!r}",
                    )
                    for token in ("SecretRootAcct", "MixedCaseUser", "MacSecretUser", "WinSecretUser"):
                        self.assertNotIn(token, cleaned, msg=f"{relpath}: {token} leaked in {cleaned!r}")
                self.assertEqual(scrub("/rootfs/etc/fstab"), "/rootfs/etc/fstab")

    def test_cli_errors_do_not_leak_bare_root(self) -> None:
        env = _clean_env()
        cases = (
            ("kernel/baseline/compare-baselines.py", ["/root", "/ROOT/"]),
            ("kernel/config/check_verity_sig.py", ["--kernel", "/ROOT"]),
            ("kernel/preview/check_test_only.py", ["/ROOT/"]),
            ("kernel/sysext/verify-gpu-sysext.py", ["/root"]),
            ("kernel/systemd-image/wcos_display_caps.py", ["--drm-root", "/ROOT"]),
        )
        for relpath, cli_args in cases:
            with self.subTest(cli=relpath, args=cli_args):
                res = subprocess.run(
                    [sys.executable, str(REPO / relpath), *cli_args],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=10,
                    check=False,
                )
                combined = res.stderr + res.stdout
                self.assertNotEqual(res.returncode, 0, msg=f"{relpath} unexpectedly exited 0")
                self.assertIsNone(
                    BARE_ROOT_LEAK_RE.search(combined),
                    msg=f"{relpath} CLI leaked /root: {combined!r}",
                )


if __name__ == "__main__":
    unittest.main()
