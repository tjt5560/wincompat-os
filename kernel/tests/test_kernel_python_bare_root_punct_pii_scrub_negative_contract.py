#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline negative contract verifying period-, paren-, and bracket-
terminated bare /root PII scrubbing (while preserving /rootfs and /root-cert.pem)
across all 21 kernel Python scrubber modules."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

REPO = Path(__file__).resolve().parents[2]
BARE_ROOT_LEAK_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])/root(?![A-Za-z0-9_-])")

MODULES = (
    "kernel/baseline/compare-baselines.py",
    "kernel/baseline/measure-hardware-baseline.py",
    "kernel/baseline/phase6_constrained_tuning.py",
    "kernel/config/check_verity_sig.py",
    "kernel/config/merge_hardware_config.py",
    "kernel/preview/check_test_only.py",
    "kernel/sysext/build-gpu-sysext.py",
    "kernel/sysext/verify-gpu-sysext.py",
    "kernel/systemd-image/build_manifest.py",
    "kernel/systemd-image/gpu_timing_probe.py",
    "kernel/systemd-image/host-watch.py",
    "kernel/systemd-image/set_status_gids.py",
    "kernel/systemd-image/stage_firmware.py",
    "kernel/systemd-image/stall-watch.py",
    "kernel/systemd-image/wcos-hwcheck.py",
    "kernel/systemd-image/wcos_ab_rollback.py",
    "kernel/systemd-image/wcos_display_caps.py",
    "kernel/systemd-image/wcos_file_history.py",
    "kernel/systemd-image/wcos_hw_report.py",
    "kernel/systemd-image/wcos_live_persistence.py",
    "kernel/systemd-image/wcos_sleep_check.py",
    "kernel/systemd-image/wcos_system_check.py",
)

SCRUBBER_NAMES = (
    "_redact_user_path",
    "_scrub_user_path",
    "_scrub_user_paths",
    "_scrub_pii",
    "_scrub_path",
    "scrub_user_path",
    "scrub_pii",
    "scrub_text",
    "redact_text",
)


def _load_module(rel: str):
    path = REPO / rel
    mod_name = "wcos_punct_pii_" + re.sub(r"[^A-Za-z0-9_]", "_", rel)
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {rel}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _find_scrubber(mod, rel: str):
    for name in SCRUBBER_NAMES:
        fn = getattr(mod, name, None)
        if callable(fn):
            return fn
    raise AssertionError(f"{rel}: no known scrubber callable found")


class TestKernelPythonBareRootPunctPiiScrubNegativeContract(unittest.TestCase):
    def test_all_21_modules_redact_period_paren_bracket_bare_root_and_preserve_rootfs_and_root_cert(self) -> None:
        self.assertEqual(len(MODULES), 22)
        leak_samples = (
            "/root.",
            "Failed inside /root.",
            "Failed inside /ROOT.",
            "(/root)",
            "(/ROOT)",
            "/root]",
            "[/ROOT]",
            "bad path (/root) and /root] and /root.",
            "/root!",
            "blocked /ROOT!",
            "/root?",
            "check /ROOT?",
        )
        preserve_samples = (
            "/rootfs",
            "/rootfs/etc/fstab",
            "/root-cert.pem",
            "verify (/root-cert.pem) on /rootfs.",
        )
        for rel in MODULES:
            mod = _load_module(rel)
            scrub = _find_scrubber(mod, rel)
            for sample in leak_samples:
                cleaned = scrub(sample)
                self.assertIsNone(
                    BARE_ROOT_LEAK_RE.search(cleaned),
                    msg=f"{rel}: bare /root leaked for {sample!r} -> {cleaned!r}",
                )
            for sample in preserve_samples:
                cleaned = scrub(sample)
                self.assertEqual(
                    cleaned,
                    sample,
                    msg=f"{rel}: preserved path mangled for {sample!r} -> {cleaned!r}",
                )

    def test_cli_negative_error_redacts_period_and_paren_bare_root(self) -> None:
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env["HOME"] = "/nonexistent"
        for rel, args in (
            ("kernel/config/check_verity_sig.py", ["--manifest", "/root."]),
            ("kernel/preview/check_test_only.py", ["(/root)"]),
        ):
            res = subprocess.run(
                [sys.executable, str(REPO / rel), *args],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, msg=f"{rel}: expected non-zero exit")
            combined = res.stdout + "\n" + res.stderr
            self.assertIsNone(
                BARE_ROOT_LEAK_RE.search(combined),
                msg=f"{rel}: CLI output leaked bare /root: {combined!r}",
            )


if __name__ == "__main__":
    unittest.main()
