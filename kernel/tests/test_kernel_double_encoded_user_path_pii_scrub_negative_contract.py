#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline negative contract verifying double-encoded POSIX and
file:// user-path PII scrubbing (/home%252F<user>/x, /home%252f<user>/x,
%252Fhome%252F<user>/x, file:///%2572oot/secret.txt,
file://localhost/%2572oot/secret.txt) while preserving /rootfs, /root-cert.pem,
their double-encoded forms, and 100%2525 ok unchanged across open_hook.c and
all 22 Kernel Python scrubber modules."""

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
OPEN_HOOK_C = REPO / "kernel/systemd-image/open-hook-compare/open_hook.c"
ROOT_LEAK_RE = re.compile(r"(?i)(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))/root(?![A-Za-z0-9_-])")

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
    "_scrub_path",
    "scrub_text",
)

REDACT_USER_CASES = (
    "/home%252Falice/x",
    "/home%252falice/x",
    "%252Fhome%252Falice/x",
    "file:///home%252Falice/x",
    "file://localhost/home%252Falice/x",
)

REDACT_ROOT_CASES = (
    "file:///%2572oot/secret.txt",
    "file://localhost/%2572oot/secret.txt",
    "%252Froot%252Fsecret.txt",
    "file:///%2552oot/secret.txt",
)

PRESERVE_CASES = (
    "/rootfs",
    "/rootfs/etc/fstab",
    "/root-cert.pem",
    "%252Frootfs/etc/os-release",
    "file:///%2572ootfs/etc/os-release",
    "file://localhost/%2572ootfs/etc/os-release",
    "%252Froot-cert.pem",
    "file:///%2572oot-cert.pem",
    "100%2525 ok",
)


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["HOME"] = "/nonexistent"
    return env


def _load_module(rel: str):
    path = REPO / rel
    mod_name = "wcos_dbl_pct_pii_" + re.sub(r"[^A-Za-z0-9_]", "_", rel)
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


class TestKernelDoubleEncodedUserPathPiiScrubNegativeContract(unittest.TestCase):
    def test_all_22_kernel_python_scrubbers_redact_double_encoded_paths_and_preserve_controls(self) -> None:
        self.assertEqual(len(MODULES), 22)
        for rel in MODULES:
            mod = _load_module(rel)
            scrub = _find_scrubber(mod, rel)
            for sample in REDACT_USER_CASES:
                cleaned = scrub(sample)
                self.assertNotIn(
                    "alice",
                    cleaned.lower(),
                    msg=f"{rel}: username leaked for {sample!r} -> {cleaned!r}",
                )
            for sample in REDACT_ROOT_CASES:
                cleaned = scrub(sample)
                self.assertIsNone(
                    ROOT_LEAK_RE.search(cleaned),
                    msg=f"{rel}: /root leaked for {sample!r} -> {cleaned!r}",
                )
                self.assertNotIn(
                    "%2572oot",
                    cleaned.lower(),
                    msg=f"{rel}: double-encoded /root leaked for {sample!r} -> {cleaned!r}",
                )
                self.assertNotIn(
                    "%2552oot",
                    cleaned.lower(),
                    msg=f"{rel}: double-encoded /Root leaked for {sample!r} -> {cleaned!r}",
                )
            for sample in PRESERVE_CASES:
                cleaned = scrub(sample)
                self.assertEqual(
                    cleaned,
                    sample,
                    msg=f"{rel}: preserved control mangled for {sample!r} -> {cleaned!r}",
                )

    def test_compiled_open_hook_c_redacts_double_encoded_paths_and_preserves_controls(self) -> None:
        env = _clean_env()
        harness_src = f"""\
#define main open_hook_main
#include "{OPEN_HOOK_C}"
#undef main

int main(int argc, char **argv)
{{
    char buf[1024];
    for (int i = 1; i < argc; i++) {{
        scrub_user_path(argv[i], buf, sizeof(buf));
        printf("%s\\n", buf);
    }}
    return 0;
}}
"""
        with tempfile.TemporaryDirectory(prefix="wcos-open-hook-dbl-pct-") as td:
            td_path = Path(td)
            harness_c = td_path / "harness.c"
            harness_bin = td_path / "harness"
            harness_c.write_text(harness_src, encoding="utf-8")

            comp = subprocess.run(
                ["gcc", "-Wall", "-Wextra", "-Werror", "-O2", str(harness_c), "-o", str(harness_bin)],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, msg=f"compile failed:\n{comp.stderr}")

            all_inputs = [*REDACT_USER_CASES, *REDACT_ROOT_CASES, *PRESERVE_CASES]
            run = subprocess.run(
                [str(harness_bin), *all_inputs],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
                check=False,
            )
            self.assertEqual(run.returncode, 0, msg=f"harness failed: {run.stderr}")
            outputs = run.stdout.splitlines()
            self.assertEqual(len(outputs), len(all_inputs))

            n_user = len(REDACT_USER_CASES)
            n_root = len(REDACT_ROOT_CASES)
            for sample, cleaned in zip(REDACT_USER_CASES, outputs[:n_user]):
                self.assertNotIn(
                    "alice",
                    cleaned.lower(),
                    msg=f"open_hook.c leaked username for {sample!r} -> {cleaned!r}",
                )
            for sample, cleaned in zip(REDACT_ROOT_CASES, outputs[n_user : n_user + n_root]):
                self.assertIsNone(
                    ROOT_LEAK_RE.search(cleaned),
                    msg=f"open_hook.c leaked /root for {sample!r} -> {cleaned!r}",
                )
                self.assertNotIn(
                    "%2572oot",
                    cleaned.lower(),
                    msg=f"open_hook.c leaked double-encoded /root for {sample!r} -> {cleaned!r}",
                )
            for expected, got in zip(PRESERVE_CASES, outputs[n_user + n_root :]):
                self.assertEqual(
                    got,
                    expected,
                    msg=f"open_hook.c mangled {expected!r} -> {got!r}",
                )


if __name__ == "__main__":
    unittest.main()
