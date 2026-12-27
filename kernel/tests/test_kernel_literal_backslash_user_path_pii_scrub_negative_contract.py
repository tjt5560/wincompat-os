#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline negative contract verifying literal backslash user-path
PII scrubbing (/home\\<user>/x, /home\\<user>\\Documents\\notes.txt,
\\home\\<user>\\x, /Users\\<user>\\x, \\Users\\<user>\\x, /root\\secret.txt)
while preserving /rootfs, /root-cert.pem, and /rootfs\\etc unchanged across all
55 Kernel scrubbers (32 shell scripts, 22 Python modules, and compiled
open_hook.c)."""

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
ROOT_LEAK_RE = re.compile(r"(?i)(?:(?<=file://localhost)|(?<![A-Za-z0-9_]))[/\\]root(?![A-Za-z0-9_-])")

PY_MODULES = (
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
    r"/home\alice/x",
    r"/home\alice\Documents\notes.txt",
    r"\home\alice\x",
    r"/Users\alice\x",
    r"\Users\alice\x",
)

REDACT_ROOT_CASES = (
    r"/root\secret.txt",
    r"\root\secret.txt",
    r"file:///root\secret.txt",
    r"file:///\root\secret.txt",
    r"file://localhost\root\secret.txt",
)

PRESERVE_CASES = (
    "/rootfs",
    "/rootfs/etc/fstab",
    "/root-cert.pem",
    r"/rootfs\etc",
    r"\rootfs\etc",
    r"\root-cert.pem",
)


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["HOME"] = "/nonexistent"
    return env


def _load_module(rel: str):
    path = REPO / rel
    mod_name = "wcos_lit_bs_pii_" + re.sub(r"[^A-Za-z0-9_]", "_", rel)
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


def _extract_shell_scrub_path(path: Path) -> str:
    src = path.read_text(encoding="utf-8")
    m = re.search(r"^_scrub_path\(\)\s*\{.*?\n\}", src, re.M | re.S)
    if not m:
        raise AssertionError(f"{path}: _scrub_path() not found")
    return m.group(0)


class TestKernelLiteralBackslashUserPathPiiScrubNegativeContract(unittest.TestCase):
    def test_all_22_kernel_python_scrubbers_redact_literal_backslash_paths_and_preserve_controls(self) -> None:
        self.assertEqual(len(PY_MODULES), 22)
        for rel in PY_MODULES:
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
                    "secret.txt",
                    cleaned.lower(),
                    msg=f"{rel}: trailing filename leaked for {sample!r} -> {cleaned!r}",
                )
            for sample in PRESERVE_CASES:
                cleaned = scrub(sample)
                self.assertEqual(
                    cleaned,
                    sample,
                    msg=f"{rel}: preserved control mangled for {sample!r} -> {cleaned!r}",
                )

    def test_all_32_kernel_shell_scrubbers_redact_literal_backslash_paths_and_preserve_controls(self) -> None:
        env = _clean_env()
        tracked = subprocess.check_output(
            ["git", "-C", str(REPO), "ls-files", "kernel/*.sh", "kernel/**/*.sh"],
            text=True,
            env=env,
        ).splitlines()
        sh_files = [p for p in sorted(set(tracked)) if "/work/" not in p and "/tests/" not in p]
        self.assertEqual(len(sh_files), 32)
        all_inputs = [*REDACT_USER_CASES, *REDACT_ROOT_CASES, *PRESERVE_CASES]
        n_user = len(REDACT_USER_CASES)
        n_root = len(REDACT_ROOT_CASES)

        for rel in sh_files:
            fn_src = _extract_shell_scrub_path(REPO / rel)
            driver = fn_src + '\nfor arg in "$@"; do _scrub_path "$arg"; printf "\\n"; done\n'
            run = subprocess.run(
                ["bash", "-c", driver, "scrub_driver", *all_inputs],
                capture_output=True,
                text=True,
                env=env,
                timeout=15,
                check=False,
            )
            self.assertEqual(run.returncode, 0, msg=f"{rel}: bash failed: {run.stderr}")
            outputs = run.stdout.splitlines()
            self.assertEqual(len(outputs), len(all_inputs), msg=f"{rel}: output count mismatch")
            for sample, cleaned in zip(REDACT_USER_CASES, outputs[:n_user]):
                self.assertNotIn(
                    "alice",
                    cleaned.lower(),
                    msg=f"{rel}: username leaked for {sample!r} -> {cleaned!r}",
                )
            for sample, cleaned in zip(REDACT_ROOT_CASES, outputs[n_user : n_user + n_root]):
                self.assertIsNone(
                    ROOT_LEAK_RE.search(cleaned),
                    msg=f"{rel}: /root leaked for {sample!r} -> {cleaned!r}",
                )
                self.assertNotIn(
                    "secret.txt",
                    cleaned.lower(),
                    msg=f"{rel}: trailing filename leaked for {sample!r} -> {cleaned!r}",
                )
            for expected, got in zip(PRESERVE_CASES, outputs[n_user + n_root :]):
                self.assertEqual(
                    got,
                    expected,
                    msg=f"{rel}: preserved control mangled for {expected!r} -> {got!r}",
                )

    def test_compiled_open_hook_c_redacts_literal_backslash_paths_and_preserves_controls(self) -> None:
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
        with tempfile.TemporaryDirectory(prefix="wcos-open-hook-lit-bs-") as td:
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
                    "secret.txt",
                    cleaned.lower(),
                    msg=f"open_hook.c leaked trailing filename for {sample!r} -> {cleaned!r}",
                )
            for expected, got in zip(PRESERVE_CASES, outputs[n_user + n_root :]):
                self.assertEqual(
                    got,
                    expected,
                    msg=f"open_hook.c mangled {expected!r} -> {got!r}",
                )


if __name__ == "__main__":
    unittest.main()
