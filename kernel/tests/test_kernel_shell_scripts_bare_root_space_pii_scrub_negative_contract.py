#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline negative contract verifying space- and punctuation-terminated
bare /root PII scrubbing (while preserving /rootfs) across all 32 tracked
kernel/**/*.sh scripts outside */work/* and */tests/*."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import unittest

REPO = Path(__file__).resolve().parents[2]
BARE_ROOT_LEAK_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])/root(?![A-Za-z0-9_-])")
FUNC_DEF_RE = re.compile(r"(?ms)^([A-Za-z_][A-Za-z0-9_]*scrub[A-Za-z0-9_]*)\s*\(\)\s*\{.*?\n\}")


def _tracked_kernel_shell_scripts() -> list[Path]:
    out = subprocess.check_output(
        ["git", "-C", str(REPO), "ls-files", "kernel/*.sh", "kernel/**/*.sh"],
        text=True,
    )
    rels = [
        rel
        for rel in sorted(set(out.splitlines()))
        if rel and "/work/" not in rel and "/tests/" not in rel
    ]
    return [REPO / rel for rel in rels]


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["HOME"] = "/nonexistent"
    return env


class TestKernelShellScriptsBareRootSpacePiiScrubNegativeContract(unittest.TestCase):
    def test_all_32_kernel_shell_scripts_scrub_space_terminated_bare_root_and_preserve_rootfs(self) -> None:
        scripts = _tracked_kernel_shell_scripts()
        self.assertEqual(len(scripts), 32, msg=f"Expected 32 scripts, found {len(scripts)}")
        env = _clean_env()
        samples = (
            "/root",
            "/root/",
            "/ROOT",
            "cannot read /root in diagnostic output",
            "failed on /ROOT during preflight",
            "cannot open '/root': permission denied",
            "bad dir=/root, aborting",
            "/root.",
            "failed inside /root.",
            "failed inside /ROOT.",
            "(/root)",
            "(/ROOT)",
            "/root]",
            "[/ROOT]",
            "/root!",
            "blocked /ROOT!",
            "/root?",
            "check /ROOT?",
            "/root/SecretRootAcct/file.bin",
            "/ROOT/SecretRootAcct/file.bin",
            "/Home/MixedCaseUser/file.bin",
            r"C:\Users\WinSecretUser\file.bin",
        )

        # Build one harness invocation per script so all 32 run in <1s total.
        for path in scripts:
            rel = str(path.relative_to(REPO))
            text = path.read_text(encoding="utf-8")
            shebang = text.splitlines()[0] if text else ""
            shell_bin = "bash" if "bash" in shebang else "sh"
            m = FUNC_DEF_RE.search(text)
            self.assertIsNotNone(m, msg=f"{rel}: no scrub function found")
            assert m is not None
            func_name = m.group(1)
            func_body = m.group(0)

            driver = (
                f"{func_body}\n"
                'for s in "$@"; do\n'
                f'  printf "%s\\n" "$({func_name} "$s")"\n'
                "done\n"
            )
            preserved = ("/rootfs", "/rootfs/etc/fstab", "/root-cert.pem", "verify (/root-cert.pem) on /rootfs.")
            all_inputs = [*samples, *preserved]
            res = subprocess.run(
                [shell_bin, "-c", driver, "wcos-scrub-test", *all_inputs],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=f"{rel}: scrubber failed: {res.stderr}")
            outputs = res.stdout.splitlines()
            self.assertEqual(len(outputs), len(all_inputs), msg=f"{rel}: output count mismatch: {outputs!r}")

            for sample, cleaned in zip(samples, outputs[: len(samples)]):
                self.assertIsNone(
                    BARE_ROOT_LEAK_RE.search(cleaned),
                    msg=f"{rel}: bare /root leaked for {sample!r} -> {cleaned!r}",
                )
                for token in ("SecretRootAcct", "MixedCaseUser", "WinSecretUser"):
                    self.assertNotIn(token, cleaned, msg=f"{rel}: {token} leaked in {cleaned!r}")
            for expected, got in zip(preserved, outputs[len(samples) :]):
                self.assertEqual(
                    got,
                    expected,
                    msg=f"{rel}: preserved path {expected!r} was mangled to {got!r}",
                )


if __name__ == "__main__":
    unittest.main()
