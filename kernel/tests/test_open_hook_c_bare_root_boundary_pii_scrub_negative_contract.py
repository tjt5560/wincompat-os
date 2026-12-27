#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline negative contract compiling open_hook.c and verifying
scrub_user_path redacts bare /root before any non-[A-Za-z0-9_-] boundary
(including (, [, ., !, ?, ,, ;, :, ), ], }, &, =, #, @, %, +, *, ~) while
preserving /rootfs, /root-cert.pem, /root_backup, and /tmp/root."""

from __future__ import annotations

import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
OPEN_HOOK_C = REPO / "kernel/systemd-image/open-hook-compare/open_hook.c"
BARE_ROOT_LEAK_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])/root(?![A-Za-z0-9_-])")


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["HOME"] = "/nonexistent"
    return env


class TestOpenHookCBareRootBoundaryPiiScrubNegativeContract(unittest.TestCase):
    def test_compiled_scrub_user_path_redacts_generalized_bare_root_boundaries_and_preserves_controls(self) -> None:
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
        redact_cases = (
            "/root",
            "/ROOT",
            "/root/secret.txt",
            "/ROOT/secret.txt",
            "/root.",
            "/root!",
            "/root?",
            "/root,",
            "/root;",
            "/root:",
            "/root)",
            "/root]",
            "/root}",
            "(/root)",
            "[/root]",
            "{/ROOT}",
            "/root&",
            "/root=",
            "/root#",
            "/root@",
            "/root%",
            "/root+",
            "/root*",
            "/root~",
            "failed on (/root) and [/ROOT] at /root.",
        )
        preserve_cases = (
            "/rootfs",
            "/rootfs/etc/os-release",
            "/root-cert.pem",
            "/root_backup",
            "/tmp/root",
            "verify (/root-cert.pem) on /rootfs.",
        )

        with tempfile.TemporaryDirectory(prefix="wcos-open-hook-pii-") as td:
            td_path = Path(td)
            harness_c = td_path / "harness.c"
            harness_bin = td_path / "harness"
            standalone_bin = td_path / "open_hook"
            harness_c.write_text(harness_src, encoding="utf-8")

            # Verify open_hook.c itself compiles cleanly with -Wall -Wextra -Werror
            c_standalone = subprocess.run(
                ["gcc", "-Wall", "-Wextra", "-Werror", "-O2", str(OPEN_HOOK_C), "-o", str(standalone_bin)],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                c_standalone.returncode,
                0,
                msg=f"open_hook.c failed to compile:\n{c_standalone.stderr}",
            )

            # Compile harness that exercises static scrub_user_path directly
            c_harness = subprocess.run(
                ["gcc", "-Wall", "-Wextra", "-Werror", "-O2", str(harness_c), "-o", str(harness_bin)],
                capture_output=True,
                text=True,
                env=env,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                c_harness.returncode,
                0,
                msg=f"harness failed to compile:\n{c_harness.stderr}",
            )

            all_inputs = [*redact_cases, *preserve_cases]
            run = subprocess.run(
                [str(harness_bin), *all_inputs],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
                check=False,
            )
            self.assertEqual(run.returncode, 0, msg=f"harness exited {run.returncode}: {run.stderr}")
            outputs = run.stdout.splitlines()
            self.assertEqual(len(outputs), len(all_inputs))

            for sample, cleaned in zip(redact_cases, outputs[: len(redact_cases)]):
                self.assertIsNone(
                    BARE_ROOT_LEAK_RE.search(cleaned),
                    msg=f"bare /root leaked for {sample!r} -> {cleaned!r}",
                )
                self.assertIn("/<user-dir>", cleaned, msg=f"expected /<user-dir> for {sample!r} -> {cleaned!r}")

            for expected, got in zip(preserve_cases, outputs[len(redact_cases) :]):
                self.assertEqual(
                    got,
                    expected,
                    msg=f"preserved path {expected!r} was mangled to {got!r}",
                )

            # Live binary negative check: bad directory arg with (/root) must not leak /root
            cli = subprocess.run(
                [str(standalone_bin), "none", "(/root)", "/bin/true"],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(cli.returncode, 0)
            combined = cli.stdout + "\n" + cli.stderr
            self.assertIsNone(
                BARE_ROOT_LEAK_RE.search(combined),
                msg=f"open_hook CLI leaked bare /root: {combined!r}",
            )


if __name__ == "__main__":
    unittest.main()
