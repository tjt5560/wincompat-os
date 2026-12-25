#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary parity contract tests for the 5 Compat test shell harnesses."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS = (
    REPO_ROOT / "compat/launcher/tests/child-start-guest-test.sh",
    REPO_ROOT / "compat/launcher/tests/launch-scan-test.sh",
    REPO_ROOT / "compat/launcher/tests/two-scope-test.sh",
    REPO_ROOT / "compat/peloader/tests/cli_tests.sh",
    REPO_ROOT / "compat/peloader/tests/fuzz_run.sh",
)


class CompatTestHarnessesStrictParityTests(unittest.TestCase):
    def test_all_five_harnesses_have_strict_bash_headers_and_clean_syntax(self) -> None:
        for script in SCRIPTS:
            src = script.read_text(encoding="utf-8")
            self.assertTrue(os.access(script, os.X_OK), f"{script} must be executable")
            self.assertIn("set -euo pipefail", src, script.name)
            self.assertIn("IFS=$'\\n\\t'", src, script.name)
            self.assertIn("umask 077", src, script.name)
            self.assertIn("_reject_unsafe_path()", src, script.name)
            r = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"bash -n {script}: {r.stderr}")

    def test_cli_and_env_fail_closed_exit_2_across_all_five_harnesses(self) -> None:
        child_sh, launch_sh, scopes_sh, cli_sh, fuzz_sh = SCRIPTS
        with tempfile.TemporaryDirectory(prefix="wcos-compat-harness-strict-") as tmp:
            t = Path(tmp)
            real_file = t / "real.bin"
            real_file.write_bytes(b"ok")
            sym_file = t / "sym.bin"
            sym_file.symlink_to(real_file)
            sym_dir = t / "symdir"
            sym_dir.symlink_to(t)
            fifo_path = t / "pipe.fifo"
            os.mkfifo(fifo_path)

            bad_paths = [
                "",
                "   ",
                "/tmp/bad\nname",
                "/tmp/bad\x7fname",
                "../escape",
                "/dev/null",
                "/proc/self/cmdline",
                "/sys/kernel/notes",
                str(sym_file),
                str(sym_dir / "nested"),
                str(fifo_path),
            ]

            for bp in bad_paths:
                # 1. child-start-guest-test.sh
                r = subprocess.run(
                    [str(child_sh), bp, str(real_file), str(t / "out")],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, f"child-start IMG={bp!r} rc={r.returncode}")

                # 2. launch-scan-test.sh (--verdict-only and env)
                r = subprocess.run(
                    [str(launch_sh), "--verdict-only", bp],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, f"launch-scan --verdict-only={bp!r} rc={r.returncode}")

                env = os.environ.copy()
                env["WCOS_LAUNCHSCAN_OUT"] = bp
                r = subprocess.run(
                    [str(launch_sh), "--stage-only"],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, f"launch-scan OUT={bp!r} rc={r.returncode}")

                # 3. two-scope-test.sh (--verdict-only and env)
                r = subprocess.run(
                    [str(scopes_sh), "--verdict-only", bp],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, f"two-scope --verdict-only={bp!r} rc={r.returncode}")

                env = os.environ.copy()
                env["WCOS_SCOPES_IMAGE"] = bp
                r = subprocess.run(
                    [str(scopes_sh)],
                    env=env, capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, f"two-scope IMAGE={bp!r} rc={r.returncode}")

                # 4. cli_tests.sh
                r = subprocess.run(
                    [str(cli_sh), bp, str(t)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, f"cli_tests BIN={bp!r} rc={r.returncode}")

                # 5. fuzz_run.sh
                r = subprocess.run(
                    [str(fuzz_sh), bp, str(t)],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, f"fuzz_run BIN={bp!r} rc={r.returncode}")

            # Numeric bounds on fuzz_run.sh
            for bad_iter in ("0", "-1", "abc", ""):
                r = subprocess.run(
                    [str(fuzz_sh), str(real_file), str(t), bad_iter, "1"],
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(r.returncode, 2, f"fuzz_run iters={bad_iter!r} rc={r.returncode}")

            r = subprocess.run(
                [str(fuzz_sh), str(real_file), str(t), "10", "notaseed"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(r.returncode, 2, f"fuzz_run seed=notaseed rc={r.returncode}")


if __name__ == "__main__":
    unittest.main()
