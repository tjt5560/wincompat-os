#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal / clean-archive fail-closed parity contract for CI shell scripts and privacy_lint.

Covers:
  - testing/ci/fuzz.sh
  - testing/ci/fuzz_tools.sh
  - testing/ci/python_fuzz.sh
  - testing/ci/tsan.sh
  - testing/ci_local.sh
  - testing/privacy/privacy_lint.py
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SHELL_SCRIPTS = (
    "testing/ci/fuzz.sh",
    "testing/ci/fuzz_tools.sh",
    "testing/ci/python_fuzz.sh",
    "testing/ci/tsan.sh",
    "testing/ci_local.sh",
)


def _load_privacy_lint():
    path = REPO_ROOT / "testing/privacy/privacy_lint.py"
    spec = importlib.util.spec_from_file_location("wcos_privacy_lint_bm", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CiShellScriptsAndPrivacyLintBaremetalStrictParityContractTest(unittest.TestCase):
    def test_all_six_scripts_have_spdx_and_clean_syntax(self) -> None:
        for rel in SHELL_SCRIPTS:
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing {rel}")
            head = "\n".join(p.read_text(encoding="utf-8").splitlines()[:10])
            self.assertIn("SPDX-License-Identifier:", head, f"Missing SPDX in {rel}")
            res = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"bash -n failed for {rel}: {res.stderr}")
        pl = REPO_ROOT / "testing/privacy/privacy_lint.py"
        self.assertIn("SPDX-License-Identifier:", "\n".join(pl.read_text(encoding="utf-8").splitlines()[:10]))

    def test_shell_scripts_refuse_backslash_traversal_and_scrub_pii(self) -> None:
        bad = r"C:\Users\secretuser\..\evil"
        cases = (
            ("testing/ci/fuzz.sh", ["1"], {"FUZZ_ARTIFACT_DIR": bad}),
            ("testing/ci/fuzz_tools.sh", ["--check"], {"WCOS_FUZZ_VENV": bad}),
            ("testing/ci/python_fuzz.sh", ["1"], {"WCOS_FUZZ_VENV": bad}),
            ("testing/ci/tsan.sh", [], {"TSAN_OUT": bad}),
            ("testing/ci_local.sh", ["--job", "change-gate"], {"TMPDIR": bad}),
        )
        for rel, args, extra_env in cases:
            env = os.environ.copy()
            env.update(extra_env)
            res = subprocess.run(
                ["bash", str(REPO_ROOT / rel), *args],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 2, f"{rel} did not exit 2 on backslash traversal: {res.stderr!r}")
            self.assertNotIn("secretuser", res.stdout + res.stderr, f"{rel} leaked user in output")

    def test_shell_scripts_refuse_deepest_ancestor_0o555_readonly_dir_zero_residue(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sh-ro-") as td:
            ro = Path(td) / "ro"
            ro.mkdir()
            os.chmod(ro, 0o555)
            nested = str(ro / "nested" / "child")
            try:
                cases = (
                    ("testing/ci/fuzz.sh", ["1"], {"FUZZ_ARTIFACT_DIR": nested}),
                    ("testing/ci/tsan.sh", [], {"TSAN_OUT": nested}),
                    ("testing/ci_local.sh", ["--job", "change-gate"], {"TMPDIR": nested}),
                )
                for rel, args, extra_env in cases:
                    env = os.environ.copy()
                    env.update(extra_env)
                    res = subprocess.run(
                        ["bash", str(REPO_ROOT / rel), *args],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(res.returncode, 2, f"{rel} did not exit 2 on 0o555 ancestor: {res.stderr!r}")
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)

    def test_privacy_lint_unified_pii_scrub_backslash_traversal_and_0o000_refusal(self) -> None:
        mod = _load_privacy_lint()
        sample = r"err /home/alice/a /Users/bob/b /run/media/usb0/c /media/usb1/d /mnt/usb2/e C:\Users\carol\f C:\\Users\\dave\\g"
        scrubbed = mod._scrub_pii(sample)
        for leak in ("alice", "bob", "usb0", "usb1", "usb2", "carol", "dave"):
            self.assertNotIn(leak, scrubbed, f"privacy_lint leaked {leak!r} in {scrubbed!r}")

        with self.assertRaises(ValueError) as ctx:
            mod._assert_safe_path(Path(r"C:\Users\secretuser\..\evil.txt"), "test-path")
        self.assertNotIn("secretuser", str(ctx.exception))

        with tempfile.TemporaryDirectory(prefix="wcos-pl-000-") as td:
            f = Path(td) / "patterns.txt"
            f.write_text("dummy\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    mod._read_regular_text(f, 1024, "patterns")
            finally:
                os.chmod(f, 0o600)

            cfg = Path(td) / ".gitleaks.toml"
            cfg.write_text("title = 'test'\n", encoding="utf-8")
            os.chmod(cfg, 0o000)
            try:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    self.assertFalse(mod.gitleaks_scan(Path(td), "/bin/true", None))
                self.assertIn("unreadable", buf.getvalue())
            finally:
                os.chmod(cfg, 0o600)

    def test_privacy_lint_fails_closed_on_clean_non_git_archive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pl-nogit-") as td:
            res = subprocess.run(
                [
                    "python3",
                    str(REPO_ROOT / "testing/privacy/privacy_lint.py"),
                    "--repo",
                    td,
                    "--no-gitleaks",
                ],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 2, f"privacy_lint should exit 2 on non-git dir: {res.stdout!r} {res.stderr!r}")


if __name__ == "__main__":
    unittest.main()
