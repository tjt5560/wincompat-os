#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal / clean-archive fail-closed parity contract
for the 6 CI & privacy scripts:

- testing/ci/ci_local.sh
- testing/ci/fuzz.sh
- testing/ci/fuzz_tools.sh
- testing/ci/python_fuzz.sh
- testing/ci/tsan.sh
- testing/privacy/privacy_lint.py
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SH_SCRIPTS = (
    "testing/ci/ci_local.sh",
    "testing/ci/fuzz.sh",
    "testing/ci/fuzz_tools.sh",
    "testing/ci/python_fuzz.sh",
    "testing/ci/tsan.sh",
)


def _load_privacy_lint():
    path = REPO / "testing/privacy/privacy_lint.py"
    spec = importlib.util.spec_from_file_location("_privacy_lint_v2", str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CiFuzzTsanLocalAndPrivacyLintStrictV2ParityContractTest(unittest.TestCase):
    def test_01_privacy_lint_unified_pii_repeated_slash_vfs_and_0000_file(self) -> None:
        mod = _load_privacy_lint()
        win_single = "C:" + chr(92) + "Users" + chr(92) + "alice" + chr(92) + "a.txt"
        win_double = "C:" + chr(92) * 2 + "Users" + chr(92) * 2 + "alice" + chr(92) * 2 + "a.txt"
        for s in (
            "/home/alice/a.txt",
            "/Users/alice/a.txt",
            "/run/media/alice/USB/a.txt",
            "/media/alice/USB/a.txt",
            "/mnt/alice/a.txt",
            win_single,
            win_double,
            "D:/Users/alice/a.txt",
        ):
            out = mod._scrub_pii(f"bad ({s})")
            self.assertNotIn("alice", out, (s, out))
            self.assertIn("/<user-dir>", out, (s, out))

        for vp in ("//proc/self/status", "///dev/null", "///sys/class/net"):
            with self.assertRaises(ValueError, msg=vp):
                mod._assert_safe_path(pathlib.Path(vp), "arg")
        with self.assertRaises(ValueError):
            mod._assert_safe_path(pathlib.Path("sub" + chr(92) + ".." + chr(92) + "escape"), "arg")

        with tempfile.TemporaryDirectory(prefix="wcos-plint-000-") as td:
            f = pathlib.Path(td) / "secret.txt"
            f.write_text("clean\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                with self.assertRaises(PermissionError):
                    mod._read_regular_text(f, 1024, label="secret")
            finally:
                os.chmod(f, 0o600)

    def test_02_shell_scrubbers_stripped_path_and_rootfs_boundary(self) -> None:
        win_double = "C:" + chr(92) * 2 + "Users" + chr(92) * 2 + "alice" + chr(92) * 2 + "f"
        sample = f"/rootfs-wine/ok /root/priv /mnt/alice{chr(92)}..{chr(92)}x {win_double}"
        for rel in SH_SCRIPTS:
            src = (REPO / rel).read_text(encoding="utf-8")
            self.assertIn("isinstance(fl, int)", src, rel)
            start = src.index("_scrub_pii() {")
            end = src.index("\n}", start) + 2
            fn = src[start:end]
            r = subprocess.run(
                ["/bin/bash", "-c", fn + '\n_scrub_pii "$1"', "_", sample],
                env={"PATH": "", "HOME": "/nonexistent"},
                capture_output=True, text=True, timeout=15,
            )
            self.assertEqual(r.returncode, 0, (rel, r.stderr))
            self.assertIn("/rootfs-wine/ok", r.stdout, (rel, r.stdout))
            self.assertNotIn("alice", r.stdout, (rel, r.stdout))
            self.assertNotIn("/root/priv", r.stdout, (rel, r.stdout))
            for boundary_sample, expected_output in (
                ("/root", "/<user-dir>"),
                ("/root: x", "/<user-dir>: x"),
                ("%2Froot%2Fpriv", "/<user-dir>"),
                ("/rootfs /root-name", "/rootfs /root-name"),
            ):
                boundary = subprocess.run(
                    ["/bin/bash", "-c", fn + '\n_scrub_pii "$1"', "_", boundary_sample],
                    env={"PATH": "", "HOME": "/nonexistent"},
                    capture_output=True, text=True, timeout=15,
                )
                self.assertEqual(boundary.returncode, 0, boundary.stderr)
                self.assertEqual(boundary.stdout, expected_output, rel)

    def test_03_clean_archive_cli_fail_closed_vfs_traversal_and_0555(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ci-v2-") as td:
            root = pathlib.Path(td)
            (root / "testing" / "ci").mkdir(parents=True, exist_ok=True)
            for rel in SH_SCRIPTS:
                shutil.copy2(REPO / rel, root / rel)
            assert not (root / ".git").exists()
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": "/nonexistent",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            bad_dotdot = "foo" + chr(92) + ".." + chr(92) + "bar"

            for bad in ("///proc/self/fd", bad_dotdot):
                r = subprocess.run(
                    ["bash", str(root / "testing/ci/fuzz.sh"), "1"],
                    cwd=str(root), env=dict(env, FUZZ_ARTIFACT_DIR=bad),
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r.returncode, 2, (bad, r.stderr))

            for bad in ("///dev/null", bad_dotdot):
                r = subprocess.run(
                    ["bash", str(root / "testing/ci/fuzz_tools.sh"), "check"],
                    cwd=str(root), env=dict(env, WCOS_FUZZ_VENV=bad),
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r.returncode, 2, (bad, r.stderr))

            ro = root / "ro_out"
            ro.mkdir(mode=0o755)
            os.chmod(ro, 0o555)
            try:
                r1 = subprocess.run(
                    ["bash", str(root / "testing/ci/tsan.sh")],
                    cwd=str(root), env=dict(env, TSAN_OUT=str(ro / "nested")),
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r1.returncode, 2, r1.stderr)
                r2 = subprocess.run(
                    ["bash", str(root / "testing/ci/ci_local.sh"), "run", "--out", str(ro / "ci_out")],
                    cwd=str(root), env=env,
                    capture_output=True, text=True, timeout=20,
                )
                self.assertEqual(r2.returncode, 2, r2.stderr)
                self.assertEqual(list(ro.iterdir()), [])
            finally:
                os.chmod(ro, 0o755)


if __name__ == "__main__":
    unittest.main()
