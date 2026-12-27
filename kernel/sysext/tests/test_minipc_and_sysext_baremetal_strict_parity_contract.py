#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed parity contract for
kernel/minipc/ and kernel/sysext/.

Zero network, zero QEMU, zero sudo.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
MAKE_BUNDLE = REPO / "kernel" / "minipc" / "make-bundle.sh"
RUN_WCOS_SH = REPO / "kernel" / "minipc" / "run-wcos.sh"
RUN_WCOS_PS1 = REPO / "kernel" / "minipc" / "run-wcos.ps1"
SETUP_CHECK_PS1 = REPO / "kernel" / "minipc" / "setup-check.ps1"
BUILD_SYSEXT = REPO / "kernel" / "sysext" / "build-gpu-sysext.py"
VERIFY_SYSEXT = REPO / "kernel" / "sysext" / "verify-gpu-sysext.py"

ALL_SIX = (
    MAKE_BUNDLE,
    RUN_WCOS_SH,
    RUN_WCOS_PS1,
    SETUP_CHECK_PS1,
    BUILD_SYSEXT,
    VERIFY_SYSEXT,
)

TRAILING_AND_JUMP_RE = re.compile(
    r"&&\s*(?:break|continue|return)\b[^\n]*\n\s*done\b"
)


def _run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        text=True,
        capture_output=True,
        timeout=30,
    )


class TestStaticSpdxAndHygiene(unittest.TestCase):
    def test_all_six_scripts_have_mpl2_spdx_valid_syntax_and_no_trailing_and_jumps(self) -> None:
        for script in ALL_SIX:
            self.assertTrue(script.is_file(), f"missing {script}")
            text = script.read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {script.name}")
            if script.suffix == ".sh":
                res = _run(["bash", "-n", str(script)])
                self.assertEqual(res.returncode, 0, f"bash -n failed for {script.name}: {res.stderr}")
                self.assertIsNone(
                    TRAILING_AND_JUMP_RE.search(text),
                    f"set -e trailing && break/continue/return before done in {script.name}",
                )
                for helper in (
                    "_scrub_path()",
                    "_reject_readonly_dir()",
                    "_reject_unreadable_file()",
                    "_reject_unsafe_path()",
                ):
                    self.assertIn(helper, text, f"{script.name} missing {helper}")
            elif script.suffix == ".py":
                res = _run([sys.executable, "-W", "error::SyntaxWarning", "-m", "py_compile", str(script)])
                self.assertEqual(res.returncode, 0, f"py_compile failed for {script.name}: {res.stderr}")


class TestMinipcShellFailClosed(unittest.TestCase):
    def test_make_bundle_rejects_unexpected_arg_and_scrubs_pii(self) -> None:
        res = _run(["bash", str(MAKE_BUNDLE), "/home/alice_secret/bundle"])
        self.assertEqual(res.returncode, 2)
        self.assertNotIn("alice_secret", res.stderr)
        self.assertEqual(res.stderr.strip(), "make-bundle: unexpected argument: /<user-dir>/bundle")

        res_win = _run(["bash", str(MAKE_BUNDLE), r"C:\Users\bob_secret\bundle"])
        self.assertEqual(res_win.returncode, 2)
        self.assertNotIn("bob_secret", res_win.stderr)
        self.assertEqual(res_win.stderr.strip(), r"make-bundle: unexpected argument: /<user-dir>\bundle")

    def test_run_wcos_readonly_results_traversal_symlink_unreadable_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-minipc-parity-") as td:
            root = Path(td)
            ro_results = root / "ro-results"
            ro_results.mkdir(mode=0o755)
            os.chmod(ro_results, 0o555)
            bundle = root / "bundle"
            bundle.mkdir(mode=0o755)
            try:
                res_ro = _run([
                    "bash", str(RUN_WCOS_SH),
                    "--test", "boot",
                    "--bundle", str(bundle),
                    "--results", str(ro_results / "sub"),
                    "--live-log", "none",
                ])
                self.assertEqual(res_ro.returncode, 2, res_ro.stderr)
                self.assertIn("read-only", res_ro.stderr.lower())
                self.assertEqual(list(ro_results.iterdir()), [])

                res_trav = _run([
                    "bash", str(RUN_WCOS_SH),
                    "--test", "boot",
                    "--bundle", r"/home/carol_secret\..\escape",
                    "--live-log", "none",
                ])
                self.assertEqual(res_trav.returncode, 2, res_trav.stderr)
                self.assertNotIn("carol_secret", res_trav.stderr)
                self.assertIn("[REDACTED]", res_trav.stderr)

                sym_b = root / "sym-bundle"
                sym_b.symlink_to(bundle)
                res_sym = _run([
                    "bash", str(RUN_WCOS_SH),
                    "--test", "boot",
                    "--bundle", str(sym_b),
                    "--live-log", "none",
                ])
                self.assertEqual(res_sym.returncode, 2, res_sym.stderr)
                self.assertIn("symlink", res_sym.stderr.lower())

                res_unk = _run(["bash", str(RUN_WCOS_SH), r"C:\Users\dave_secret\arg"])
                self.assertEqual(res_unk.returncode, 2)
                self.assertNotIn("dave_secret", res_unk.stderr)
                self.assertIn("[REDACTED]", res_unk.stderr)

                fakebin = root / "fakebin"
                fakebin.mkdir()
                for tool in ("qemu-system-x86_64", "timeout"):
                    tp = fakebin / tool
                    tp.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                    tp.chmod(0o755)
                sha_f = bundle / "SHA256SUMS"
                sha_f.write_text("", encoding="utf-8")
                os.chmod(sha_f, 0o000)
                rw_results = root / "rw-results"
                env = os.environ.copy()
                env["PATH"] = f"{fakebin}:{env.get('PATH', '')}"
                res_unr = _run([
                    "bash", str(RUN_WCOS_SH),
                    "--test", "boot",
                    "--accel", "tcg",
                    "--bundle", str(bundle),
                    "--results", str(rw_results),
                    "--live-log", "none",
                ], env=env)
                self.assertEqual(res_unr.returncode, 2, res_unr.stdout + res_unr.stderr)
                self.assertIn("unreadable", (res_unr.stdout + res_unr.stderr).lower())
            finally:
                os.chmod(ro_results, 0o755)
                if (bundle / "SHA256SUMS").exists():
                    os.chmod(bundle / "SHA256SUMS", 0o644)


class TestSysextPythonFailClosed(unittest.TestCase):
    def test_build_gpu_sysext_readonly_output_unreadable_abi_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sysext-build-parity-") as td:
            root = Path(td)
            mods = root / "mods"
            mods.mkdir()
            for m in ("nvidia", "nvidia-modeset", "nvidia-drm", "nvidia-uvm"):
                (mods / f"{m}.ko").write_bytes(b"\x7fELFdummy")
            abi = root / "Module.symvers"
            abi.write_text("0x00000000\tfoo\tvmlinux\tEXPORT_SYMBOL\n", encoding="utf-8")

            ro_out = root / "ro-out"
            ro_out.mkdir(mode=0o755)
            os.chmod(ro_out, 0o555)
            unr_abi = root / "unreadable.symvers"
            unr_abi.write_text("x", encoding="utf-8")
            os.chmod(unr_abi, 0o000)
            try:
                res_ro = _run([
                    sys.executable, str(BUILD_SYSEXT),
                    "--branch", "nvidia-open",
                    "--driver-version", "570.124.04",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mods),
                    "--abi-file", str(abi),
                    "--output-dir", str(ro_out),
                    "--format", "dir",
                ])
                self.assertEqual(res_ro.returncode, 2, res_ro.stderr)
                self.assertNotIn("Traceback", res_ro.stderr)
                self.assertIn("read-only", res_ro.stderr.lower())
                self.assertEqual(list(ro_out.iterdir()), [])

                res_unr = _run([
                    sys.executable, str(BUILD_SYSEXT),
                    "--branch", "nvidia-open",
                    "--driver-version", "570.124.04",
                    "--kernel-release", "7.3.9-wcos",
                    "--modules-dir", str(mods),
                    "--abi-file", str(unr_abi),
                    "--output-dir", str(root / "ok-out"),
                    "--format", "dir",
                ])
                self.assertEqual(res_unr.returncode, 2, res_unr.stderr)
                self.assertNotIn("Traceback", res_unr.stderr)
                self.assertTrue(
                    "unreadable" in res_unr.stderr.lower() or "permission denied" in res_unr.stderr.lower(),
                    res_unr.stderr,
                )

                for bad_path, secret in (
                    (r"/Users/eve_secret\..\escape", "eve_secret"),
                    (r"C:\Users\frank_secret\..\escape", "frank_secret"),
                ):
                    res_t = _run([
                        sys.executable, str(BUILD_SYSEXT),
                        "--branch", "nvidia-open",
                        "--driver-version", "570.124.04",
                        "--kernel-release", "7.3.9-wcos",
                        "--modules-dir", str(mods),
                        "--abi-file", bad_path,
                        "--output-dir", str(root / "ok-out"),
                        "--format", "dir",
                    ])
                    self.assertEqual(res_t.returncode, 2, res_t.stderr)
                    self.assertNotIn("Traceback", res_t.stderr)
                    self.assertNotIn(secret, res_t.stderr)
                    self.assertIn("[REDACTED]", res_t.stderr)
            finally:
                os.chmod(ro_out, 0o755)
                os.chmod(unr_abi, 0o644)

    def test_verify_gpu_sysext_unreadable_abi_traversal_and_pii(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sysext-verify-parity-") as td:
            root = Path(td)
            art = root / "staged"
            art.mkdir()
            unr_abi = root / "unreadable.symvers"
            unr_abi.write_text("x", encoding="utf-8")
            os.chmod(unr_abi, 0o000)
            try:
                res_unr = _run([
                    sys.executable, str(VERIFY_SYSEXT),
                    str(art),
                    "--abi-file", str(unr_abi),
                ])
                self.assertEqual(res_unr.returncode, 2, res_unr.stderr)
                self.assertNotIn("Traceback", res_unr.stderr)
                self.assertTrue(
                    "unreadable" in res_unr.stderr.lower() or "permission denied" in res_unr.stderr.lower(),
                    res_unr.stderr,
                )

                for bad_path, secret in (
                    (r"/Users/grace_secret\..\escape", "grace_secret"),
                    (r"C:\Users\henry_secret\..\escape", "henry_secret"),
                ):
                    res_t = _run([sys.executable, str(VERIFY_SYSEXT), bad_path])
                    self.assertEqual(res_t.returncode, 2, res_t.stderr)
                    self.assertNotIn("Traceback", res_t.stderr)
                    self.assertNotIn(secret, res_t.stderr)
                    self.assertIn("[REDACTED]", res_t.stderr)
            finally:
                os.chmod(unr_abi, 0o644)


if __name__ == "__main__":
    unittest.main()
