#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 WCOS contributors
"""Cross-script bare-metal Live USB / offline fail-closed strict-parity contract
for kernel/config/ and kernel/preview/ (host-only, zero network, zero QEMU)."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
CFG = REPO / "kernel" / "config"
PREV = REPO / "kernel" / "preview"

CHECK_VERITY = CFG / "check_verity_sig.py"
MERGE_HW = CFG / "merge_hardware_config.py"
CHECK_TEST_ONLY = PREV / "check_test_only.py"
GEN_NOTES = PREV / "generate-release-notes.sh"
PKG_PREVIEW = PREV / "package-vm-preview.sh"
RUN_VM_SH = PREV / "run-wcos-vm.sh"
RUN_VM_PS1 = PREV / "run-wcos-vm.ps1"
VERIFY_REL = PREV / "verify-preview-release.sh"


def _run_py(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )


def _run_sh(
    script: Path,
    args: list[str],
    *,
    env_extra: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        ["bash", str(script), *args],
        text=True,
        capture_output=True,
        env=env,
        timeout=30,
        check=False,
    )


class TestKernelConfigAndPreviewStaticParity(unittest.TestCase):
    def test_spdx_syntax_and_helpers_across_all_scripts(self) -> None:
        all_scripts = [
            CHECK_VERITY,
            MERGE_HW,
            CHECK_TEST_ONLY,
            GEN_NOTES,
            PKG_PREVIEW,
            RUN_VM_SH,
            RUN_VM_PS1,
            VERIFY_REL,
        ]
        for p in all_scripts:
            with self.subTest(script=str(p.relative_to(REPO))):
                text = p.read_text(encoding="utf-8")
                m = re.search(r"SPDX-License-Identifier:\s*(\S+)", text[:300])
                self.assertIsNotNone(m, f"missing SPDX in {p.name}")
                assert m is not None
                self.assertEqual(m.group(1), "MPL-2.0")
                if p.suffix == ".sh":
                    self.assertIn("set -euo pipefail", text[:2500])
                    for helper in (
                        "_scrub_path()",
                        "_reject_readonly_dir()",
                        "_reject_unreadable_file()",
                        "_reject_unsafe_path()",
                    ):
                        self.assertIn(helper, text, f"{p.name} missing {helper}")
                    self.assertNotIn("&& break", text, f"{p.name} has unsafe && break under set -e")
                    res = subprocess.run(
                        ["bash", "-n", str(p)],
                        text=True,
                        capture_output=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                elif p.suffix == ".ps1":
                    self.assertEqual(text.count("{"), text.count("}"))


class TestKernelConfigScriptsFailClosed(unittest.TestCase):
    def test_check_verity_sig_unreadable_symlink_fifo_and_pii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            f = tdp / "frag.config"
            f.write_text("CONFIG_DM_VERITY=y\n", encoding="utf-8")
            os.chmod(f, 0o000)
            try:
                r = _run_py(CHECK_VERITY, [str(f)])
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertTrue("unreadable" in r.stderr.lower() or "permission denied" in r.stderr.lower(), r.stderr)
                self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(f, 0o600)

            link = tdp / "link.config"
            link.symlink_to(f)
            fifo = tdp / "fifo.config"
            os.mkfifo(fifo)
            for bad in (link, fifo):
                r = _run_py(CHECK_VERITY, [str(bad)])
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn("Traceback", r.stderr)

            for pii_path, token in (
                ("/Users/alice_cfg_secret/../frag.config", "alice_cfg_secret"),
                ("C:\\Users\\bob_cfg_secret\\..\\frag.config", "bob_cfg_secret"),
            ):
                r = _run_py(CHECK_VERITY, [pii_path])
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn(token, r.stderr)
                self.assertNotIn("Traceback", r.stderr)

    def test_merge_hardware_config_readonly_unreadable_and_pii(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ro_dir = tdp / "ro_out"
            ro_dir.mkdir()
            os.chmod(ro_dir, 0o555)
            try:
                r = _run_py(MERGE_HW, ["--merge", "--out", str(ro_dir / "merged.config")])
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn("read-only", r.stderr.lower())
                self.assertEqual(list(ro_dir.iterdir()), [])
                self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(ro_dir, 0o755)

            base = tdp / "base.config"
            base.write_text("CONFIG_BINFMT_ELF=y\n", encoding="utf-8")
            os.chmod(base, 0o000)
            try:
                r_u = _run_py(MERGE_HW, ["--base", str(base), "--check"])
                self.assertIn(r_u.returncode, (1, 2), r_u.stderr)
                self.assertTrue("unreadable" in r_u.stderr.lower() or "permission denied" in r_u.stderr.lower(), r_u.stderr)
                self.assertNotIn("Traceback", r_u.stderr)
            finally:
                os.chmod(base, 0o600)

            r_pii = _run_py(
                MERGE_HW,
                ["--merge", "--out", "C:\\Users\\carol_cfg_secret\\..\\merged.config"],
            )
            self.assertEqual(r_pii.returncode, 2, r_pii.stderr)
            self.assertNotIn("carol_cfg_secret", r_pii.stderr)
            self.assertNotIn("Traceback", r_pii.stderr)


class TestKernelPreviewScriptsFailClosed(unittest.TestCase):
    def test_check_test_only_unreadable_and_windows_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / "disk.img"
            img.write_bytes(b"\x00" * 4096)
            os.chmod(img, 0o000)
            try:
                r = _run_py(CHECK_TEST_ONLY, [str(img)])
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertTrue("unreadable" in r.stderr.lower() or "permission denied" in r.stderr.lower(), r.stderr)
                self.assertNotIn("Traceback", r.stderr)
            finally:
                os.chmod(img, 0o600)

            r_pii = _run_py(CHECK_TEST_ONLY, ["C:\\Users\\dave_prev_secret\\..\\disk.img"])
            self.assertEqual(r_pii.returncode, 2, r_pii.stderr)
            self.assertNotIn("dave_prev_secret", r_pii.stderr)
            self.assertNotIn("Traceback", r_pii.stderr)

    def test_preview_sh_scripts_readonly_unreadable_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ro_dir = tdp / "ro_dir"
            ro_dir.mkdir()
            unr = tdp / "unreadable.bin"
            unr.write_bytes(b"data")
            good_img = tdp / "img.raw"
            good_img.write_bytes(b"\x00" * 4096)
            os.chmod(ro_dir, 0o555)
            os.chmod(unr, 0o000)
            try:
                # generate-release-notes.sh: read-only --output and unreadable archive
                r1 = _run_sh(GEN_NOTES, ["--output", str(ro_dir / "NOTES.md"), str(tdp / "a.tar.gz")])
                self.assertEqual(r1.returncode, 2, r1.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])

                r2 = _run_sh(GEN_NOTES, [str(unr)])
                self.assertEqual(r2.returncode, 2, r2.stderr)
                self.assertIn("unreadable", r2.stderr.lower())

                # package-vm-preview.sh: read-only --out-dir and unreadable --image
                r3 = _run_sh(PKG_PREVIEW, ["--out-dir", str(ro_dir), "--image", str(good_img)])
                self.assertEqual(r3.returncode, 2, r3.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])

                r4 = _run_sh(PKG_PREVIEW, ["--dry-run", "--image", str(unr)])
                self.assertEqual(r4.returncode, 2, r4.stderr)
                self.assertIn("unreadable", r4.stderr.lower())

                # run-wcos-vm.sh: read-only --persist and unreadable image
                r5 = _run_sh(RUN_VM_SH, ["--persist", str(ro_dir), str(tdp / "disk.qcow2")])
                self.assertEqual(r5.returncode, 2, r5.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])

                r6 = _run_sh(RUN_VM_SH, ["--skip-verify", str(unr)])
                self.assertEqual(r6.returncode, 2, r6.stderr)
                self.assertIn("unreadable", r6.stderr.lower())

                # verify-preview-release.sh: unreadable target
                r7 = _run_sh(VERIFY_REL, [str(unr)])
                self.assertEqual(r7.returncode, 2, r7.stderr)
                self.assertIn("unreadable", r7.stderr.lower())
            finally:
                os.chmod(ro_dir, 0o755)
                os.chmod(unr, 0o600)

            for script, args in (
                (GEN_NOTES, ["/Users/eve_prev_secret/../a.tar.gz"]),
                (PKG_PREVIEW, ["--image", "C:\\Users\\frank_prev_secret\\..\\img.raw"]),
                (RUN_VM_SH, ["/Users/grace_prev_secret/../disk.qcow2"]),
                (VERIFY_REL, ["C:\\Users\\heidi_prev_secret\\..\\bundle.tar.gz"]),
            ):
                r = _run_sh(script, args)
                self.assertEqual(r.returncode, 2, f"{script.name}: {r.stderr}")
                self.assertNotIn("_prev_secret", r.stderr)


if __name__ == "__main__":
    unittest.main()
