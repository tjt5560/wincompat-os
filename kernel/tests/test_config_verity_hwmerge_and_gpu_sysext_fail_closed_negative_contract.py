#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract test for:
  - kernel/config/check_verity_sig.py
  - kernel/config/merge_hardware_config.py
  - kernel/sysext/build-gpu-sysext.py
  - kernel/sysext/verify-gpu-sysext.py
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECK_VERITY = REPO_ROOT / "kernel" / "config" / "check_verity_sig.py"
MERGE_HW = REPO_ROOT / "kernel" / "config" / "merge_hardware_config.py"
BUILD_SYSEXT = REPO_ROOT / "kernel" / "sysext" / "build-gpu-sysext.py"
VERIFY_SYSEXT = REPO_ROOT / "kernel" / "sysext" / "verify-gpu-sysext.py"
BASE_WCOS_CFG = REPO_ROOT / "kernel" / "config" / "wcos.config"
HW_CFG_DIR = REPO_ROOT / "kernel" / "config" / "hardware"


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "LANG": "C",
    }


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class TestConfigAndSysextFailClosedContract(unittest.TestCase):
    def setUp(self) -> None:
        self.assertNotEqual(os.geteuid(), 0, "Contract test must run non-root")

    def test_check_verity_sig_fail_closed_and_positive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-vsig-neg-") as td:
            root = Path(td)
            good_frag = root / "force.config"
            good_frag.write_text(
                "CONFIG_MD=y\n"
                "CONFIG_BLK_DEV_DM=y\n"
                "CONFIG_DM_VERITY=y\n"
                "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG=y\n"
                "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE=y\n"
                "CONFIG_SECONDARY_TRUSTED_KEYRING=y\n",
                encoding="utf-8",
            )
            kconfig = root / "Kconfig"
            kconfig.write_text("config DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE\n\tbool\n", encoding="utf-8")

            # Missing args, unknown flag, empty/ctrl/traversal/proc, missing, dir, symlink, symlink ancestor, non-dir ancestor, FIFO, unreadable, bad UTF-8
            self.assertEqual(_run_py(CHECK_VERITY).returncode, 2)
            self.assertEqual(_run_py(CHECK_VERITY, "--bogus").returncode, 2)
            self.assertEqual(_run_py(CHECK_VERITY, "   ").returncode, 2)
            self.assertEqual(_run_py(CHECK_VERITY, "bad\nfrag").returncode, 2)
            self.assertEqual(_run_py(CHECK_VERITY, str(root) + "/../etc/hosts").returncode, 2)
            self.assertEqual(_run_py(CHECK_VERITY, "/proc/self/cmdline").returncode, 2)
            self.assertEqual(_run_py(CHECK_VERITY, str(root / "missing.config")).returncode, 2)
            self.assertEqual(_run_py(CHECK_VERITY, str(root)).returncode, 2)

            sym_frag = root / "sym.config"
            sym_frag.symlink_to(good_frag)
            self.assertEqual(_run_py(CHECK_VERITY, str(sym_frag)).returncode, 2)

            real_sub = root / "sub"
            real_sub.mkdir()
            (real_sub / "a.config").write_text("CONFIG_X=y\n", encoding="utf-8")
            sym_sub = root / "sym_sub"
            sym_sub.symlink_to(real_sub)
            self.assertEqual(_run_py(CHECK_VERITY, str(sym_sub / "a.config")).returncode, 2)
            self.assertEqual(_run_py(CHECK_VERITY, str(good_frag / "child.config")).returncode, 2)

            fifo_frag = root / "frag.fifo"
            os.mkfifo(fifo_frag)
            self.assertEqual(_run_py(CHECK_VERITY, str(fifo_frag)).returncode, 2)

            unreadable = root / "no_read.config"
            unreadable.write_text("CONFIG_X=y\n", encoding="utf-8")
            unreadable.chmod(0o000)
            try:
                self.assertEqual(_run_py(CHECK_VERITY, str(unreadable)).returncode, 2)
            finally:
                unreadable.chmod(0o600)

            bad_utf8 = root / "bad.bin"
            bad_utf8.write_bytes(b"\xff\xfe\xfd")
            self.assertEqual(_run_py(CHECK_VERITY, str(bad_utf8)).returncode, 2)

            sym_kc = root / "sym_kc"
            sym_kc.symlink_to(kconfig)
            self.assertEqual(_run_py(CHECK_VERITY, "--kconfig", str(sym_kc), str(good_frag)).returncode, 2)
            self.assertEqual(_run_py(CHECK_VERITY, "--resolved", str(sym_frag), str(good_frag)).returncode, 2)

            # Policy refusal (rc=1): missing SIG/DM_VERITY or missing kconfig symbol
            incomplete = root / "incomplete.config"
            incomplete.write_text("CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE=y\n", encoding="utf-8")
            self.assertEqual(_run_py(CHECK_VERITY, str(incomplete)).returncode, 1)

            empty_kc = root / "empty_kc"
            empty_kc.write_text("config OTHER_OPT\n", encoding="utf-8")
            self.assertEqual(_run_py(CHECK_VERITY, "--kconfig", str(empty_kc), str(good_frag)).returncode, 1)

            # Positive pass (rc=0)
            ok = _run_py(CHECK_VERITY, "--kconfig", str(kconfig), "--resolved", str(good_frag), str(good_frag))
            self.assertEqual(ok.returncode, 0, ok.stderr)

    def test_merge_hardware_config_fail_closed_and_positive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwm-neg-") as td:
            root = Path(td)
            plain_file = root / "plain.txt"
            plain_file.write_text("x", encoding="utf-8")

            # Missing mode, mutually exclusive mode, unknown flag
            self.assertEqual(_run_py(MERGE_HW).returncode, 2)
            self.assertEqual(_run_py(MERGE_HW, "--list", "--check").returncode, 2)
            self.assertEqual(_run_py(MERGE_HW, "--bogus").returncode, 2)

            # Missing/regular-file/symlink/non-dir-ancestor --hardware-dir
            self.assertEqual(_run_py(MERGE_HW, "--list", "--hardware-dir", str(root / "missing")).returncode, 2)
            self.assertEqual(_run_py(MERGE_HW, "--list", "--hardware-dir", str(plain_file)).returncode, 2)
            self.assertEqual(_run_py(MERGE_HW, "--list", "--hardware-dir", str(plain_file / "sub")).returncode, 2)
            sym_hw = root / "sym_hw"
            sym_hw.symlink_to(HW_CFG_DIR)
            self.assertEqual(_run_py(MERGE_HW, "--list", "--hardware-dir", str(sym_hw)).returncode, 2)

            # Bad --base (directory, symlink, traversal, /proc) & unknown --fragments
            self.assertEqual(_run_py(MERGE_HW, "--check", "--base", str(root)).returncode, 2)
            sym_base = root / "sym_base"
            sym_base.symlink_to(BASE_WCOS_CFG)
            self.assertEqual(_run_py(MERGE_HW, "--check", "--base", str(sym_base)).returncode, 2)
            self.assertEqual(_run_py(MERGE_HW, "--check", "--base", "/proc/self/cmdline").returncode, 2)
            self.assertEqual(_run_py(MERGE_HW, "--list", "--fragments", "../evil").returncode, 2)

            # --merge without --out, --out == --base, symlink --out, directory --out, read-only parent --out
            self.assertEqual(_run_py(MERGE_HW, "--merge").returncode, 2)
            self.assertEqual(_run_py(MERGE_HW, "--merge", "--out", str(BASE_WCOS_CFG)).returncode, 2)
            sym_out = root / "sym_out.config"
            sym_out.symlink_to(plain_file)
            self.assertEqual(_run_py(MERGE_HW, "--merge", "--out", str(sym_out)).returncode, 2)
            self.assertEqual(_run_py(MERGE_HW, "--merge", "--out", str(root)).returncode, 2)
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            ro_dir.chmod(0o500)
            try:
                self.assertEqual(_run_py(MERGE_HW, "--merge", "--out", str(ro_dir / "merged.config")).returncode, 2)
            finally:
                ro_dir.chmod(0o700)

            # Policy failures (rc=1): protected built-in override & nouveau != m
            bad_hw = root / "bad_hw"
            bad_hw.mkdir()
            (bad_hw / "01-bad.config").write_text(
                "# CONFIG_SECCOMP_FILTER is not set\nCONFIG_DRM_NOUVEAU=y\n",
                encoding="utf-8",
            )
            self.assertEqual(_run_py(MERGE_HW, "--check", "--hardware-dir", str(bad_hw)).returncode, 1)

            # Positive: real repo wcos.config + hardware/ merges cleanly into temp file
            merged_out = root / "merged.config"
            ok = _run_py(MERGE_HW, "--merge", "--json", "--out", str(merged_out))
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(stat.S_IMODE(merged_out.stat().st_mode), 0o600)
            self.assertTrue(json.loads(ok.stdout)["ok"])

    def test_build_and_verify_gpu_sysext_fail_closed_and_positive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sysext-neg-") as td:
            root = Path(td)
            mods_dir = root / "mods"
            mods_dir.mkdir()
            for mod in ("nvidia", "nvidia-modeset", "nvidia-drm", "nvidia-uvm"):
                (mods_dir / f"{mod}.ko.zst").write_bytes(f"stub-{mod}".encode("utf-8"))
            abi_file = root / "Module.symvers"
            abi_file.write_text("0x12345678\tsymbol_a\tvmlinux\tEXPORT_SYMBOL\n", encoding="utf-8")
            expected_abi = hashlib.sha256(abi_file.read_bytes()).hexdigest()
            plain_file = root / "plain.txt"
            plain_file.write_text("x", encoding="utf-8")
            out_dir = root / "out"
            out_dir.mkdir()

            base_cmd = [
                "--branch", "nvidia-open",
                "--driver-version", "580.95.05",
                "--kernel-release", "7.3.9-wcos",
                "--modules-dir", str(mods_dir),
                "--abi-file", str(abi_file),
                "--format", "dir",
            ]

            # Build negative checks: unsupported branch, bad token, bad modules-dir, bad userspace-dir, bad abi-file, bad output-dir
            self.assertEqual(_run_py(BUILD_SYSEXT, "--bogus").returncode, 2)
            self.assertEqual(
                _run_py(BUILD_SYSEXT, "--branch", "nvidia-340", "--driver-version", "340.1", "--kernel-release", "7.3.9-wcos", "--modules-dir", str(mods_dir), "--output-dir", str(out_dir), "--format", "dir").returncode,
                2,
            )
            self.assertEqual(
                _run_py(BUILD_SYSEXT, "--branch", "nvidia-open", "--driver-version", "../evil", "--kernel-release", "7.3.9-wcos", "--modules-dir", str(mods_dir), "--output-dir", str(out_dir), "--format", "dir").returncode,
                2,
            )
            self.assertEqual(
                _run_py(BUILD_SYSEXT, *base_cmd, "--userspace-dir", str(plain_file), "--output-dir", str(out_dir)).returncode,
                2,
            )
            self.assertEqual(
                _run_py(BUILD_SYSEXT, *base_cmd, "--output-dir", "/").returncode,
                2,
            )
            self.assertEqual(
                _run_py(BUILD_SYSEXT, *base_cmd, "--output-dir", str(plain_file)).returncode,
                2,
            )
            sym_out = root / "sym_out"
            sym_out.symlink_to(out_dir)
            self.assertEqual(
                _run_py(BUILD_SYSEXT, *base_cmd, "--output-dir", str(sym_out)).returncode,
                2,
            )
            ro_out = root / "ro_out"
            ro_out.mkdir()
            ro_out.chmod(0o500)
            try:
                self.assertEqual(
                    _run_py(BUILD_SYSEXT, *base_cmd, "--output-dir", str(ro_out)).returncode,
                    2,
                )
            finally:
                ro_out.chmod(0o700)

            # Symlink target stage_dir refused before overwriting
            stage_name = "wcos-nvidia-open-580.95.05-7.3.9-wcos"
            sym_stage_parent = root / "sym_stage_parent"
            sym_stage_parent.mkdir()
            (sym_stage_parent / stage_name).symlink_to(out_dir)
            self.assertEqual(
                _run_py(BUILD_SYSEXT, *base_cmd, "--output-dir", str(sym_stage_parent)).returncode,
                2,
            )

            # Positive build (--format dir)
            built = _run_py(BUILD_SYSEXT, *base_cmd, "--output-dir", str(out_dir), "--json")
            self.assertEqual(built.returncode, 0, built.stderr)
            built_info = json.loads(built.stdout)
            artifact = Path(built_info["artifact_path"])
            self.assertTrue(artifact.is_dir())

            # Verify negative CLI checks: missing args, unknown flag, bad hex ABI, conflicting ABI flags, ctrl char, symlink/traversal artifact
            self.assertEqual(_run_py(VERIFY_SYSEXT).returncode, 2)
            self.assertEqual(_run_py(VERIFY_SYSEXT, "--bogus").returncode, 2)
            self.assertEqual(_run_py(VERIFY_SYSEXT, str(artifact), "--expected-abi-sha256", "xyz").returncode, 2)
            self.assertEqual(
                _run_py(VERIFY_SYSEXT, str(artifact), "--expected-abi-sha256", expected_abi, "--abi-file", str(abi_file)).returncode,
                2,
            )
            self.assertEqual(_run_py(VERIFY_SYSEXT, str(artifact), "--expected-kernel-release", "7.3.9\nbad").returncode, 2)
            sym_art = root / "sym_art"
            sym_art.symlink_to(artifact)
            self.assertEqual(_run_py(VERIFY_SYSEXT, str(sym_art)).returncode, 2)
            self.assertEqual(_run_py(VERIFY_SYSEXT, str(plain_file / "art")).returncode, 2)
            self.assertEqual(_run_py(VERIFY_SYSEXT, "/proc/self").returncode, 2)

            # Positive verify with uppercase hex ABI
            ok_ver = _run_py(
                VERIFY_SYSEXT,
                str(artifact),
                "--expected-kernel-release", "7.3.9-wcos",
                "--expected-branch", "nvidia-open",
                "--expected-abi-sha256", expected_abi.upper(),
                "--json",
            )
            self.assertEqual(ok_ver.returncode, 0, ok_ver.stderr)
            self.assertEqual(json.loads(ok_ver.stdout)["status"], "pass")

            # Mismatch checks fail closed (rc=1)
            self.assertEqual(
                _run_py(VERIFY_SYSEXT, str(artifact), "--expected-kernel-release", "9.9.9-wrong").returncode,
                1,
            )

            # Symlink module directory inside staged sysext must fail closed (rc=1)
            tampered_sym = root / "tampered_sym"
            shutil.copytree(artifact, tampered_sym)
            mod_rel = tampered_sym / "usr/lib/modules/7.3.9-wcos/updates/wcos-gpu"
            ext_mods = root / "ext_mods"
            shutil.move(str(mod_rel), str(ext_mods))
            mod_rel.symlink_to(ext_mods)
            self.assertEqual(_run_py(VERIFY_SYSEXT, str(tampered_sym)).returncode, 1)

            # Non-string value in files_sha256 must fail closed (rc=1), not crash
            tampered_json = root / "tampered_json"
            shutil.copytree(artifact, tampered_json)
            man_path = tampered_json / f"usr/share/wcos-gpu/{stage_name}.manifest.json"
            man_data = json.loads(man_path.read_text(encoding="utf-8"))
            man_data["files_sha256"]["usr/lib/modprobe.d/60-wcos-nvidia.conf"] = 12345
            man_path.write_text(json.dumps(man_data), encoding="utf-8")
            self.assertEqual(_run_py(VERIFY_SYSEXT, str(tampered_json)).returncode, 1)


if __name__ == "__main__":
    unittest.main()
