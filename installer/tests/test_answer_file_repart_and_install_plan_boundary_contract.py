#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only answer-file, repart_validate & install_plan fail-closed boundary contract test.

Verifies across installer/answer_file.py, installer/repart_validate.py, and
installer/install_plan.py:
  1. Fail-closed refusal of symlinks (including symlinks to regular files,
     dangling symlinks, and symlinked parent dirs) and /dev|/proc|/sys or '..'
     traversal paths without mutating sentinel targets.
  2. Dual-boot Windows ESP/partition preservation invariants (alongside
     preserves Windows boot, BitLocker/insufficient-space blocks fail-closed,
     replace mode never silently wipes Windows without confirm_erase_disk).
  3. Byte-for-byte dry-run determinism for repart layout planning, GPT image
     generation, and answer-file privacy-default validation.
  4. Strict MPL-2.0 SPDX headers and zero forbidden network imports.
"""

from __future__ import annotations

import ast
import hashlib
import json
import pathlib
import py_compile
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
INSTALLER_DIR = REPO_ROOT / "installer"
REPART_DIR = INSTALLER_DIR / "repart.d"

ANSWER_FILE_PY = INSTALLER_DIR / "answer_file.py"
REPART_VALIDATE_PY = INSTALLER_DIR / "repart_validate.py"
INSTALL_PLAN_PY = INSTALLER_DIR / "install_plan.py"

if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

import answer_file as af  # noqa: E402
import install_plan as ip  # noqa: E402
import repart_validate as rv  # noqa: E402

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "paramiko",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
        "urllib3",
    }
)


class TestAnswerFileRepartAndInstallPlanBoundaryContract(unittest.TestCase):
    def test_refuses_symlinks_and_system_path_traversals_across_all_three_modules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP_INTACT\n", encoding="utf-8")

            # 1. answer_file.read_safe_regular_text: symlinks & /dev|/proc|/sys + '..' traversal
            sym_reg = root / "sym-answer.toml"
            sym_reg.symlink_to(sentinel)
            sym_dangling = root / "dangling-answer.toml"
            sym_dangling.symlink_to(root / "does-not-exist.toml")
            trav_dev = root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "dev" / "null"
            trav_proc = root / "a" / "b" / ".." / ".." / ".." / ".." / ".." / ".." / "proc" / "self" / "cmdline"

            for bad in (
                sym_reg,
                sym_dangling,
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/self/cmdline"),
                trav_dev,
                trav_proc,
            ):
                with self.assertRaises(af.AnswerFileError, msg=f"answer_file must refuse {bad}"):
                    af.read_safe_regular_text(bad)

            # 2. repart_validate.assert_safe_temp_image_path: symlinks (even to regular file!), symlink parent, /dev|/proc|/sys
            sym_img = root / "sym-disk.img"
            sym_img.symlink_to(sentinel)
            sym_dangling_img = root / "dangling-disk.img"
            sym_dangling_img.symlink_to(root / "missing.img")
            real_dir = root / "real_dir"
            real_dir.mkdir()
            sym_parent = root / "sym_dir"
            sym_parent.symlink_to(real_dir)

            for bad in (
                sym_img,
                sym_dangling_img,
                sym_parent / "disk.img",
                pathlib.Path("/dev/null"),
                pathlib.Path("/proc/self/cmdline"),
                pathlib.Path("/sys/kernel"),
                trav_dev,
            ):
                with self.assertRaises(rv.UnsafeTargetError, msg=f"repart_validate must refuse {bad}"):
                    rv.assert_safe_temp_image_path(bad)

            # CLI check for repart_validate --dry-run-image against symlink & /dev traversal
            cli_sym = subprocess.run(
                [sys.executable, str(REPART_VALIDATE_PY), "--repart-dir", str(REPART_DIR), "--dry-run-image", str(sym_img)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(cli_sym.returncode, 0, cli_sym.stdout + cli_sym.stderr)

            # 3. install_plan.load_disk_fixture_json & _atomic_write_json
            sym_fixture = root / "sym-fixture.json"
            sym_fixture.symlink_to(sentinel)
            with self.assertRaises((rv.UnsafeTargetError, af.AnswerFileError, ip.InstallPlanError)):
                ip.load_disk_fixture_json(sym_fixture)
            with self.assertRaises((rv.UnsafeTargetError, af.AnswerFileError, ip.InstallPlanError)):
                ip.load_disk_fixture_json(trav_proc)

            with self.assertRaises(ip.InstallPlanError):
                ip._atomic_write_json(sym_parent, "boot_entries.json", {"ok": True})
            with self.assertRaises(ip.InstallPlanError):
                ip._atomic_write_json(pathlib.Path("/dev"), "boot_entries.json", {"ok": True})
            with self.assertRaises(ip.InstallPlanError):
                ip._atomic_write_json(trav_dev.parent, "boot_entries.json", {"ok": True})

            meta_dir = root / "meta"
            meta_dir.mkdir()
            sym_meta_target = meta_dir / "boot_entries.json"
            sym_meta_target.symlink_to(sentinel)
            with self.assertRaises(ip.InstallPlanError):
                ip._atomic_write_json(meta_dir, "boot_entries.json", {"ok": True})

            # Sentinel must remain completely untouched
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_INTACT\n")

    def test_dual_boot_windows_esp_and_partition_preservation_invariants(self) -> None:
        specs, load_errs = rv.load_repart_dir(REPART_DIR)
        self.assertEqual(load_errs, [])
        self.assertEqual(rv.validate_wcos_ab_invariants(specs), [])
        required_bytes = sum(s.size_min_bytes for s in specs) + 2 * rv.ALIGN_BYTES

        # 1. Dual-boot alongside with Windows ESP + NTFS + free space -> preserves Windows boot
        dual_fixture = ip.DiskFixture(
            total_bytes=512 * 1024**3,
            free_bytes=256 * 1024**3,
            partitions=(
                ip.DiskPartitionFixture(
                    name="EFI System",
                    fs_type="vfat",
                    size_bytes=260 * 1024**2,
                    windows_boot=True,
                ),
                ip.DiskPartitionFixture(
                    name="Windows",
                    fs_type="ntfs",
                    size_bytes=200 * 1024**3,
                    windows_boot=False,
                ),
            ),
        )
        ans_dual = af.AnswerConfig(install_type="alongside")
        res_dual = ip.evaluate_dual_boot_preflight(dual_fixture, ans_dual, required_bytes)
        self.assertTrue(res_dual.ok, res_dual.findings)
        self.assertTrue(res_dual.windows_detected)
        self.assertTrue(res_dual.windows_boot_preserved)

        # 2. Alongside with insufficient free space -> fails closed
        tight_fixture = ip.DiskFixture(
            total_bytes=128 * 1024**3,
            free_bytes=1 * 1024**3,
            partitions=dual_fixture.partitions,
        )
        res_tight = ip.evaluate_dual_boot_preflight(tight_fixture, ans_dual, required_bytes)
        self.assertFalse(res_tight.ok)
        self.assertTrue(res_tight.windows_detected)

        # 3. Alongside with BitLocker partition and no free space -> fails closed
        bitlocker_fixture = ip.DiskFixture(
            total_bytes=256 * 1024**3,
            free_bytes=0,
            partitions=(
                ip.DiskPartitionFixture(
                    name="EFI System",
                    fs_type="vfat",
                    size_bytes=260 * 1024**2,
                    windows_boot=True,
                ),
                ip.DiskPartitionFixture(
                    name="Windows BitLocker",
                    fs_type="bitlocker",
                    size_bytes=250 * 1024**3,
                    bitlocker=True,
                ),
            ),
        )
        res_bl = ip.evaluate_dual_boot_preflight(bitlocker_fixture, ans_dual, required_bytes)
        self.assertFalse(res_bl.ok)
        self.assertTrue(res_bl.windows_detected)
        self.assertTrue(res_bl.bitlocker_detected)

        # 4. Replace mode without confirm_erase_disk when Windows is present -> fails closed
        ans_replace_unconfirmed = af.AnswerConfig(install_type="replace_disk", confirm_erase_disk=False)
        res_replace_blocked = ip.evaluate_dual_boot_preflight(dual_fixture, ans_replace_unconfirmed, required_bytes)
        self.assertFalse(res_replace_blocked.ok)

    def test_dry_run_repart_gpt_and_answer_file_determinism(self) -> None:
        specs, load_errs = rv.load_repart_dir(REPART_DIR)
        self.assertEqual(load_errs, [])
        self.assertEqual(rv.validate_wcos_ab_invariants(specs), [])

        disk_bytes = 64 * 1024**3
        plan1 = rv.plan_layout(specs, disk_bytes)
        plan2 = rv.plan_layout(specs, disk_bytes)
        self.assertEqual(
            json.dumps(plan1.to_dict(), sort_keys=True),
            json.dumps(plan2.to_dict(), sort_keys=True),
        )

        with tempfile.TemporaryDirectory() as td:
            img1 = pathlib.Path(td) / "disk1.img"
            img2 = pathlib.Path(td) / "disk2.img"
            rv.write_dry_run_gpt(plan1, img1)
            rv.write_dry_run_gpt(plan2, img2)
            rv.verify_gpt_image(img1, expected_plan=plan1)
            rv.verify_gpt_image(img2, expected_plan=plan2)
            # First 64 KiB (MBR + primary GPT) and last 64 KiB (backup GPT) must be byte-identical
            for off in (0, disk_bytes - 65536):
                with img1.open("rb") as f1, img2.open("rb") as f2:
                    f1.seek(off)
                    f2.seek(off)
                    self.assertEqual(
                        hashlib.sha256(f1.read(65536)).hexdigest(),
                        hashlib.sha256(f2.read(65536)).hexdigest(),
                    )
            rv.verify_slot_reimage_isolation(plan1, img1)

        # Answer-file defaults determinism & offline/privacy defaults
        minimal = {
            "meta": {"schema_version": 1},
            "account": {
                "username": "wcosuser",
                "password_mode": "none",
                "acknowledge_no_password_warning": True,
            },
        }
        cfg1, errs1 = af.validate_answer_data(minimal, require_privacy_defaults=True)
        cfg2, errs2 = af.validate_answer_data(minimal, require_privacy_defaults=True)
        self.assertEqual(errs1, [])
        self.assertEqual(errs2, [])
        self.assertEqual(json.dumps(cfg1.to_dict(), sort_keys=True), json.dumps(cfg2.to_dict(), sort_keys=True))
        self.assertEqual(cfg1.theme, "aurora")
        self.assertFalse(cfg1.diagnostic_reports)
        self.assertFalse(cfg1.security_cloud_lookups)
        self.assertFalse(cfg1.security_sample_upload)
        self.assertFalse(cfg1.ads_and_promotions)
        self.assertEqual(cfg1.search_choice, "none")

    def test_spdx_py_compile_and_zero_network_ast(self) -> None:
        for path in (ANSWER_FILE_PY, REPART_VALIDATE_PY, INSTALL_PLAN_PY, pathlib.Path(__file__).resolve()):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], str(path))
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".", 1)[0], FORBIDDEN_NET_IMPORTS, str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_NET_IMPORTS, str(path))


if __name__ == "__main__":
    unittest.main()
