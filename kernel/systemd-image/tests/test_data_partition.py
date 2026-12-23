#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host-side unit tests for DN-0006 (WCOS_DATA=1 app-data partition) build wiring and guest scripts."""

import os
import pathlib
import re
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
IMG_DIR = ROOT / "kernel/systemd-image"
BUILD = IMG_DIR / "build-image.sh"
GUEST = IMG_DIR / "guest"
PROBLEM_TXT = ROOT / "shell/session/app-data-problem.txt"
DATA_UUID = "0fc63daf-0000-4000-8000-00000000da7a"


def run_build_dry_run(extra_env):
    env = os.environ.copy()
    env.update(extra_env)
    return subprocess.run(
        ["bash", str(BUILD), "--dry-run"],
        capture_output=True,
        text=True,
        env=env,
        cwd=ROOT,
    )


class TestDataPartition(unittest.TestCase):
    def test_dry_run_default_keeps_wcos_data_off(self):
        r = run_build_dry_run({"WCOS_WINE": "0", "WCOS_DESKTOP": "0"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("wcos_data=0", r.stdout)
        self.assertNotIn("data_uuid=", r.stdout)

    def test_dry_run_wcos_data_desktop_layout(self):
        r = run_build_dry_run({"WCOS_WINE": "1", "WCOS_DESKTOP": "1", "WCOS_DATA": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("wcos_data=1", r.stdout)
        self.assertIn("root_mb=1920", r.stdout)
        self.assertIn("data_mb=896", r.stdout)
        self.assertIn("total_mb=2946", r.stdout)
        self.assertIn(f"data_uuid={DATA_UUID}", r.stdout)

    def test_invalid_wcos_data_rejected(self):
        r = run_build_dry_run({"WCOS_DATA": "yes"})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("WCOS_DATA must be 0 or 1", r.stdout + r.stderr)

    def test_guest_units_and_dropins(self):
        mount_unit = (GUEST / "wcos-data-mount.service").read_text()
        self.assertIn("TimeoutStartSec=330", mount_unit)
        self.assertIn("OnFailure=wcos-data-problem.service", mount_unit)
        self.assertIn("Before=local-fs.target wcos-desktop.service wcos-open-gate.service", mount_unit)
        self.assertIn("ExecStart=/usr/libexec/wcos/wcos-data-mount", mount_unit)
        self.assertIn("ExecStop=/usr/libexec/wcos/wcos-data-umount", mount_unit)

        prob_unit = (GUEST / "wcos-data-problem.service").read_text()
        self.assertIn("TTYPath=/dev/tty1", prob_unit)
        self.assertIn("StandardInput=null", prob_unit)

        logind_drop = (GUEST / "10-wcos-privatetmp.conf").read_text()
        self.assertIn("PrivateTmp=disconnected", logind_drop)

        desk_drop = (GUEST / "10-wcos-desktop-data.conf").read_text()
        self.assertIn("Requires=wcos-data-mount.service", desk_drop)
        self.assertIn("After=wcos-data-mount.service wcos-open-gate.service", desk_drop)

    def test_mount_script_no_fsck_and_correct_options(self):
        script = (GUEST / "wcos-data-mount").read_text()
        # Shell condition: never run automatic fsck on the app-data partition.
        exec_lines = "\n".join(
            ln for ln in script.splitlines()
            if not ln.lstrip().startswith("#") and "log " not in ln
        )
        self.assertIsNone(re.search(r"\b(e2fsck|fsck)\b", exec_lines))
        self.assertIn("rw,nosuid,nodev", script)
        self.assertNotIn("noexec", exec_lines)
        self.assertIn(DATA_UUID, script)
        self.assertIn("WCOS-DATA:", script)

        umount_script = (GUEST / "wcos-data-umount").read_text()
        self.assertIn("systemctl stop wcos-desktop.service wcos.slice", umount_script)

    def test_mount_script_missing_device_logs_error_and_fails(self):
        with tempfile.TemporaryDirectory() as td:
            env = os.environ.copy()
            env.update({
                "WCOS_DATA_DEV_LINK": os.path.join(td, "missing-part"),
                "WCOS_DATA_WAIT_SECS": "0",
                "WCOS_DATA_ROOT": os.path.join(td, "data"),
            })
            r = subprocess.run(
                ["bash", str(GUEST / "wcos-data-mount")],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("WCOS-DATA: ERROR", r.stdout)

    def test_problem_script_prints_shell_message_verbatim(self):
        env = os.environ.copy()
        env["WCOS_DATA_PROBLEM_FILE"] = str(PROBLEM_TXT)
        r = subprocess.run(
            ["bash", str(GUEST / "wcos-data-problem")],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, PROBLEM_TXT.read_text())
        self.assertIn("WCOS-DATA: ERROR", r.stdout)


    def test_dry_run_ab_test_with_wcos_data_keeps_fixed_uuids(self):
        r = run_build_dry_run({"AB_TEST": "bootcheck", "WCOS_DATA": "1"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("wcos_data=1", r.stdout)
        self.assertIn(f"data_uuid={DATA_UUID}", r.stdout)

    def test_problem_script_fallback_when_file_missing(self):
        env = os.environ.copy()
        env["WCOS_DATA_PROBLEM_FILE"] = "/nonexistent/app-data-problem.txt"
        r = subprocess.run(
            ["bash", str(GUEST / "wcos-data-problem")],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WCOS can't open your files and apps", r.stdout)
        self.assertIn("WCOS-DATA: ERROR", r.stdout)

    def _make_stub_bin(self, td, log_path, *, mount_rc=0, mounted=False):
        b = os.path.join(td, "bin")
        os.makedirs(b, exist_ok=True)
        stubs = {
            "mountpoint": f"#!/bin/sh\necho \"mountpoint $*\" >> \"{log_path}\"\nexit {0 if mounted else 1}\n",
            "mount": f"#!/bin/sh\necho \"mount $*\" >> \"{log_path}\"\nexit {mount_rc}\n",
            "umount": f"#!/bin/sh\necho \"umount $*\" >> \"{log_path}\"\nexit 0\n",
            "systemctl": f"#!/bin/sh\necho \"systemctl $*\" >> \"{log_path}\"\nexit 0\n",
            "sfdisk": f"#!/bin/sh\necho \"sfdisk $*\" >> \"{log_path}\"\ncat >/dev/null\nexit 0\n",
            "partx": f"#!/bin/sh\necho \"partx $*\" >> \"{log_path}\"\nexit 0\n",
            "resize2fs": f"#!/bin/sh\necho \"resize2fs $*\" >> \"{log_path}\"\nexit 0\n",
            "install": f"#!/bin/sh\necho \"install $*\" >> \"{log_path}\"\nexit 0\n",
        }
        for name, body in stubs.items():
            p = os.path.join(b, name)
            with open(p, "w") as fh:
                fh.write(body)
            os.chmod(p, 0o755)
        return b

    def test_mount_script_damaged_partition_fails_closed_without_fsck_or_binds(self):
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "calls.log")
            b = self._make_stub_bin(td, log, mount_rc=32, mounted=False)
            dev = os.path.join(td, "vda3")
            open(dev, "w").close()
            env = os.environ.copy()
            env.update({
                "PATH": f"{b}:/usr/bin:/bin",
                "WCOS_DATA_DEV_LINK": dev,
                "WCOS_DATA_WAIT_SECS": "0",
                "WCOS_DATA_ROOT": os.path.join(td, "data"),
                "WCOS_DATA_SYS_BLOCK": os.path.join(td, "no-sys"),
            })
            r = subprocess.run(["bash", str(GUEST / "wcos-data-mount")], capture_output=True, text=True, env=env)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("WCOS-DATA: ERROR mount failed", r.stdout)
            calls = open(log).read()
            self.assertNotIn("mount --bind", calls)
            self.assertNotIn("install ", calls)
            self.assertNotIn("resize2fs", calls)

    def test_mount_script_grows_only_when_trailing_exceeds_64_mib_and_resizes_after_mount(self):
        with tempfile.TemporaryDirectory() as td:
            for label, trailing_mib, expect_grow in (("small", 32, False), ("large", 256, True)):
                sub = os.path.join(td, label)
                os.makedirs(sub)
                log = os.path.join(sub, "calls.log")
                b = self._make_stub_bin(sub, log, mount_rc=0, mounted=False)
                dev_dir = os.path.join(sub, "dev")
                sys_blk = os.path.join(sub, "sys")
                os.makedirs(os.path.join(dev_dir), exist_ok=True)
                os.makedirs(os.path.join(sys_blk, "vda", "vda3"), exist_ok=True)
                open(os.path.join(dev_dir, "vda"), "w").close()
                dev3 = os.path.join(dev_dir, "vda3")
                open(dev3, "w").close()
                # symlink vda3 in sys_blk root -> vda/vda3 so readlink -f "$sys_part/.." == vda
                os.symlink(os.path.join(sys_blk, "vda", "vda3"), os.path.join(sys_blk, "vda3"))
                start_s = 4196352
                size_s = 1835008
                disk_s = start_s + size_s + 34 + trailing_mib * 2048
                open(os.path.join(sys_blk, "vda", "size"), "w").write(f"{disk_s}\n")
                open(os.path.join(sys_blk, "vda", "vda3", "start"), "w").write(f"{start_s}\n")
                open(os.path.join(sys_blk, "vda", "vda3", "size"), "w").write(f"{size_s}\n")
                open(os.path.join(sys_blk, "vda", "vda3", "partition"), "w").write("3\n")
                env = os.environ.copy()
                env.update({
                    "PATH": f"{b}:/usr/bin:/bin",
                    "WCOS_DATA_DEV_LINK": dev3,
                    "WCOS_DATA_WAIT_SECS": "0",
                    "WCOS_DATA_ROOT": os.path.join(sub, "data"),
                    "WCOS_DATA_SYS_BLOCK": sys_blk,
                    "WCOS_DATA_DEV_DIR": dev_dir,
                    "WCOS_DATA_BIND_HOME": os.path.join(sub, "home"),
                    "WCOS_DATA_BIND_APP": os.path.join(sub, "app"),
                    "WCOS_DATA_BIND_TMP": os.path.join(sub, "tmp"),
                })
                r = subprocess.run(["bash", str(GUEST / "wcos-data-mount")], capture_output=True, text=True, env=env)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                calls = open(log).read().splitlines()
                if not expect_grow:
                    self.assertFalse(any(c.startswith("sfdisk ") for c in calls), calls)
                    self.assertFalse(any(c.startswith("resize2fs ") for c in calls), calls)
                else:
                    idx_sf = next(i for i, c in enumerate(calls) if c.startswith("sfdisk "))
                    idx_px = next(i for i, c in enumerate(calls) if c.startswith("partx "))
                    idx_mt = next(i for i, c in enumerate(calls) if c.startswith("mount -t ext4"))
                    idx_rs = next(i for i, c in enumerate(calls) if c.startswith("resize2fs "))
                    idx_bd = next(i for i, c in enumerate(calls) if c.startswith("mount --bind"))
                    self.assertLess(idx_sf, idx_px)
                    self.assertLess(idx_px, idx_mt)
                    self.assertLess(idx_mt, idx_rs)
                    self.assertLess(idx_rs, idx_bd)

    def test_umount_script_stops_desktop_and_apps_before_unmounting(self):
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "calls.log")
            b = self._make_stub_bin(td, log, mounted=True)
            env = os.environ.copy()
            env["PATH"] = f"{b}:/usr/bin:/bin"
            r = subprocess.run(["bash", str(GUEST / "wcos-data-umount")], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stderr)
            calls = open(log).read().splitlines()
            self.assertEqual(calls[0], "systemctl stop wcos-desktop.service wcos.slice")
            umounts = [c for c in calls if c.startswith("umount ")]
            self.assertEqual(umounts, [
                "umount /home",
                "umount /var/lib/wcos-app",
                "umount /var/tmp",
                "umount /var/wcos-data",
            ])


if __name__ == "__main__":
    unittest.main()
