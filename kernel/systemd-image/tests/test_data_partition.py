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
        self.assertNotIn("noexec", script.split("# 3)")[1])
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


if __name__ == "__main__":
    unittest.main()
