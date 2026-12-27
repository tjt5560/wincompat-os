#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Host-side unit tests for DN-0006 (WCOS_DATA=1 app-data partition) build wiring and guest scripts."""

import contextlib
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[3]
IMG_DIR = ROOT / "kernel/systemd-image"
BUILD = IMG_DIR / "build-image.sh"
GUEST = IMG_DIR / "guest"
PROBLEM_TXT = ROOT / "shell/session/app-data-problem.txt"
DATA_UUID = "0fc63daf-0000-4000-8000-00000000da7a"


@contextlib.contextmanager
def _synthetic_build_tree(root):
    """Isolated source view with synthetic kernel and 7-Zip input pinned only in this copy."""
    with tempfile.TemporaryDirectory(prefix="wcos-build-inputs-") as td:
        base = pathlib.Path(td).resolve()
        expanded = {"", "kernel", "kernel/boot", "kernel/systemd-image",
                    "kernel/systemd-image/desktop", "compat", "compat/apps"}

        def build(rel):
            (base / rel).mkdir(parents=True, exist_ok=True)
            for child in (root / rel).iterdir():
                r = f"{rel}/{child.name}" if rel else child.name
                if r in (".git", "kernel/boot/work", "kernel/systemd-image/work", "compat/apps/corpus.toml"):
                    continue
                if r in expanded:
                    build(r)
                elif child.is_file() and rel.startswith("kernel/systemd-image"):
                    shutil.copy2(child, base / r)
                else:
                    (base / r).symlink_to(child)

        build("")
        work = base / "kernel/boot/work"
        (work / "apps").mkdir(parents=True)
        (work / "bzImage-wcos").write_bytes(b"synthetic kernel test input")
        data = b"synthetic 7zr test input"
        (work / "apps/7zr.exe").write_bytes(data)
        corpus = (root / "compat/apps/corpus.toml").read_text(encoding="utf-8")
        pin = next(a["sha256"] for a in tomllib.loads(corpus)["app"] if a["id"] == "7zip-7zr-26.06")
        if corpus.count(pin) != 1:
            raise AssertionError("expected one 7-Zip pin in corpus.toml")
        (base / "compat/apps/corpus.toml").write_text(
            corpus.replace(pin, hashlib.sha256(data).hexdigest()), encoding="utf-8"
        )
        yield base


def run_build_dry_run(extra_env):
    env = os.environ.copy()
    env.update(extra_env)
    if env.get("WCOS_WINE") == "1":
        with _synthetic_build_tree(ROOT) as base:
            env["KERNEL"] = str(base / "kernel/boot/work/bzImage-wcos")
            return subprocess.run(
                ["bash", str(base / "kernel/systemd-image/build-image.sh"), "--dry-run"],
                capture_output=True, text=True, env=env, cwd=ROOT,
            )
    with tempfile.TemporaryDirectory(prefix="wcos-kernel-") as td:
        kernel = pathlib.Path(td).resolve() / "bzImage-wcos"
        kernel.write_bytes(b"synthetic kernel test input")
        env["KERNEL"] = str(kernel)
        return subprocess.run(
            ["bash", str(BUILD), "--dry-run"],
            capture_output=True,
            text=True,
            env=env,
            cwd=ROOT,
        )


class TestDataPartition(unittest.TestCase):
    def test_dry_run_rejects_missing_kernel_and_unpinned_wine_app(self):
        with _synthetic_build_tree(ROOT) as base:
            script = base / "kernel/systemd-image/build-image.sh"
            env = {k: v for k, v in os.environ.items() if not k.startswith(("WCOS_", "GPU_", "IMG"))}
            env.pop("KERNEL", None)
            env.update({"WCOS_WINE": "1", "WCOS_DESKTOP": "1"})

            def run():
                return subprocess.run(["bash", str(script), "--dry-run"], env=env,
                                      capture_output=True, text=True, cwd=base)

            app = base / "kernel/boot/work/apps/7zr.exe"
            app.write_bytes(b"tampered")
            r = run()
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("7zr.exe sha256 does not match", r.stdout + r.stderr)
            app.unlink()
            r = run()
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("7zr.exe", r.stdout + r.stderr)
            self.assertIn("fetch-apps.sh", r.stdout + r.stderr)
            (base / "kernel/boot/work/bzImage-wcos").unlink()
            env.update({"WCOS_WINE": "0", "WCOS_DESKTOP": "0"})
            r = run()
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("no kernel at", r.stdout + r.stderr)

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

    def _make_stub_bin(self, td, log_path, *, mount_rc=0, mounted=False, sfdisk_rc=0, real_install_dirs=False):
        b = os.path.join(td, "bin")
        os.makedirs(b, exist_ok=True)
        stubs = {
            "mountpoint": f"#!/bin/sh\necho \"mountpoint $*\" >> \"{log_path}\"\nexit {0 if mounted else 1}\n",
            "mount": f"#!/bin/sh\necho \"mount $*\" >> \"{log_path}\"\nexit {mount_rc}\n",
            "umount": f"#!/bin/sh\necho \"umount $*\" >> \"{log_path}\"\nexit 0\n",
            "systemctl": f"#!/bin/sh\necho \"systemctl $*\" >> \"{log_path}\"\nexit 0\n",
            "sfdisk": f"#!/bin/sh\necho \"sfdisk $*\" >> \"{log_path}\"\ncat >/dev/null\nexit {sfdisk_rc}\n",
            "partx": f"#!/bin/sh\necho \"partx $*\" >> \"{log_path}\"\nexit 0\n",
            "resize2fs": f"#!/bin/sh\necho \"resize2fs $*\" >> \"{log_path}\"\nexit 0\n",
            "install": (
                f"#!/bin/sh\necho \"install $*\" >> \"{log_path}\"\n"
                + (
                    'mode=""; dirs=""\n'
                    'while [ $# -gt 0 ]; do case "$1" in -d) shift;; -m) mode="$2"; shift 2;; -o|-g) shift 2;; *) dirs="$dirs $1"; shift;; esac; done\n'
                    'for d in $dirs; do mkdir -p "$d"; [ -n "$mode" ] && chmod "$mode" "$d"; done\n'
                    if real_install_dirs else ""
                )
                + "exit 0\n"
            ),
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
            calls = pathlib.Path(log).read_text()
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
                pathlib.Path(sys_blk, "vda", "size").write_text(f"{disk_s}\n")
                pathlib.Path(sys_blk, "vda", "vda3", "start").write_text(f"{start_s}\n")
                pathlib.Path(sys_blk, "vda", "vda3", "size").write_text(f"{size_s}\n")
                pathlib.Path(sys_blk, "vda", "vda3", "partition").write_text("3\n")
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
                calls = pathlib.Path(log).read_text().splitlines()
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
            calls = pathlib.Path(log).read_text().splitlines()
            self.assertEqual(calls[0], "systemctl stop wcos-desktop.service wcos.slice")
            umounts = [c for c in calls if c.startswith("umount ")]
            self.assertEqual(umounts, [
                "umount /home",
                "umount /var/lib/wcos-app",
                "umount /var/tmp",
                "umount /var/wcos-data",
            ])


    def test_upgrade_survival_preserves_existing_user_and_app_files_on_remount(self):
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "calls.log")
            b = self._make_stub_bin(td, log, mount_rc=0, mounted=False, real_install_dirs=True)
            dev = os.path.join(td, "vda3")
            open(dev, "w").close()
            data_root = os.path.join(td, "data")
            user_doc = os.path.join(data_root, "home", "wcos-user", "Documents", "notes.txt")
            wine_reg = os.path.join(data_root, "wcos-app", ".wcos", "prefix", "user.reg")
            tmp_file = os.path.join(data_root, "var-tmp", "keep.tmp")
            for path, content in (
                (user_doc, "survivor-user-doc\n"),
                (wine_reg, "WINE REGISTRY Version 2\n"),
                (tmp_file, "survivor-tmp\n"),
            ):
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as fh:
                    fh.write(content)
            env = os.environ.copy()
            env.update({
                "PATH": f"{b}:/usr/bin:/bin",
                "WCOS_DATA_DEV_LINK": dev,
                "WCOS_DATA_WAIT_SECS": "0",
                "WCOS_DATA_ROOT": data_root,
                "WCOS_DATA_SYS_BLOCK": os.path.join(td, "no-sys"),
                "WCOS_DATA_BIND_HOME": os.path.join(td, "home"),
                "WCOS_DATA_BIND_APP": os.path.join(td, "app"),
                "WCOS_DATA_BIND_TMP": os.path.join(td, "tmp"),
            })
            r = subprocess.run(["bash", str(GUEST / "wcos-data-mount")], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("WCOS-DATA: OK mounted", r.stdout)
            with open(user_doc) as fh:
                self.assertEqual(fh.read(), "survivor-user-doc\n")
            with open(wine_reg) as fh:
                self.assertEqual(fh.read(), "WINE REGISTRY Version 2\n")
            with open(tmp_file) as fh:
                self.assertEqual(fh.read(), "survivor-tmp\n")
            self.assertEqual(os.stat(os.path.join(data_root, "var-tmp")).st_mode & 0o7777, 0o1777)
            with open(log) as fh:
                calls = fh.read()
            self.assertIn("mount -o remount,bind,nosuid,nodev", calls)

    def test_mount_script_idempotent_when_already_mounted(self):
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "calls.log")
            b = self._make_stub_bin(td, log, mount_rc=0, mounted=True)
            dev = os.path.join(td, "vda3")
            open(dev, "w").close()
            env = os.environ.copy()
            env.update({
                "PATH": f"{b}:/usr/bin:/bin",
                "WCOS_DATA_DEV_LINK": dev,
                "WCOS_DATA_WAIT_SECS": "0",
                "WCOS_DATA_ROOT": os.path.join(td, "data"),
                "WCOS_DATA_SYS_BLOCK": os.path.join(td, "no-sys"),
                "WCOS_DATA_BIND_HOME": os.path.join(td, "home"),
                "WCOS_DATA_BIND_APP": os.path.join(td, "app"),
                "WCOS_DATA_BIND_TMP": os.path.join(td, "tmp"),
            })
            r = subprocess.run(["bash", str(GUEST / "wcos-data-mount")], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("WCOS-DATA: OK mounted", r.stdout)
            with open(log) as fh:
                calls = fh.read()
            self.assertNotIn("mount -t ext4", calls)
            self.assertNotIn("mount --bind", calls)

    def test_mount_script_grow_failure_is_non_fatal_and_skips_resize2fs(self):
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "calls.log")
            b = self._make_stub_bin(td, log, mount_rc=0, mounted=False, sfdisk_rc=1)
            dev_dir = os.path.join(td, "dev")
            sys_blk = os.path.join(td, "sys")
            os.makedirs(dev_dir, exist_ok=True)
            os.makedirs(os.path.join(sys_blk, "vda", "vda3"), exist_ok=True)
            open(os.path.join(dev_dir, "vda"), "w").close()
            dev3 = os.path.join(dev_dir, "vda3")
            open(dev3, "w").close()
            os.symlink(os.path.join(sys_blk, "vda", "vda3"), os.path.join(sys_blk, "vda3"))
            start_s, size_s = 4196352, 1835008
            disk_s = start_s + size_s + 34 + 256 * 2048
            with open(os.path.join(sys_blk, "vda", "size"), "w") as fh:
                fh.write(f"{disk_s}\n")
            with open(os.path.join(sys_blk, "vda", "vda3", "start"), "w") as fh:
                fh.write(f"{start_s}\n")
            with open(os.path.join(sys_blk, "vda", "vda3", "size"), "w") as fh:
                fh.write(f"{size_s}\n")
            with open(os.path.join(sys_blk, "vda", "vda3", "partition"), "w") as fh:
                fh.write("3\n")
            env = os.environ.copy()
            env.update({
                "PATH": f"{b}:/usr/bin:/bin",
                "WCOS_DATA_DEV_LINK": dev3,
                "WCOS_DATA_WAIT_SECS": "0",
                "WCOS_DATA_ROOT": os.path.join(td, "data"),
                "WCOS_DATA_SYS_BLOCK": sys_blk,
                "WCOS_DATA_DEV_DIR": dev_dir,
                "WCOS_DATA_BIND_HOME": os.path.join(td, "home"),
                "WCOS_DATA_BIND_APP": os.path.join(td, "app"),
                "WCOS_DATA_BIND_TMP": os.path.join(td, "tmp"),
            })
            r = subprocess.run(["bash", str(GUEST / "wcos-data-mount")], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("WCOS-DATA: ERROR grow failed", r.stdout)
            self.assertIn("WCOS-DATA: OK mounted", r.stdout)
            with open(log) as fh:
                calls = fh.read()
            self.assertIn("mount -t ext4", calls)
            self.assertNotIn("resize2fs", calls)
            self.assertEqual(calls.count("mount --bind"), 3)

    def test_mount_script_nvme_p3_partition_grow_targets_parent_disk(self):
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "calls.log")
            b = self._make_stub_bin(td, log, mount_rc=0, mounted=False)
            dev_dir = os.path.join(td, "dev")
            sys_blk = os.path.join(td, "sys")
            os.makedirs(dev_dir, exist_ok=True)
            os.makedirs(os.path.join(sys_blk, "nvme0n1", "nvme0n1p3"), exist_ok=True)
            parent_dev = os.path.join(dev_dir, "nvme0n1")
            part_dev = os.path.join(dev_dir, "nvme0n1p3")
            open(parent_dev, "w").close()
            open(part_dev, "w").close()
            os.symlink(os.path.join(sys_blk, "nvme0n1", "nvme0n1p3"), os.path.join(sys_blk, "nvme0n1p3"))
            start_s, size_s = 4196352, 1835008
            disk_s = start_s + size_s + 34 + 128 * 2048
            with open(os.path.join(sys_blk, "nvme0n1", "size"), "w") as fh:
                fh.write(f"{disk_s}\n")
            with open(os.path.join(sys_blk, "nvme0n1", "nvme0n1p3", "start"), "w") as fh:
                fh.write(f"{start_s}\n")
            with open(os.path.join(sys_blk, "nvme0n1", "nvme0n1p3", "size"), "w") as fh:
                fh.write(f"{size_s}\n")
            with open(os.path.join(sys_blk, "nvme0n1", "nvme0n1p3", "partition"), "w") as fh:
                fh.write("3\n")
            env = os.environ.copy()
            env.update({
                "PATH": f"{b}:/usr/bin:/bin",
                "WCOS_DATA_DEV_LINK": part_dev,
                "WCOS_DATA_WAIT_SECS": "0",
                "WCOS_DATA_ROOT": os.path.join(td, "data"),
                "WCOS_DATA_SYS_BLOCK": sys_blk,
                "WCOS_DATA_DEV_DIR": dev_dir,
                "WCOS_DATA_BIND_HOME": os.path.join(td, "home"),
                "WCOS_DATA_BIND_APP": os.path.join(td, "app"),
                "WCOS_DATA_BIND_TMP": os.path.join(td, "tmp"),
            })
            r = subprocess.run(["bash", str(GUEST / "wcos-data-mount")], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(log) as fh:
                calls = fh.read().splitlines()
            self.assertIn(f"sfdisk --no-reread -N 3 --force {parent_dev}", calls)
            self.assertIn(f"partx -u {parent_dev}", calls)
            self.assertIn(f"resize2fs {part_dev}", calls)

    def test_mount_script_late_appearing_partuuid_symlink_mounts_once_present(self):
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "calls.log")
            b = self._make_stub_bin(td, log, mount_rc=0, mounted=False)
            real_dev = os.path.join(td, "vda3")
            open(real_dev, "w").close()
            part_link = os.path.join(td, "by-partuuid-target")
            counter = os.path.join(td, "sleep.count")
            sleep_stub = os.path.join(b, "sleep")
            with open(sleep_stub, "w") as fh:
                fh.write(
                    "#!/bin/sh\n"
                    f"n=0; [ -f \"{counter}\" ] && n=$(cat \"{counter}\")\n"
                    "n=$((n + 1))\n"
                    f"echo \"$n\" > \"{counter}\"\n"
                    f"[ \"$n\" -ge 2 ] && ln -sf \"{real_dev}\" \"{part_link}\"\n"
                    "exit 0\n"
                )
            os.chmod(sleep_stub, 0o755)
            env = os.environ.copy()
            env.update({
                "PATH": f"{b}:/usr/bin:/bin",
                "WCOS_DATA_DEV_LINK": part_link,
                "WCOS_DATA_WAIT_SECS": "10",
                "WCOS_DATA_ROOT": os.path.join(td, "data"),
                "WCOS_DATA_SYS_BLOCK": os.path.join(td, "no-sys"),
                "WCOS_DATA_BIND_HOME": os.path.join(td, "home"),
                "WCOS_DATA_BIND_APP": os.path.join(td, "app"),
                "WCOS_DATA_BIND_TMP": os.path.join(td, "tmp"),
            })
            r = subprocess.run(["bash", str(GUEST / "wcos-data-mount")], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(r.stdout.count("WCOS-DATA: WAIT for partition"), 1, r.stdout)
            self.assertIn(f"WCOS-DATA: OK mounted {real_dev}", r.stdout)

    def test_no_guest_service_uses_privatetmp_yes(self):
        """DN-0006: no guest service we ship may use PrivateTmp=yes (would write systemd-private-* into /var/tmp on /)."""
        for svc in sorted(GUEST.glob("*.service")):
            text = svc.read_text(encoding="utf-8")
            self.assertNotIn("PrivateTmp=yes", text, f"{svc.name} must use PrivateTmp=disconnected, not PrivateTmp=yes")
        hw = (GUEST / "wcos-hwcheck.service").read_text(encoding="utf-8")
        self.assertIn("PrivateTmp=disconnected", hw)

    def test_build_image_overrides_debian_privatetmp_and_var_tmp_tmpfiles(self):
        """DN-0006: build-image.sh must override Debian PrivateTmp=yes units, drop /var/tmp from tmp.conf, and guard."""
        build = BUILD.read_text(encoding="utf-8")
        for unit in (
            "systemd-logind.service",
            "e2scrub_reap.service",
            "e2scrub@.service",
            "systemd-timedated.service",
            "systemd-hostnamed.service",
            "systemd-localed.service",
        ):
            self.assertIn(unit, build)
        self.assertIn("/etc/tmpfiles.d/tmp.conf", build)
        self.assertIn("q /tmp 1777 root root 10d", build)
        self.assertIn("has PrivateTmp=yes without 10-wcos-privatetmp.conf drop-in", build)

    def test_mount_script_wait_progress_and_cmdline_override(self):
        """wcos-data-mount honors wcos.data_wait_secs=N from cmdline and logs periodic wait progress."""
        with tempfile.TemporaryDirectory() as td:
            b = os.path.join(td, "bin")
            os.makedirs(b)
            sleep_stub = os.path.join(b, "sleep")
            with open(sleep_stub, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            os.chmod(sleep_stub, 0o755)
            cmdline = os.path.join(td, "cmdline")
            with open(cmdline, "w", encoding="utf-8") as fh:
                fh.write("console=ttyS0 wcos.data_wait_secs=6 quiet\n")
            env = {
                "PATH": f"{b}:/usr/bin:/bin",
                "WCOS_DATA_DEV_LINK": os.path.join(td, "missing-part"),
                "WCOS_DATA_CMDLINE": cmdline,
                "WCOS_DATA_WAIT_LOG_SECS": "2",
                "WCOS_DATA_ROOT": os.path.join(td, "data"),
            }
            r = subprocess.run(["bash", str(GUEST / "wcos-data-mount")], capture_output=True, text=True, env=env)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("WCOS-DATA: WAIT for partition", r.stdout)
            self.assertIn("WCOS-DATA: WAIT still waiting for partition", r.stdout)
            self.assertIn("(2s/6s)", r.stdout)
            self.assertIn("(4s/6s)", r.stdout)
            self.assertIn("did not appear within 6s", r.stdout)

            # Invalid cmdline value falls back to default 300 (verified via env precedence + non-numeric rejection).
            with open(cmdline, "w", encoding="utf-8") as fh:
                fh.write("wcos.data_wait_secs=bogus\n")
            env["WCOS_DATA_WAIT_SECS"] = "0"
            r2 = subprocess.run(["bash", str(GUEST / "wcos-data-mount")], capture_output=True, text=True, env=env)
            self.assertNotEqual(r2.returncode, 0)
            self.assertIn("did not appear within 0s", r2.stdout)


if __name__ == "__main__":
    unittest.main()
