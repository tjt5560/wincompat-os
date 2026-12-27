#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Offline System Check contract for A/B NVIDIA driver readiness, using synthetic files."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel" / "systemd-image" / "wcos_ab_rollback.py"
CHECK = ROOT / "kernel" / "systemd-image" / "wcos_system_check.py"
BUILDER = ROOT / "kernel" / "sysext" / "build-gpu-sysext.py"
UUIDS = {
    "a": "4f68bce3-0000-4000-8000-0000000000a1",
    "b": "4f68bce3-0000-4000-8000-0000000000b2",
}
OLD = "7.3.9-wcos"
NEW = "7.3.10-wcos"
NVIDIA = "modprobe.blacklist=nouveau nvidia_drm.modeset=1 nvidia_drm.fbdev=1"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path.name}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


AB = load("wcos_ab_readiness_contract", CLI)
BUILD = load("wcos_gpu_builder_readiness_contract", BUILDER)
SC = load("wcos_system_check_readiness_contract", CHECK)


def snapshot(root: Path) -> dict:
    out = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            out[rel] = ("link", os.readlink(p))
        elif p.is_file():
            out[rel] = ("file", p.read_bytes())
        else:
            out[rel] = ("dir", None)
    return out


class SystemCheckAbDriverReadinessContract(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.esp = self.root / "efi"
        self.entries = self.esp / "loader" / "entries"
        self.entries.mkdir(parents=True)
        self.state = self.root / "state" / "rollback.json"
        (self.esp / "loader" / "loader.conf").write_text(
            "default wcos-a.conf\ntimeout 3\neditor no\n", encoding="utf-8"
        )
        for slot, version in (("a", 2), ("b", 1)):
            (self.esp / f"bzImage-{slot}").write_bytes(f"synthetic kernel {slot}".encode())
            extra = f" {NVIDIA}" if slot == "a" else ""
            (self.entries / f"wcos-{slot}.conf").write_text(
                f"title WCOS Slot {slot.upper()}\nversion {version}\nsort-key wcos\n"
                f"linux /bzImage-{slot}\noptions root=PARTUUID={UUIDS[slot]} ro quiet{extra}\n",
                encoding="utf-8",
            )
        self.proc = self.root / "proc"
        self.sysfs = self.root / "sys"
        self.dev = self.root / "dev"
        self.fw = self.root / "firmware"
        self.out = self.root / "reports"
        for directory in (self.proc, self.sysfs, self.dev, self.fw, self.out):
            directory.mkdir()
        (self.proc / "cmdline").write_text(f"root=PARTUUID={UUIDS['a']} ro quiet {NVIDIA}\n", encoding="utf-8")
        (self.proc / "meminfo").write_text("MemTotal:       8388608 kB\n", encoding="utf-8")
        (self.proc / "modules").write_text("", encoding="utf-8")
        self.counter = 0
        self.active = self.make_extension(OLD)

    def make_extension(self, kernel: str, branch: str = "nvidia-open", abi: Path | None = None) -> Path:
        self.counter += 1
        base = self.root / f"fixture-{self.counter}"
        base.mkdir()
        modules = {}
        for stem in ("nvidia", "nvidia-modeset", "nvidia-drm", "nvidia-uvm"):
            p = base / f"{stem}.ko"
            p.write_bytes(f"synthetic {stem} {kernel} {branch}".encode())
            modules[stem] = p
        stage = base / "stage"
        name, _ = BUILD.stage_sysext_tree(
            stage,
            branch=branch,
            driver_version="580.1",
            kernel_release=kernel,
            modules=modules,
            userspace_dir=None,
            abi_file=abi,
            os_id="wcos",
            os_version="0.1",
            arch="x86-64",
        )
        final = base / name
        stage.rename(final)
        return final

    def manifest(self, ext: Path) -> Path:
        return ext / "usr" / "share" / "wcos-gpu" / f"{ext.name}.manifest.json"

    def pin(self, ext: Path) -> str:
        return hashlib.sha256(self.manifest(ext).read_bytes()).hexdigest()

    def update(self, ext: Path | None = None, **kw):
        args = dict(
            new_kernel_release=NEW,
            explicit_slot="a",
            active_extension=self.active,
            state_file=self.state,
        )
        if ext is not None:
            args.update(driver_extension=ext, driver_sha256=self.pin(ext))
        args.update(kw)
        return AB.arm_update(self.esp, **args)

    def entry(self, slot: str) -> Path:
        matches = list(self.entries.glob(f"wcos-{slot}*.conf"))
        self.assertEqual(len(matches), 1, matches)
        return matches[0]

    def options(self, slot: str) -> list[str]:
        return AB._parse_bls(self.entry(slot))["options"].split()

    def set_options(self, slot: str, options: str) -> None:
        p = self.entry(slot)
        lines = p.read_text(encoding="utf-8").splitlines()
        p.write_text(
            "\n".join(f"options {options}" if line.startswith("options ") else line for line in lines) + "\n",
            encoding="utf-8",
        )

    def inspect(self, **kw):
        args = dict(proc_root=self.proc, esp_dir=self.esp, active_extension=self.active)
        args.update(kw)
        return SC.inspect_ab_driver_readiness(**args)

    def stage(self, branch="nvidia-open"):
        ext = self.make_extension(NEW, branch)
        ok, result = self.update(ext)
        self.assertTrue(ok, result)
        return next((self.esp / "wcos-gpu" / "b").glob(f"*/{ext.name}"))

    def assert_not_ready(self, result):
        self.assertEqual(result["status"], "warn", result)
        self.assertFalse(result["verified"], result)
        self.assertTrue(result["remediation"], result)

    def run_report(self, **kw):
        args = dict(
            out_dir=self.out,
            usb_mounts=(),
            timestamp_utc="20261227T100000Z",
            sysfs_root=self.sysfs,
            proc_root=self.proc,
            dev_root=self.dev,
            firmware_root=self.fw,
            allow_live_dmesg=False,
            esp_dir=self.esp,
            ab_active_extension=self.active,
        )
        args.update(kw)
        return SC.run_system_check(**args)

    def test_staged_matching_driver_is_verified_without_writes(self):
        staged = self.stage()
        before = snapshot(self.root)
        result = self.inspect()
        self.assertEqual(result["status"], "pass", result)
        self.assertEqual(result["readiness"], "verified")
        self.assertTrue(result["verified"])
        self.assertEqual((result["active_slot"], result["inactive_slot"]), ("a", "b"))
        self.assertEqual(result["kernel_release"], NEW)
        self.assertEqual(result["extension"], staged.name)
        self.assertIsNone(result["remediation"])
        self.assertEqual(snapshot(self.root), before)

    def test_missing_driver_reports_both_recovery_choices(self):
        before = snapshot(self.root)
        result = self.inspect()
        self.assert_not_ready(result)
        self.assertIn("wait for a driver update", result["remediation"])
        self.assertIn("nouveau", result["remediation"])
        self.assertEqual(snapshot(self.root), before)

    def test_tampered_and_missing_driver_files_are_rejected(self):
        staged = self.stage()
        module = next(staged.rglob("nvidia.ko*"))
        original = module.read_bytes()
        module.write_bytes(b"changed synthetic module")
        self.assert_not_ready(self.inspect())
        module.write_bytes(original)
        self.assertTrue(self.inspect()["verified"])
        module.unlink()
        self.assert_not_ready(self.inspect())

    def test_corrupt_missing_and_symlinked_records_are_rejected(self):
        self.stage()
        record = self.esp / "loader" / "wcos-gpu-b.json"
        original = record.read_bytes()
        record.write_text("{broken", encoding="utf-8")
        self.assert_not_ready(self.inspect())
        record.unlink()
        self.assert_not_ready(self.inspect())
        saved = self.root / "saved-record.json"
        saved.write_bytes(original)
        record.symlink_to(saved)
        self.assert_not_ready(self.inspect())

    def test_kernel_and_branch_mismatches_are_rejected(self):
        self.stage()
        self.assert_not_ready(self.inspect(active_extension=None, active_driver="nvidia-580"))
        entry = self.entry("b")
        entry.write_text(
            entry.read_text(encoding="utf-8").replace(f"wcos.kernel_release={NEW}", f"wcos.kernel_release={OLD}"),
            encoding="utf-8",
        )
        self.assert_not_ready(self.inspect())

    def test_candidate_update_uses_existing_verification(self):
        good = self.make_extension(NEW)
        wrong_kernel = self.make_extension(OLD)
        wrong_branch = self.make_extension(NEW, "nvidia-580")
        before = snapshot(self.root)
        result = self.inspect(
            new_kernel_release=NEW, driver_extension=good, driver_sha256=self.pin(good)
        )
        self.assertEqual(result["mode"], "candidate")
        self.assertTrue(result["verified"], result)
        for ext, pin in (
            (good, None),
            (good, "0" * 64),
            (wrong_kernel, self.pin(wrong_kernel)),
            (wrong_branch, self.pin(wrong_branch)),
            (self.root / "missing", "0" * 64),
        ):
            with self.subTest(extension=ext.parent.name, pin=pin):
                self.assert_not_ready(
                    self.inspect(new_kernel_release=NEW, driver_extension=ext, driver_sha256=pin)
                )
        self.assert_not_ready(self.inspect(new_kernel_release=NEW))
        self.assert_not_ready(self.inspect(driver_extension=good, driver_sha256=self.pin(good)))
        self.assert_not_ready(
            self.inspect(
                new_kernel_release=NEW,
                driver_extension=good,
                driver_sha256=self.pin(good),
                new_kernel_abi_sha256="1" * 64,
            )
        )
        self.assertEqual(snapshot(self.root), before)

    def test_candidate_does_not_fall_back_to_previous_staged_driver(self):
        self.stage()
        self.assertTrue(self.inspect()["verified"])
        self.assert_not_ready(self.inspect(new_kernel_release="7.3.11-wcos"))

    def test_nouveau_does_not_require_nvidia_extension(self):
        self.set_options("a", f"root=PARTUUID={UUIDS['a']} ro quiet")
        (self.proc / "cmdline").write_text(f"root=PARTUUID={UUIDS['a']} ro quiet\n", encoding="utf-8")
        result = self.inspect(active_extension=None)
        self.assertEqual(result["status"], "pass", result)
        self.assertEqual(result["readiness"], "not_required")
        self.assertFalse(result["verified"])
        self.assertIsNone(result["remediation"])
        candidate = self.inspect(active_extension=None, new_kernel_release=NEW)
        self.assertEqual(candidate["readiness"], "not_required", candidate)

    def test_unknown_and_conflicting_active_slots_fail_closed(self):
        self.stage()
        self.assert_not_ready(self.inspect(active_slot="b"))
        (self.proc / "cmdline").write_text("ro quiet\n", encoding="utf-8")
        result = self.inspect()
        self.assert_not_ready(result)
        self.assertEqual(result["readiness"], "unknown")
        self.assertTrue(self.inspect(active_slot="a")["verified"])

    def test_unidentified_active_nvidia_branch_is_not_ready(self):
        self.stage()
        result = self.inspect(active_extension=None)
        self.assert_not_ready(result)
        self.assertEqual(result["active_driver"], "nvidia-unknown")

    def test_duplicate_or_unbootable_inactive_slot_is_rejected(self):
        self.stage()
        entry = self.entry("b")
        duplicate = self.entries / "wcos-b.conf"
        duplicate.write_bytes(entry.read_bytes())
        self.assert_not_ready(self.inspect())
        duplicate.unlink()
        entry.rename(self.entries / "wcos-b+0-3.conf")
        self.assert_not_ready(self.inspect())

    def test_reverse_slots_check_previous_driver(self):
        self.stage()
        (self.proc / "cmdline").write_text(
            " ".join(self.options("b")) + "\n", encoding="utf-8"
        )
        # The original active slot used NVIDIA before managed driver records existed.
        self.assert_not_ready(self.inspect(active_extension=None))

        # Switching back to nouveau on the other slot is reported as recorded.
        ok, result = AB.arm_update(
            self.esp,
            new_kernel_release=OLD,
            explicit_slot="b",
            choice="nouveau",
            state_file=self.state,
        )
        self.assertTrue(ok, result)
        self.assert_not_ready(self.inspect(active_extension=None))

        old = self.make_extension(OLD)
        ok, result = AB.arm_update(
            self.esp,
            new_kernel_release=OLD,
            explicit_slot="b",
            driver_extension=old,
            driver_sha256=self.pin(old),
            state_file=self.state,
        )
        self.assertTrue(ok, result)
        reverse = self.inspect(active_extension=None)
        self.assertTrue(reverse["verified"], reverse)
        self.assertEqual((reverse["active_slot"], reverse["inactive_slot"]), ("b", "a"))

    def test_report_and_summary_include_readiness_and_remediation(self):
        missing = self.run_report()
        report = missing["report"]
        section = report["details"]["ab_driver_readiness"]
        self.assert_not_ready(section)
        self.assertIn(
            {"subsystem": "gpu", "severity": "warn", "hint": section["remediation"]},
            report["remediation_hints"],
        )
        bundle = Path(missing["bundle_dir"])
        summary = (bundle / "summary.txt").read_text(encoding="utf-8")
        self.assertIn("A/B Driver Readiness:", summary)
        self.assertIn(section["remediation"], summary)

        self.stage()
        before = snapshot(self.esp)
        ready = self.run_report()["report"]
        self.assertTrue(ready["details"]["ab_driver_readiness"]["verified"])
        self.assertNotIn(
            section["remediation"], [hint["hint"] for hint in ready["remediation_hints"]]
        )
        self.assertEqual(snapshot(self.esp), before)

    def test_synthetic_run_does_not_inspect_host_boot_partition(self):
        (self.proc / "cmdline").write_text("ro quiet\n", encoding="utf-8")
        report = self.run_report(esp_dir=None, ab_active_extension=None)["report"]
        section = report["details"]["ab_driver_readiness"]
        self.assertEqual(section["status"], "skip")
        self.assertFalse(section["verified"])
        self.assertIsNone(section["remediation"])

    def test_unsafe_boot_partition_is_reported_without_private_paths(self):
        link = self.root / "linked-efi"
        link.symlink_to(self.esp, target_is_directory=True)
        result = self.inspect(esp_dir=link)
        self.assert_not_ready(result)
        missing = self.inspect(esp_dir=self.root / "absent")
        self.assert_not_ready(missing)
        self.assertNotIn(str(self.root), json.dumps([result, missing]))
        with self.assertRaises(SC.SystemCheckError):
            self.run_report(out_dir=self.esp)

    def test_cli_writes_candidate_readiness(self):
        ext = self.make_extension(NEW)
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        cmd = [
            sys.executable, str(CHECK),
            "--out-dir", str(self.out),
            "--sysfs-root", str(self.sysfs),
            "--proc-root", str(self.proc),
            "--dev-root", str(self.dev),
            "--firmware-root", str(self.fw),
            "--no-live-dmesg",
            "--esp-dir", str(self.esp),
            "--ab-active-extension", str(self.active),
            "--ab-new-kernel-release", NEW,
            "--ab-driver-extension", str(ext),
            "--ab-driver-sha256", self.pin(ext),
            "--json",
        ]
        before = snapshot(self.esp)
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, env=env, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["details"]["ab_driver_readiness"]["verified"], report)
        self.assertEqual(snapshot(self.esp), before)
        refused = subprocess.run(
            [sys.executable, str(CHECK), "--esp-dir=", "--quiet"],
            capture_output=True, text=True, check=False, env=env, timeout=30,
        )
        self.assertEqual(refused.returncode, 2)


if __name__ == "__main__":
    unittest.main()
