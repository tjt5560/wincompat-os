#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Offline A/B update contract for NVIDIA driver extensions, using synthetic files."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel" / "systemd-image" / "wcos_ab_rollback.py"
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


AB = load("wcos_ab_nvidia_update_contract", CLI)
BUILD = load("wcos_gpu_builder_update_contract", BUILDER)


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


class AbNvidiaDriverUpdateContract(unittest.TestCase):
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

    def assert_blocked(self, ext: Path | None = None, **kw) -> dict:
        before = snapshot(self.root)
        ok, result = self.update(ext, **kw)
        self.assertFalse(ok, result)
        self.assertEqual(result["status"], "blocked")
        self.assertFalse(result["armed"])
        self.assertEqual(
            [c["label"] for c in result["choices"]],
            ["Wait for driver update", "Switch back to `nouveau` and upgrade now"],
        )
        self.assertEqual(snapshot(self.root), before)
        return result

    def cli(self, *args: str, slot: str = "a") -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            [
                sys.executable, str(CLI), "--esp-dir", str(self.esp),
                "--state-file", str(self.state),
                "--cmdline", f"root=PARTUUID={UUIDS[slot]} ro quiet",
                "--json", *args,
            ],
            capture_output=True, text=True, check=False, env=env,
        )

    def test_matching_driver_is_staged_before_three_try_boot(self) -> None:
        new = self.make_extension(NEW)
        previous = self.entry("a").read_bytes()
        active_before = snapshot(self.active)
        ok, result = self.update(new)
        self.assertTrue(ok, result)
        self.assertTrue(result["armed"])
        self.assertEqual(self.entry("b").name, "wcos-b+3.conf")
        self.assertEqual(AB._parse_bls(self.entry("b"))["version"], "3")
        self.assertEqual(AB._read_loader_default(self.esp), "wcos-*")
        opts = self.options("b")
        for token in (*NVIDIA.split(), "wcos.gpu_driver=nvidia-open", f"wcos.gpu_extension={new.name}"):
            self.assertIn(token, opts)
        staged = list((self.esp / "wcos-gpu" / "b").glob(f"*/{new.name}"))
        self.assertEqual(len(staged), 1)
        self.assertEqual(snapshot(staged[0]), snapshot(new))
        self.assertEqual(self.entry("a").read_bytes(), previous)
        self.assertEqual(snapshot(self.active), active_before)

    def test_missing_driver_blocks_and_wait_changes_nothing(self) -> None:
        self.assert_blocked()
        self.assert_blocked(driver_extension=self.root / "wcos-nvidia-missing", driver_sha256="0" * 64)
        new = self.make_extension(NEW)
        self.assert_blocked(new, choice="wait")

    def test_wrong_kernel_branch_and_unpinned_driver_block(self) -> None:
        self.assert_blocked(self.make_extension(OLD))
        self.assert_blocked(self.make_extension(NEW, branch="nvidia-580"))
        new = self.make_extension(NEW)
        self.assert_blocked(new, driver_sha256=None)
        self.assert_blocked(new, driver_sha256="0" * 64)

    def test_tampered_missing_and_unlisted_files_block(self) -> None:
        new = self.make_extension(NEW)
        module = new / "usr" / "lib" / "modules" / NEW / "updates" / "wcos-gpu" / "nvidia.ko"
        original = module.read_bytes()
        module.write_bytes(b"tampered")
        self.assert_blocked(new)
        module.unlink()
        self.assert_blocked(new)
        module.write_bytes(original)

        extra = new / "usr" / "unlisted"
        extra.write_bytes(b"unlisted")
        self.assert_blocked(new)
        extra.unlink()

        manifest_path = self.manifest(new)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        del manifest["files_sha256"][module.relative_to(new).as_posix()]
        module.unlink()
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        self.assert_blocked(new)

    def test_manifest_must_cover_required_modules(self) -> None:
        new = self.make_extension(NEW)
        manifest_path = self.manifest(new)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        del manifest["files_sha256"][f"usr/lib/modules/{NEW}/updates/wcos-gpu/nvidia-drm.ko"]
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        self.assert_blocked(new)

    def test_symlink_in_driver_blocks(self) -> None:
        new = self.make_extension(NEW)
        (new / "usr" / "link").symlink_to(self.active)
        self.assert_blocked(new)

    def test_kernel_abi_must_match_when_supplied(self) -> None:
        abi = self.root / "abi"
        abi.write_bytes(b"synthetic abi")
        new = self.make_extension(NEW, abi=abi)
        self.assert_blocked(new, new_kernel_abi_sha256="1" * 64)
        ok, result = self.update(new, new_kernel_abi_sha256=hashlib.sha256(abi.read_bytes()).hexdigest())
        self.assertTrue(ok, result)

    def test_explicit_nouveau_switch_preserves_previous_nvidia_slot(self) -> None:
        self.set_options(
            "b",
            f"root=PARTUUID={UUIDS['b']} ro modprobe.blacklist=foo,nouveau "
            "nvidia_drm.modeset=1 nvidia_drm.fbdev=1",
        )
        previous = self.entry("a").read_bytes()
        ok, result = self.update(choice="nouveau")
        self.assertTrue(ok, result)
        opts = self.options("b")
        self.assertIn("wcos.gpu_driver=nouveau", opts)
        self.assertIn("modprobe.blacklist=foo", opts)
        self.assertNotIn("nvidia_drm.modeset=1", opts)
        self.assertNotIn("nvidia_drm.fbdev=1", opts)
        self.assertEqual(self.entry("a").read_bytes(), previous)

        ok, rollback = AB.arm_rollback(self.esp, self.state, explicit_slot="b")
        self.assertTrue(ok, rollback)
        self.assertEqual(AB._read_loader_default(self.esp), "wcos-a.conf")
        for token in NVIDIA.split():
            self.assertIn(token, self.options("a"))
        self.assertTrue(self.active.is_dir())

    def test_successive_updates_and_rollback_keep_each_slots_driver(self) -> None:
        store = self.root / "driver-store"
        new = self.make_extension(NEW)
        ok, result = self.update(new, driver_store=store)
        self.assertTrue(ok, result)
        b_store = snapshot(store / "b")
        b_record = (self.esp / "loader" / "wcos-gpu-b.json").read_bytes()
        b_options = self.options("b")

        third_kernel = "7.3.11-wcos"
        third = self.make_extension(third_kernel)
        ok, result = self.update(
            third, explicit_slot="b", active_extension=None,
            new_kernel_release=third_kernel, driver_store=store,
        )
        self.assertTrue(ok, result)
        self.assertEqual(snapshot(store / "b"), b_store)

        ok, rollback = AB.arm_rollback(self.esp, self.state, explicit_slot="a")
        self.assertTrue(ok, rollback)
        self.assertEqual(rollback["receipt"]["to_driver"]["driver"], "nvidia-open")
        self.assertEqual(rollback["receipt"]["to_driver"]["kernel_release"], NEW)
        self.assertEqual(rollback["receipt"]["to_driver"]["sha256"], self.pin(new))
        self.assertEqual(AB._read_loader_default(self.esp), "wcos-b+3.conf")
        self.assertEqual(self.options("b"), b_options)
        self.assertEqual(snapshot(store / "b"), b_store)
        self.assertEqual((self.esp / "loader" / "wcos-gpu-b.json").read_bytes(), b_record)

    def test_rollback_to_nouveau_does_not_copy_new_nvidia_driver(self) -> None:
        new = self.make_extension(NEW)
        ok, result = self.update(new, choice="nouveau")
        self.assertTrue(ok, result)
        # Slot B is now nouveau; give it an NVIDIA extension only for detection
        # by using the legacy active-driver argument.
        third = self.make_extension("7.3.11-wcos")
        ok, result = self.update(
            third, explicit_slot="b", active_extension=None,
            active_driver="nvidia-open", new_kernel_release="7.3.11-wcos",
        )
        self.assertTrue(ok, result)
        ok, rollback = AB.arm_rollback(self.esp, self.state, explicit_slot="a")
        self.assertTrue(ok, rollback)
        self.assertEqual(rollback["receipt"]["to_driver"]["driver"], "nouveau")
        self.assertIn("wcos.gpu_driver=nouveau", self.options("b"))
        self.assertNotIn("modprobe.blacklist=nouveau", self.options("b"))

    def test_rollback_refuses_damaged_previous_driver_without_changes(self) -> None:
        new = self.make_extension(NEW)
        ok, result = self.update(new)
        self.assertTrue(ok, result)
        staged = next((self.esp / "wcos-gpu" / "b").glob(f"*/{new.name}"))
        (staged / "usr" / "lib" / "modules" / NEW / "updates" / "wcos-gpu" / "nvidia.ko").write_bytes(b"bad")
        before = snapshot(self.root)
        ok, result = AB.arm_rollback(self.esp, self.state, explicit_slot="a")
        self.assertFalse(ok)
        self.assertIn("previous slot's driver", result["error"])
        self.assertEqual(snapshot(self.root), before)

    def test_nouveau_system_updates_without_nvidia_extension(self) -> None:
        self.set_options("a", f"root=PARTUUID={UUIDS['a']} ro quiet")
        self.set_options("b", f"root=PARTUUID={UUIDS['b']} ro {NVIDIA}")
        ok, result = self.update(active_extension=None)
        self.assertTrue(ok, result)
        self.assertEqual(result["driver"], "nouveau")
        self.assertNotIn("modprobe.blacklist=nouveau", self.options("b"))

    def test_legacy_nvidia_requires_branch_identification(self) -> None:
        new = self.make_extension(NEW)
        self.assert_blocked(new, active_extension=None)
        ok, result = self.update(new, active_extension=None, active_driver="nvidia-open", dry_run=True)
        self.assertTrue(ok, result)

    def test_active_extensions_directory_detects_legacy_nvidia(self) -> None:
        self.set_options("a", f"root=PARTUUID={UUIDS['a']} ro quiet")
        installed = self.root / "extensions"
        installed.mkdir()
        shutil.copytree(self.active, installed / self.active.name)
        other = installed / "other-extension"
        other.mkdir()
        self.assert_blocked(active_extension=None, active_extensions_dir=installed)
        new = self.make_extension(NEW)
        ok, result = self.update(new, active_extension=None, active_extensions_dir=installed)
        self.assertTrue(ok, result)

    def test_legacy_580_branch_accepts_matching_branch(self) -> None:
        active = self.make_extension(OLD, branch="nvidia-580")
        new = self.make_extension(NEW, branch="nvidia-580")
        ok, result = self.update(new, active_extension=active)
        self.assertTrue(ok, result)
        self.assertIn("wcos.gpu_driver=nvidia-580", self.options("b"))

    def test_dry_run_and_cli_check_are_read_only(self) -> None:
        new = self.make_extension(NEW)
        before = snapshot(self.root)
        ok, result = self.update(new, dry_run=True)
        self.assertTrue(ok, result)
        self.assertFalse(result["armed"])
        r = self.cli(
            "check-update", "--new-kernel-release", NEW,
            "--active-extension", str(self.active),
            "--driver-extension", str(new), "--driver-sha256", self.pin(new),
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["status"], "ready")
        self.assertEqual(snapshot(self.root), before)

        r = self.cli("arm-update", "--new-kernel-release", NEW, "--active-extension", str(self.active))
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(len(json.loads(r.stdout)["choices"]), 2)
        self.assertEqual(snapshot(self.root), before)

        r = self.cli(
            "arm-update", "--new-kernel-release", NEW,
            "--active-extension", str(self.active),
            "--driver-extension", str(new), "--driver-sha256", self.pin(new),
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue(json.loads(r.stdout)["armed"])

    def test_write_failure_restores_boot_state_and_removes_staged_driver(self) -> None:
        new = self.make_extension(NEW)
        before = snapshot(self.esp)
        with mock.patch.object(AB, "_set_loader_default", side_effect=OSError("synthetic write failure")):
            with self.assertRaises(OSError):
                self.update(new)
        after = snapshot(self.esp)
        # Empty parent directories may remain, but no files or staged extensions do.
        self.assertEqual(
            {k: v for k, v in after.items() if v[0] != "dir"},
            {k: v for k, v in before.items() if v[0] != "dir"},
        )
        self.assertFalse(list((self.esp / "wcos-gpu" / "b").glob("gen-*")))

    def test_unsafe_slot_state_is_refused(self) -> None:
        new = self.make_extension(NEW)
        cases = [
            dict(explicit_slot=None, cmdline="ro quiet"),
            dict(explicit_slot="a", cmdline=f"root=PARTUUID={UUIDS['b']}"),
        ]
        for kw in cases:
            before = snapshot(self.root)
            with self.assertRaises(ValueError):
                self.update(new, **kw)
            self.assertEqual(snapshot(self.root), before)

        duplicate = self.entries / "wcos-b+3.conf"
        duplicate.write_bytes((self.entries / "wcos-b.conf").read_bytes())
        before = snapshot(self.root)
        with self.assertRaises(ValueError):
            self.update(new)
        self.assertEqual(snapshot(self.root), before)
        duplicate.unlink()

        self.set_options("b", f"root=PARTUUID={UUIDS['b']} ro wcos.wipe=1")
        before = snapshot(self.root)
        with self.assertRaises(ValueError):
            self.update(new)
        self.assertEqual(snapshot(self.root), before)

    def test_pending_rollback_prevents_update(self) -> None:
        ok, result = AB.arm_rollback(self.esp, self.state, explicit_slot="a")
        self.assertTrue(ok, result)
        new = self.make_extension(NEW)
        before = snapshot(self.root)
        with self.assertRaises(ValueError):
            self.update(new)
        self.assertEqual(snapshot(self.root), before)

    def test_offline_and_license_headers(self) -> None:
        forbidden = {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "aiohttp", "httpx"}
        for path in (CLI, Path(__file__)):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
            for node in ast.walk(ast.parse(src)):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden)


if __name__ == "__main__":
    unittest.main()
