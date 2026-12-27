#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Offline contract for the read-only A/B update planner, using synthetic files."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel" / "systemd-image" / "wcos_ab_update_plan.py"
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


BUILD = load("wcos_gpu_builder_plan_contract", BUILDER)
PLANNER = load("wcos_ab_update_plan_contract", CLI)


def snapshot(root: Path) -> dict:
    out = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink():
            out[rel] = ("link", os.readlink(p))
        elif p.is_fifo():
            out[rel] = ("fifo", None)
        elif p.is_file():
            out[rel] = ("file", p.read_bytes(), p.stat().st_mode)
        else:
            out[rel] = ("dir", None)
    return out


class AbUpdatePlanContract(unittest.TestCase):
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

    def write_manifest(self, data: dict | None = None) -> Path:
        path = self.root / "update.json"
        if data is None:
            data = {"schema": "wcos-ab-update-manifest-v1", "new_kernel_release": NEW}
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def nvidia_manifest(self, ext: Path | None = None, **kw) -> dict:
        data = {
            "schema": "wcos-ab-update-manifest-v1",
            "new_kernel_release": NEW,
            "active_extension": self.active.relative_to(self.root).as_posix(),
        }
        if ext is not None:
            data["driver_extension"] = ext.relative_to(self.root).as_posix()
            data["driver_sha256"] = self.pin(ext)
        data.update(kw)
        return data

    def run_plan(self, manifest: Path | None = None, output: Path | str | None = None,
                 slot: str = "a") -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        cmd = [
            sys.executable, str(CLI),
            "--manifest", str(manifest if manifest is not None else self.root / "update.json"),
            "--esp-dir", str(self.esp), "--state-file", str(self.state),
            "--active-slot", slot,
        ]
        if output is not None:
            cmd += ["--output", str(output)]
        return subprocess.run(cmd, capture_output=True, text=True, check=False,
                              env=env, cwd=self.root, timeout=60)

    def assert_refused(self, manifest: Path | None = None) -> None:
        output = self.root / "plan.json"
        before = snapshot(self.root)
        r = self.run_plan(manifest, output)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(r.stdout, "")
        self.assertIn("AB-UPDATE-PLAN: ERROR", r.stderr)
        self.assertNotIn("Traceback", r.stderr)
        self.assertEqual(snapshot(self.root), before)

    def test_matching_driver_writes_ready_plan_without_changing_boot(self) -> None:
        new = self.make_extension(NEW)
        manifest = self.write_manifest(self.nvidia_manifest(new))
        output = self.root / "plan.json"
        before = snapshot(self.root)
        r = self.run_plan(manifest, output)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        plan = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(plan["schema"], "wcos-ab-update-plan-v1")
        self.assertEqual(plan["status"], "ready")
        self.assertIs(plan["can_arm"], True)
        self.assertIs(plan["armed"], False)
        self.assertEqual((plan["active_slot"], plan["inactive_slot"]), ("a", "b"))
        self.assertEqual(plan["driver"], "nvidia-open")
        self.assertEqual(plan["extension"], new.name)
        self.assertEqual(plan["driver_sha256"], self.pin(new))
        self.assertEqual(plan["proposed_entry"], "wcos-b+3.conf")
        self.assertEqual(plan["manifest_sha256"], hashlib.sha256(manifest.read_bytes()).hexdigest())
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        after = snapshot(self.root)
        del after["plan.json"]
        self.assertEqual(after, before)

    def test_missing_wrong_and_tampered_drivers_write_blocked_plans(self) -> None:
        wrong = self.make_extension(OLD)
        tampered = self.make_extension(NEW)
        tampered_manifest = self.nvidia_manifest(tampered)
        module = tampered / "usr" / "lib" / "modules" / NEW / "updates" / "wcos-gpu" / "nvidia.ko"
        module.write_bytes(b"tampered")
        cases = [self.nvidia_manifest(), self.nvidia_manifest(wrong), tampered_manifest,
                 self.nvidia_manifest(self.make_extension(NEW), choice="wait")]
        for data in cases:
            with self.subTest(data=data):
                manifest = self.write_manifest(data)
                before = snapshot(self.root)
                r = self.run_plan(manifest)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                plan = json.loads(r.stdout)
                self.assertEqual(plan["status"], "blocked")
                self.assertIs(plan["can_arm"], False)
                self.assertIs(plan["armed"], False)
                self.assertIsNone(plan["proposed_entry"])
                self.assertTrue(plan["error"])
                self.assertEqual([c["id"] for c in plan["choices"]], ["wait", "nouveau"])
                self.assertEqual(snapshot(self.root), before)

    def test_explicit_nouveau_and_reverse_slots(self) -> None:
        self.write_manifest(self.nvidia_manifest(choice="nouveau"))
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["driver"], "nouveau")
        self.write_manifest()
        before = snapshot(self.root)
        r = self.run_plan(slot="b")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        plan = json.loads(r.stdout)
        self.assertEqual((plan["active_slot"], plan["inactive_slot"]), ("b", "a"))
        self.assertEqual(plan["driver"], "nouveau")
        self.assertEqual(snapshot(self.root), before)

    def test_pending_rollback_and_missing_kernel_block(self) -> None:
        self.write_manifest(self.nvidia_manifest(choice="nouveau"))
        self.state.parent.mkdir()
        self.state.write_text("{}", encoding="utf-8")
        r = self.run_plan(output=self.root / "rollback-plan.json")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        plan = json.loads((self.root / "rollback-plan.json").read_text(encoding="utf-8"))
        self.assertFalse(plan["can_arm"])
        self.assertIn("rollback is already armed", plan["error"])
        self.state.unlink()
        (self.esp / "bzImage-b").unlink()
        r = self.run_plan()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertFalse(json.loads(r.stdout)["can_arm"])

    def test_missing_malformed_and_special_manifests_are_refused(self) -> None:
        self.assert_refused()
        path = self.root / "update.json"
        base = {"schema": "wcos-ab-update-manifest-v1", "new_kernel_release": NEW}
        bad = [
            b"", b"{", b"\xff", b"[]", b"null", b"[" * 2000,
            b'{"schema":"wcos-ab-update-manifest-v1","new_kernel_release":"a","new_kernel_release":"b"}',
            b'{"schema":"wcos-ab-update-manifest-v1","new_kernel_release":NaN}',
            b" " * (256 * 1024 + 1),
        ]
        for data in (
            {},
            {**base, "schema": "other"},
            {"schema": base["schema"]},
            {**base, "new_kernel_release": 7},
            {**base, "new_kernel_release": "--dry-run"},
            {**base, "arm": True},
            {**base, "driver_sha256": "bad"},
            {**base, "choice": "force"},
            {**base, "active_driver": "unknown"},
            {**base, "driver_extension": None},
            {**base, "driver_extension": ""},
            {**base, "driver_extension": "../outside"},
            {**base, "driver_extension": "bad\u0000path"},
        ):
            bad.append(json.dumps(data).encode())
        for content in bad:
            with self.subTest(content=content[:100]):
                path.write_bytes(content)
                self.assert_refused()
        path.unlink()
        path.mkdir()
        self.assert_refused()
        path.rmdir()
        os.mkfifo(path)
        self.assert_refused()

    def test_symlinked_manifests_and_artifacts_are_refused(self) -> None:
        real = self.write_manifest()
        link = self.root / "link.json"
        link.symlink_to(real)
        self.assert_refused(link)
        dangling = self.root / "dangling.json"
        dangling.symlink_to(self.root / "absent.json")
        self.assert_refused(dangling)
        folder = self.root / "linked-dir"
        folder.symlink_to(self.root, target_is_directory=True)
        self.assert_refused(folder / "update.json")
        new = self.make_extension(NEW)
        ext_link = self.root / "extension-link"
        ext_link.symlink_to(new, target_is_directory=True)
        self.write_manifest(self.nvidia_manifest(new, driver_extension="extension-link"))
        self.assert_refused()

    def test_output_never_overwrites_or_enters_protected_paths(self) -> None:
        new = self.make_extension(NEW)
        manifest = self.write_manifest(self.nvidia_manifest(new))
        existing = self.root / "existing.json"
        existing.write_text("keep", encoding="utf-8")
        link = self.root / "output-link"
        link.symlink_to(self.root / "absent")
        outputs = [
            existing, link, manifest, self.state,
            self.esp / "loader" / "entries" / "wcos-b+3.conf",
            self.esp / "plan.json", new / "plan.json", self.active / "plan.json", "",
        ]
        before = snapshot(self.root)
        for output in outputs:
            with self.subTest(output=str(output)):
                r = self.run_plan(manifest, output)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertEqual(snapshot(self.root), before)

    def test_only_check_update_is_called_and_inconsistent_results_block(self) -> None:
        manifest = {"schema": "wcos-ab-update-manifest-v1", "new_kernel_release": NEW}
        ready = {
            "schema": "wcos-ab-update-v1", "ok": True, "status": "ready", "armed": False,
            "dry_run": True, "from_slot": "a", "to_slot": "b", "new_kernel_release": NEW,
            "driver": "nouveau", "to_entry": "wcos-b+3.conf", "error": None,
        }
        for code, payload in (
            (1, ready), (0, {**ready, "armed": True}), (0, {**ready, "to_slot": "a"}),
            (0, {**ready, "dry_run": False}), (0, []), (3, ready),
        ):
            with self.subTest(code=code, payload=payload):
                fake = subprocess.CompletedProcess([], code, json.dumps(payload), "")
                with mock.patch.object(PLANNER.subprocess, "run", return_value=fake):
                    ok, _, error = PLANNER._evaluate(["unused"], manifest, "a")
                self.assertFalse(ok)
                self.assertTrue(error)

        self.write_manifest({**manifest, "choice": "nouveau"})
        real_run = subprocess.run
        calls = []

        def record(command, **kw):
            calls.append(list(command))
            return real_run(command, **kw)

        output = self.root / "plan.json"
        with mock.patch.object(PLANNER.subprocess, "run", side_effect=record):
            old_mask = os.umask(0o077)
            try:
                code = PLANNER.main([
                    "--manifest", str(self.root / "update.json"), "--esp-dir", str(self.esp),
                    "--state-file", str(self.state), "--active-slot", "a", "--output", str(output),
                ])
            finally:
                os.umask(old_mask)
        self.assertEqual(code, 0)
        self.assertEqual(len(calls), 1)
        self.assertIn("check-update", calls[0])
        self.assertNotIn("arm-update", calls[0])

        tree = ast.parse(CLI.read_text(encoding="utf-8"))
        calls_text = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        self.assertFalse(calls_text & {"arm_update", "arm_rollback", "cancel_rollback", "_set_loader_default"})

    def test_planner_is_not_installed_or_started_at_guest_boot(self) -> None:
        image = ROOT / "kernel" / "systemd-image"
        candidates = [image / "build-image.sh", *(image / "guest").rglob("*")]
        for path in candidates:
            if path.is_file() and not path.is_symlink():
                self.assertNotIn(b"wcos_ab_update_plan", path.read_bytes(), str(path))


if __name__ == "__main__":
    unittest.main()
