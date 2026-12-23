#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only end-to-end integration tests verifying three-way parity between:
  - wcos-open status
  - wcos-run-helper --plan (--json and text)
  - wcos_d3d.py --json
  - compat/apps/compat_center.json + compat/apps/gpu_tiers.py

Covers all five canonical wcos-hwcheck tiers, NVIDIA nouveau fallback, and
missing/corrupt/symlink/FIFO /run/wcos-hwcheck.json fail-closed fixtures so
launcher Direct3D selection and Compatibility Center metadata cannot drift.
"""

from __future__ import annotations

import hashlib
import importlib.machinery
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"
APPS_DIR = REPO_ROOT / "compat" / "apps"
HELPER = LAUNCHER_DIR / "wcos-run-helper"
WCOS_OPEN = LAUNCHER_DIR / "wcos-open"
WCOS_D3D = LAUNCHER_DIR / "wcos_d3d.py"
COMMITTED_COMPAT_CENTER = APPS_DIR / "compat_center.json"


def _load_mod(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


wcos_d3d = _load_mod("wcos_d3d_e2e", WCOS_D3D)
wcos_open = _load_mod("wcos_open_e2e", WCOS_OPEN)
gpu_tiers = _load_mod("gpu_tiers_e2e", APPS_DIR / "gpu_tiers.py")


def _write_json(path: Path, obj: object) -> Path:
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


def _make_fake_mz(path: Path, tag: bytes) -> tuple[Path, str]:
    payload = b"MZ" + b"\x00" * 126 + tag
    path.write_bytes(payload)
    os.chmod(path, 0o644)
    return path, hashlib.sha256(payload).hexdigest()


class GpuTierEndToEndParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-gpu-e2e-")
        self.tmp = Path(self._td.name)
        os.chmod(self.tmp, 0o755)

        self.committed_doc = json.loads(COMMITTED_COMPAT_CENTER.read_text(encoding="utf-8"))
        self.committed_apps = self.committed_doc["apps"]

        # Build representative fake MZ binaries matching a console, a GUI/wined3d,
        # and a synthetic Full/dxvk entry inside a test copy of compat_center.json.
        console_src = next(a for a in self.committed_apps if a["min_gpu_tier"] == "none" and a["kind"] == "console")
        gui_src = next(a for a in self.committed_apps if a["min_gpu_tier"] == "Desktop-only" and a["d3d_backend"] == "wined3d")

        self.exe_console, sha_console = _make_fake_mz(self.tmp / console_src["exe"], b"console-e2e")
        self.exe_gui, sha_gui = _make_fake_mz(self.tmp / gui_src["exe"], b"gui-e2e")
        self.exe_dxvk, sha_dxvk = _make_fake_mz(self.tmp / "dxvk_e2e_app.exe", b"dxvk-e2e")
        self.exe_untested, _ = _make_fake_mz(self.tmp / "untested_e2e.exe", b"untested-e2e")

        console_entry = dict(console_src, sha256=sha_console)
        gui_entry = dict(gui_src, sha256=sha_gui)
        dxvk_entry = {
            "id": "e2e-dxvk-app",
            "name": "E2E DXVK Test App",
            "exe": "dxvk_e2e_app.exe",
            "sha256": sha_dxvk,
            "status": "works",
            "label": "Works",
            "summary": "Synthetic DXVK parity fixture (not bare-metal verified).",
            "alternative": None,
            "kind": "gui",
            "min_gpu_tier": "Full",
            "d3d_backend": "dxvk",
            "gpu_fallback_note": "Falls back to WineD3D when Full Vulkan/DXVK tier is unavailable.",
        }

        self.test_cc = _write_json(
            self.tmp / "compat_center.json",
            {
                "format": 1,
                "gpu_tiers": self.committed_doc["gpu_tiers"],
                "apps": [console_entry, gui_entry, dxvk_entry],
            },
        )
        self.test_apps = [
            ("console", self.exe_console, console_entry),
            ("gui_wined3d", self.exe_gui, gui_entry),
            ("gui_dxvk", self.exe_dxvk, dxvk_entry),
            ("untested", self.exe_untested, None),
        ]

        # Build all 10 hwcheck fixtures: 5 canonical tiers + nouveau + missing/corrupt/symlink/FIFO.
        real_full = _write_json(
            self.tmp / "hw-full.json",
            {"tier": "Full", "gpus": [{"vendor": "0x1002", "driver": "amdgpu", "tier": "Full"}]},
        )
        sym_full = self.tmp / "hw-symlink.json"
        sym_full.symlink_to(real_full)
        fifo_hw = self.tmp / "hw-fifo.json"
        os.mkfifo(fifo_hw)
        corrupt_hw = self.tmp / "hw-corrupt.json"
        corrupt_hw.write_text("{corrupt json", encoding="utf-8")

        self.fixtures = [
            ("Full", real_full, "Full", False),
            (
                "virtual-kms",
                _write_json(
                    self.tmp / "hw-vkms.json",
                    {"tier": "virtual-kms", "gpus": [{"vendor": "0x1af4", "driver": "virtio-pci", "tier": "virtual-kms"}]},
                ),
                "virtual-kms",
                False,
            ),
            (
                "Desktop-only",
                _write_json(
                    self.tmp / "hw-desktop.json",
                    {"tier": "Desktop-only", "gpus": [{"vendor": "0x1002", "driver": "radeon", "tier": "Desktop-only"}]},
                ),
                "Desktop-only",
                False,
            ),
            (
                "virtual-basic",
                _write_json(
                    self.tmp / "hw-vbasic.json",
                    {"tier": "virtual-basic", "gpus": [{"vendor": "0x1234", "driver": "bochs-drm", "tier": "virtual-basic"}]},
                ),
                "virtual-basic",
                False,
            ),
            (
                "Unsupported",
                _write_json(
                    self.tmp / "hw-unsupported.json",
                    {"tier": "Unsupported", "gpus": [{"vendor": "0x9999", "driver": "simpledrm", "tier": "Unsupported"}]},
                ),
                "Unsupported",
                False,
            ),
            (
                "nvidia-nouveau",
                _write_json(
                    self.tmp / "hw-nouveau.json",
                    {
                        "tier": "Full",
                        "gpus": [
                            {
                                "vendor": "0x10de",
                                "driver": "nouveau",
                                "tier": "Full",
                                "driver_package": "nvidia-open-wcos",
                            }
                        ],
                    },
                ),
                "Full",
                True,
            ),
            ("missing", self.tmp / "hw-missing.json", "Unsupported", False),
            ("corrupt", corrupt_hw, "Unsupported", False),
            ("symlink", sym_full, "Unsupported", False),
            ("fifo", fifo_hw, "Unsupported", False),
        ]

    def tearDown(self) -> None:
        self._td.cleanup()

    def _run_helper_plan(self, exe: Path, hw_path: Path, as_json: bool = True, extra_env: list[str] | None = None):
        conf = self.tmp / f"launcher-{os.getpid()}.conf"
        conf.write_text(
            f'allow_world_writable_dirs = true\n'
            f'display = "none"\n'
            f'hwcheck_path = "{hw_path}"\n'
            f'compat_center_path = "{self.test_cc}"\n',
            encoding="utf-8",
        )
        cmd = [sys.executable, str(HELPER), "--plan"]
        if as_json:
            cmd.append("--json")
        cmd += ["--config", str(conf), "--exec", str(exe), "--cwd", str(self.tmp)]
        for pair in extra_env or ():
            cmd += ["--env", pair]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"helper failed: {proc.stderr!r}")
        return json.loads(proc.stdout) if as_json else proc.stdout

    def _run_wcos_d3d_cli(self, exe: Path, hw_path: Path) -> dict:
        proc = subprocess.run(
            [
                sys.executable,
                str(WCOS_D3D),
                "--hwcheck",
                str(hw_path),
                "--compat-center",
                str(self.test_cc),
                "--exe",
                str(exe),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"wcos_d3d CLI failed: {proc.stderr!r}")
        return json.loads(proc.stdout)

    def _run_wcos_open_status(self, exe: Path, hw_path: Path) -> dict:
        old_data, old_hw = wcos_open.DATA, wcos_open.HWCHECK
        try:
            wcos_open.DATA = str(self.test_cc)
            wcos_open.HWCHECK = str(hw_path)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = wcos_open.status(str(exe))
            self.assertEqual(rc, 0)
            return json.loads(buf.getvalue().strip())
        finally:
            wcos_open.DATA, wcos_open.HWCHECK = old_data, old_hw

    def test_three_way_e2e_parity_across_all_fixtures_and_app_kinds(self) -> None:
        for app_label, exe_path, app_entry in self.test_apps:
            for fx_name, hw_path, expected_tier, is_nouveau in self.fixtures:
                with self.subTest(app=app_label, fixture=fx_name):
                    # 1. wcos-open status
                    open_ev = self._run_wcos_open_status(exe_path, hw_path)
                    open_d3d = open_ev["d3d"]

                    # 2. wcos-run-helper --plan --json
                    plan = self._run_helper_plan(exe_path, hw_path, as_json=True)
                    helper_d3d = plan["d3d"]

                    # 3. wcos_d3d.py --json CLI
                    cli_d3d = self._run_wcos_d3d_cli(exe_path, hw_path)

                    # Exact three-way structural parity
                    self.assertEqual(open_d3d, helper_d3d)
                    self.assertEqual(cli_d3d, helper_d3d)
                    self.assertEqual(helper_d3d["host_tier"], expected_tier)
                    self.assertIn(helper_d3d["reason_code"], wcos_d3d.VALID_REASON_CODES)

                    # Cross-check against compat/apps/gpu_tiers.py canonical classification
                    meta = (
                        gpu_tiers.gpu_metadata_for_app(app_entry)
                        if app_entry is not None
                        else {"min_gpu_tier": "Desktop-only", "d3d_backend": "wined3d", "gpu_fallback_note": ""}
                    )
                    gt_verdict = gpu_tiers.classify_app_for_gpu_tier(meta, expected_tier)
                    expected_backend = gt_verdict["effective_backend"]
                    expected_fb = gt_verdict["fallback_active"]
                    if expected_backend == "dxvk" and is_nouveau:
                        expected_backend = "wined3d"
                        expected_fb = True

                    self.assertEqual(helper_d3d["effective_backend"], expected_backend)
                    self.assertEqual(helper_d3d["fallback_active"], expected_fb)

                    # DXVK overrides enabled ONLY when Full/dxvk app runs on non-nouveau Full host
                    want_dxvk = (app_label == "gui_dxvk" and fx_name == "Full")
                    self.assertEqual(helper_d3d["dxvk_overrides_enabled"], want_dxvk)
                    if want_dxvk:
                        self.assertEqual(plan["env"]["WINEDLLOVERRIDES"], wcos_d3d.DXVK_OVERRIDES)
                        self.assertEqual(plan["env"]["WCOS_D3D_BACKEND"], "dxvk")
                    else:
                        self.assertNotIn("WINEDLLOVERRIDES", plan["env"])
                        self.assertNotIn("WCOS_D3D_BACKEND", plan["env"])

        # Spot-check text-mode --plan diagnostic line parity on nouveau + missing
        for fx_name in ("Full", "nvidia-nouveau", "missing"):
            hw_path = next(p for n, p, _, _ in self.fixtures if n == fx_name)
            plan_json = self._run_helper_plan(self.exe_dxvk, hw_path, as_json=True)
            plan_text = self._run_helper_plan(self.exe_dxvk, hw_path, as_json=False)
            self.assertIn(wcos_d3d.format_d3d_diagnostic_line(plan_json["d3d"]), plan_text)

    def test_all_committed_compat_center_apps_match_gpu_tiers_without_drift(self) -> None:
        self.assertGreaterEqual(len(self.committed_apps), 24)
        for app in self.committed_apps:
            for fx_name, hw_path, expected_tier, _ in self.fixtures:
                with self.subTest(app_id=app["id"], fixture=fx_name):
                    sel = wcos_d3d.select_d3d_backend(app, hwcheck_path=hw_path)
                    gt_verdict = gpu_tiers.classify_app_for_gpu_tier(app, expected_tier)
                    self.assertEqual(sel["host_tier"], expected_tier)
                    self.assertEqual(sel["min_gpu_tier"], app["min_gpu_tier"])
                    self.assertEqual(sel["requested_backend"], app["d3d_backend"])
                    self.assertEqual(sel["effective_backend"], gt_verdict["effective_backend"])
                    self.assertEqual(sel["fallback_active"], gt_verdict["fallback_active"])
                    # Honest current state: no committed corpus app claims verified DXVK today.
                    self.assertFalse(sel["dxvk_overrides_enabled"])
                    self.assertEqual(sel["env"], {})
                    self.assertIn(sel["reason_code"], wcos_d3d.VALID_REASON_CODES)

    def test_hostile_caller_env_never_drifts_selection_on_any_fixture(self) -> None:
        hostile = [
            "WINEDLLOVERRIDES=d3d11=n",
            "WCOS_D3D_BACKEND=dxvk",
            "WCOS_GPU_TIER=Full",
            "WCOS_HWCHECK_PATH=/tmp/fake.json",
            "DXVK_HUD=full",
        ]
        for fx_name, hw_path, _, _ in self.fixtures:
            with self.subTest(fixture=fx_name):
                clean = self._run_helper_plan(self.exe_dxvk, hw_path, as_json=True)
                dirty = self._run_helper_plan(self.exe_dxvk, hw_path, as_json=True, extra_env=hostile)
                self.assertEqual(dirty["d3d"], clean["d3d"])
                self.assertEqual(dirty["env"], clean["env"])
                for pair in hostile:
                    self.assertIn(pair.split("=", 1)[0], dirty["dropped_env"])


if __name__ == "__main__":
    unittest.main()
