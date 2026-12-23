#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for fail-closed Direct3D backend selection (compat/launcher/wcos_d3d.py,
wcos-run-helper, and wcos-open).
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
HELPER = LAUNCHER_DIR / "wcos-run-helper"
WCOS_OPEN = LAUNCHER_DIR / "wcos-open"
WCOS_D3D_PATH = LAUNCHER_DIR / "wcos_d3d.py"


def _load_module(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


wcos_d3d = _load_module("wcos_d3d_under_test", WCOS_D3D_PATH)


def _write_json(path: Path, obj: object) -> Path:
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


def _make_fake_mz(path: Path, extra: bytes = b"") -> tuple[Path, str]:
    payload = b"MZ" + b"\x00" * 126 + extra
    path.write_bytes(payload)
    os.chmod(path, 0o644)
    return path, hashlib.sha256(payload).hexdigest()


class SelectD3DBackendUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-d3d-test-")
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_all_five_tiers_dxvk_requested(self) -> None:
        app = {"min_gpu_tier": "Full", "d3d_backend": "dxvk", "gpu_fallback_note": ""}
        cases = [
            ("Full", "dxvk", False, True),
            ("virtual-kms", "wined3d", True, False),
            ("Desktop-only", "wined3d", True, False),
            ("virtual-basic", "software", True, False),
            ("Unsupported", "software", True, False),
        ]
        for tier, expected_backend, expected_fb, expected_overrides in cases:
            with self.subTest(tier=tier):
                hw = _write_json(
                    self.tmp / f"hw-{tier}.json",
                    {"tier": tier, "gpus": [{"vendor": "0x1002", "driver": "amdgpu", "tier": tier}]},
                )
                sel = wcos_d3d.select_d3d_backend(app, hwcheck_path=hw)
                self.assertEqual(sel["host_tier"], tier)
                self.assertTrue(sel["hwcheck_valid"])
                self.assertEqual(sel["requested_backend"], "dxvk")
                self.assertEqual(sel["effective_backend"], expected_backend)
                self.assertEqual(sel["fallback_active"], expected_fb)
                self.assertFalse(sel["nouveau_fallback"])
                self.assertEqual(sel["dxvk_overrides_enabled"], expected_overrides)
                if expected_overrides:
                    self.assertEqual(sel["env"]["WINEDLLOVERRIDES"], wcos_d3d.DXVK_OVERRIDES)
                    self.assertEqual(sel["env"]["WCOS_D3D_BACKEND"], "dxvk")
                else:
                    self.assertEqual(sel["env"], {})

    def test_all_five_tiers_wined3d_and_console_and_untested_never_enable_dxvk(self) -> None:
        wined3d_app = {"min_gpu_tier": "Desktop-only", "d3d_backend": "wined3d"}
        console_app = {"min_gpu_tier": "none", "d3d_backend": "none"}
        for tier in ("Full", "virtual-kms", "Desktop-only", "virtual-basic", "Unsupported"):
            hw = _write_json(self.tmp / f"hw-non-dxvk-{tier}.json", {"tier": tier, "gpus": []})
            with self.subTest(tier=tier, kind="wined3d"):
                sel = wcos_d3d.select_d3d_backend(wined3d_app, hwcheck_path=hw)
                self.assertFalse(sel["dxvk_overrides_enabled"])
                self.assertEqual(sel["env"], {})
                self.assertEqual(sel["effective_backend"], "software" if tier in ("virtual-basic", "Unsupported") else "wined3d")
            with self.subTest(tier=tier, kind="console"):
                sel = wcos_d3d.select_d3d_backend(console_app, hwcheck_path=hw)
                self.assertFalse(sel["dxvk_overrides_enabled"])
                self.assertEqual(sel["env"], {})
                self.assertEqual(sel["effective_backend"], "none")
            with self.subTest(tier=tier, kind="untested"):
                sel = wcos_d3d.select_d3d_backend(None, hwcheck_path=hw)
                self.assertFalse(sel["dxvk_overrides_enabled"])
                self.assertEqual(sel["env"], {})
                self.assertEqual(sel["effective_backend"], "software" if tier in ("virtual-basic", "Unsupported") else "wined3d")

    def test_nvidia_nouveau_fallback_and_hybrid_full(self) -> None:
        dxvk_app = {"min_gpu_tier": "Full", "d3d_backend": "dxvk"}

        # Single NVIDIA GPU on nouveau claiming Full -> must fall back to WineD3D.
        hw_nouveau = _write_json(
            self.tmp / "hw-nouveau.json",
            {
                "tier": "Full",
                "gpus": [{"vendor": "0x10de", "device": "0x2204", "driver": "nouveau", "tier": "Full"}],
            },
        )
        sel = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=hw_nouveau)
        self.assertEqual(sel["host_tier"], "Full")
        self.assertEqual(sel["effective_backend"], "wined3d")
        self.assertTrue(sel["fallback_active"])
        self.assertTrue(sel["nouveau_fallback"])
        self.assertFalse(sel["dxvk_overrides_enabled"])
        self.assertEqual(sel["env"], {})

        # Hybrid: NVIDIA nouveau + AMD amdgpu Full -> DXVK allowed via non-nouveau Full GPU.
        hw_hybrid = _write_json(
            self.tmp / "hw-hybrid.json",
            {
                "tier": "Full",
                "gpus": [
                    {"vendor": "0x10de", "driver": "nouveau", "tier": "Full"},
                    {"vendor": "0x1002", "driver": "amdgpu", "tier": "Full"},
                ],
            },
        )
        sel_h = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=hw_hybrid)
        self.assertEqual(sel_h["effective_backend"], "dxvk")
        self.assertFalse(sel_h["nouveau_fallback"])
        self.assertTrue(sel_h["dxvk_overrides_enabled"])
        self.assertEqual(sel_h["env"]["WINEDLLOVERRIDES"], wcos_d3d.DXVK_OVERRIDES)

    def test_hwcheck_fail_closed_cases(self) -> None:
        dxvk_app = {"min_gpu_tier": "Full", "d3d_backend": "dxvk"}

        # 1. Missing file
        sel = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=self.tmp / "missing.json")
        self.assertEqual(sel["host_tier"], "Unsupported")
        self.assertFalse(sel["hwcheck_valid"])
        self.assertFalse(sel["dxvk_overrides_enabled"])
        self.assertEqual(sel["env"], {})

        # 2. Symlink pointing to a valid Full report -> rejected via O_NOFOLLOW
        real_full = _write_json(self.tmp / "real-full.json", {"tier": "Full", "gpus": []})
        sym = self.tmp / "symlink.json"
        sym.symlink_to(real_full)
        sel_sym = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=sym)
        self.assertEqual(sel_sym["host_tier"], "Unsupported")
        self.assertFalse(sel_sym["hwcheck_valid"])
        self.assertFalse(sel_sym["dxvk_overrides_enabled"])

        # 3. FIFO -> rejected via O_NONBLOCK + S_ISREG without blocking
        fifo = self.tmp / "hw.fifo"
        os.mkfifo(fifo)
        sel_fifo = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=fifo)
        self.assertEqual(sel_fifo["host_tier"], "Unsupported")
        self.assertFalse(sel_fifo["hwcheck_valid"])
        self.assertFalse(sel_fifo["dxvk_overrides_enabled"])

        # 4. Directory -> rejected via S_ISREG
        d = self.tmp / "hw.dir"
        d.mkdir()
        sel_dir = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=d)
        self.assertEqual(sel_dir["host_tier"], "Unsupported")
        self.assertFalse(sel_dir["hwcheck_valid"])

        # 5. Oversized (> 1 MiB)
        big = self.tmp / "big.json"
        big.write_bytes(b'{"tier":"Full","pad":"' + b"a" * (wcos_d3d.MAX_REPORT_BYTES + 64) + b'"}')
        sel_big = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=big)
        self.assertEqual(sel_big["host_tier"], "Unsupported")
        self.assertFalse(sel_big["hwcheck_valid"])
        self.assertFalse(sel_big["dxvk_overrides_enabled"])

        # 6. Corrupt JSON
        corrupt = self.tmp / "corrupt.json"
        corrupt.write_text("{not valid json", encoding="utf-8")
        sel_c = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=corrupt)
        self.assertEqual(sel_c["host_tier"], "Unsupported")
        self.assertFalse(sel_c["hwcheck_valid"])

        # 7. Non-object JSON
        arr = _write_json(self.tmp / "arr.json", ["Full"])
        sel_a = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=arr)
        self.assertEqual(sel_a["host_tier"], "Unsupported")
        self.assertFalse(sel_a["hwcheck_valid"])

        # 8. Unknown tier token
        unk = _write_json(self.tmp / "unk.json", {"tier": "SuperUltra", "gpus": []})
        sel_u = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=unk)
        self.assertEqual(sel_u["host_tier"], "Unsupported")
        self.assertFalse(sel_u["hwcheck_valid"])


class LauncherIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-d3d-launcher-")
        self.tmp = Path(self._td.name)
        os.chmod(self.tmp, 0o755)
        self.exe_dxvk, self.sha_dxvk = _make_fake_mz(self.tmp / "dxvk_app.exe", b"dxvk-fixture")
        self.exe_spoof, _ = _make_fake_mz(self.tmp / "spoof" / "dxvk_app.exe" if False else self.tmp / "dxvk_spoof.exe", b"different")
        self.spoof_dir = self.tmp / "spoof"
        self.spoof_dir.mkdir(mode=0o755)
        self.exe_same_name_bad_sha, _ = _make_fake_mz(self.spoof_dir / "dxvk_app.exe", b"wrong-sha")
        self.exe_wined3d, self.sha_wined3d = _make_fake_mz(self.tmp / "notepad.exe", b"wined3d-fixture")

        self.cc = _write_json(
            self.tmp / "compat_center.json",
            {
                "format": 1,
                "apps": [
                    {
                        "id": "demo-dxvk",
                        "name": "Demo DXVK App",
                        "exe": "dxvk_app.exe",
                        "sha256": self.sha_dxvk,
                        "status": "works",
                        "kind": "gui",
                        "min_gpu_tier": "Full",
                        "d3d_backend": "dxvk",
                    },
                    {
                        "id": "demo-wined3d",
                        "name": "Demo WineD3D App",
                        "exe": "notepad.exe",
                        "sha256": self.sha_wined3d,
                        "status": "works",
                        "kind": "gui",
                        "min_gpu_tier": "Desktop-only",
                        "d3d_backend": "wined3d",
                    },
                ],
            },
        )

    def tearDown(self) -> None:
        self._td.cleanup()

    def _run_plan(self, exe: Path, hwcheck_path: Path, extra_env: list[str] | None = None) -> dict:
        conf = self.tmp / "launcher.conf"
        conf.write_text(
            f'allow_world_writable_dirs = true\n'
            f'display = "none"\n'
            f'hwcheck_path = "{hwcheck_path}"\n'
            f'compat_center_path = "{self.cc}"\n',
            encoding="utf-8",
        )
        cmd = [
            sys.executable,
            str(HELPER),
            "--plan",
            "--json",
            "--config",
            str(conf),
            "--exec",
            str(exe),
            "--cwd",
            str(self.tmp),
        ]
        for pair in extra_env or ():
            cmd += ["--env", pair]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")
        return json.loads(proc.stdout)

    def test_helper_enables_dxvk_only_for_verified_dxvk_app_on_full_non_nouveau(self) -> None:
        hw_full = _write_json(
            self.tmp / "hw-full.json",
            {"tier": "Full", "gpus": [{"vendor": "0x1002", "driver": "amdgpu", "tier": "Full"}]},
        )
        plan = self._run_plan(self.exe_dxvk, hw_full)
        self.assertTrue(plan["d3d"]["dxvk_overrides_enabled"])
        self.assertEqual(plan["d3d"]["effective_backend"], "dxvk")
        self.assertEqual(plan["env"]["WINEDLLOVERRIDES"], wcos_d3d.DXVK_OVERRIDES)
        self.assertEqual(plan["env"]["WCOS_D3D_BACKEND"], "dxvk")

        # Same exe basename with wrong SHA-256 fails closed to untested -> WineD3D, no DXVK overrides.
        plan_spoof = self._run_plan(self.exe_same_name_bad_sha, hw_full)
        self.assertFalse(plan_spoof["d3d"]["dxvk_overrides_enabled"])
        self.assertEqual(plan_spoof["d3d"]["effective_backend"], "wined3d")
        self.assertNotIn("WINEDLLOVERRIDES", plan_spoof["env"])

        # WineD3D app on Full -> WineD3D, no DXVK overrides.
        plan_w3d = self._run_plan(self.exe_wined3d, hw_full)
        self.assertFalse(plan_w3d["d3d"]["dxvk_overrides_enabled"])
        self.assertEqual(plan_w3d["d3d"]["effective_backend"], "wined3d")
        self.assertNotIn("WINEDLLOVERRIDES", plan_w3d["env"])

        # DXVK app on virtual-kms, Desktop-only, nouveau, and missing hwcheck -> no DXVK overrides.
        for name, hw_obj in (
            ("vkms", {"tier": "virtual-kms", "gpus": [{"vendor": "0x1af4", "driver": "virtio-pci", "tier": "virtual-kms"}]}),
            ("desktop", {"tier": "Desktop-only", "gpus": [{"vendor": "0x8086", "driver": "i915", "tier": "Desktop-only"}]}),
            ("nouveau", {"tier": "Full", "gpus": [{"vendor": "0x10de", "driver": "nouveau", "tier": "Full"}]}),
        ):
            hw = _write_json(self.tmp / f"hw-{name}.json", hw_obj)
            p = self._run_plan(self.exe_dxvk, hw)
            self.assertFalse(p["d3d"]["dxvk_overrides_enabled"], name)
            self.assertEqual(p["d3d"]["effective_backend"], "wined3d", name)
            self.assertNotIn("WINEDLLOVERRIDES", p["env"], name)
            if name == "nouveau":
                self.assertTrue(p["d3d"]["nouveau_fallback"])

        p_missing = self._run_plan(self.exe_dxvk, self.tmp / "does-not-exist.json")
        self.assertFalse(p_missing["d3d"]["dxvk_overrides_enabled"])
        self.assertEqual(p_missing["d3d"]["host_tier"], "Unsupported")
        self.assertEqual(p_missing["d3d"]["effective_backend"], "software")
        self.assertNotIn("WINEDLLOVERRIDES", p_missing["env"])

    def test_helper_drops_hostile_caller_d3d_env_vars(self) -> None:
        hw_desktop = _write_json(self.tmp / "hw-desktop.json", {"tier": "Desktop-only", "gpus": []})
        hostile = [
            "WINEDLLOVERRIDES=d3d11=n,b",
            "WCOS_D3D_BACKEND=dxvk",
            "WCOS_GPU_TIER=Full",
            "WCOS_HWCHECK_PATH=/tmp/fake.json",
            "DXVK_HUD=full",
            "DXVK_CONFIG_FILE=/tmp/dxvk.conf",
            "DXVK_CUSTOM_THING=1",
        ]
        plan = self._run_plan(self.exe_dxvk, hw_desktop, extra_env=hostile)
        for pair in hostile:
            k = pair.split("=", 1)[0]
            self.assertIn(k, plan["dropped_env"])
            self.assertNotIn(k, plan["env"])
        self.assertFalse(plan["d3d"]["dxvk_overrides_enabled"])
        self.assertEqual(plan["d3d"]["effective_backend"], "wined3d")

    def test_wcos_open_status_exposes_d3d_selection(self) -> None:
        open_mod = _load_module("wcos_open_d3d_test", WCOS_OPEN)
        open_mod.DATA = str(self.cc)
        hw_nouveau = _write_json(
            self.tmp / "hw-open-nouveau.json",
            {"tier": "Full", "gpus": [{"vendor": "0x10de", "driver": "nouveau", "tier": "Full"}]},
        )
        open_mod.HWCHECK = str(hw_nouveau)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = open_mod.status(str(self.exe_dxvk))
        self.assertEqual(rc, 0)
        ev = json.loads(buf.getvalue().strip())
        self.assertEqual(ev["event"], "status")
        self.assertEqual(ev["d3d"]["host_tier"], "Full")
        self.assertEqual(ev["d3d"]["effective_backend"], "wined3d")
        self.assertTrue(ev["d3d"]["nouveau_fallback"])
        self.assertFalse(ev["d3d"]["dxvk_overrides_enabled"])

        # Missing hwcheck fails closed to Unsupported in wcos-open status too.
        open_mod.HWCHECK = str(self.tmp / "missing-open.json")
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = open_mod.status(str(self.exe_dxvk))
        self.assertEqual(rc2, 0)
        ev2 = json.loads(buf2.getvalue().strip())
        self.assertEqual(ev2["d3d"]["host_tier"], "Unsupported")
        self.assertEqual(ev2["d3d"]["effective_backend"], "software")
        self.assertFalse(ev2["d3d"]["dxvk_overrides_enabled"])


if __name__ == "__main__":
    unittest.main()
