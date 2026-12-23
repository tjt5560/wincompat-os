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



class StructuredDiagnosticsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wcos-d3d-diag-")
        self.tmp = Path(self._td.name)
        os.chmod(self.tmp, 0o755)
        self.exe_dxvk, self.sha_dxvk = _make_fake_mz(self.tmp / "dxvk_diag.exe", b"dxvk-diag")
        self.cc = _write_json(
            self.tmp / "compat_center.json",
            {
                "format": 1,
                "apps": [
                    {
                        "id": "diag-dxvk",
                        "name": "Diag DXVK App",
                        "exe": "dxvk_diag.exe",
                        "sha256": self.sha_dxvk,
                        "status": "works",
                        "kind": "gui",
                        "min_gpu_tier": "Full",
                        "d3d_backend": "dxvk",
                    }
                ],
            },
        )

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_all_seven_reason_codes_and_tier_met(self) -> None:
        dxvk_app = {"min_gpu_tier": "Full", "d3d_backend": "dxvk"}
        w3d_app = {"min_gpu_tier": "Desktop-only", "d3d_backend": "wined3d"}
        console_app = {"min_gpu_tier": "none", "d3d_backend": "none"}

        hw_full = _write_json(self.tmp / "full.json", {"tier": "Full", "gpus": [{"vendor": "0x1002", "driver": "amdgpu", "tier": "Full"}]})
        hw_vkms = _write_json(self.tmp / "vkms.json", {"tier": "virtual-kms", "gpus": []})
        hw_vbasic = _write_json(self.tmp / "vbasic.json", {"tier": "virtual-basic", "gpus": []})
        hw_nouveau = _write_json(
            self.tmp / "nouveau.json",
            {
                "tier": "Full",
                "gpus": [{"vendor": "0x10de", "driver": "nouveau", "tier": "Full", "driver_package": "nvidia-open-wcos"}],
            },
        )

        # 1. not_required
        s1 = wcos_d3d.select_d3d_backend(console_app, hwcheck_path=self.tmp / "missing.json")
        self.assertEqual(s1["reason_code"], wcos_d3d.REASON_NOT_REQUIRED)
        self.assertTrue(s1["tier_met"])
        self.assertEqual(s1["min_gpu_tier"], "none")

        # 2. dxvk_active
        s2 = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=hw_full)
        self.assertEqual(s2["reason_code"], wcos_d3d.REASON_DXVK_ACTIVE)
        self.assertTrue(s2["tier_met"])
        self.assertIsNone(s2["hwcheck_error_code"])

        # 3. wined3d_default
        s3 = wcos_d3d.select_d3d_backend(w3d_app, hwcheck_path=hw_vkms)
        self.assertEqual(s3["reason_code"], wcos_d3d.REASON_WINED3D_DEFAULT)
        self.assertTrue(s3["tier_met"])

        # 4. tier_below_dxvk
        s4 = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=hw_vkms)
        self.assertEqual(s4["reason_code"], wcos_d3d.REASON_TIER_BELOW_DXVK)
        self.assertFalse(s4["tier_met"])

        # 5. nouveau_fallback + safe driver_package surfacing
        s5 = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=hw_nouveau)
        self.assertEqual(s5["reason_code"], wcos_d3d.REASON_NOUVEAU_FALLBACK)
        self.assertFalse(s5["tier_met"])
        self.assertEqual(s5["recommended_driver_pkg"], "nvidia-open-wcos")
        self.assertIn("nvidia-open-wcos", s5["reason"])

        # 6. tier_software_fallback
        s6 = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=hw_vbasic)
        self.assertEqual(s6["reason_code"], wcos_d3d.REASON_TIER_SOFTWARE_FALLBACK)
        self.assertFalse(s6["tier_met"])
        self.assertIsNone(s6["hwcheck_error_code"])

        # 7. hwcheck_unavailable
        s7 = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=self.tmp / "missing.json")
        self.assertEqual(s7["reason_code"], wcos_d3d.REASON_HWCHECK_UNAVAILABLE)
        self.assertFalse(s7["tier_met"])
        self.assertEqual(s7["hwcheck_error_code"], wcos_d3d.HWERR_MISSING)

    def test_nouveau_hostile_driver_package_name_is_sanitized(self) -> None:
        dxvk_app = {"min_gpu_tier": "Full", "d3d_backend": "dxvk"}
        hw_bad_pkg = _write_json(
            self.tmp / "nouveau-bad-pkg.json",
            {
                "tier": "Full",
                "gpus": [
                    {
                        "vendor": "0x10de",
                        "driver": "nouveau",
                        "tier": "Full",
                        "driver_package": "<b>evil; rm -rf /</b>",
                    }
                ],
            },
        )
        sel = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=hw_bad_pkg)
        self.assertEqual(sel["reason_code"], wcos_d3d.REASON_NOUVEAU_FALLBACK)
        self.assertIsNone(sel["recommended_driver_pkg"])
        self.assertNotIn("evil", sel["reason"])
        self.assertIn("nvidia-open-wcos", sel["reason"])

    def test_hwcheck_error_codes_distinguish_failure_modes(self) -> None:
        dxvk_app = {"min_gpu_tier": "Full", "d3d_backend": "dxvk"}

        real_full = _write_json(self.tmp / "real.json", {"tier": "Full", "gpus": []})
        sym = self.tmp / "sym.json"
        sym.symlink_to(real_full)
        fifo = self.tmp / "pipe.fifo"
        os.mkfifo(fifo)
        big = self.tmp / "oversized.json"
        big.write_bytes(b"{" + b" " * (wcos_d3d.MAX_REPORT_BYTES + 16) + b"}")
        bad_json = self.tmp / "bad.json"
        bad_json.write_text("{broken", encoding="utf-8")
        unk_tier = _write_json(self.tmp / "unk.json", {"tier": "MegaGPU", "gpus": []})

        expected = [
            (self.tmp / "no-such-file.json", wcos_d3d.HWERR_MISSING),
            (sym, wcos_d3d.HWERR_SYMLINK),
            (fifo, wcos_d3d.HWERR_NOT_REGULAR),
            (big, wcos_d3d.HWERR_OVERSIZED),
            (bad_json, wcos_d3d.HWERR_INVALID_JSON),
            (unk_tier, wcos_d3d.HWERR_UNKNOWN_TIER),
        ]
        for path, code in expected:
            with self.subTest(code=code):
                sel = wcos_d3d.select_d3d_backend(dxvk_app, hwcheck_path=path)
                self.assertFalse(sel["hwcheck_valid"])
                self.assertEqual(sel["hwcheck_error_code"], code)
                self.assertEqual(sel["reason_code"], wcos_d3d.REASON_HWCHECK_UNAVAILABLE)

    def test_helper_text_plan_and_standalone_cli_diagnostics(self) -> None:
        hw_nouveau = _write_json(
            self.tmp / "cli-nouveau.json",
            {
                "tier": "Full",
                "gpus": [{"vendor": "0x10de", "driver": "nouveau", "tier": "Full", "driver_package": "nvidia-580-wcos"}],
            },
        )
        conf = self.tmp / "launcher.conf"
        conf.write_text(
            f'allow_world_writable_dirs = true\n'
            f'display = "none"\n'
            f'hwcheck_path = "{hw_nouveau}"\n'
            f'compat_center_path = "{self.cc}"\n',
            encoding="utf-8",
        )
        # wcos-run-helper --plan (text mode) surfaces single-line d3d diagnostic
        p_txt = subprocess.run(
            [
                sys.executable,
                str(HELPER),
                "--plan",
                "--config",
                str(conf),
                "--exec",
                str(self.exe_dxvk),
                "--cwd",
                str(self.tmp),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_txt.returncode, 0, p_txt.stderr)
        self.assertIn(
            "d3d=wined3d host_tier=Full requested=dxvk tier_met=false fallback=true "
            "reason_code=nouveau_fallback driver_pkg=nvidia-580-wcos",
            p_txt.stdout,
        )

        # Standalone wcos_d3d.py --json CLI
        p_cli = subprocess.run(
            [
                sys.executable,
                str(WCOS_D3D_PATH),
                "--hwcheck",
                str(hw_nouveau),
                "--compat-center",
                str(self.cc),
                "--exe",
                str(self.exe_dxvk),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_cli.returncode, 0, p_cli.stderr)
        doc = json.loads(p_cli.stdout)
        self.assertEqual(doc["reason_code"], wcos_d3d.REASON_NOUVEAU_FALLBACK)
        self.assertEqual(doc["recommended_driver_pkg"], "nvidia-580-wcos")
        self.assertFalse(doc["dxvk_overrides_enabled"])
        self.assertNotIn("env", doc)

if __name__ == "__main__":
    unittest.main()
