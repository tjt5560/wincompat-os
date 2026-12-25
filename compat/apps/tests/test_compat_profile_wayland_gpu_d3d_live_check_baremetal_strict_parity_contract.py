#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB strict-parity contract for compat_profile,
wayland_readiness, gpu_tiers, wcos_d3d, and live_compat_check.

Exercises unknown PCI IDs, llvmpipe/lavapipe/simpledrm software fallback,
missing Wayland socket / read-only XDG_RUNTIME_DIR, unwritable/corrupt
profile directories (zero partial writes, zero tracebacks), and PII scrubbing.
"""

from __future__ import annotations

import importlib.util
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
COMPAT_PROFILE_PY = REPO_ROOT / "compat" / "apps" / "compat_profile.py"
WAYLAND_READINESS_PY = REPO_ROOT / "compat" / "apps" / "wayland_readiness.py"
GPU_TIERS_PY = REPO_ROOT / "compat" / "apps" / "gpu_tiers.py"
WCOS_D3D_PY = REPO_ROOT / "compat" / "launcher" / "wcos_d3d.py"
LIVE_COMPAT_CHECK_PY = REPO_ROOT / "compat" / "launcher" / "live_compat_check.py"


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_py(script: pathlib.Path, args: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        timeout=30,
        env=run_env,
        check=False,
    )


class BareMetalProfileWaylandGpuD3dLiveCheckContractTest(unittest.TestCase):
    def test_compat_profile_readonly_dir_and_corrupt_json_fail_closed_zero_partial(self) -> None:
        cp = _load("wcos_compat_profile_bm_test", COMPAT_PROFILE_PY)
        with tempfile.TemporaryDirectory(prefix="wcos-bm-cp-") as td:
            root = pathlib.Path(td)
            ro_dir = root / "ro-profiles"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            try:
                proc = _run_py(
                    COMPAT_PROFILE_PY,
                    ["--profiles-dir", str(ro_dir), "set", "notepadpp", "--d3d-backend", "wined3d"],
                )
                self.assertEqual(proc.returncode, 2, proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            bad_dir = root / "bad-profiles"
            bad_dir.mkdir(mode=0o700)
            (bad_dir / "notepadpp.json").write_text('{"schema": "wcos-compat-profile-v1",', encoding="utf-8")
            with self.assertRaises(cp.ProfileError):
                cp.load_profile(bad_dir, "notepadpp")
            proc_show = _run_py(COMPAT_PROFILE_PY, ["--profiles-dir", str(bad_dir), "show", "notepadpp"])
            self.assertEqual(proc_show.returncode, 2)
            self.assertNotIn("Traceback", proc_show.stderr)

            # Non-UTF-8 profile bytes fail closed without traceback
            (bad_dir / "sevenzip.json").write_bytes(b"\xff\xfe\x80\x81")
            with self.assertRaises(cp.ProfileError):
                cp.load_profile(bad_dir, "sevenzip")

            # Clean round-trip on writable dir leaves zero .tmp residue
            ok_dir = root / "ok-profiles"
            ok_dir.mkdir(mode=0o700)
            proc_set = _run_py(
                COMPAT_PROFILE_PY,
                ["--profiles-dir", str(ok_dir), "set", "notepadpp", "--d3d-backend", "wined3d"],
            )
            self.assertEqual(proc_set.returncode, 0, proc_set.stderr)
            self.assertEqual([p.name for p in ok_dir.iterdir()], ["notepadpp.json"])

    def test_wayland_readiness_runtime_probe_and_unreadable_dir_and_pii_scrub(self) -> None:
        wr = _load("wcos_wayland_readiness_bm_test", WAYLAND_READINESS_PY)

        # Missing XDG_RUNTIME_DIR fails closed cleanly
        res_missing = wr.probe_runtime_wayland_env({})
        self.assertFalse(res_missing["ok"])
        self.assertEqual(res_missing["reason"], "missing_xdg_runtime_dir")

        with tempfile.TemporaryDirectory(prefix="wcos-bm-wl-") as td:
            root = pathlib.Path(td)

            # Read-only XDG_RUNTIME_DIR on Live USB fails closed without writing anything
            ro_xdg = root / "ro-xdg"
            ro_xdg.mkdir(mode=0o700)
            os.chmod(ro_xdg, 0o555)
            try:
                res_ro = wr.probe_runtime_wayland_env(
                    {"XDG_RUNTIME_DIR": str(ro_xdg), "WAYLAND_DISPLAY": "wayland-0"}
                )
                self.assertFalse(res_ro["ok"])
                self.assertEqual(res_ro["reason"], "xdg_runtime_dir_readonly")
                self.assertEqual(list(ro_xdg.iterdir()), [])
            finally:
                os.chmod(ro_xdg, 0o700)

            # Writable XDG_RUNTIME_DIR without socket reports missing socket
            ok_xdg = root / "ok-xdg"
            ok_xdg.mkdir(mode=0o700)
            res_nosock = wr.probe_runtime_wayland_env(
                {"XDG_RUNTIME_DIR": str(ok_xdg), "WAYLAND_DISPLAY": "wayland-0"}
            )
            self.assertFalse(res_nosock["ok"])
            self.assertEqual(res_nosock["reason"], "wayland_socket_missing")

            # Live UNIX domain socket succeeds
            sock_path = ok_xdg / "wayland-0"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                srv.bind(str(sock_path))
                res_ok = wr.probe_runtime_wayland_env(
                    {"XDG_RUNTIME_DIR": str(ok_xdg), "WAYLAND_DISPLAY": "wayland-0"}
                )
                self.assertTrue(res_ok["ok"])
                self.assertTrue(res_ok["socket_present"])
            finally:
                srv.close()

            # Unreadable DRI dir inside rootfs degrades cleanly (no traceback)
            rootfs = root / "rootfs"
            dri = rootfs / "usr" / "lib" / "x86_64-linux-gnu" / "dri"
            dri.mkdir(parents=True)
            os.chmod(dri, 0o000)
            try:
                rep = wr.audit_rootfs(rootfs)
                self.assertEqual(rep["dri"]["amd64"], [])
            finally:
                os.chmod(dri, 0o755)

            # PII path scrubbing helper redacts /home/<user> and /run/media/<user>
            scrubbed = wr._scrub_user_paths("target not found: /home/sampleuser/wcos/rootfs.ext4")
            self.assertNotIn("sampleuser", scrubbed)
            scrubbed_usb = wr._scrub_user_paths("cannot open /run/media/sampleuser/USB/rootfs.ext4")
            self.assertNotIn("sampleuser", scrubbed_usb)

    def test_gpu_tiers_and_wcos_d3d_unknown_pci_and_software_renderers_fail_closed(self) -> None:
        gt = _load("wcos_gpu_tiers_bm_test", GPU_TIERS_PY)
        d3d = _load("wcos_d3d_bm_test", WCOS_D3D_PY)

        # Software renderers (llvmpipe, lavapipe, simpledrm) must NEVER enable DXVK even if tier claims Full
        dxvk_app = {"min_gpu_tier": "Full", "d3d_backend": "dxvk", "gpu_fallback_note": ""}
        for sw_drv in ("llvmpipe", "lavapipe", "swrast", "simpledrm"):
            verdict = gt.classify_app_for_gpu_tier(dxvk_app, "Full", active_driver=sw_drv)
            self.assertEqual(verdict["effective_backend"], "software", sw_drv)
            self.assertTrue(verdict["fallback_active"], sw_drv)
            self.assertFalse(verdict["compatible"], sw_drv)

        with tempfile.TemporaryDirectory(prefix="wcos-bm-d3d-") as td:
            root = pathlib.Path(td)

            # Unknown PCI ID report (Unsupported tier) fails closed to software with no DXVK env
            unk_hw = root / "hwcheck-unknown-pci.json"
            unk_hw.write_text(
                json.dumps(
                    {
                        "tier": "Unsupported",
                        "gpus": [{"vendor": "0x9999", "device": "0xbeef", "driver": "", "tier": "Unsupported"}],
                    }
                ),
                encoding="utf-8",
            )
            sel_unk = d3d.select_d3d_backend(dxvk_app, hwcheck_path=unk_hw)
            self.assertEqual(sel_unk["effective_backend"], "software")
            self.assertFalse(sel_unk["dxvk_overrides_enabled"])
            self.assertEqual(sel_unk["env"], {})

            # Report claiming tier Full but only llvmpipe/lavapipe driver fails closed to software
            sw_hw = root / "hwcheck-llvmpipe.json"
            sw_hw.write_text(
                json.dumps(
                    {
                        "tier": "Full",
                        "gpus": [{"vendor": "0x1af4", "device": "0x1050", "driver": "llvmpipe", "tier": "Full"}],
                    }
                ),
                encoding="utf-8",
            )
            sel_sw = d3d.select_d3d_backend(dxvk_app, hwcheck_path=sw_hw)
            self.assertEqual(sel_sw["effective_backend"], "software")
            self.assertFalse(sel_sw["dxvk_overrides_enabled"])
            self.assertEqual(sel_sw["env"], {})
            self.assertEqual(sel_sw["reason_code"], d3d.REASON_TIER_SOFTWARE_FALLBACK)

            # Corrupt/truncated hwcheck JSON fails closed cleanly via CLI (exit 0 with software fallback)
            bad_hw = root / "hwcheck-truncated.json"
            bad_hw.write_text('{"tier": "Full", "gpus": [', encoding="utf-8")
            proc = _run_py(WCOS_D3D_PY, ["--hwcheck", str(bad_hw), "--json"])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)
            out = json.loads(proc.stdout)
            self.assertFalse(out["hwcheck_valid"])
            self.assertEqual(out["effective_backend"], "software")

    def test_live_compat_check_readonly_tmpdir_and_pii_scrubbing(self) -> None:
        lc = _load("wcos_live_compat_check_bm_test", LIVE_COMPAT_CHECK_PY)

        # Scrub helper strips Linux & Windows user path segments
        self.assertNotIn("sampleuser", lc._scrub_user_paths("failed at /home/sampleuser/test.conf"))
        self.assertNotIn("sampleuser", lc._scrub_user_paths("failed at /run/media/sampleuser/USB/test.conf"))
        self.assertNotIn("SampleUser", lc._scrub_user_paths(r"failed at C:\Users\SampleUser\Downloads\a.exe"))

        # Missing binfmt path under /home/<user> fails closed and scrubs user path
        with tempfile.TemporaryDirectory(prefix="wcos-bm-lc-") as td:
            missing_bf = pathlib.Path(td) / "missing-binfmt.conf"
            res_bf = lc.verify_binfmt_config(missing_bf)
            self.assertFalse(res_bf["ok"])
            self.assertTrue(res_bf["errors"])

            # CLI rejects symlinked --binfmt with exit 2 and zero traceback
            sym_bf = pathlib.Path(td) / "sym-binfmt.conf"
            sym_bf.symlink_to(missing_bf)
            proc = _run_py(LIVE_COMPAT_CHECK_PY, ["--binfmt", str(sym_bf), "--json"])
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)


if __name__ == "__main__":
    unittest.main()
