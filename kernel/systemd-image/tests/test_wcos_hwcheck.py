#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline unit tests for wcos-hwcheck.py and hwcheck-test.sh using synthetic /sys /proc /dev fixtures."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
HWCHECK = BASE / "wcos-hwcheck.py"
TEST_SH = BASE / "hwcheck-test.sh"

V2_FLAGS = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush lm cx16 lahf_lm popcnt pni ssse3 sse4_1 sse4_2 avx2 vmx"
V1_ONLY_FLAGS = "fpu vme de pse tsc msr pae mce lm sse sse2"


def make_fixture(
    root: Path,
    *,
    cpus: int = 4,
    cpu_flags: str = V2_FLAGS,
    ram_mib: int = 8192,
    uefi: bool = True,
    secure_boot: bool | None = True,
    tpm_major: str | None = "2",
    evdev_names: list[str] | None = None,
    pci_devices: list[tuple[str, str, str, str, str | None]] | None = None,
    drm_cards: list[str] | None = None,
) -> tuple[Path, Path, Path]:
    sysfs = root / "sys"
    proc = root / "proc"
    dev = root / "dev"
    sysfs.mkdir()
    proc.mkdir()
    dev.mkdir()

    # /proc/cpuinfo
    blocks = []
    for i in range(cpus):
        blocks.append(f"processor\t: {i}\nflags\t\t: {cpu_flags}\n")
    (proc / "cpuinfo").write_text("\n".join(blocks), encoding="utf-8")

    # /proc/meminfo
    (proc / "meminfo").write_text(f"MemTotal:       {ram_mib * 1024} kB\n", encoding="utf-8")

    # /sys/firmware/efi
    if uefi:
        evars = sysfs / "firmware" / "efi" / "efivars"
        evars.mkdir(parents=True)
        if secure_boot is not None:
            val = b"\x06\x00\x00\x00" + (b"\x01" if secure_boot else b"\x00")
            (evars / "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c").write_bytes(val)

    # TPM
    if tpm_major is not None:
        tpm0 = sysfs / "class" / "tpm" / "tpm0"
        tpm0.mkdir(parents=True)
        (tpm0 / "tpm_version_major").write_text(f"{tpm_major}\n", encoding="utf-8")
        if tpm_major == "2":
            (dev / "tpmrm0").write_bytes(b"")

    # evdev
    names = evdev_names if evdev_names is not None else ["QEMU Virtio Keyboard", "QEMU Virtio Tablet"]
    if names:
        (dev / "input").mkdir(parents=True)
        for idx, nm in enumerate(names):
            (dev / "input" / f"event{idx}").write_bytes(b"")
            ev_sys = sysfs / "class" / "input" / f"event{idx}" / "device"
            ev_sys.mkdir(parents=True)
            (ev_sys / "name").write_text(nm + "\n", encoding="utf-8")

    # PCI devices: (slot, class, vendor, device, driver)
    if pci_devices:
        for slot, cls, ven, devid, drv in pci_devices:
            pdir = sysfs / "bus" / "pci" / "devices" / slot
            pdir.mkdir(parents=True)
            (pdir / "class").write_text(cls + "\n", encoding="utf-8")
            (pdir / "vendor").write_text(ven + "\n", encoding="utf-8")
            (pdir / "device").write_text(devid + "\n", encoding="utf-8")
            if drv:
                (pdir / "uevent").write_text(f"DRIVER={drv}\n", encoding="utf-8")

    # DRM cards
    if drm_cards:
        drm = sysfs / "class" / "drm"
        drm.mkdir(parents=True)
        for c in drm_cards:
            (drm / c).mkdir()

    return sysfs, proc, dev


class WcosHwcheckTests(unittest.TestCase):
    def _run(self, sysfs: Path, proc: Path, dev: Path, extra: list[str] | None = None) -> subprocess.CompletedProcess[str]:
        cmd = [
            sys.executable,
            str(HWCHECK),
            "--sysfs",
            str(sysfs),
            "--proc",
            str(proc),
            "--dev",
            str(dev),
            "--disk-total-gib",
            "128",
            "--disk-free-gib",
            "80",
        ]
        if extra:
            cmd.extend(extra)
        return subprocess.run(cmd, capture_output=True, text=True, check=False)

    def test_virtio_gpu_vm_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs, proc, dev = make_fixture(
                Path(td),
                ram_mib=2048,
                secure_boot=False,
                tpm_major=None,
                pci_devices=[("0000:00:02.0", "0x030000", "0x1af4", "0x1050", "virtio-pci")],
                drm_cards=["card0"],
            )
            r = self._run(sysfs, proc, dev, ["--vm-mode", "--json", "--strict"])
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            d = json.loads(r.stdout)
            self.assertEqual(d["preflight_status"], "pass")
            self.assertTrue(d["cpu"]["x86_64_v2"])
            self.assertEqual(d["firmware"]["mode"], "uefi")
            self.assertEqual(d["firmware"]["secure_boot"], "disabled")
            self.assertFalse(d["tpm"]["tpm2_ready"])
            self.assertEqual(d["evdev"]["virtio_inputs"], 2)
            self.assertEqual(d["gpus"]["best_tier"], "virtual-kms")
            self.assertEqual(d["gpus"]["devices"][0]["family"], "virtio-gpu")
            self.assertIsNone(d["gpus"]["devices"][0]["optional_package"])

    def test_nvidia_turing_plus_recommends_open_package(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs, proc, dev = make_fixture(
                Path(td),
                pci_devices=[("0000:01:00.0", "0x030000", "0x10de", "0x2484", "nouveau")],
                drm_cards=["card0"],
            )
            r = self._run(sysfs, proc, dev, ["--json", "--strict"])
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            d = json.loads(r.stdout)
            g = d["gpus"]["devices"][0]
            self.assertEqual(g["family"], "nvidia-turing-plus")
            self.assertEqual(g["driver_default"], "nouveau")
            self.assertEqual(g["optional_package"], "nvidia-open-wcos")
            self.assertEqual(g["tier"], "Full")
            self.assertEqual(d["firmware"]["secure_boot"], "enabled")
            self.assertTrue(d["tpm"]["tpm2_ready"])

    def test_nvidia_pascal_recommends_580_legacy(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs, proc, dev = make_fixture(
                Path(td),
                pci_devices=[("0000:01:00.0", "0x030000", "0x10de", "0x1b80", "nouveau")],
                drm_cards=["card0"],
            )
            d = json.loads(self._run(sysfs, proc, dev, ["--json"]).stdout)
            g = d["gpus"]["devices"][0]
            self.assertEqual(g["family"], "nvidia-maxwell-pascal-volta")
            self.assertEqual(g["optional_package"], "nvidia-580-wcos")
            self.assertEqual(g["tier"], "Full")

    def test_nvidia_tesla_desktop_only_no_340(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs, proc, dev = make_fixture(
                Path(td),
                uefi=False,
                tpm_major=None,
                pci_devices=[("0000:02:00.0", "0x030000", "0x10de", "0x0863", "nouveau")],
                drm_cards=["card0"],
            )
            d = json.loads(self._run(sysfs, proc, dev, ["--json"]).stdout)
            self.assertEqual(d["firmware"]["mode"], "bios")
            self.assertEqual(d["firmware"]["secure_boot"], "not_applicable")
            g = d["gpus"]["devices"][0]
            self.assertEqual(g["family"], "nvidia-tesla")
            self.assertEqual(g["tier"], "Desktop-only")
            self.assertIsNone(g["optional_package"])
            self.assertIn("340.xx", g["notes"])

    def test_amd_amdgpu_and_intel_i915_and_xe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs, proc, dev = make_fixture(
                Path(td),
                pci_devices=[
                    ("0000:00:02.0", "0x030000", "0x8086", "0x9a49", "i915"),
                    ("0000:01:00.0", "0x030000", "0x8086", "0x56a0", "xe"),
                    ("0000:02:00.0", "0x030000", "0x1002", "0x744c", "amdgpu"),
                    ("0000:03:00.0", "0x020000", "0x8086", "0x100e", "e1000"),  # NIC ignored
                ],
                drm_cards=["card0", "card1", "card2"],
            )
            d = json.loads(self._run(sysfs, proc, dev, ["--json"]).stdout)
            self.assertEqual(d["gpus"]["count"], 3)
            fams = [g["family"] for g in d["gpus"]["devices"]]
            self.assertEqual(fams, ["intel-i915", "intel-xe", "amd-amdgpu"])
            self.assertEqual(d["gpus"]["best_tier"], "Full")

    def test_low_ram_and_unknown_gpu_fail_strict(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs, proc, dev = make_fixture(
                Path(td),
                ram_mib=1024,
                pci_devices=[("0000:00:02.0", "0x030000", "0xdead", "0xbeef", None)],
            )
            r = self._run(sysfs, proc, dev, ["--json", "--strict"])
            self.assertEqual(r.returncode, 1)
            d = json.loads(r.stdout)
            self.assertEqual(d["preflight_status"], "fail")
            self.assertEqual(d["memory"]["status"], "fail")
            self.assertEqual(d["gpus"]["best_tier"], "Unsupported")
            self.assertEqual(d["gpus"]["status"], "fail")

    def test_cpu_without_v2_flags_warns(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs, proc, dev = make_fixture(
                Path(td),
                cpu_flags=V1_ONLY_FLAGS,
                pci_devices=[("0000:00:02.0", "0x030000", "0x8086", "0x9a49", "i915")],
            )
            r = self._run(sysfs, proc, dev, ["--json"])
            self.assertEqual(r.returncode, 0)
            d = json.loads(r.stdout)
            self.assertEqual(d["cpu"]["status"], "warn")
            self.assertFalse(d["cpu"]["x86_64_v2"])
            self.assertIn("sse4_2", d["cpu"]["missing_v2_flags"])
            self.assertEqual(d["preflight_status"], "warn")

    def test_human_readable_output_format(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs, proc, dev = make_fixture(
                Path(td),
                pci_devices=[("0000:00:02.0", "0x030000", "0x10de", "0x2484", "nouveau")],
                drm_cards=["card0"],
            )
            r = self._run(sysfs, proc, dev)
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            self.assertIn("WCOS-HWCHECK: status=PASS", r.stdout)
            self.assertIn("optional=nvidia-open-wcos", r.stdout)
            self.assertIn("tier=Full", r.stdout)

    def test_hwcheck_sh_syntax_shellcheck_and_offline_log_check(self) -> None:
        r = subprocess.run(["bash", "-n", str(TEST_SH)], capture_output=True, text=True, check=False)
        self.assertEqual(r.returncode, 0, msg=r.stderr)
        if shutil.which("shellcheck"):
            sc = subprocess.run(["shellcheck", str(TEST_SH)], capture_output=True, text=True, check=False)
            self.assertEqual(sc.returncode, 0, msg=sc.stdout + sc.stderr)

        good_log = "\n".join(
            [
                "WCOS-EXTRA: started wcos-hwcheck-probe.service",
                "WCOS-HWCHECK: status=PASS",
                "WCOS-HWCHECK-PROBE: json_ok=yes status=pass cpu_v2=True fw=uefi gpu_tier=virtual-kms gpu_family=virtio-gpu PASS",
                "WCOS-SELFTEST: multi-user.target=active",
                "WCOS-SELFTEST: failed-units=[]",
                "WCOS-SYSTEMD-OK",
                "reboot: Power down",
            ]
        )
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "serial.log"
            log.write_text(good_log + "\n", encoding="utf-8")
            chk = subprocess.run(["bash", str(TEST_SH), "--check-logs", str(log)], capture_output=True, text=True, check=False)
            self.assertEqual(chk.returncode, 0, msg=chk.stdout + chk.stderr)
            self.assertIn("hwcheck-test: 7 passed, 0 failed", chk.stdout)

        skip = subprocess.run(["bash", str(TEST_SH), "--image", "/nonexistent/wcos.img"], capture_output=True, text=True, check=False)
        self.assertEqual(skip.returncode, 77, msg=skip.stdout + skip.stderr)

    def test_guest_hwcheck_service_hardening_and_ordering(self) -> None:
        import configparser

        unit_path = HWCHECK.parent / "guest" / "wcos-hwcheck.service"
        self.assertTrue(unit_path.is_file(), f"missing {unit_path}")
        cp = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
        cp.optionxform = str
        cp.read(unit_path, encoding="utf-8")

        self.assertEqual(cp.get("Service", "Type"), "oneshot")
        self.assertEqual(cp.get("Service", "RemainAfterExit"), "yes")
        self.assertEqual(cp.get("Service", "ExecStart"), "/usr/libexec/wcos/wcos-hwcheck-boot")
        self.assertEqual(cp.get("Service", "NoNewPrivileges"), "yes")
        self.assertEqual(cp.get("Service", "ProtectSystem"), "strict")
        self.assertEqual(cp.get("Service", "ProtectHome"), "yes")
        self.assertEqual(cp.get("Service", "PrivateTmp"), "disconnected")
        self.assertEqual(cp.get("Service", "PrivateNetwork"), "yes")
        self.assertEqual(cp.get("Service", "CapabilityBoundingSet"), "")
        self.assertIn("/run/wcos", cp.get("Service", "ReadWritePaths").split())
        self.assertIn("multi-user.target", cp.get("Unit", "Before").split())
        self.assertIn("multi-user.target", cp.get("Install", "WantedBy").split())

    def test_guest_hwcheck_boot_wrapper_pass_and_lowspec(self) -> None:
        wrapper = HWCHECK.parent / "guest" / "wcos-hwcheck-boot"
        self.assertTrue(wrapper.is_file(), f"missing {wrapper}")
        bn = subprocess.run(["bash", "-n", str(wrapper)], capture_output=True, text=True, check=False)
        self.assertEqual(bn.returncode, 0, msg=bn.stderr)
        if shutil.which("shellcheck"):
            sc = subprocess.run(["shellcheck", str(wrapper)], capture_output=True, text=True, check=False)
            self.assertEqual(sc.returncode, 0, msg=sc.stdout + sc.stderr)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "pass").mkdir()
            (root / "low").mkdir()
            sysfs, proc, dev = make_fixture(
                root / "pass",
                pci_devices=[("0000:00:02.0", "0x030000", "0x1002", "0x744c", "amdgpu")],
                drm_cards=["card0"],
            )
            out_dir = root / "run-pass"
            env = {
                **os.environ,
                "WCOS_HWCHECK_BIN": str(HWCHECK),
                "WCOS_HWCHECK_OUT_DIR": str(out_dir),
                "WCOS_HWCHECK_VM_MODE": "0",
                "WCOS_HWCHECK_SYSFS": str(sysfs),
                "WCOS_HWCHECK_PROC": str(proc),
                "WCOS_HWCHECK_DEV": str(dev),
                "WCOS_HWCHECK_DISK_TOTAL_GIB": "128",
                "WCOS_HWCHECK_DISK_FREE_GIB": "80",
            }
            r = subprocess.run(["bash", str(wrapper)], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            self.assertIn("WCOS-HWCHECK: status=PASS", r.stdout)
            self.assertIn("gpu_tier=Full", r.stdout)
            out_json = out_dir / "hwcheck.json"
            self.assertTrue(out_json.is_file())
            self.assertEqual(out_json.stat().st_mode & 0o777, 0o644)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["preflight_status"], "pass")

            # Low-spec fixture: wcos-hwcheck reports fail/warn, wrapper still exits 0 and writes JSON
            sysfs2, proc2, dev2 = make_fixture(root / "low", ram_mib=2048, pci_devices=[], drm_cards=[])
            out_dir2 = root / "run-low"
            env2 = {
                **env,
                "WCOS_HWCHECK_OUT_DIR": str(out_dir2),
                "WCOS_HWCHECK_SYSFS": str(sysfs2),
                "WCOS_HWCHECK_PROC": str(proc2),
                "WCOS_HWCHECK_DEV": str(dev2),
                "WCOS_HWCHECK_DISK_TOTAL_GIB": "20",
                "WCOS_HWCHECK_DISK_FREE_GIB": "5",
            }
            r2 = subprocess.run(["bash", str(wrapper)], env=env2, capture_output=True, text=True, check=False)
            self.assertEqual(r2.returncode, 0, msg=r2.stdout + r2.stderr)
            self.assertIn("WCOS-HWCHECK: status=FAIL", r2.stdout)
            data2 = json.loads((out_dir2 / "hwcheck.json").read_text(encoding="utf-8"))
            self.assertEqual(data2["preflight_status"], "fail")

    def test_build_image_wires_wcos_hwcheck(self) -> None:
        bi = HWCHECK.parent / "build-image.sh"
        bn = subprocess.run(["bash", "-n", str(bi)], capture_output=True, text=True, check=False)
        self.assertEqual(bn.returncode, 0, msg=bn.stderr)
        txt = bi.read_text(encoding="utf-8")
        self.assertIn('install -m 0755 "$HERE/wcos-hwcheck.py" "$DIR/usr/bin/wcos-hwcheck"', txt)
        self.assertIn('install -m 0755 "$S/wcos-hwcheck-boot" "$DIR/usr/libexec/wcos/wcos-hwcheck-boot"', txt)
        self.assertIn('install -m 0644 "$S/wcos-hwcheck.service" "$DIR/etc/systemd/system/"', txt)
        enable_line = [ln for ln in txt.splitlines() if "systemctl enable" in ln and "wcos-heartbeat.service" in ln]
        self.assertTrue(enable_line and "wcos-hwcheck.service" in enable_line[0])


    def test_amd_modern_ryzen_apu_classifies_as_amdgpu_full(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysfs, proc, dev = make_fixture(
                Path(td),
                pci_devices=[
                    ("0000:c4:00.0", "0x030000", "0x1002", "0x15bf", "amdgpu"),
                    ("0000:01:00.0", "0x030000", "0x1002", "0x1638", None),
                    ("0000:02:00.0", "0x030000", "0x1002", "0x9440", "radeon"),
                ],
                drm_cards=["card0"],
            )
            r = self._run(sysfs, proc, dev, extra=["--json"])
            self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)
            data = json.loads(r.stdout)
            by_dev = {d["device_id"]: d for d in data["gpus"]["devices"]}
            self.assertEqual(by_dev["0x15bf"]["family"], "amd-amdgpu")
            self.assertEqual(by_dev["0x15bf"]["tier"], "Full")
            self.assertEqual(by_dev["0x1638"]["family"], "amd-amdgpu")
            self.assertEqual(by_dev["0x1638"]["tier"], "Full")
            self.assertEqual(by_dev["0x9440"]["family"], "amd-radeon")
            self.assertEqual(by_dev["0x9440"]["tier"], "Desktop-only")
            self.assertEqual(data["gpus"]["best_tier"], "Full")

    def test_gpu_hardware_config_policy_invariants(self) -> None:
        import re

        cfg_dir = HWCHECK.parent.parent / "config"
        gpu_cfg = cfg_dir / "gpu-hardware.config"
        wcos_cfg = cfg_dir / "wcos.config"
        self.assertTrue(gpu_cfg.is_file(), f"missing {gpu_cfg}")
        self.assertTrue(wcos_cfg.is_file(), f"missing {wcos_cfg}")

        def parse_cfg(path: Path) -> dict[str, str]:
            out: dict[str, str] = {}
            for line in path.read_text(encoding="utf-8").splitlines():
                m = re.match(r"^(CONFIG_[A-Z0-9_]+)=(.+)$", line)
                if m:
                    out[m.group(1)] = m.group(2)
            return out

        gpu = parse_cfg(gpu_cfg)
        wcos = parse_cfg(wcos_cfg)

        # Policy: real-hardware GPU drivers stay loadable modules (=m) so
        # modprobe.blacklist=nouveau and firmware loading work cleanly.
        for key in (
            "CONFIG_DRM_NOUVEAU",
            "CONFIG_DRM_AMDGPU",
            "CONFIG_DRM_RADEON",
            "CONFIG_DRM_I915",
            "CONFIG_DRM_XE",
        ):
            self.assertEqual(gpu.get(key), "m", f"{key} must be =m in gpu-hardware.config")

        for key in (
            "CONFIG_DRM_SIMPLEDRM",
            "CONFIG_DRM_FBDEV_EMULATION",
            "CONFIG_MODULE_COMPRESS_ZSTD",
            "CONFIG_FW_LOADER_COMPRESS_ZSTD",
        ):
            self.assertEqual(gpu.get(key), "y", f"{key} must be =y in gpu-hardware.config")

        # Virtual QEMU graphics stay built-in in wcos.config, with no conflicting overlap.
        self.assertEqual(wcos.get("CONFIG_DRM_VIRTIO_GPU"), "y")
        self.assertEqual(wcos.get("CONFIG_DRM_BOCHS"), "y")
        self.assertEqual(set(gpu).intersection(wcos), set())

    def test_all_tracked_systemd_image_scripts_pass_shellcheck_warning(self) -> None:
        if not shutil.which("shellcheck"):
            self.skipTest("shellcheck not installed")
        img_dir = HWCHECK.parent
        scripts = sorted(img_dir.glob("*.sh")) + [img_dir / "guest" / "wcos-hwcheck-boot"]
        self.assertGreater(len(scripts), 0)
        sc = subprocess.run(
            ["shellcheck", "-S", "warning", *[str(p) for p in scripts]],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(sc.returncode, 0, msg=sc.stdout + sc.stderr)

if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(WcosHwcheckTests)
    runner = unittest.TextTestRunner(verbosity=1)
    res = runner.run(suite)
    passed = res.testsRun - len(res.failures) - len(res.errors)
    failed = len(res.failures) + len(res.errors)
    print(f"test_wcos_hwcheck: {passed} passed, {failed} failed")
    raise SystemExit(0 if res.wasSuccessful() else 1)
