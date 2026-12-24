#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only older-hardware performance & minimum-spec/GPU support policy guards.

Covers Phase 6 older-hardware tuning and hardware-support policy invariants:
  - wcos-hwcheck low-RAM, older-CPU (x86-64-v2 vs pre-v2 vs non-64-bit), and
    disk minimum/recommended threshold checks.
  - GPU support policy & fallback tiers (out-of-box nouveau/amdgpu/radeon/
    i915/xe/virtio-gpu/bochs, optional Turing+ nvidia-open-wcos and
    Maxwell/Pascal/Volta nvidia-580-wcos, explicit no-340.xx Tesla Desktop-only
    policy, and gpu-hardware.config module/simpledrm invariants).
  - Live execution of guest/wcos-hwcheck-boot confirming low-spec hardware
    writes atomic 0644 JSON diagnostics without blocking boot.
  - Systemd wcos.slice memory/task caps, kernel memory-pressure config
    (CONFIG_CGROUPS, CONFIG_MEMCG, CONFIG_PSI), hardware-baseline evaluation
    budgets (idle RAM <= 1024 MiB, apparent disk <= 16 GiB, KVM boot <= 30 s),
    and software-rendered shell RSS budget documentation.
  - Static AST zero-network-import guarantee.
"""

from __future__ import annotations

import ast
import configparser
import importlib.util
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
GUEST_DIR = IMG_DIR / "guest"
CONFIG_DIR = REPO_ROOT / "kernel" / "config"

HWCHECK_PY = IMG_DIR / "wcos-hwcheck.py"
HWCHECK_BOOT_SH = GUEST_DIR / "wcos-hwcheck-boot"
WCOS_SLICE = GUEST_DIR / "wcos.slice"
WCOS_CONFIG = CONFIG_DIR / "wcos.config"
GPU_CONFIG = CONFIG_DIR / "gpu-hardware.config"
BASELINE_PY = REPO_ROOT / "kernel" / "baseline" / "measure-hardware-baseline.py"
PERF_BUDGET_DOC = REPO_ROOT / "docs" / "shell" / "PHASE6_PERF_BUDGET.md"

FORBIDDEN_NET_MODULES = {
    "aiohttp",
    "ftplib",
    "http",
    "httplib",
    "httpx",
    "imaplib",
    "poplib",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "telnetlib",
    "urllib",
    "urllib3",
    "xmlrpc",
}


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_proc(proc_dir: Path, *, cpus: int, flags: str, mem_mib: int) -> None:
    proc_dir.mkdir(parents=True, exist_ok=True)
    cpu_blocks = [f"processor\t: {i}\nflags\t\t: {flags}\n" for i in range(cpus)]
    (proc_dir / "cpuinfo").write_text("\n".join(cpu_blocks), encoding="utf-8")
    (proc_dir / "meminfo").write_text(
        f"MemTotal:       {mem_mib * 1024} kB\nMemAvailable:   {(mem_mib // 2) * 1024} kB\n",
        encoding="utf-8",
    )


def _write_pci_gpu(
    sysfs_dir: Path,
    slot: str,
    *,
    vendor_hex: str,
    device_hex: str,
    class_hex: str = "0x030000",
) -> None:
    dev = sysfs_dir / "bus" / "pci" / "devices" / slot
    dev.mkdir(parents=True, exist_ok=True)
    (dev / "vendor").write_text(vendor_hex + "\n", encoding="utf-8")
    (dev / "device").write_text(device_hex + "\n", encoding="utf-8")
    (dev / "class").write_text(class_hex + "\n", encoding="utf-8")


class TestOlderHardwarePerfAndMinSpecGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.hwcheck = _load_module("wcos_hwcheck_mod", HWCHECK_PY)
        cls.baseline = _load_module("wcos_hw_baseline_mod", BASELINE_PY)

    def test_wcos_hwcheck_low_ram_and_older_cpu_thresholds(self) -> None:
        """Verify CPU baseline (x86-64-v2/pre-v2/32-bit), RAM, and disk thresholds."""
        hw = self.hwcheck
        v2_flags = " ".join(hw.X86_64_V2_FLAGS)

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1) 2012-era dual-core x86-64-v2 CPU without AVX2 -> pass.
            p_v2 = root / "proc_v2"
            _write_proc(p_v2, cpus=2, flags=v2_flags, mem_mib=4096)
            cpu_v2 = hw.inspect_cpu(p_v2)
            self.assertEqual(cpu_v2["status"], "pass")
            self.assertTrue(cpu_v2["x86_64_v2"])
            self.assertFalse(cpu_v2["avx2"])
            self.assertEqual(cpu_v2["missing_v2_flags"], [])

            # 2) Pre-v2 64-bit CPU (has lm, lacks sse4_2 and popcnt) -> warn, never crash.
            p_old = root / "proc_old"
            _write_proc(p_old, cpus=2, flags="fpu lm cx16 lahf_lm pni ssse3 sse4_1", mem_mib=3584)
            cpu_old = hw.inspect_cpu(p_old)
            self.assertEqual(cpu_old["status"], "warn")
            self.assertTrue(cpu_old["x86_64"])
            self.assertFalse(cpu_old["x86_64_v2"])
            self.assertEqual(set(cpu_old["missing_v2_flags"]), {"popcnt", "sse4_2"})

            # 3) Non-64-bit CPU (no lm flag) -> fail.
            p_32 = root / "proc_32"
            _write_proc(p_32, cpus=1, flags="fpu sse sse2", mem_mib=2048)
            cpu_32 = hw.inspect_cpu(p_32)
            self.assertEqual(cpu_32["status"], "fail")
            self.assertFalse(cpu_32["x86_64"])

            # 4) RAM thresholds: 3584 MiB (4 GiB nominal bare-metal min), 2048 MiB (low-RAM), 8192 MiB (recommended).
            mem_min = hw.inspect_memory(p_old, min_ram_mib=3584)
            self.assertEqual(mem_min["status"], "pass")
            self.assertTrue(mem_min["meets_baremetal_min"])
            self.assertFalse(mem_min["meets_recommended"])

            mem_low_bm = hw.inspect_memory(p_32, min_ram_mib=3584)
            self.assertEqual(mem_low_bm["status"], "fail")
            self.assertFalse(mem_low_bm["meets_min"])
            self.assertFalse(mem_low_bm["meets_baremetal_min"])

            mem_low_vm = hw.inspect_memory(p_32, min_ram_mib=1024)
            self.assertEqual(mem_low_vm["status"], "pass")
            self.assertTrue(mem_low_vm["meets_min"])

            p_rec = root / "proc_rec"
            _write_proc(p_rec, cpus=4, flags=v2_flags + " avx2", mem_mib=8192)
            mem_rec = hw.inspect_memory(p_rec, min_ram_mib=3584)
            self.assertEqual(mem_rec["status"], "pass")
            self.assertTrue(mem_rec["meets_recommended"])

            # 5) Disk thresholds: 64 GiB meets bare-metal minimum; 32 GiB fails bare-metal minimum.
            d_ok = hw.inspect_disk(root, min_disk_gib=60.0, override_total_gib=64.0, override_free_gib=40.0)
            self.assertEqual(d_ok["status"], "pass")
            self.assertTrue(d_ok["meets_baremetal_min"])
            d_small = hw.inspect_disk(root, min_disk_gib=60.0, override_total_gib=32.0, override_free_gib=20.0)
            self.assertEqual(d_small["status"], "fail")
            self.assertFalse(d_small["meets_baremetal_min"])

    def test_gpu_support_policy_and_fallback_tiers(self) -> None:
        """Verify GPU tier classification, out-of-box fallbacks, and gpu-hardware.config policy."""
        hw = self.hwcheck

        cases = [
            # NVIDIA: nouveau always default; optional package only on Maxwell+ / Turing+; no 340.xx on Tesla.
            (0x10DE, 0x2504, None, "Full", "nouveau", "nvidia-open-wcos"),
            (0x10DE, 0x1B80, None, "Full", "nouveau", "nvidia-580-wcos"),
            (0x10DE, 0x0640, None, "Desktop-only", "nouveau", None),
            # AMD: modern APU/GCN+ -> amdgpu Full; pre-GCN -> radeon Desktop-only.
            (0x1002, 0x15BF, None, "Full", "amdgpu", None),
            (0x1002, 0x6500, None, "Desktop-only", "radeon", None),
            # Intel: i915 & Xe -> Full.
            (0x8086, 0x3E92, None, "Full", "i915", None),
            (0x8086, 0x56A0, None, "Full", "xe", None),
            # Virtual KMS & basic fallback.
            (0x1AF4, 0x1050, "virtio-pci", "virtual-kms", "virtio-gpu", None),
            (0x1234, 0x1111, None, "virtual-basic", "bochs-drm", None),
        ]
        for vendor, dev, drv, exp_tier, exp_default, exp_opt in cases:
            got = hw.classify_pci_gpu(vendor, dev, drv)
            self.assertEqual(got["tier"], exp_tier, f"GPU {vendor:#x}:{dev:#x} tier mismatch: {got}")
            self.assertEqual(got["driver_default"], exp_default, f"GPU {vendor:#x}:{dev:#x} default driver")
            self.assertEqual(got["optional_package"], exp_opt, f"GPU {vendor:#x}:{dev:#x} optional pkg")

        # Verify gpu-hardware.config enforces safe-mode simpledrm + nouveau as loadable module (=m, never =y).
        gpu_cfg = GPU_CONFIG.read_text(encoding="utf-8")
        self.assertIn("CONFIG_DRM_NOUVEAU=m", gpu_cfg)
        self.assertNotIn("CONFIG_DRM_NOUVEAU=y", gpu_cfg)
        self.assertIn("CONFIG_DRM_SIMPLEDRM=y", gpu_cfg)
        self.assertIn("CONFIG_DRM_FBDEV_EMULATION=y", gpu_cfg)
        self.assertIn("CONFIG_DRM_AMDGPU=m", gpu_cfg)
        self.assertIn("CONFIG_DRM_RADEON=m", gpu_cfg)
        self.assertIn("CONFIG_DRM_I915=m", gpu_cfg)
        self.assertIn("CONFIG_DRM_XE=m", gpu_cfg)

    def test_wcos_hwcheck_boot_runner_never_blocks_low_spec_boot(self) -> None:
        """Real guest/wcos-hwcheck-boot exits 0 and writes 0644 JSON even on sub-minimum hardware."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc_dir = root / "proc"
            sysfs_dir = root / "sys"
            dev_dir = root / "dev"
            out_dir = root / "run-wcos"

            _write_proc(proc_dir, cpus=1, flags="fpu lm cx16", mem_mib=2048)
            _write_pci_gpu(sysfs_dir, "0000:00:02.0", vendor_hex="0x1234", device_hex="0x1111")
            (dev_dir / "input").mkdir(parents=True, exist_ok=True)
            (dev_dir / "input" / "event0").write_bytes(b"")

            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "WCOS_HWCHECK_BIN": str(HWCHECK_PY),
                "WCOS_HWCHECK_OUT_DIR": str(out_dir),
                "WCOS_HWCHECK_VM_MODE": "0",
                "WCOS_HWCHECK_SYSFS": str(sysfs_dir),
                "WCOS_HWCHECK_PROC": str(proc_dir),
                "WCOS_HWCHECK_DEV": str(dev_dir),
                "WCOS_HWCHECK_DISK_TOTAL_GIB": "30",
                "WCOS_HWCHECK_DISK_FREE_GIB": "18",
            }
            proc = subprocess.run(
                ["bash", str(HWCHECK_BOOT_SH)],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("WCOS-HWCHECK: status=FAIL", proc.stdout)
            self.assertIn("gpu_tier=virtual-basic", proc.stdout)

            out_json = out_dir / "hwcheck.json"
            self.assertTrue(out_json.is_file())
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o644)
            # Atomic rename leaves no stray temp files behind.
            self.assertEqual(list(out_dir.glob("hwcheck.json.tmp.*")), [])

            payload = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(payload["preflight_status"], "fail")
            self.assertEqual(payload["gpus"]["best_tier"], "virtual-basic")
            self.assertEqual(payload["firmware"]["mode"], "bios")

    def test_memory_and_boot_performance_budgets_and_slice_guards(self) -> None:
        """Verify wcos.slice caps, kernel memory accounting config, and baseline perf budgets."""
        # 1) wcos.slice keeps runaway apps bounded on 4 GiB machines without cgroup delegation.
        cp = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
        cp.optionxform = str
        cp.read(WCOS_SLICE, encoding="utf-8")
        self.assertEqual(cp.get("Slice", "MemoryHigh"), "80%")
        self.assertEqual(cp.get("Slice", "MemoryMax"), "90%")
        self.assertLessEqual(int(cp.get("Slice", "TasksMax")), 4096)
        self.assertFalse(cp.has_option("Slice", "Delegate"))

        # 2) Base kernel config enables cgroups, memcg, PSI memory pressure, and virtio-gpu.
        kcfg = WCOS_CONFIG.read_text(encoding="utf-8")
        for sym in ("CONFIG_CGROUPS=y", "CONFIG_MEMCG=y", "CONFIG_PSI=y", "CONFIG_DRM_VIRTIO_GPU=y"):
            self.assertIn(sym, kcfg)

        # 3) Hardware baseline minimum targets & default older-hardware budgets.
        b = self.baseline
        self.assertEqual(b.MIN_HARDWARE_TARGET["ram_min_mib"], 4096)
        self.assertEqual(b.MIN_HARDWARE_TARGET["ram_recommended_mib"], 8192)
        self.assertEqual(b.MIN_HARDWARE_TARGET["storage_min_gib"], 64)
        self.assertLessEqual(b.DEFAULT_BUDGETS["idle_ram_max_mib"], 1024.0)
        self.assertLessEqual(b.DEFAULT_BUDGETS["disk_apparent_max_gib"], 16.0)
        self.assertLessEqual(b.DEFAULT_BUDGETS["boot_multi_user_kvm_max_s"], 30.0)

        # Exercise evaluate_baseline on passing and over-budget samples.
        good_report = b.evaluate_baseline(
            parsed_log={
                "guest_mem_used_mib": 512.0,
                "guest_mem_source": "guest_meminfo",
                "multi_user_guest_s": 14.2,
                "boot_complete_guest_s": 16.0,
                "selftest_ok": True,
            },
            disk={"apparent_gib": 11.5, "allocated_mib": 3200.0},
            accel="kvm",
            mem_mb=4096,
            smp=2,
            runner="unit-test",
        )
        self.assertEqual(good_report["overall_status"], "pass", good_report)

        over_ram_report = b.evaluate_baseline(
            parsed_log={
                "guest_mem_used_mib": 1536.0,
                "guest_mem_source": "guest_meminfo",
                "multi_user_guest_s": 14.2,
                "boot_complete_guest_s": 16.0,
                "selftest_ok": True,
            },
            disk={"apparent_gib": 11.5, "allocated_mib": 3200.0},
            accel="kvm",
            mem_mb=4096,
            smp=2,
            runner="unit-test",
        )
        self.assertEqual(over_ram_report["overall_status"], "fail", over_ram_report)

        # 4) Software-rendering RSS budget doc exists and records GSK_RENDERER=cairo savings.
        perf_doc = PERF_BUDGET_DOC.read_text(encoding="utf-8")
        self.assertIn("GSK_RENDERER=cairo", perf_doc)
        self.assertIn("<= 96.0 MiB", perf_doc)
        self.assertIn("<= 80.0 MiB", perf_doc)

    def test_zero_network_imports_ast(self) -> None:
        """Verify zero network module imports across this test and hardware-check scripts."""
        for target in (Path(__file__), HWCHECK_PY, BASELINE_PY):
            tree = ast.parse(target.read_text(encoding="utf-8"), filename=str(target))
            found: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in FORBIDDEN_NET_MODULES:
                            found.add(top)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        found.add(top)
            self.assertEqual(found, set(), f"Forbidden network imports in {target.name}: {sorted(found)}")


if __name__ == "__main__":
    unittest.main()
