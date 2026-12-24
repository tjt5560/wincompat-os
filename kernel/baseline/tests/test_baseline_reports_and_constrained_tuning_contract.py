#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for kernel/baseline reports, scripts, and GPU packaging docs.

Verifies:
  - kernel/baseline/{BASELINE_REPORT.md,PHASE6_OLDER_HW_REPORT.md,README.md}
  - kernel/baseline/{compare-baselines.py,measure-hardware-baseline.py,phase6_constrained_tuning.py}
  - docs/kernel/GPU_DRIVER_PACKAGING.md
  - RAM/disk/boot gate parity with docs/roadmap/PHASES.md and kernel/config/wcos.config
  - CLI --help, syntax, SPDX headers, local Markdown link resolution, and zero-network AST/URL hygiene.

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import re
import stat
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BASELINE_DIR = REPO_ROOT / "kernel" / "baseline"

README_MD = BASELINE_DIR / "README.md"
BASELINE_REPORT_MD = BASELINE_DIR / "BASELINE_REPORT.md"
OLDER_HW_REPORT_MD = BASELINE_DIR / "PHASE6_OLDER_HW_REPORT.md"
GPU_PACKAGING_MD = REPO_ROOT / "docs" / "kernel" / "GPU_DRIVER_PACKAGING.md"
PHASES_MD = REPO_ROOT / "docs" / "roadmap" / "PHASES.md"
WCOS_CONFIG = REPO_ROOT / "kernel" / "config" / "wcos.config"

COMPARE_PY = BASELINE_DIR / "compare-baselines.py"
MEASURE_PY = BASELINE_DIR / "measure-hardware-baseline.py"
TUNING_PY = BASELINE_DIR / "phase6_constrained_tuning.py"
SELF_PATH = Path(__file__).resolve()

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
URL_RE = re.compile(r"https?://")

FORBIDDEN_NET_IMPORTS = frozenset({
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
})


class TestBaselineReportsAndConstrainedTuningContract(unittest.TestCase):
    """Contract tests for baseline docs/scripts, PHASES.md gates, and GPU packaging audit."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.readme_txt = README_MD.read_text(encoding="utf-8")
        cls.baseline_report_txt = BASELINE_REPORT_MD.read_text(encoding="utf-8")
        cls.older_hw_txt = OLDER_HW_REPORT_MD.read_text(encoding="utf-8")
        cls.gpu_doc_txt = GPU_PACKAGING_MD.read_text(encoding="utf-8")
        cls.phases_txt = PHASES_MD.read_text(encoding="utf-8")
        cls.wcos_config_txt = WCOS_CONFIG.read_text(encoding="utf-8")
        cls.compare_txt = COMPARE_PY.read_text(encoding="utf-8")
        cls.measure_txt = MEASURE_PY.read_text(encoding="utf-8")
        cls.tuning_txt = TUNING_PY.read_text(encoding="utf-8")

    def test_hardware_target_and_gate_parity_with_phases_and_reports(self) -> None:
        """Verify RAM/disk/boot target & gate constants align across PHASES.md, scripts, and reports."""
        for tok in (
            "64-bit x86, about 2012 or newer",
            "4 GB RAM minimum, 8 GB recommended",
            "| Storage | 64 GB |",
        ):
            self.assertIn(tok, self.phases_txt, f"PHASES.md missing target: {tok}")

        for tok in (
            '"ram_min_mib": 4096',
            '"ram_recommended_mib": 8192',
            '"storage_min_gib": 64',
            '"idle_ram_max_mib": 1024.0',
            '"disk_apparent_max_gib": 16.0',
            '"boot_multi_user_kvm_max_s": 30.0',
            'SCHEMA_VERSION = "wcos.hardware_baseline.v1"',
        ):
            self.assertIn(tok, self.measure_txt, f"measure-hardware-baseline.py missing: {tok}")

        self.assertIn('SCHEMA_VERSION = "wcos.hardware_baseline.v1"', self.compare_txt)

        for tok in (
            "4096 MiB RAM, 64 GiB storage",
            "<= `30.0 s`",
            "<= `1024.0 MiB`",
            "<= `16.0 GiB`",
            "wcos.hardware_baseline.v1",
        ):
            self.assertIn(tok, self.baseline_report_txt, f"BASELINE_REPORT.md missing: {tok}")

        # All 4 measured rows in BASELINE_REPORT.md must report PASS; TCG rows record boot as [INFO].
        data_rows = [
            ln for ln in self.baseline_report_txt.splitlines()
            if ln.startswith("| ") and ("`tcg`" in ln or "`kvm`" in ln)
        ]
        self.assertEqual(len(data_rows), 4, f"expected 4 measured rows in BASELINE_REPORT.md, got {len(data_rows)}")
        for row in data_rows:
            self.assertIn("**PASS**", row, f"non-passing row in BASELINE_REPORT.md: {row}")
            if "`tcg`" in row:
                self.assertIn("[INFO]", row, f"TCG boot row must be [INFO]: {row}")
            else:
                self.assertNotIn("[INFO]", row, f"KVM boot row must be gated, not [INFO]: {row}")

        for tok in (
            "measure-hardware-baseline.py",
            "compare-baselines.py",
            "wcos.hardware_baseline.v1",
            "kernel/baseline/tests/test_hardware_baseline.py",
        ):
            self.assertIn(tok, self.readme_txt, f"kernel/baseline/README.md missing: {tok}")

    def test_cli_help_and_syntax_for_all_three_baseline_scripts(self) -> None:
        """Verify executable mode, clean AST, and live --help exit 0 on all 3 baseline scripts."""
        expected_flags = (
            (COMPARE_PY, ("--out", "--check", "--title")),
            (MEASURE_PY, ("--bundle", "--from-log", "--json-out", "--summary-out", "--accel")),
            (TUNING_PY, ("--baseline-dir", "--out")),
        )
        for path, flags in expected_flags:
            mode = path.stat().st_mode
            self.assertTrue(bool(mode & stat.S_IXUSR), f"{path.name} must be executable")
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            res = subprocess.run(
                [sys.executable, str(path), "--help"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{path.name} --help failed: {res.stderr}")
            for flag in flags:
                self.assertIn(flag, res.stdout, f"{path.name} --help missing flag: {flag}")

    def test_gpu_driver_packaging_config_audit_and_links(self) -> None:
        """Verify GPU_DRIVER_PACKAGING.md policy, wcos.config audit symbols, and relative links."""
        for tok in (
            "nouveau",
            "NVIDIA Open GPU Kernel Modules",
            "580.xx",
            "340.xx",
            "A/B slot",
            "CONFIG_SYSTEM_TRUSTED_KEYRING",
        ):
            self.assertIn(tok, self.gpu_doc_txt, f"GPU_DRIVER_PACKAGING.md missing: {tok}")

        self.assertIn("GPU support policy", self.phases_txt)

        # Virtual graphics symbols audited as =y from wcos.config must stay enabled there.
        for sym in (
            "CONFIG_DRM=y",
            "CONFIG_DRM_VIRTIO_GPU=y",
            "CONFIG_DRM_BOCHS=y",
            "CONFIG_INPUT_EVDEV=y",
        ):
            self.assertIn(sym, self.wcos_config_txt, f"kernel/config/wcos.config missing {sym}")

        # Verify every local relative Markdown link across all 4 covered docs resolves on disk.
        for doc_path in (README_MD, BASELINE_REPORT_MD, OLDER_HW_REPORT_MD, GPU_PACKAGING_MD):
            text = doc_path.read_text(encoding="utf-8")
            for target in LINK_RE.findall(text):
                if target.startswith("#"):
                    continue
                rel_path = target.split("#", 1)[0]
                resolved = (doc_path.parent / rel_path).resolve()
                self.assertTrue(
                    str(resolved).startswith(str(REPO_ROOT)),
                    f"link escapes repo in {doc_path.name}: {target}",
                )
                self.assertTrue(
                    resolved.exists(),
                    f"broken relative link in {doc_path.name}: {target} -> {resolved}",
                )

    def test_older_hw_report_numerical_bounds_and_tuning_alignment(self) -> None:
        """Verify PHASE6_OLDER_HW_REPORT.md app rc=0 rows, >1x speedups, and sysctl tuning values."""
        rc_lines = [
            ln for ln in self.older_hw_txt.splitlines()
            if ln.startswith("- `") and "`rc=" in ln
        ]
        self.assertEqual(len(rc_lines), 8, f"expected 8 per-app rc lines (4 apps x 2 profiles), got {len(rc_lines)}")
        for ln in rc_lines:
            self.assertIn("`rc=0`", ln, f"non-zero app rc in PHASE6_OLDER_HW_REPORT.md: {ln}")

        speedups = [float(m) for m in re.findall(r"`([0-9]+\.[0-9]+)x`", self.older_hw_txt)]
        self.assertGreaterEqual(len(speedups), 8, "expected at least 8 speedup values across 2 profiles")
        for s in speedups:
            self.assertGreater(s, 1.0, f"expected >1.0x speedup, got {s}x")

        for k, v in (
            ("vm.swappiness", "10"),
            ("vm.vfs_cache_pressure", "50"),
            ("vm.dirty_ratio", "10"),
            ("vm.dirty_background_ratio", "5"),
        ):
            self.assertIn(f"{k}={v}", self.older_hw_txt, f"report missing sysctl {k}={v}")
            self.assertIn(f'"{k}": {v}', self.tuning_txt, f"tuning module missing {k}: {v}")

    def test_spdx_headers_and_zero_network_invariants(self) -> None:
        """Verify MPL-2.0 SPDX headers, AST zero-network imports, and zero external URLs."""
        for py_path in (COMPARE_PY, MEASURE_PY, TUNING_PY, SELF_PATH):
            text = py_path.read_text(encoding="utf-8")
            header = "\n".join(text.splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", header, f"{py_path.name} missing MPL-2.0 SPDX")
            tree = ast.parse(text, filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"network import in {py_path.name}: {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"network import in {py_path.name}: {node.module}")

        for path in (
            README_MD,
            BASELINE_REPORT_MD,
            OLDER_HW_REPORT_MD,
            GPU_PACKAGING_MD,
            COMPARE_PY,
            MEASURE_PY,
            TUNING_PY,
            SELF_PATH,
        ):
            text = path.read_text(encoding="utf-8")
            self.assertIsNone(URL_RE.search(text), f"external URL found in {path.name}")


if __name__ == "__main__":
    unittest.main()
