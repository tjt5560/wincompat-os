#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline P7-DRV Kconfig, preview-script, drivers/M1_SPEC.md & docs/kernel/ parity contract."""

from __future__ import annotations

import ast
import os
import py_compile
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
EXPECTED_HW_FRAGMENTS = (
    "00-base-modules-firmware.config",
    "10-gpu.config",
    "20-wifi-bluetooth.config",
    "30-ethernet.config",
    "40-storage-buses.config",
    "50-audio.config",
    "60-input-gaming-webcam.config",
    "70-acpi-power-printers.config",
)
EXPECTED_P7_DRV_SUBSYSTEMS = (
    "GPUs (AMD, Intel, NVIDIA)",
    "Wi-Fi",
    "Bluetooth",
    "Ethernet (PCIe & USB)",
    "Storage & Buses",
    "Audio",
    "Input & Gaming",
    "Webcams",
    "Printers",
    "ACPI, Power & Suspend",
)
FORBIDDEN_PY_NET = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "http",
    "ftplib",
    "smtplib",
})
PII_PATH_RE = re.compile(
    r"""(?:/home/(?!wcos-user\b|wcos-app\b)[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[^\s`"']+)"""
)


def _doc_repo_path_valid(ref: str) -> bool:
    """Require source paths to exist; allow absent generated output under ignored work directories."""
    parts = ref.rstrip("/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    if "work" in parts[1:]:
        idx = parts.index("work", 1)
        parent = REPO_ROOT.joinpath(*parts[:idx])
        if not parent.is_dir():
            return False
        generated = "/".join(parts[:idx + 1]) + "/"
        if (REPO_ROOT / ".git").exists():
            ignored = subprocess.run(
                ["git", "check-ignore", "-q", "--", generated],
                cwd=REPO_ROOT, capture_output=True, text=True, check=False,
            )
            return ignored.returncode == 0
        # Source archives have no Git metadata; read the same ignore files directly.
        for directory in [REPO_ROOT, *[REPO_ROOT.joinpath(*parts[:i]) for i in range(1, idx + 1)]]:
            ignore = directory / ".gitignore"
            if ignore.is_file():
                relative = "/".join(parts[len(directory.relative_to(REPO_ROOT).parts):idx + 1]) + "/"
                rules = ignore.read_text(encoding="utf-8").splitlines()
                if any(rule.strip() in ("work/", relative, "/" + relative) for rule in rules):
                    return True
        return False
    return (REPO_ROOT / ref).exists()


class TestP7DrvKconfigPreviewAndDocsKernelParityContract(unittest.TestCase):
    def test_kconfig_fragments_spdx_syntax_and_zero_duplicates(self) -> None:
        hw_dir = REPO_ROOT / "kernel/config/hardware"
        actual = tuple(sorted(p.name for p in hw_dir.glob("*.config")))
        self.assertEqual(actual, EXPECTED_HW_FRAGMENTS)

        all_cfgs = [
            REPO_ROOT / "kernel/config/wcos.config",
            REPO_ROOT / "kernel/config/gpu-hardware.config",
            *(hw_dir / name for name in EXPECTED_HW_FRAGMENTS),
        ]
        for cfg in all_cfgs:
            rel = cfg.relative_to(REPO_ROOT).as_posix()
            txt = cfg.read_text(encoding="utf-8")
            self.assertIn("# SPDX-License-Identifier: MPL-2.0", txt[:200], f"{rel}: missing SPDX")
            seen: dict[str, int] = {}
            for idx, line in enumerate(txt.splitlines(), 1):
                s = line.strip()
                if not s:
                    continue
                if s.startswith("#"):
                    m = re.match(r"^# (CONFIG_[A-Z0-9_]+) is not set$", s)
                    if m:
                        key = m.group(1)
                        self.assertNotIn(key, seen, f"{rel}:{idx}: duplicate symbol {key}")
                        seen[key] = idx
                    continue
                m = re.match(r"^(CONFIG_[A-Z0-9_]+)=(.+)$", s)
                self.assertIsNotNone(m, f"{rel}:{idx}: malformed Kconfig line: {s}")
                key = m.group(1)
                self.assertNotIn(key, seen, f"{rel}:{idx}: duplicate symbol {key}")
                seen[key] = idx
            self.assertGreater(len(seen), 0, f"{rel}: empty Kconfig fragment")

        # Keep nouveau strictly modular (=m) so modprobe.blacklist=nouveau stays clean
        gpu_txt = (hw_dir / "10-gpu.config").read_text(encoding="utf-8")
        self.assertIn("CONFIG_DRM_NOUVEAU=m", gpu_txt)

    def test_config_python_tools_and_tests_parity(self) -> None:
        for rel in (
            "kernel/config/check_verity_sig.py",
            "kernel/config/merge_hardware_config.py",
        ):
            path = REPO_ROOT / rel
            txt = path.read_text(encoding="utf-8")
            self.assertIn("# SPDX-License-Identifier: MPL-2.0", txt[:200], rel)
            self.assertTrue(os.access(path, os.X_OK), f"{rel}: must be executable")
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(txt, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".", 1)[0], FORBIDDEN_PY_NET, rel)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_PY_NET, rel)

        # Offline fail-closed check on check_verity_sig.py with HOME=/nonexistent
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"
        res = subprocess.run(
            ["python3", str(REPO_ROOT / "kernel/config/check_verity_sig.py")],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertNotEqual(res.returncode, 0, "check_verity_sig.py must fail closed with no args")

        for test_file in sorted((REPO_ROOT / "kernel/config/tests").glob("test_*.py")):
            txt = test_file.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", txt[:200], test_file.name)
            if txt.startswith("#!"):
                self.assertTrue(os.access(test_file, os.X_OK), f"{test_file.name}: must be 0755")

    def test_preview_scripts_offline_isolation_spdx_and_pii_scrub(self) -> None:
        preview_dir = REPO_ROOT / "kernel/preview"
        sh_scripts = (
            "run-wcos-vm.sh",
            "package-vm-preview.sh",
            "verify-preview-release.sh",
            "generate-release-notes.sh",
        )
        for name in sh_scripts:
            p = preview_dir / name
            txt = p.read_text(encoding="utf-8")
            self.assertIn("# SPDX-License-Identifier: MPL-2.0", txt[:200], name)
            self.assertTrue(os.access(p, os.X_OK), f"{name}: must be 0755")
            res = subprocess.run(["bash", "-n", str(p)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"{name}: bash -n failed: {res.stderr}")
            self.assertIn("#gI'", txt, f"{name}: _scrub_path must use case-insensitive #gI")
            self.assertIsNone(PII_PATH_RE.search(txt), f"{name}: hardcoded user-profile path")

        self.assertIn("-nic none", (preview_dir / "run-wcos-vm.sh").read_text(encoding="utf-8"))

        ps1 = (preview_dir / "run-wcos-vm.ps1").read_text(encoding="utf-8")
        self.assertIn("# SPDX-License-Identifier: MPL-2.0", ps1[:200])
        self.assertIn("Set-StrictMode", ps1)
        self.assertIn('"-nic", "none"', ps1)

        py_tool = preview_dir / "check_test_only.py"
        py_txt = py_tool.read_text(encoding="utf-8")
        self.assertIn("# SPDX-License-Identifier: MPL-2.0", py_txt[:200])
        self.assertTrue(os.access(py_tool, os.X_OK))
        py_compile.compile(str(py_tool), doraise=True)

    def test_p7_drv_matrix_drivers_m1_spec_and_docs_kernel_parity(self) -> None:
        docs = (
            REPO_ROOT / "drivers/M1_SPEC.md",
            REPO_ROOT / "docs/kernel/HARDWARE_DRIVER_MATRIX.md",
            REPO_ROOT / "docs/kernel/GPU_DRIVER_PACKAGING.md",
            REPO_ROOT / "kernel/preview/README.md",
        )
        for doc in docs:
            rel = doc.relative_to(REPO_ROOT).as_posix()
            txt = doc.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", txt[:200], f"{rel}: missing SPDX")
            self.assertIsNone(PII_PATH_RE.search(txt), f"{rel}: hardcoded user-profile path")
            for link in re.findall(r"\[[^\]]+\]\(([^)]+)\)", txt):
                if link.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target = link.split("#", 1)[0]
                if target:
                    self.assertTrue((doc.parent / target).exists(), f"{rel}: broken link {link}")
            for ref in re.findall(
                r"`((?:kernel|compat|security|shell|testing|docs|drivers)/[A-Za-z0-9._/\-]+)`",
                txt,
            ):
                self.assertTrue(_doc_repo_path_valid(ref), f"{rel}: broken repo path {ref}")

        matrix = (REPO_ROOT / "docs/kernel/HARDWARE_DRIVER_MATRIX.md").read_text(encoding="utf-8")
        for frag in EXPECTED_HW_FRAGMENTS:
            self.assertIn(f"`{frag}`", matrix, f"HARDWARE_DRIVER_MATRIX.md missing {frag}")
        for sub in EXPECTED_P7_DRV_SUBSYSTEMS:
            self.assertIn(f"**{sub}**", matrix, f"HARDWARE_DRIVER_MATRIX.md missing {sub}")

        m1 = (REPO_ROOT / "drivers/M1_SPEC.md").read_text(encoding="utf-8")
        for dev_class in ("storage", "input", "display", "network", "audio", "USB", "ACPI"):
            self.assertIn(dev_class, m1, f"drivers/M1_SPEC.md missing device class {dev_class}")


if __name__ == "__main__":
    unittest.main()
