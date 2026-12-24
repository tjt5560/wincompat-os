#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for QEMU test harnesses and host probes in kernel/systemd-image.

Covers:
  - kernel/systemd-image/{ab-rollback-test.sh,hwcheck-test.sh,late-efi-test.sh,
    power-loss-test.sh,pstore-test.sh,run-uefi-qemu.sh,service-supervision-test.sh,
    systemd-boot-test.sh,virtio-gpu-test.sh}
  - kernel/systemd-image/{gpu_timing_probe.py,host-watch.py,stall-watch.py,wcos-hwcheck.py}

Purely host-side and offline (zero network, zero QEMU, zero sudo).
"""

from __future__ import annotations

import ast
import os
import py_compile
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel/systemd-image"

SHELL_HARNESSES = (
    IMG_DIR / "ab-rollback-test.sh",
    IMG_DIR / "hwcheck-test.sh",
    IMG_DIR / "late-efi-test.sh",
    IMG_DIR / "power-loss-test.sh",
    IMG_DIR / "pstore-test.sh",
    IMG_DIR / "run-uefi-qemu.sh",
    IMG_DIR / "service-supervision-test.sh",
    IMG_DIR / "systemd-boot-test.sh",
    IMG_DIR / "virtio-gpu-test.sh",
)

PYTHON_PROBES = (
    IMG_DIR / "gpu_timing_probe.py",
    IMG_DIR / "host-watch.py",
    IMG_DIR / "stall-watch.py",
    IMG_DIR / "wcos-hwcheck.py",
)

ALL_TARGETS = SHELL_HARNESSES + PYTHON_PROBES

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "paramiko",
        "requests",
        "smtplib",
        "ssl",
        "urllib",
    }
)


class TestQemuHarnessesAndHostProbesContract(unittest.TestCase):
    def test_all_13_targets_exist_executable_shebangs_and_spdx(self) -> None:
        """Verify all 13 files + test exist, are executable, and carry valid shebangs & SPDX."""
        for path in SHELL_HARNESSES:
            self.assertTrue(path.is_file(), f"missing {path.relative_to(REPO_ROOT)}")
            self.assertTrue(os.access(path, os.X_OK), f"{path.name} must be executable")
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(lines[0], "#!/usr/bin/env bash", f"{path.name} unexpected shebang")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(lines[:6]))

        expected_py_spdx = {
            "gpu_timing_probe.py": "SPDX-License-Identifier: MIT",
            "host-watch.py": "SPDX-License-Identifier: MPL-2.0",
            "stall-watch.py": "SPDX-License-Identifier: MPL-2.0",
            "wcos-hwcheck.py": "SPDX-License-Identifier: MPL-2.0",
            Path(__file__).name: "SPDX-License-Identifier: MPL-2.0",
        }
        for path in (*PYTHON_PROBES, Path(__file__)):
            self.assertTrue(path.is_file(), f"missing {path.relative_to(REPO_ROOT)}")
            self.assertTrue(os.access(path, os.X_OK), f"{path.name} must be executable")
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(lines[0], "#!/usr/bin/env python3", f"{path.name} unexpected shebang")
            self.assertIn(expected_py_spdx[path.name], "\n".join(lines[:6]))

    def test_bash_syntax_and_python_compile_clean(self) -> None:
        """Verify bash -n passes on all 9 harnesses and py_compile passes on all Python targets."""
        for sh in SHELL_HARNESSES:
            res = subprocess.run(
                ["bash", "-n", str(sh)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"bash -n failed on {sh.name}: {res.stderr}")

        for py_file in (*PYTHON_PROBES, Path(__file__)):
            py_compile.compile(str(py_file), doraise=True)

    def test_qemu_harnesses_offline_and_safety_invariants(self) -> None:
        """Verify strict bash error handling and offline QEMU invocation (no user-net/hostfwd)."""
        runner_text = (IMG_DIR / "run-uefi-qemu.sh").read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", runner_text)
        self.assertIn("qemu-system-x86_64", runner_text)
        self.assertRegex(runner_text, r"-(nic|net)\s+none")

        for sh in SHELL_HARNESSES:
            text = sh.read_text(encoding="utf-8")
            self.assertRegex(text, r"(?m)^set -[a-z]*u[a-z]*o pipefail", f"{sh.name} must enable set -u -o pipefail")
            self.assertNotIn("-netdev user", text, f"{sh.name} must not enable user-mode networking")
            self.assertNotIn("-nic user", text, f"{sh.name} must not enable user-mode networking")
            self.assertNotIn("hostfwd=", text, f"{sh.name} must not configure QEMU hostfwd")

    def test_python_probes_cli_and_af_unix_only_invariants(self) -> None:
        """Verify --help on CLI probes and AF_UNIX-only socket usage on local QEMU watchers."""
        for cli_probe in (IMG_DIR / "gpu_timing_probe.py", IMG_DIR / "wcos-hwcheck.py"):
            res = subprocess.run(
                [sys.executable, str(cli_probe), "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{cli_probe.name} --help failed: {res.stderr}")

        hwcheck_text = (IMG_DIR / "wcos-hwcheck.py").read_text(encoding="utf-8")
        for tier in ("Full", "virtual-kms", "Desktop-only", "virtual-basic", "Unsupported"):
            self.assertIn(tier, hwcheck_text, f"wcos-hwcheck.py missing tier {tier!r}")

        for watcher in (IMG_DIR / "host-watch.py", IMG_DIR / "stall-watch.py"):
            text = watcher.read_text(encoding="utf-8")
            self.assertIn("socket.AF_UNIX", text, f"{watcher.name} must use AF_UNIX sockets")
            self.assertNotIn("AF_INET", text, f"{watcher.name} must not use IP sockets")
            self.assertNotIn("create_connection", text, f"{watcher.name} must not dial TCP")

    def test_zero_network_ast_and_secret_url_hygiene(self) -> None:
        """Verify zero forbidden network imports in AST and zero URLs/secrets across all 13 files."""
        strict_no_socket = {
            IMG_DIR / "gpu_timing_probe.py",
            IMG_DIR / "wcos-hwcheck.py",
            Path(__file__),
        }
        for py_file in (*PYTHON_PROBES, Path(__file__)):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
            forbidden = FORBIDDEN_NET_IMPORTS | ({"socket"} if py_file in strict_no_socket else set())
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden, f"{py_file.name} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], forbidden, f"{py_file.name} imports {node.module}")

        for path in ALL_TARGETS:
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"https?://", f"{path.name} must not hardcode URLs")
            self.assertNotRegex(text, r"\b(curl|wget)\b", f"{path.name} must not invoke curl/wget")
            self.assertNotIn("BEGIN PRIVATE KEY", text, f"secret marker in {path.name}")
            self.assertNotIn("ghp_", text, f"token marker in {path.name}")


if __name__ == "__main__":
    unittest.main()
