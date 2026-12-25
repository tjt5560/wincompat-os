#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only inventory regression guard for 100% of tracked kernel/**/*.c, kernel/**/*.h, and kernel/config/**/*.config files."""

from __future__ import annotations

import ast
import re
import shutil
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
UNSAFE_C_CALL_RE = re.compile(r"\b(gets|strcpy|strcat|sprintf|vsprintf)\s*\(")
CFG_ASSIGN_RE = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(.+)$")
CFG_UNSET_RE = re.compile(r"^# (CONFIG_[A-Z0-9_]+) is not set$")


class TestKernelCSourcesAndConfigFragmentsStrictParityInventory(unittest.TestCase):
    def test_self_zero_network_imports_and_spdx(self) -> None:
        src = Path(__file__).read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        tree = ast.parse(src, filename=__file__)
        forbidden = {"urllib", "urllib.request", "http", "http.client", "socket", "requests", "httpx"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name, forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module, forbidden)

    def test_hundred_percent_kernel_c_and_h_spdx_safe_calls_and_host_gcc(self) -> None:
        c_files = sorted(
            subprocess.check_output(
                ["git", "ls-files", "kernel/*.c", "kernel/**/*.c", "kernel/*.h", "kernel/**/*.h"],
                cwd=REPO,
                text=True,
            ).splitlines()
        )
        self.assertGreaterEqual(len(c_files), 2)
        gcc = shutil.which("gcc")

        for rel in c_files:
            p = REPO / rel
            src = p.read_text(encoding="utf-8")
            self.assertRegex(
                src,
                r"SPDX-License-Identifier:\s*(MPL-2\.0|MIT|GPL-2\.0-only)",
                f"missing approved SPDX in {rel}",
            )
            self.assertEqual(
                UNSAFE_C_CALL_RE.findall(src),
                [],
                f"unsafe unbounded C call in {rel}",
            )
            # Host-compile Linux C sources; Windows-only sources (#include <windows.h>) require mingw-w64.
            if gcc and rel.endswith(".c") and "#include <windows.h>" not in src:
                res = subprocess.run(
                    [gcc, "-fsyntax-only", "-Wall", "-Wextra", "-Werror", str(p)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 0, f"gcc check failed for {rel}: {res.stderr}")

    def test_hundred_percent_kernel_config_fragments_syntax_dedup_and_matrix_alignment(self) -> None:
        cfg_files = sorted(
            subprocess.check_output(
                ["git", "ls-files", "kernel/config/*.config", "kernel/config/**/*.config"],
                cwd=REPO,
                text=True,
            ).splitlines()
        )
        self.assertGreaterEqual(len(cfg_files), 10)
        matrix_doc = (REPO / "docs/kernel/HARDWARE_DRIVER_MATRIX.md").read_text(encoding="utf-8")

        hw_combined: dict[str, tuple[str, str]] = {}
        for rel in cfg_files:
            p = REPO / rel
            seen: dict[str, str] = {}
            for lineno, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
                st = raw.strip()
                if not st:
                    continue
                if st.startswith("#"):
                    m_unset = CFG_UNSET_RE.match(st)
                    if m_unset:
                        k = m_unset.group(1)
                        self.assertNotIn(k, seen, f"duplicate key {k} in {rel}:{lineno}")
                        seen[k] = "n"
                    continue
                m_set = CFG_ASSIGN_RE.match(st)
                self.assertIsNotNone(m_set, f"invalid config line in {rel}:{lineno}: {st}")
                assert m_set is not None
                k, v = m_set.group(1), m_set.group(2)
                self.assertNotIn(k, seen, f"duplicate key {k} in {rel}:{lineno}")
                seen[k] = v

            self.assertGreater(len(seen), 0, f"empty config fragment: {rel}")
            if rel.startswith("kernel/config/hardware/"):
                self.assertIn(
                    p.name,
                    matrix_doc,
                    f"hardware fragment {p.name} missing from docs/kernel/HARDWARE_DRIVER_MATRIX.md",
                )
                for k, v in seen.items():
                    if k in hw_combined:
                        prev_file, prev_val = hw_combined[k]
                        self.assertEqual(
                            prev_val,
                            v,
                            f"conflicting hardware config key {k}: {prev_file}={prev_val} vs {rel}={v}",
                        )
                    hw_combined[k] = (rel, v)


if __name__ == "__main__":
    unittest.main()
