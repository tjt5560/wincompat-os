#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only P7-22 crash-explainer real-world tester .exe scenario tests.

Covers realistic Wine/Windows tester failures:
- Missing VC++ runtime DLLs (`vcruntime140_1.dll`, `msvcp140.dll`)
- Missing `.NET` / Wine Mono runtime (`mscoree.dll`, CLR / `.NET` prompt)
- Missing DirectX shader/helper DLLs (`d3dcompiler_47.dll`, `d3dx9_43.dll`)
- Vulkan / DXVK failure and basic-GPU Direct3D fallback to WineD3D
- 32-bit vs. 64-bit Wine prefix architecture mismatch (`WINEARCH`, `0xc000007b`)
- Security scanner-blocked exits (never suggests bypassing the scanner)
- Clean exit (`exit_code == 0`, never flagged as a crash)

Verifies that every scenario produces a clear plain-language `headline` and
`plain_explanation` with an actionable `suggested_fixes` entry, zero telemetry,
zero PII leakage, and zero raw Wine stack noise in user-facing copy.
"""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from compat.apps import crash_explainer  # noqa: E402

RAW_WINE_NOISE_TOKENS = (
    "0024:err:",
    "002c:fixme:",
    "Backtrace:",
    "=>0 0x",
    "Unhandled exception:",
    "ntdll.dll+",
)
FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "xmlrpc",
    }
)


class TestPhase7CrashExplainerScenarios(unittest.TestCase):
    def _assert_clean_plain_copy(self, res: dict, *, expect_fix: bool = True) -> None:
        self.assertEqual(res["schema"], crash_explainer.SCHEMA_VERSION)
        self.assertIs(res["telemetry_enabled"], False)
        self.assertTrue(res["headline"].strip())
        self.assertTrue(res["plain_explanation"].strip())
        if expect_fix:
            self.assertTrue(res["suggested_fixes"], f"expected actionable fix for {res['category']}")
            for fix in res["suggested_fixes"]:
                self.assertTrue(fix.get("id"))
                self.assertTrue(fix.get("label"))
                self.assertTrue(fix.get("action"))
        user_copy = f"{res['headline']}\n{res['plain_explanation']}"
        for noise in RAW_WINE_NOISE_TOKENS:
            self.assertNotIn(noise, user_copy, f"raw Wine noise {noise!r} leaked into user copy")

    def test_missing_vcpp_runtime_dlls(self) -> None:
        stderr = (
            "0024:err:module:import_dll Library VCRUNTIME140_1.dll "
            "(which is needed by L\"C:\\\\Users\\\\alice\\\\AppData\\\\app.exe\") not found\n"
            "0024:err:module:import_dll Library MSVCP140.dll not found\n"
            "002c:fixme:ntdll:NtQuerySystemInformation stub\n"
            "Backtrace:\n=>0 0x00007f00 ntdll.dll+0x1234\n"
        )
        res = crash_explainer.explain_crash(app_id="cad-demo", exit_code=53, stderr_text=stderr)
        self._assert_clean_plain_copy(res)
        self.assertTrue(res["is_crash"])
        self.assertEqual(res["category"], "missing-dll")
        self.assertEqual(res["detected_dlls"], ["msvcp140.dll", "vcruntime140_1.dll"])
        self.assertEqual(res["suggested_fixes"][0]["action"], "compat_profile_set")
        self.assertNotIn("alice", res["redacted_excerpt"])

    def test_missing_dotnet_and_directx_dlls(self) -> None:
        dotnet_stderr = (
            "0024:fixme:mscoree:parse_supported_runtime stub\n"
            "You must install .NET to run this application.\n"
            "Unhandled exception: CLR error: 80004005\n"
        )
        res_net = crash_explainer.explain_crash(app_id="dotnet-tool", exit_code=1, stderr_text=dotnet_stderr)
        self._assert_clean_plain_copy(res_net)
        self.assertEqual(res_net["category"], "missing-dll")
        self.assertIn("mscoree.dll", res_net["detected_dlls"])
        self.assertIn(".NET", res_net["plain_explanation"])

        dx_stderr = (
            "0024:err:module:import_dll Library d3dcompiler_47.dll not found\n"
            "0024:err:module:import_dll Library d3dx9_43.dll not found\n"
            "Backtrace:\n=>0 0x00401000 ntdll.dll+0x99\n"
        )
        res_dx = crash_explainer.explain_crash(
            app_id="dx-viewer", exit_code=53, stderr_text=dx_stderr, gpu_tier="Full"
        )
        self._assert_clean_plain_copy(res_dx)
        self.assertEqual(res_dx["category"], "missing-dll")
        self.assertEqual(res_dx["detected_dlls"], ["d3dcompiler_47.dll", "d3dx9_43.dll"])

    def test_vulkan_dxvk_and_basic_gpu_d3d_fallback(self) -> None:
        vk_stderr = (
            "0024:err:vulkan:wine_vk_init Failed to create Vulkan instance: VK_ERROR_INCOMPATIBLE_DRIVER\n"
            "002c:fixme:dxgi:dxgi_output_GetDesc stub\n"
            "Unhandled exception: 0xc0000005\n"
        )
        res_vk = crash_explainer.explain_crash(app_id="game-dx11", exit_code=1, stderr_text=vk_stderr)
        self._assert_clean_plain_copy(res_vk)
        self.assertEqual(res_vk["category"], "vulkan-dxvk-fallback")
        self.assertEqual(res_vk["suggested_fixes"][0]["action"], "compat_profile_set")
        self.assertEqual(res_vk["suggested_fixes"][0]["args"]["d3d_backend"], "wined3d")

        basic_stderr = "0024:err:d3d:wined3d_adapter_init Direct3D hardware adapter unavailable\n"
        res_basic = crash_explainer.explain_crash(
            app_id="game-dx11", exit_code=1, stderr_text=basic_stderr, gpu_tier="virtual-basic"
        )
        self._assert_clean_plain_copy(res_basic)
        self.assertEqual(res_basic["category"], "vulkan-dxvk-fallback")
        self.assertEqual(res_basic["suggested_fixes"][0]["args"]["d3d_backend"], "wined3d")

    def test_32bit_vs_64bit_prefix_architecture_mismatch(self) -> None:
        for stderr in (
            "wine: WINEARCH set to win32 but '/home/bob/.wine' is a 64-bit installation.\n",
            "0024:err:process:exec_process bad exe format for L\"C:\\\\Users\\\\bob\\\\app64.exe\" (0xc000007b)\n",
        ):
            res = crash_explainer.explain_crash(app_id="legacy-app", exit_code=1, stderr_text=stderr)
            self._assert_clean_plain_copy(res)
            self.assertTrue(res["is_crash"])
            self.assertEqual(res["category"], "prefix-arch-mismatch")
            self.assertEqual(res["suggested_fixes"][0]["action"], "app_installer_reinstall")
            self.assertNotIn("bob", res["redacted_excerpt"])

    def test_scanner_blocked_exit_never_suggests_bypass(self) -> None:
        stderr = (
            "wcos-run: blocked by scanner: /home/tester/Downloads/suspicious.exe "
            "(rule: EICAR_Test_File, contact tester@example.com, 192.168.1.50)\n"
        )
        res = crash_explainer.explain_crash(app_id="suspicious", exit_code=126, stderr_text=stderr)
        self._assert_clean_plain_copy(res)
        self.assertEqual(res["category"], "scanner-blocked")
        self.assertEqual(res["suggested_fixes"][0]["id"], "open-security-center")
        self.assertEqual(res["suggested_fixes"][0]["action"], "navigate")
        for fix in res["suggested_fixes"]:
            self.assertNotIn("bypass", fix["label"].lower())
            self.assertNotIn("disable", fix["label"].lower())
        self.assertNotIn("tester@example.com", res["redacted_excerpt"])
        self.assertNotIn("192.168.1.50", res["redacted_excerpt"])
        self.assertNotIn("/home/tester", res["redacted_excerpt"])

    def test_clean_exit_never_counted_as_crash(self) -> None:
        res = crash_explainer.explain_crash(app_id="notepadpp", exit_code=0, stderr_text="002c:fixme:font:stub\n")
        self._assert_clean_plain_copy(res, expect_fix=False)
        self.assertFalse(res["is_crash"])
        self.assertEqual(res["category"], "clean-exit")

    def test_zero_external_deps_zero_network_and_spdx_hygiene(self) -> None:
        self_path = Path(__file__).resolve()
        src = self_path.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:256])
        stdlib = getattr(sys, "stdlib_module_names", frozenset())
        tree = ast.parse(src, filename=str(self_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES)
                    if stdlib:
                        self.assertTrue(top in stdlib or top == "compat")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertNotIn(top, FORBIDDEN_NET_MODULES)
                if stdlib:
                    self.assertTrue(top in stdlib or top == "compat")


if __name__ == "__main__":
    unittest.main()
