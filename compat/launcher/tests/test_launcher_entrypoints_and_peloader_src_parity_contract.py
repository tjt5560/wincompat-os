#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline compat/launcher top-level entrypoints & compat/peloader src/Makefile/README parity contract test."""

from __future__ import annotations

import os
import pathlib
import py_compile
import re
import stat
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO / "compat/launcher"
PELOADER_DIR = REPO / "compat/peloader"

FORBIDDEN_NET_IMPORTS = re.compile(
    r"^\s*(?:import|from)\s+(?:urllib|requests|http\.client|httpx|aiohttp)\b",
    re.M,
)
FORBIDDEN_INET_CREATE = re.compile(r"socket\s*\(\s*(?:socket\.)?AF_INET6?")

EXPECTED_LAUNCHER_TOP = [
    "firstboot_migrate.py",
    "installer_preflight.py",
    "live_compat_check.py",
    "phase5_compat_preflight.py",
    "profile_bridge.py",
    "wcos-gate",
    "wcos-open",
    "wcos-run",
    "wcos-run-helper",
    "wcos-scan-step",
    "wcos_d3d.py",
    "wcos_firstboot.py",
    "wcos_scan.py",
]

EXECUTABLE_LAUNCHER_TOP = [
    "firstboot_migrate.py",
    "installer_preflight.py",
    "live_compat_check.py",
    "phase5_compat_preflight.py",
    "profile_bridge.py",
    "wcos-gate",
    "wcos-open",
    "wcos-run",
    "wcos-run-helper",
    "wcos-scan-step",
    "wcos_d3d.py",
]


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    return env


class TestLauncherEntrypointsAndPeloaderSrcParityContract(unittest.TestCase):
    def test_launcher_entrypoints_spdx_syntax_zero_network_and_modes(self) -> None:
        tracked = sorted(
            pathlib.Path(f).name
            for f in subprocess.run(
                ["git", "-C", str(REPO), "ls-files", "compat/launcher"],
                capture_output=True,
                text=True,
                check=True,
            ).stdout.splitlines()
            if f.count("/") == 2
        )
        self.assertEqual(tracked, EXPECTED_LAUNCHER_TOP)

        with tempfile.TemporaryDirectory() as td:
            for name in tracked:
                p = LAUNCHER_DIR / name
                txt = p.read_text(encoding="utf-8")
                self.assertIn("SPDX-License-Identifier:", txt[:400], f"{name} missing SPDX")
                self.assertIsNone(FORBIDDEN_NET_IMPORTS.search(txt), f"{name} imports network library")
                self.assertIsNone(FORBIDDEN_INET_CREATE.search(txt), f"{name} creates AF_INET socket")
                self.assertNotIn("curl ", txt, f"{name} invokes curl")
                self.assertNotIn("wget ", txt, f"{name} invokes wget")
                self.assertNotIn("/home/box", txt, f"{name} contains /home/box host path")
                if name in EXECUTABLE_LAUNCHER_TOP:
                    self.assertTrue(bool(p.stat().st_mode & stat.S_IXUSR), f"{name} not executable")
                if name == "wcos-gate":
                    r = subprocess.run(["sh", "-n", str(p)], capture_output=True, text=True)
                    self.assertEqual(r.returncode, 0, f"sh -n failed on wcos-gate: {r.stderr}")
                else:
                    py_compile.compile(
                        str(p),
                        cfile=str(pathlib.Path(td) / (name + ".pyc")),
                        doraise=True,
                    )

    def test_launcher_entrypoints_fail_closed_under_nonexistent_home(self) -> None:
        env = _clean_env()

        # Fail closed on missing args
        for tool in ("wcos-gate", "wcos-open", "wcos-run-helper"):
            r = subprocess.run([str(LAUNCHER_DIR / tool)], capture_output=True, text=True, env=env, timeout=10)
            self.assertNotEqual(r.returncode, 0, f"{tool} should fail closed with no args")

        # wcos-run --help succeeds; virtual-fs path fails closed
        r_help = subprocess.run(
            ["python3", str(LAUNCHER_DIR / "wcos-run"), "--help"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(r_help.returncode, 0, f"wcos-run --help failed: {r_help.stderr}")

        r_vfs = subprocess.run(
            ["python3", str(LAUNCHER_DIR / "wcos-run"), "/proc/self/cmdline"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertNotEqual(r_vfs.returncode, 0, "wcos-run must refuse /proc virtual-fs path")

        # installer_preflight refuses virtual-fs and scrubs /home/<user> paths
        r_ip = subprocess.run(
            ["python3", str(LAUNCHER_DIR / "installer_preflight.py"), "/home/alice/setup.msi"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertNotEqual(r_ip.returncode, 0)
        self.assertNotIn("alice", r_ip.stdout + r_ip.stderr)

        # CLI --help works offline under HOME=/nonexistent
        for script in (
            "profile_bridge.py",
            "firstboot_migrate.py",
            "live_compat_check.py",
            "phase5_compat_preflight.py",
        ):
            r = subprocess.run(
                ["python3", str(LAUNCHER_DIR / script), "--help"],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )
            self.assertEqual(r.returncode, 0, f"{script} --help failed: {r.stderr}")

    def test_peloader_makefile_readme_and_src_offline_build_and_scrub_parity(self) -> None:
        code_files = [
            PELOADER_DIR / "Makefile",
            PELOADER_DIR / "src/loader.c",
            PELOADER_DIR / "src/main.c",
            PELOADER_DIR / "src/pe.c",
            PELOADER_DIR / "src/pe.h",
            PELOADER_DIR / "src/win32.c",
            PELOADER_DIR / "src/win32.h",
        ]
        for p in code_files:
            txt = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", txt[:400], f"{p.name} missing SPDX")
            self.assertNotIn("/home/box", txt, f"{p.name} contains /home/box host path")
            self.assertNotIn("socket(", txt, f"{p.name} calls socket()")
            self.assertNotIn("connect(", txt, f"{p.name} calls connect()")

        # README.md link & privacy check
        readme = (PELOADER_DIR / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("/home/box", readme)
        for m in re.finditer(r"\[[^\]]+\]\(([^)]+)\)", readme):
            target = m.group(1)
            if not target.startswith(("http://", "https://", "#")):
                resolved = (PELOADER_DIR / target.split("#")[0]).resolve()
                self.assertTrue(resolved.exists(), f"compat/peloader/README.md broken link: {target}")

        # Offline gcc -Werror build + fail-closed virtual-fs + PII scrub + /rootfs-wine preservation
        with tempfile.TemporaryDirectory() as td:
            out_bin = pathlib.Path(td) / "wcos-peload"
            c_srcs = [str(PELOADER_DIR / "src" / n) for n in ("main.c", "pe.c", "loader.c", "win32.c")]
            build = subprocess.run(
                [
                    "gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                    "-I", str(PELOADER_DIR / "src"),
                    *c_srcs, "-o", str(out_bin),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(build.returncode, 0, f"gcc build failed: {build.stderr}")

            env = _clean_env()
            r_vfs = subprocess.run(
                [str(out_bin), "/proc/self/cmdline"],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )
            self.assertNotEqual(r_vfs.returncode, 0)

            r_pii = subprocess.run(
                [str(out_bin), "/home/alice/secret.exe"],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )
            self.assertNotEqual(r_pii.returncode, 0)
            self.assertNotIn("alice", r_pii.stdout + r_pii.stderr)

            r_rootfs = subprocess.run(
                [str(out_bin), "/rootfs-wine/nonexistent.exe"],
                capture_output=True,
                text=True,
                env=env,
                timeout=10,
            )
            self.assertNotEqual(r_rootfs.returncode, 0)
            self.assertIn("/rootfs-wine/", r_rootfs.stdout + r_rootfs.stderr)


if __name__ == "__main__":
    unittest.main()
