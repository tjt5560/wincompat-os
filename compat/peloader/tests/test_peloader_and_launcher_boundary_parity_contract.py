#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline compat/peloader/ & compat/launcher/ boundary parity contract test."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
PELOADER_DIR = REPO / "compat/peloader"
LAUNCHER_DIR = REPO / "compat/launcher"

FORBIDDEN_NET_IMPORTS = re.compile(
    r"^\s*(?:import|from)\s+(?:urllib|requests|http\.client|httpx|aiohttp)\b",
    re.M,
)
FORBIDDEN_INET_CREATE = re.compile(r"socket\s*\(\s*(?:socket\.)?AF_INET6?")


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPeloaderAndLauncherBoundaryParityContract(unittest.TestCase):
    def test_peloader_32bit_64bit_bounds_and_malformed_pe_fail_closed(self) -> None:
        gcc = shutil.which("gcc")
        self.assertIsNotNone(gcc, "gcc is required for offline peloader build verification")

        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env["HOME"] = "/nonexistent"

        src = [
            str(PELOADER_DIR / "src/pe.c"),
            str(PELOADER_DIR / "src/loader.c"),
            str(PELOADER_DIR / "src/win32.c"),
        ]
        base_flags = [
            gcc,
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unused-parameter",
            f"-I{PELOADER_DIR / 'src'}",
        ]

        with tempfile.TemporaryDirectory() as td:
            tp = pathlib.Path(td)
            peload_bin = tp / "wcos-peload"
            test_pe_bin = tp / "test_pe"
            test_dirs_bin = tp / "test_pe_dirs"

            for out, extra in (
                (peload_bin, str(PELOADER_DIR / "src/main.c")),
                (test_pe_bin, str(PELOADER_DIR / "tests/test_pe.c")),
                (test_dirs_bin, str(PELOADER_DIR / "tests/test_pe_dirs.c")),
            ):
                r = subprocess.run(
                    [*base_flags, *src, extra, "-o", str(out)],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(r.returncode, 0, f"gcc failed for {out.name}: {r.stderr}")

            for unit_bin in (test_pe_bin, test_dirs_bin):
                r = subprocess.run(
                    [str(unit_bin)],
                    capture_output=True,
                    text=True,
                    cwd=str(PELOADER_DIR),
                    env=env,
                    check=False,
                )
                self.assertEqual(r.returncode, 0, f"{unit_bin.name} failed: {r.stdout}{r.stderr}")
                self.assertIn("0 failures", r.stdout)

            # 32-bit and 64-bit fixture classification parity
            for fx_name, expected_is64, expected_machine in (
                ("hello_crt32.exe", False, "i386"),
                ("hello_crt.exe", True, "x86-64"),
            ):
                fx = PELOADER_DIR / "fixtures/bin" / fx_name
                r = subprocess.run(
                    [str(peload_bin), "--report", "--json", str(fx)],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(r.returncode, 0, f"{fx_name} report failed: {r.stderr}")
                doc = json.loads(r.stdout)
                self.assertIs(doc["is64"], expected_is64)
                self.assertEqual(doc["machine"], expected_machine)

            # Malformed, truncated, and out-of-bounds PE images must fail closed
            malformed_cases = {
                "empty.exe": b"",
                "trunc_dos.exe": b"MZ" + b"\x00" * 10,
                "bad_magic.exe": b"ELF\x00" + b"\x00" * 128,
                "huge_lfanew.exe": b"MZ" + b"\x00" * 58 + (0x7FFFFFF0).to_bytes(4, "little") + b"\x00" * 64,
                "bad_pe_sig.exe": b"MZ" + b"\x00" * 58 + (64).to_bytes(4, "little") + b"NOPE" + b"\x00" * 128,
                "bad_opt_magic.exe": (
                    b"MZ" + b"\x00" * 58 + (64).to_bytes(4, "little")
                    + b"PE\x00\x00" + (0x8664).to_bytes(2, "little") + (1).to_bytes(2, "little")
                    + b"\x00" * 12 + (240).to_bytes(2, "little") + (0x0022).to_bytes(2, "little")
                    + (0x1337).to_bytes(2, "little") + b"\x00" * 256
                ),
                "excessive_sections.exe": (
                    b"MZ" + b"\x00" * 58 + (64).to_bytes(4, "little")
                    + b"PE\x00\x00" + (0x8664).to_bytes(2, "little") + (0xFFFF).to_bytes(2, "little")
                    + b"\x00" * 12 + (240).to_bytes(2, "little") + (0x0022).to_bytes(2, "little")
                    + (0x020B).to_bytes(2, "little") + b"\x00" * 256
                ),
            }
            for fname, blob in malformed_cases.items():
                fp = tp / fname
                fp.write_bytes(blob)
                r = subprocess.run(
                    [str(peload_bin), "--report", str(fp)],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertNotEqual(r.returncode, 0, f"Malformed PE {fname} unexpectedly succeeded")

            # Virtual-fs and mode 0000 unreadable file refusal
            r_vfs = subprocess.run(
                [str(peload_bin), "--report", "///proc/self/cmdline"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertNotEqual(r_vfs.returncode, 0)

            unreadable = tp / "mode000.exe"
            unreadable.write_bytes((PELOADER_DIR / "fixtures/bin/hello_crt.exe").read_bytes())
            unreadable.chmod(0o000)
            try:
                r_unr = subprocess.run(
                    [str(peload_bin), "--report", str(unreadable)],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertNotEqual(r_unr.returncode, 0)
            finally:
                unreadable.chmod(0o600)

    def test_launcher_boundary_isolation_zero_network_and_safe_paths(self) -> None:
        helper_path = LAUNCHER_DIR / "wcos-run-helper"
        helper_src = helper_path.read_text(encoding="utf-8")
        tree = ast.parse(helper_src, filename=str(helper_path))
        defaults = None
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id == "DEFAULTS":
                        defaults = ast.literal_eval(node.value)
                        break
        self.assertIsInstance(defaults, dict)
        self.assertEqual(defaults["run_as"], "wcos-app")
        self.assertGreaterEqual(defaults["min_uid"], 1000)
        self.assertIs(defaults["use_gate"], True)
        self.assertEqual(defaults["on_firewall_failure"], "block")
        self.assertIs(defaults["allow_world_writable_dirs"], False)
        self.assertEqual(defaults["display"], "none")
        self.assertIn("AF_UNIX", helper_src)
        self.assertIsNone(FORBIDDEN_INET_CREATE.search(helper_src))

        # installer_preflight refuses .msi and virtual-fs paths fail-closed
        preflight = _load_module("wcos_installer_preflight_boundary", LAUNCHER_DIR / "installer_preflight.py")
        with tempfile.TemporaryDirectory() as td:
            msi = pathlib.Path(td) / "sample.msi"
            msi.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 128)
            res = preflight.classify_installer(str(msi))
            self.assertFalse(res["supported"])
            self.assertEqual(res["code"], "msi-unsupported")

            res_vfs = preflight.classify_installer("///proc/self/cmdline")
            self.assertFalse(res_vfs["ok"])
            self.assertEqual(res_vfs["code"], "unsafe-path")

        # wcos_scan refuses virtual-fs paths and scrubs PII paths
        wcos_scan = _load_module("wcos_scan_boundary", LAUNCHER_DIR / "wcos_scan.py")
        if hasattr(wcos_scan, "_scrub_path"):
            win_path = "C:" + chr(92) + "Users" + chr(92) + "alice" + chr(92) + "app.exe"
            self.assertNotIn("alice", wcos_scan._scrub_path(win_path))
            self.assertIn("/rootfs-wine", wcos_scan._scrub_path("/rootfs-wine/bin/wine"))

        # Zero outbound network imports across tracked non-test files under peloader/ and launcher/
        tracked = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "compat/peloader", "compat/launcher"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        for rel in tracked:
            p = REPO / rel
            if "tests" in p.parts:
                continue
            if p.suffix in {".py", ".c", ".h"} or (p.parent == LAUNCHER_DIR and p.suffix == ""):
                txt = p.read_text(encoding="utf-8", errors="replace")
                self.assertIsNone(FORBIDDEN_NET_IMPORTS.search(txt), f"{rel} imports network library")
                self.assertIsNone(FORBIDDEN_INET_CREATE.search(txt), f"{rel} creates AF_INET socket")

    def test_peloader_and_launcher_strict_spdx(self) -> None:
        tracked = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "compat/peloader", "compat/launcher"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        code_exts = {".c", ".h", ".py", ".sh"}
        for rel in tracked:
            p = REPO / rel
            if (
                p.suffix in code_exts
                or p.name == "Makefile"
                or (p.parent == LAUNCHER_DIR and p.suffix == "")
            ):
                head = p.read_text(encoding="utf-8", errors="replace")[:500]
                self.assertIn("SPDX-License-Identifier:", head, f"{rel} missing SPDX header")


if __name__ == "__main__":
    unittest.main()
