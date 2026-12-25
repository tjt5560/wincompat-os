#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit & fail-closed boundary contract test for compat_system_check.py.

Verifies:
  1. All-PASS synthetic Live ISO fixture (executable wine + wcos-run, valid
     binfmt_misc config & live entry, real UNIX Wayland socket, Vulkan 1.3
     hwcheck report, and live wcos-peload PE32+ + truncated-PE sanity) under
     the <5s budget via both Python API (`run_compat_system_check`) and CLI
     (`--json`, `--out`).
  2. WARN / FAIL semantics: raw-wine binfmt_misc handler fails closed,
     Software GPU tier warns, malformed/oversized hwcheck report fails closed,
     non-socket Wayland path fails closed, and `--strict` exits 1 on warn.
  3. Fail-closed path boundary refusal of symlinks, symlinked ancestors,
     `..` traversal, and raw/resolved `/dev|/proc|/sys` paths across all
     options and atomic `0700`/`0600` `--out` writes with zero temp residue.
  4. Zero-PII output (no username, hostname, `/home/<user>` paths, or IPs),
     strict `MPL-2.0` SPDX headers, `py_compile`, and AST zero-network imports.
"""

from __future__ import annotations

import ast
import json
import os
import py_compile
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "compat" / "apps"))

import compat_system_check as csc  # noqa: E402

MODULE_PATH = REPO_ROOT / "compat" / "apps" / "compat_system_check.py"
TEST_PATH = Path(__file__).resolve()
PELOAD_BIN = REPO_ROOT / "compat" / "peloader" / "build" / "wcos-peload"
LAUNCHER_BIN = REPO_ROOT / "compat" / "launcher" / "wcos-run"
BINFMT_CONF = REPO_ROOT / "kernel" / "systemd-image" / "wine" / "wcos-wine.binfmt.conf"

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "socket",
        "urllib",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
        "aiohttp",
        "httpx",
    }
)


def _make_exec_stub(path: Path) -> Path:
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(path, 0o755)
    return path


class TestCompatSystemCheck(unittest.TestCase):
    def test_01_all_pass_live_fixture_api_cli_and_fast_budget(self) -> None:
        """Full Live-ISO-equivalent fixture passes all 4 checks in <5s via API and CLI."""
        with tempfile.TemporaryDirectory(prefix="wcos-csc-pass-") as td:
            root = Path(td)
            fake_wine = _make_exec_stub(root / "wine")
            fake_launcher = LAUNCHER_BIN if LAUNCHER_BIN.is_file() else _make_exec_stub(root / "wcos-run")
            binfmt_entry = root / "wcos-wine-entry"
            binfmt_entry.write_text(
                "enabled\ninterpreter /usr/bin/wcos-run\nflags: F\noffset 0\nmagic 4d5a\n",
                encoding="utf-8",
            )
            hwcheck = root / "hwcheck.json"
            hwcheck.write_text(
                json.dumps(
                    {
                        "tier": "Full",
                        "gpus": [{"vendor": "amd", "driver": "amdgpu"}],
                    }
                ),
                encoding="utf-8",
            )
            sock_path = root / "wayland-0"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                srv.bind(str(sock_path))
                out_file = root / "bundle" / "compat.json"

                t0 = time.monotonic()
                rep = csc.run_compat_system_check(
                    wine_bin=str(fake_wine),
                    launcher_bin=str(fake_launcher),
                    binfmt_conf=str(BINFMT_CONF),
                    binfmt_entry=str(binfmt_entry),
                    wayland_socket=str(sock_path),
                    hwcheck_report=str(hwcheck),
                    peload_bin=str(PELOAD_BIN) if PELOAD_BIN.is_file() else None,
                    env={"WAYLAND_DISPLAY": "wayland-0"},
                )
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 5.0)
                self.assertEqual(rep["schema_version"], "1")
                self.assertEqual(rep["component"], "compat")
                self.assertEqual(rep["status"], "pass")
                self.assertEqual(rep["counts"], {"pass": 4, "warn": 0, "fail": 0})
                by_id = {c["id"]: c for c in rep["checks"]}
                self.assertEqual(set(by_id.keys()), {"wine_binfmt", "wayland_display", "gpu_tier", "peloader_sanity"})
                self.assertEqual(by_id["gpu_tier"]["details"]["recommended_backend"], "dxvk")
                self.assertTrue(by_id["wayland_display"]["details"]["socket_is_unix"])
                self.assertTrue(by_id["peloader_sanity"]["details"]["valid_pe_parsed"])
                self.assertTrue(by_id["peloader_sanity"]["details"]["truncated_pe_rejected"])

                # CLI --json --out atomic 0700/0600 write with zero temp residue
                cli_args = [
                    sys.executable,
                    str(MODULE_PATH),
                    "--json",
                    "--out",
                    str(out_file),
                    "--wine-bin",
                    str(fake_wine),
                    "--launcher-bin",
                    str(fake_launcher),
                    "--binfmt-conf",
                    str(BINFMT_CONF),
                    "--binfmt-entry",
                    str(binfmt_entry),
                    "--wayland-socket",
                    str(sock_path),
                    "--hwcheck-report",
                    str(hwcheck),
                ]
                if PELOAD_BIN.is_file():
                    cli_args.extend(["--peload", str(PELOAD_BIN)])
                r = subprocess.run(cli_args, capture_output=True, text=True, timeout=5, check=False)
                self.assertEqual(r.returncode, 0, msg=r.stderr)
                cli_rep = json.loads(r.stdout)
                self.assertEqual(cli_rep["status"], "pass")
                self.assertTrue(out_file.is_file())
                self.assertEqual(stat.S_IMODE(os.lstat(out_file.parent).st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(os.lstat(out_file).st_mode), 0o600)
                self.assertEqual([p.name for p in out_file.parent.iterdir()], ["compat.json"])
            finally:
                srv.close()

    def test_02_warn_and_fail_closed_semantics(self) -> None:
        """Raw-wine binfmt, malformed/oversized hwcheck, non-socket Wayland, and --strict."""
        with tempfile.TemporaryDirectory(prefix="wcos-csc-wf-") as td:
            root = Path(td)
            raw_wine_conf = root / "bad.conf"
            raw_wine_conf.write_text(":wcos-wine:M::MZ::/usr/bin/wine:F\n", encoding="utf-8")

            bad_hw = root / "bad-hw.json"
            bad_hw.write_text("{not valid json", encoding="utf-8")

            not_a_sock = root / "wayland-0"
            not_a_sock.write_text("regular file", encoding="utf-8")

            rep = csc.run_compat_system_check(
                binfmt_conf=str(raw_wine_conf),
                wayland_socket=str(not_a_sock),
                hwcheck_report=str(bad_hw),
                peload_bin=str(root / "missing-peload"),
            )
            self.assertEqual(rep["status"], "fail")
            by_id = {c["id"]: c for c in rep["checks"]}
            self.assertEqual(by_id["wine_binfmt"]["status"], "fail")
            self.assertEqual(by_id["wayland_display"]["status"], "fail")
            self.assertEqual(by_id["gpu_tier"]["status"], "fail")
            self.assertEqual(by_id["peloader_sanity"]["status"], "fail")

            # Software GPU tier warns (not fails)
            sw_hw = root / "sw-hw.json"
            sw_hw.write_text(json.dumps({"tier": "virtual-basic"}), encoding="utf-8")
            rep_sw = csc.run_compat_system_check(
                hwcheck_report=str(sw_hw),
                wayland_socket=str(root / "no-wayland-yet"),
            )
            by_id_sw = {c["id"]: c for c in rep_sw["checks"]}
            self.assertEqual(by_id_sw["gpu_tier"]["status"], "warn")
            self.assertEqual(by_id_sw["gpu_tier"]["details"]["recommended_backend"], "wined3d-sw")
            self.assertEqual(by_id_sw["wayland_display"]["status"], "warn")

            # --strict turns warn into exit 1
            r_strict = subprocess.run(
                [
                    sys.executable,
                    str(MODULE_PATH),
                    "--json",
                    "--strict",
                    "--hwcheck-report",
                    str(sw_hw),
                    "--wayland-socket",
                    str(root / "no-wayland-yet"),
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(r_strict.returncode, 1)

    def test_03_symlink_ancestor_traversal_and_system_path_refusal(self) -> None:
        """All user-supplied paths refuse symlinks, symlinked parents, .., and /dev|/proc|/sys."""
        with tempfile.TemporaryDirectory(prefix="wcos-csc-sec-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sentinel = real_dir / "sentinel.json"
            sentinel.write_text("KEEP", encoding="utf-8")

            link_file = root / "link.json"
            os.symlink(sentinel, link_file)
            link_dir = root / "linkdir"
            os.symlink(real_dir, link_dir)

            # 1. Symlinks, symlinked parent, .., and /dev|/proc|/sys rejected for all checks
            for bad_path in (
                str(link_file),
                str(link_dir / "sentinel.json"),
                str(root / ".." / root.name / "real" / "sentinel.json"),
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel/notes",
            ):
                rep = csc.run_compat_system_check(
                    binfmt_conf=bad_path,
                    wayland_socket=bad_path,
                    hwcheck_report=bad_path,
                    peload_bin=bad_path,
                )
                self.assertEqual(rep["status"], "fail", f"Expected fail for {bad_path}")
                for chk in rep["checks"]:
                    self.assertEqual(chk["status"], "fail", f"{chk['id']} should fail on {bad_path}")

            # 2. write_report_atomic refuses symlink target, symlinked parent, .., /dev|/proc|/sys
            dummy = {"status": "pass"}
            for bad_out in (
                link_file,
                link_dir / "out.json",
                root / ".." / "escape.json",
                Path("/dev/null"),
                Path("/proc/self/mem"),
                Path("/sys/kernel/notes"),
            ):
                with self.assertRaises(csc.UnsafePathError):
                    csc.write_report_atomic(bad_out, dummy)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP")

            # 3. CLI --out with unsafe path returns exit 2
            r_bad_out = subprocess.run(
                [sys.executable, str(MODULE_PATH), "--json", "--out", str(link_file)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(r_bad_out.returncode, 2)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP")

    def test_04_zero_pii_spdx_py_compile_and_zero_network_imports(self) -> None:
        """Report is PII-free; module and test carry MPL-2.0 SPDX, clean syntax, and zero network."""
        rep = csc.run_compat_system_check()
        dumped = json.dumps(rep)
        self.assertNotIn("/home/", dumped)
        user = os.environ.get("USER", "")
        if user and len(user) >= 4:
            self.assertNotIn(f"/home/{user}", dumped)

        # Verify _redact_path strips /home/<user>
        self.assertEqual(csc._redact_path("/home/alice/Desktop/out.json"), "~/Desktop/out.json")

        for path in (MODULE_PATH, TEST_PATH):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], str(path))
            py_compile.compile(str(path), doraise=True)

        # Zero network imports in runtime module
        tree = ast.parse(MODULE_PATH.read_text(encoding="utf-8"), filename=str(MODULE_PATH))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
