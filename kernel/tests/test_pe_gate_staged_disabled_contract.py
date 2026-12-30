#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Contract: Security's PE pre-run gate and scan service are staged in the image, disabled by default."""

from __future__ import annotations

import importlib.util
import io
import os
import re
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.dont_write_bytecode = True
REPO = Path(__file__).resolve().parents[2]
INSTALLER = REPO / "kernel/boot/install-security.sh"
CHECK = REPO / "kernel/boot/pe_gate_stage_check.py"
SP = REPO / "security/scanner-proto"


def load():
    spec = importlib.util.spec_from_file_location("wcos_pe_gate_stage_check", CHECK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = load()


def staged_root(td: str) -> Path:
    root = Path(td) / "rootfs"
    lib = root / MOD.LIB
    lib.mkdir(parents=True)
    for name in MOD.GATE_MODULES + MOD.SUPPORT_MODULES:
        (lib / name).write_text("# stub\n", encoding="utf-8")
        os.chmod(lib / name, 0o644)
    unit = root / "usr/lib/systemd/system/wcos-security-broker.service"
    unit.parent.mkdir(parents=True)
    unit.write_text("[Service]\nExecStart=/usr/bin/python3 /usr/lib/wcos/security/wcos_broker.py\n", encoding="utf-8")
    (root / "etc/systemd/system/multi-user.target.wants").mkdir(parents=True)
    (root / "etc/environment").write_text('PATH="/usr/bin"\n', encoding="utf-8")
    return root


def run(root: Path) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = MOD.main([str(root)])
    return rc, buf.getvalue()


class PeGateStagedDisabledContract(unittest.TestCase):
    def test_installer_stages_gate_modules_and_runs_check(self) -> None:
        src = INSTALLER.read_text(encoding="utf-8")
        m = re.search(r'^PE_GATE_MODS="([^"]+)"', src, re.M)
        self.assertIsNotNone(m)
        mods = m[1].split()
        self.assertEqual(sorted(f"{x}.py" for x in mods), sorted(MOD.GATE_MODULES))
        for x in mods:
            self.assertTrue((SP / f"{x}.py").is_file(), x)
        main_mods = re.search(r'^MODS="([^"]+)"', src, re.M)[1].split()
        for support in MOD.SUPPORT_MODULES:
            self.assertIn(support[:-3], main_mods, f"{support} must already ship with the broker")
        self.assertIn('need+=("$SP/$m.py"); done', src.split("PE_GATE_MODS_ARR[@]")[1])
        self.assertIn('for m in "${PE_GATE_MODS_ARR[@]}"; do sudo install -o root -g root -m 0644 "$SP/$m.py" "$L/"; done',
                      src)
        self.assertIn('\npython3 -B -I "$HERE/pe_gate_stage_check.py" "$D" || {', src)
        self.assertNotIn("WCOS_PE_GATE_PATH=", src)
        self.assertNotRegex(src, r"pe[-_]scan[-_a-z]*\.service")

    def test_check_shape(self) -> None:
        self.assertEqual(stat.S_IMODE(CHECK.stat().st_mode), 0o755)
        src = CHECK.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("os.umask(0o077)", src)
        for bad in ("import socket", "urllib", "http.client", "subprocess"):
            self.assertNotIn(bad, src)

    def test_staged_and_disabled_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rc, out = run(staged_root(td))
            self.assertEqual(rc, 0, out)
            self.assertIn("pe-gate: OK staged 4 modules, disabled", out)

    def test_missing_or_bad_files_fail(self) -> None:
        lib = Path(MOD.LIB)
        cases = {
            "missing": lambda r: (r / lib / "pe_scan_service.py").unlink(),
            "missing support": lambda r: (r / lib / "wcos_scan.py").unlink(),
            "executable": lambda r: os.chmod(r / lib / "pe_prerun_gate.py", 0o755),
            "writable": lambda r: os.chmod(r / lib / "pe_scan_client.py", 0o666),
            "symlink": lambda r: ((r / lib / "archive_scan_hook.py").unlink(),
                                  os.symlink("/etc/passwd", r / lib / "archive_scan_hook.py")),
        }
        for name, mutate in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as td:
                root = staged_root(td)
                mutate(root)
                rc, out = run(root)
                self.assertEqual(rc, 1, out)
                self.assertIn("pe-gate: FAIL", out)

    def test_anything_that_enables_it_fails(self) -> None:
        def write(rel: str, text: str):
            def f(r: Path) -> None:
                (r / rel).parent.mkdir(parents=True, exist_ok=True)
                (r / rel).write_text(text, encoding="utf-8")
            return f

        cases = {
            "unit": write("usr/lib/systemd/system/wcos-pe-scan.service", "[Service]\n"),
            "unit body": write("etc/systemd/system/x.service",
                               "[Service]\nExecStart=/usr/bin/python3 /usr/lib/wcos/security/pe_scan_service.py serve\n"),
            "dropin": write("etc/systemd/system/wcos-binfmt.service.d/gate.conf",
                            "[Service]\nEnvironment=WCOS_PE_GATE_PATH=/usr/lib/wcos/security/pe_prerun_gate.py\n"),
            "preset": write("usr/lib/systemd/system-preset/90-wcos.preset", "enable wcos-pe-scan.service\n"),
            "environment": write("etc/environment", "WCOS_PE_GATE_PATH=/x\n"),
            "environment.d": write("usr/lib/environment.d/50-gate.conf", "WCOS_PE_GATE_PATH=/x\n"),
            "profile.d": write("etc/profile.d/gate.sh", "export WCOS_PE_GATE_PATH=/x\n"),
            "binfmt": write("usr/lib/binfmt.d/wcos.conf", ":x:M::MZ::/usr/lib/wcos/security/pe_prerun_gate.py:\n"),
            "wants link": lambda r: os.symlink("/usr/lib/systemd/system/wcos-pe-scan.service",
                                               r / "etc/systemd/system/multi-user.target.wants/wcos-pe-scan.service"),
        }
        for name, mutate in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as td:
                root = staged_root(td)
                mutate(root)
                rc, out = run(root)
                self.assertEqual(rc, 1, out)
                self.assertIn("pe-gate: FAIL enabled:", out)

    def test_unreadable_config_dir_fails(self) -> None:
        if os.geteuid() == 0:
            self.skipTest("root can read everything")
        with tempfile.TemporaryDirectory() as td:
            root = staged_root(td)
            hidden = root / "etc/systemd/system/locked"
            hidden.mkdir()
            os.chmod(hidden, 0)
            try:
                rc, out = run(root)
            finally:
                os.chmod(hidden, 0o700)
            self.assertEqual(rc, 1, out)
            self.assertIn("pe-gate: FAIL unreadable: etc/systemd/system/locked", out)

    def test_bad_arguments(self) -> None:
        with redirect_stdout(io.StringIO()), _quiet():
            self.assertEqual(MOD.main([]), 2)
            self.assertEqual(MOD.main(["/"]), 2)
            self.assertEqual(MOD.main(["/nonexistent/rootfs"]), 2)


class _quiet:
    def __enter__(self):
        self._err = sys.stderr
        sys.stderr = io.StringIO()

    def __exit__(self, *exc):
        sys.stderr = self._err
        return False


if __name__ == "__main__":
    unittest.main()
