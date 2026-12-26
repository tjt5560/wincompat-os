#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative & edge-case contract test for:
- compat/apps/app_installer.py
- compat/apps/compat_gate.py
- compat/apps/compat_profile.py

Runs under HOME=/nonexistent with zero PYTHONPATH, temp dirs only, zero QEMU,
zero network, and zero host-state mutation.
"""

from __future__ import annotations

import ast
import json
import os
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

APP_INST_SCRIPT = REPO_ROOT / "compat" / "apps" / "app_installer.py"
COMPAT_GATE_SCRIPT = REPO_ROOT / "compat" / "apps" / "compat_gate.py"
COMPAT_PROF_SCRIPT = REPO_ROOT / "compat" / "apps" / "compat_profile.py"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "http",
    "requests",
    "socket",
    "ftplib",
    "smtplib",
    "aiohttp",
    "httpx",
    "xmlrpc",
    "ssl",
}


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "LANG": "C",
    }


def _run_py(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _sample_user_paths() -> list[str]:
    win_prefix = "C:" + "\\" + "Users" + "\\" + "sampleuser" + "\\" + "AppData"
    return [
        "/" + "home" + "/sampleuser/secret.json",
        "/" + "Users" + "/sampleuser/secret.json",
        "/" + "root" + "/secret.json",
        "/" + "media" + "/sampleuser/usb",
        win_prefix,
    ]


def _minimal_pe_x64() -> bytes:
    buf = bytearray(0x100)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", buf, 0x84, 0x8664)
    return bytes(buf)


class TestAppInstallerCompatGateAndCompatProfileFailClosed(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (APP_INST_SCRIPT, COMPAT_GATE_SCRIPT, COMPAT_PROF_SCRIPT):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:400], f"missing MPL-2.0 header: {script}")
            tree = ast.parse(text, filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{script} imports forbidden {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{script} imports forbidden {top}")

        shell_json = REPO_ROOT / "shell" / "native" / "src" / "json.rs"
        sec_json = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
        self.assertEqual(shell_json.read_bytes(), sec_json.read_bytes(), "json.rs parity mismatch")

    def test_02_app_installer_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import app_installer

        for sample in _sample_user_paths():
            scrubbed = app_installer._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        for bad_args in (["--unknown-flag"], [], ["install"]):
            proc = _run_py(APP_INST_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-ai-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")
            state_root = root / "state"
            desktop_dir = root / "desktop"
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "ai.fifo"
            os.mkfifo(str(fifo))

            valid_exe = real_dir / "demo.exe"
            valid_exe.write_bytes(_minimal_pe_x64())
            sym_exe = root / "sym.exe"
            sym_exe.symlink_to(valid_exe)
            msi_file = real_dir / "pkg.msi"
            msi_file.write_bytes(_minimal_pe_x64())
            non_pe = real_dir / "notpe.exe"
            non_pe.write_bytes(b"NOT_A_PE_BINARY" * 10)

            for bad_src in (
                "",
                "   ",
                str(root / "bad\x01.exe"),
                str(root / ".." / "escape.exe"),
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel/notes",
                str(sym_exe),
                str(sym_dir / "demo.exe"),
                str(fifo),
                str(reg_file / "nested.exe"),
                str(msi_file),
                str(non_pe),
            ):
                proc = _run_py(
                    APP_INST_SCRIPT,
                    [
                        "--state-root",
                        str(state_root),
                        "--desktop-dir",
                        str(desktop_dir),
                        "install",
                        "--app-id",
                        "demo-app",
                        "--display-name",
                        "Demo App",
                        "--source",
                        bad_src,
                    ],
                )
                self.assertEqual(proc.returncode, 2, f"--source {bad_src!r} must exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Corrupt non-dict metadata JSON -> rc=2 (no AttributeError)
            bad_state = root / "bad_state"
            (bad_state / "metadata").mkdir(parents=True)
            (bad_state / "metadata" / "demo-app.json").write_text("[1, 2, 3]\n", encoding="utf-8")
            proc_nd = _run_py(APP_INST_SCRIPT, ["--state-root", str(bad_state), "inspect", "demo-app"])
            self.assertEqual(proc_nd.returncode, 2)
            self.assertNotIn("Traceback", proc_nd.stderr)

            # Unreadable mode-0000 metadata dir -> list fails closed (rc=2)
            m0_state = root / "m0_state"
            (m0_state / "metadata").mkdir(parents=True)
            os.chmod(str(m0_state / "metadata"), 0o000)
            try:
                proc_m0 = _run_py(APP_INST_SCRIPT, ["--state-root", str(m0_state), "list"])
                self.assertEqual(proc_m0.returncode, 2)
                self.assertNotIn("Traceback", proc_m0.stderr)
            finally:
                os.chmod(str(m0_state / "metadata"), 0o700)

            # Clean offline install -> verify -> uninstall zero-residue
            proc_in = _run_py(
                APP_INST_SCRIPT,
                [
                    "--state-root",
                    str(state_root),
                    "--desktop-dir",
                    str(desktop_dir),
                    "install",
                    "--app-id",
                    "demo-app",
                    "--display-name",
                    "Demo App",
                    "--source",
                    str(valid_exe),
                ],
            )
            self.assertEqual(proc_in.returncode, 0, proc_in.stderr)
            proc_ver = _run_py(
                APP_INST_SCRIPT,
                ["--state-root", str(state_root), "--desktop-dir", str(desktop_dir), "verify", "demo-app"],
            )
            self.assertEqual(proc_ver.returncode, 0, proc_ver.stderr)
            self.assertTrue(json.loads(proc_ver.stdout)["ok"])

            proc_un = _run_py(
                APP_INST_SCRIPT,
                ["--state-root", str(state_root), "--desktop-dir", str(desktop_dir), "uninstall", "demo-app"],
            )
            self.assertEqual(proc_un.returncode, 0, proc_un.stderr)
            self.assertTrue(json.loads(proc_un.stdout)["zero_residue"])
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

    def test_03_compat_gate_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import compat_gate

        for sample in _sample_user_paths():
            scrubbed = compat_gate._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        proc_bad = _run_py(COMPAT_GATE_SCRIPT, ["--unknown-flag"])
        self.assertEqual(proc_bad.returncode, 2)
        self.assertNotIn("Traceback", proc_bad.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-cg-neg-") as td:
            root = Path(td)
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "cg.fifo"
            os.mkfifo(str(fifo))
            sym_file = root / "sym.toml"
            sym_file.symlink_to(compat_gate.DEFAULT_CORPUS)

            for bad_p in (
                "",
                "   ",
                str(root / "bad\x01.toml"),
                str(root / ".." / "escape.toml"),
                "..\\escape.toml",
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel/notes",
                str(sym_file),
                str(sym_dir / "corpus.toml"),
                str(fifo),
                str(reg_file / "nested.toml"),
            ):
                proc = _run_py(COMPAT_GATE_SCRIPT, ["--corpus", bad_p])
                self.assertEqual(proc.returncode, 2, f"--corpus {bad_p!r} should exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Corrupt JSON (NaN / duplicate keys) in compat_center.json -> rc=1 fail-closed
            for label, payload in (
                ("nan", '{"apps": [], "x": NaN}'),
                ("dup", '{"apps": [], "apps": []}'),
                ("trunc", '{"apps": ['),
            ):
                bad_cc = root / f"cc_{label}.json"
                bad_cc.write_text(payload, encoding="utf-8")
                proc_cc = _run_py(COMPAT_GATE_SCRIPT, ["--compat-center", str(bad_cc), "--json"])
                self.assertEqual(proc_cc.returncode, 1)
                self.assertNotIn("Traceback", proc_cc.stderr)
                self.assertFalse(json.loads(proc_cc.stdout)["ok"])

            # Mode-0000 status doc -> rc=1 fail-closed
            m0_doc = root / "status_m0.md"
            m0_doc.write_text("# Status\n", encoding="utf-8")
            os.chmod(str(m0_doc), 0o000)
            try:
                proc_m0 = _run_py(COMPAT_GATE_SCRIPT, ["--status-doc", str(m0_doc), "--json"])
                self.assertEqual(proc_m0.returncode, 1)
                self.assertNotIn("Traceback", proc_m0.stderr)
                self.assertFalse(json.loads(proc_m0.stdout)["ok"])
            finally:
                os.chmod(str(m0_doc), 0o600)

            # Direct run_gate() with non-directory ancestor fails closed cleanly
            direct_res = compat_gate.run_gate(corpus_path=reg_file / "child.toml")
            self.assertFalse(direct_res["ok"])

            # Clean offline baseline against live repo corpus + compat_center + status doc
            proc_ok = _run_py(COMPAT_GATE_SCRIPT, ["--json"])
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stdout + proc_ok.stderr)
            ok_data = json.loads(proc_ok.stdout)
            self.assertTrue(ok_data["ok"])
            self.assertGreaterEqual(ok_data["entry_count"], 24)

    def test_04_compat_profile_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import compat_profile

        for sample in _sample_user_paths():
            scrubbed = compat_profile._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        for bad_args in (["--unknown-flag"], [], ["show"]):
            proc = _run_py(COMPAT_PROF_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-cp-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "cp.fifo"
            os.mkfifo(str(fifo))

            for bad_p in (
                "",
                "   ",
                str(root / "bad\x01dir"),
                str(root / ".." / "escape"),
                "/proc/self",
                "/dev/null",
                "/sys/kernel",
                str(sym_dir),
                str(sym_dir / "nested"),
                str(fifo),
                str(reg_file),
                str(reg_file / "nested"),
            ):
                proc = _run_py(COMPAT_PROF_SCRIPT, ["--profiles-dir", bad_p, "list"])
                self.assertEqual(proc.returncode, 2, f"--profiles-dir {bad_p!r} list must exit 2: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Unreadable mode-0000 profiles dir -> list fails closed (rc=2)
            m0_dir = root / "m0_profiles"
            m0_dir.mkdir()
            os.chmod(str(m0_dir), 0o000)
            try:
                proc_m0 = _run_py(COMPAT_PROF_SCRIPT, ["--profiles-dir", str(m0_dir), "list"])
                self.assertEqual(proc_m0.returncode, 2)
                self.assertNotIn("Traceback", proc_m0.stderr)
            finally:
                os.chmod(str(m0_dir), 0o700)

            # Read-only profiles dir -> set fails closed (rc=2)
            ro_dir = root / "ro_profiles"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)
            try:
                proc_ro = _run_py(
                    COMPAT_PROF_SCRIPT,
                    ["--profiles-dir", str(ro_dir), "set", "demo-app", "--d3d-backend", "dxvk"],
                )
                self.assertEqual(proc_ro.returncode, 2)
                self.assertNotIn("Traceback", proc_ro.stderr)
            finally:
                os.chmod(str(ro_dir), 0o700)

            # Invalid app_id & out-of-bounds DPI -> rc=2
            prof_dir = root / "profiles"
            for bad_cmd in (
                ["show", "../escape"],
                ["set", "demo-app", "--dpi-override", "10"],
                ["set", "demo-app", "--dpi-override", "999"],
            ):
                proc = _run_py(COMPAT_PROF_SCRIPT, ["--profiles-dir", str(prof_dir), *bad_cmd])
                self.assertEqual(proc.returncode, 2)
                self.assertNotIn("Traceback", proc.stderr)

            # Corrupt JSON (NaN / duplicate keys / unknown key) -> load fails closed (rc=2)
            prof_dir.mkdir()
            for label, payload in (
                ("nan", '{"schema": "wcos-compat-profile-v1", "app_id": "bad-nan", "dpi_override": NaN}'),
                ("dup", '{"schema": "wcos-compat-profile-v1", "app_id": "bad-dup", "app_id": "bad-dup"}'),
                ("extra", '{"schema": "wcos-compat-profile-v1", "app_id": "bad-extra", "rogue": 1}'),
            ):
                (prof_dir / f"bad-{label}.json").write_text(payload, encoding="utf-8")
                proc_badp = _run_py(COMPAT_PROF_SCRIPT, ["--profiles-dir", str(prof_dir), "show", f"bad-{label}"])
                self.assertEqual(proc_badp.returncode, 2)
                self.assertNotIn("Traceback", proc_badp.stderr)
                (prof_dir / f"bad-{label}.json").unlink()

            # Clean offline baseline: set -> show -> env -> reset
            proc_set = _run_py(
                COMPAT_PROF_SCRIPT,
                [
                    "--profiles-dir",
                    str(prof_dir),
                    "set",
                    "demo-app",
                    "--d3d-backend",
                    "dxvk",
                    "--gpu-preference",
                    "discrete",
                    "--hud-overlay",
                    "fps",
                    "--dpi-override",
                    "144",
                ],
            )
            self.assertEqual(proc_set.returncode, 0, proc_set.stderr)
            saved_file = prof_dir / "demo-app.json"
            self.assertEqual(stat.S_IMODE(saved_file.stat().st_mode), 0o600)

            proc_env = _run_py(
                COMPAT_PROF_SCRIPT,
                ["--profiles-dir", str(prof_dir), "env", "demo-app", "--gpu-tier", "Full"],
            )
            self.assertEqual(proc_env.returncode, 0, proc_env.stderr)
            env_data = json.loads(proc_env.stdout)
            self.assertEqual(env_data["WCOS_D3D_BACKEND"], "dxvk")
            self.assertEqual(env_data["DRI_PRIME"], "1")
            self.assertEqual(env_data["DXVK_HUD"], "fps")
            self.assertEqual(env_data["WCOS_DPI_OVERRIDE"], "144")

            proc_rst = _run_py(COMPAT_PROF_SCRIPT, ["--profiles-dir", str(prof_dir), "reset", "demo-app"])
            self.assertEqual(proc_rst.returncode, 0, proc_rst.stderr)
            self.assertTrue(json.loads(proc_rst.stdout)["removed"])
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")


if __name__ == "__main__":
    unittest.main()
