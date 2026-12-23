#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for compat/launcher/installer_preflight.py and wcos-open wiring."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"
sys.path.insert(0, str(LAUNCHER_DIR))

import installer_preflight as ip  # noqa: E402


def _make_pe(machine: int, opt_magic: int, payload: bytes = b"") -> bytes:
    """Build a minimal synthetic PE/COFF binary with exact arch headers and optional payload."""
    e_lfanew = 0x80
    buf = bytearray(e_lfanew + 64)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<H", buf, e_lfanew + 4, machine)
    struct.pack_into("<H", buf, e_lfanew + 24, opt_magic)
    return bytes(buf) + payload


class InstallerPreflightTests(unittest.TestCase):
    def test_classify_all_installer_kinds_and_arches(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pf-") as td:
            base = pathlib.Path(td)

            # 1. .msi (OLE2 magic)
            msi = base / "pkg.msi"
            msi.write_bytes(ip.OLE2_MSI_MAGIC + b"\x00" * 128)
            r_msi = ip.classify_installer(str(msi))
            self.assertEqual(r_msi["installer_kind"], "msi")
            self.assertEqual(r_msi["code"], "msi-unsupported")
            self.assertTrue(r_msi["is_installer"])
            self.assertFalse(r_msi["can_try_anyway"])
            self.assertIsNone(r_msi["try_anyway_via"])

            # 2. Inno Setup (32-bit x86)
            inno = base / "app_inno.exe"
            inno.write_bytes(_make_pe(ip.IMAGE_FILE_MACHINE_I386, ip.PE32_MAGIC, b"\x00" * 64 + b"Inno Setup Setup Data (6.2.0)"))
            r_inno = ip.classify_installer(str(inno))
            self.assertEqual(r_inno["installer_kind"], "inno")
            self.assertEqual(r_inno["arch"], "x86")
            self.assertTrue(r_inno["is_installer"])
            self.assertTrue(r_inno["can_try_anyway"])
            self.assertEqual(r_inno["try_anyway_via"], "wcos-run")

            # 3. NSIS (64-bit x64)
            nsis = base / "tool_nsis.exe"
            nsis.write_bytes(_make_pe(ip.IMAGE_FILE_MACHINE_AMD64, ip.PE32PLUS_MAGIC, b"\xef\xbe\xad\xdeNullsoftInst"))
            r_nsis = ip.classify_installer(str(nsis))
            self.assertEqual(r_nsis["installer_kind"], "nsis")
            self.assertEqual(r_nsis["arch"], "x64")
            self.assertTrue(r_nsis["is_installer"])
            self.assertEqual(r_nsis["try_anyway_via"], "wcos-run")

            # 4. Setup .exe (7z-sfx marker, x64)
            sfx = base / "7z2606-x64.exe"
            sfx.write_bytes(_make_pe(ip.IMAGE_FILE_MACHINE_AMD64, ip.PE32PLUS_MAGIC, b";!@Install@!UTF-8!"))
            r_sfx = ip.classify_installer(str(sfx))
            self.assertEqual(r_sfx["installer_kind"], "setup-exe")
            self.assertEqual(r_sfx["subtype"], "7z-sfx")
            self.assertEqual(r_sfx["arch"], "x64")
            self.assertTrue(r_sfx["is_installer"])
            self.assertEqual(r_sfx["try_anyway_via"], "wcos-run")

            # 5. Setup .exe (filename heuristic, x86)
            setup = base / "MyApp-Setup-2.0.exe"
            setup.write_bytes(_make_pe(ip.IMAGE_FILE_MACHINE_I386, ip.PE32_MAGIC, b"plain-pe-body"))
            r_setup = ip.classify_installer(str(setup))
            self.assertEqual(r_setup["installer_kind"], "setup-exe")
            self.assertEqual(r_setup["subtype"], "filename-heuristic")
            self.assertEqual(r_setup["arch"], "x86")
            self.assertTrue(r_setup["is_installer"])

            # 6. Regular PE .exe (x64, not an installer)
            app = base / "notepadpp.exe"
            app.write_bytes(_make_pe(ip.IMAGE_FILE_MACHINE_AMD64, ip.PE32PLUS_MAGIC, b"normal-app"))
            r_app = ip.classify_installer(str(app))
            self.assertEqual(r_app["installer_kind"], "app-exe")
            self.assertEqual(r_app["arch"], "x64")
            self.assertFalse(r_app["is_installer"])
            self.assertTrue(r_app["can_try_anyway"])

    def test_bounded_scan_on_large_file_and_fail_closed_targets(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pf-bnd-") as td:
            base = pathlib.Path(td)

            # Large (> 2 MiB) sparse PE with Inno marker in tail overlay: scan stays <= MAX_SCAN_BYTES
            big = base / "large_installer.exe"
            hdr = _make_pe(ip.IMAGE_FILE_MACHINE_AMD64, ip.PE32PLUS_MAGIC)
            with big.open("wb") as fh:
                fh.write(hdr)
                fh.seek(3 * 1024 * 1024)
                fh.write(b"Inno Setup Messages")
            r_big = ip.classify_installer(str(big))
            self.assertEqual(r_big["installer_kind"], "inno")
            self.assertEqual(r_big["arch"], "x64")
            self.assertLessEqual(r_big["bytes_scanned"], ip.MAX_SCAN_BYTES)

            # Missing, symlink, FIFO, empty, non-MZ all fail closed
            self.assertEqual(ip.classify_installer(str(base / "nope.exe"))["code"], "missing")

            link = base / "link.exe"
            link.symlink_to(big)
            self.assertEqual(ip.classify_installer(str(link))["code"], "symlink")

            fifo = base / "pipe.exe"
            os.mkfifo(fifo)
            self.assertEqual(ip.classify_installer(str(fifo))["code"], "not-regular")

            empty = base / "empty.exe"
            empty.write_bytes(b"")
            self.assertEqual(ip.classify_installer(str(empty))["code"], "empty")

            non_mz = base / "script.exe"
            non_mz.write_bytes(b"#!/bin/sh\necho hi\n")
            r_nmz = ip.classify_installer(str(non_mz))
            self.assertEqual(r_nmz["code"], "not-mz")
            self.assertFalse(r_nmz["can_try_anyway"])

    def test_graceful_alternative_only_lists_tested_apps(self) -> None:
        pf = {
            "installer_kind": "nsis",
            "arch": "x86",
            "is_installer": True,
            "can_try_anyway": True,
            "try_anyway_via": "wcos-run",
            "code": "installer-nsis",
            "message": "Detected NSIS installer (x86).",
        }
        tested = [{"id": "7zip-7zr-26.06", "name": "7-Zip", "status": "works"}]
        # Untested alternative is omitted
        p_untested = ip.build_graceful_prompt(pf, {"alternative": {"id": "untested-tool", "name": "Fake"}}, tested)
        self.assertIsNone(p_untested["tested_alternative"])

        # Tested alternative is included
        p_tested = ip.build_graceful_prompt(pf, {"alternative": {"id": "7zip-7zr-26.06", "name": "7-Zip"}}, tested)
        self.assertEqual(p_tested["tested_alternative"]["id"], "7zip-7zr-26.06")
        self.assertEqual(p_tested["try_anyway_via"], "wcos-run")

    def test_wcos_open_status_ask_and_try_anyway_uses_wcos_run(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-pf-open-") as td:
            base = pathlib.Path(td)
            inst = base / "Demo-Setup.exe"
            raw = _make_pe(ip.IMAGE_FILE_MACHINE_I386, ip.PE32_MAGIC, b"Inno Setup Setup Data")
            inst.write_bytes(raw)
            sha = hashlib.sha256(raw).hexdigest()

            compat_json = base / "compat_center.json"
            compat_json.write_text(
                json.dumps(
                    {
                        "format": 1,
                        "apps": [
                            {
                                "id": "demo-setup",
                                "name": "Demo Setup",
                                "exe": "Demo-Setup.exe",
                                "sha256": sha,
                                "status": "unstable",
                                "label": "Unstable",
                                "summary": "Known installer issue.",
                                "alternative": {"id": "verified-alt", "name": "Verified Alt"},
                            },
                            {
                                "id": "verified-alt",
                                "name": "Verified Alt",
                                "exe": "alt.exe",
                                "status": "works",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            # Fake wcos-run that records invocation (proving --anyway still goes through wcos-run)
            ran_log = base / "ran.log"
            fake_run = base / "wcos-run"
            fake_run.write_text(f'#!/bin/sh\necho "$@" > {ran_log}\nexit 0\n', encoding='utf-8')
            fake_run.chmod(0o755)

            env = dict(os.environ, XDG_STATE_HOME=str(base / "state"))
            # Invoke wcos-open via small wrapper setting DATA and WCOS_RUN
            driver = base / "driver.py"
            driver.write_text(
                f"""import importlib.machinery, importlib.util, sys
loader = importlib.machinery.SourceFileLoader("wcos_open", {str(LAUNCHER_DIR / "wcos-open")!r})
spec = importlib.util.spec_from_loader("wcos_open", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
mod.DATA = {str(compat_json)!r}
mod.WCOS_RUN = {str(fake_run)!r}
sys.exit(mod.main(sys.argv[1:]))
""",
                encoding="utf-8",
            )

            # 1. status emits preflight with installer_kind=inno, arch=x86, tested_alternative
            p_st = subprocess.run([sys.executable, str(driver), "status", str(inst)], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(p_st.returncode, 0, p_st.stderr)
            st_ev = json.loads(p_st.stdout.strip())
            self.assertEqual(st_ev["preflight"]["installer_kind"], "inno")
            self.assertEqual(st_ev["preflight"]["arch"], "x86")
            self.assertEqual(st_ev["preflight"]["tested_alternative"]["id"], "verified-alt")
            self.assertEqual(st_ev["preflight"]["try_anyway_via"], "wcos-run")

            # 2. start (without --anyway) emits ask with preflight and does NOT run wcos-run
            p_ask = subprocess.run([sys.executable, str(driver), "start", str(inst)], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(p_ask.returncode, 0, p_ask.stderr)
            ask_ev = json.loads(p_ask.stdout.strip())
            self.assertEqual(ask_ev["event"], "ask")
            self.assertEqual(ask_ev["preflight"]["installer_kind"], "inno")
            self.assertFalse(ran_log.exists())

            # 3. start --anyway ALWAYS routes through wcos-run (security scan path)
            p_go = subprocess.run([sys.executable, str(driver), "start", "--anyway", str(inst)], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(p_go.returncode, 0, p_go.stderr)
            self.assertTrue(ran_log.is_file())
            self.assertIn(str(inst), ran_log.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
