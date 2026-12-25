#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict parity contract for:
- compat/apps/desktop/guest_npp.py
- compat/apps/desktop/npp_desktop_test.py
- compat/apps/gate_installer/guest_installer_gate.py
- compat/apps/gate_installer/installer_gate_test.py
- compat/apps/fetch-apps.sh
- compat/apps/overlay-boot.sh

Zero network, zero QEMU, zero KVM.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
SENTINEL = "wcos_tester_440_pii"

TARGETS = {
    "compat/apps/desktop/guest_npp.py": "MIT",
    "compat/apps/desktop/npp_desktop_test.py": "MIT",
    "compat/apps/gate_installer/guest_installer_gate.py": "MIT",
    "compat/apps/gate_installer/installer_gate_test.py": "MIT",
    "compat/apps/fetch-apps.sh": "MPL-2.0",
    "compat/apps/overlay-boot.sh": "MPL-2.0",
}


def _load_mod(rel: str, name: str):
    path = REPO / rel
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _run(cmd: list[str], env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    return subprocess.run(
        cmd,
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=20,
        env=merged,
    )


class DesktopGateInstallerFetchAndOverlayBaremetalStrictParityTests(unittest.TestCase):
    def test_spdx_headers_and_syntax_parity(self) -> None:
        for rel, expected_spdx in TARGETS.items():
            path = REPO / rel
            self.assertTrue(path.is_file(), f"missing target: {rel}")
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(f"SPDX-License-Identifier: {expected_spdx}", head, rel)
            if rel.endswith(".sh"):
                r = _run(["bash", "-n", str(path)])
                self.assertEqual(r.returncode, 0, f"bash -n failed for {rel}: {r.stderr}")

    def test_pii_scrubbing_covers_unix_removable_and_windows_paths(self) -> None:
        samples = [
            f"/home/{SENTINEL}/usb/file.bin",
            f"/Users/{SENTINEL}/Desktop/file.bin",
            f"/run/media/{SENTINEL}/WCOS-USB/file.bin",
            f"/media/{SENTINEL}/WCOS-USB/file.bin",
            f"C:\\Users\\{SENTINEL}\\Downloads\\file.bin",
        ]
        for rel, name in [
            ("compat/apps/desktop/guest_npp.py", "_test_guest_npp"),
            ("compat/apps/desktop/npp_desktop_test.py", "_test_npp_desktop"),
            ("compat/apps/gate_installer/guest_installer_gate.py", "_test_guest_inst"),
        ]:
            mod = _load_mod(rel, name)
            for s in samples:
                scrubbed = mod._scrub_user_paths(s)
                self.assertNotIn(SENTINEL, scrubbed, f"{rel} leaked {s!r} -> {scrubbed!r}")
                self.assertIn("/<user-dir>", scrubbed, f"{rel} missing placeholder for {s!r}")

    def test_fetch_apps_readonly_symlink_and_pii_fail_closed(self) -> None:
        script = str(REPO / "compat/apps/fetch-apps.sh")
        with tempfile.TemporaryDirectory(prefix="wcos-fa-ro-") as td:
            tdp = pathlib.Path(td)
            ro = tdp / "ro_usb"
            ro.mkdir()
            os.chmod(ro, 0o555)
            sym = tdp / "sym_dir"
            sym.symlink_to(ro)
            try:
                for env_key in ("WCOS_APPS_DIR", "WCOS_APPS_CACHE"):
                    r = _run([script], env={env_key: str(ro / "nested" / "sub")})
                    self.assertEqual(r.returncode, 2, f"{env_key} ro rc={r.returncode} err={r.stderr}")
                    self.assertNotIn("Traceback", r.stderr)
                    self.assertEqual(list(ro.iterdir()), [], f"{env_key} left residue in 0o555 dir")

                r_sym = _run([script], env={"WCOS_APPS_DIR": str(sym)})
                self.assertEqual(r_sym.returncode, 2)
                self.assertNotIn("Traceback", r_sym.stderr)

                for bad_path in (
                    f"/home/{SENTINEL}/../escape",
                    f"/Users/{SENTINEL}/../escape",
                    f"/run/media/{SENTINEL}/../escape",
                    f"C:\\Users\\{SENTINEL}\\..\\escape",
                ):
                    r_pii = _run([script], env={"WCOS_APPS_DIR": bad_path})
                    self.assertEqual(r_pii.returncode, 2)
                    self.assertNotIn(SENTINEL, r_pii.stdout + r_pii.stderr)
                    self.assertNotIn("Traceback", r_pii.stderr)
            finally:
                os.chmod(ro, 0o755)

        txt = (REPO / "compat/apps/fetch-apps.sh").read_text(encoding="utf-8")
        self.assertIn("(st.st_mode & 0o444) == 0", txt)
        self.assertIn("ST_RDONLY", txt)

    def test_overlay_boot_readonly_unreadable_symlink_fifo_and_pii_fail_closed(self) -> None:
        script = str(REPO / "compat/apps/overlay-boot.sh")
        with tempfile.TemporaryDirectory(prefix="wcos-ob-ro-") as td:
            tdp = pathlib.Path(td)
            ro = tdp / "ro_usb"
            ro.mkdir()
            os.chmod(ro, 0o555)
            reg = tdp / "dummy.img"
            reg.write_bytes(b"ok")
            unr = tdp / "unreadable.log"
            unr.write_text("log", encoding="utf-8")
            os.chmod(unr, 0o000)
            fifo = tdp / "pipe.fifo"
            os.mkfifo(fifo)
            sym = tdp / "sym.log"
            sym.symlink_to(reg)
            try:
                r_ro = _run(
                    [script, "--overlay", str(reg), "--out", str(ro / "nested" / "out")],
                    env={"WCOS_KERNEL": str(reg), "WINE_IMG": str(reg)},
                )
                self.assertEqual(r_ro.returncode, 2, f"ro out rc={r_ro.returncode} out={r_ro.stdout} err={r_ro.stderr}")
                self.assertNotIn("Traceback", r_ro.stdout + r_ro.stderr)
                self.assertEqual(list(ro.iterdir()), [], "overlay-boot left residue in 0o555 dir")

                for bad_log in (str(unr), str(fifo), str(sym), "/proc/cpuinfo"):
                    r_j = _run([script, "--judge", bad_log])
                    self.assertEqual(r_j.returncode, 2, f"--judge {bad_log} rc={r_j.returncode}")
                    self.assertNotIn("Traceback", r_j.stdout + r_j.stderr)

                for bad_pii in (
                    f"/home/{SENTINEL}/ov.log",
                    f"/Users/{SENTINEL}/ov.log",
                    f"/run/media/{SENTINEL}/ov.log",
                    f"C:\\Users\\{SENTINEL}\\ov.log",
                ):
                    r_p = _run([script, "--judge", bad_pii])
                    self.assertEqual(r_p.returncode, 2)
                    self.assertNotIn(SENTINEL, r_p.stdout + r_p.stderr)
                    self.assertNotIn("Traceback", r_p.stdout + r_p.stderr)
            finally:
                os.chmod(ro, 0o755)
                os.chmod(unr, 0o600)

    def test_installer_gate_and_desktop_harnesses_fail_closed_zero_residue(self) -> None:
        inst_test = str(REPO / "compat/apps/gate_installer/installer_gate_test.py")
        guest_inst = str(REPO / "compat/apps/gate_installer/guest_installer_gate.py")
        npp_test = str(REPO / "compat/apps/desktop/npp_desktop_test.py")
        guest_npp = str(REPO / "compat/apps/desktop/guest_npp.py")

        with tempfile.TemporaryDirectory(prefix="wcos-harnesses-ro-") as td:
            tdp = pathlib.Path(td)
            ro = tdp / "ro_usb"
            ro.mkdir()
            os.chmod(ro, 0o555)
            unr = tdp / "unreadable.raw"
            unr.write_bytes(b"img")
            os.chmod(unr, 0o000)
            fifo = tdp / "pipe.fifo"
            os.mkfifo(fifo)
            try:
                # installer_gate_test.py: 0o555 --stage-only, 0o000 --image, PII --image
                r1 = _run([sys.executable, inst_test, "--stage-only", str(ro / "nested" / "stage")])
                self.assertEqual(r1.returncode, 2)
                self.assertNotIn("Traceback", r1.stderr)
                self.assertEqual(list(ro.iterdir()), [])

                r2 = _run([sys.executable, inst_test, "--image", str(unr), "--out-dir", str(ro / "nested" / "out")])
                self.assertEqual(r2.returncode, 2)
                self.assertNotIn("Traceback", r2.stderr)
                self.assertEqual(list(ro.iterdir()), [])

                r3 = _run([sys.executable, inst_test, "--image", f"/home/{SENTINEL}/missing.raw"])
                self.assertEqual(r3.returncode, 2)
                self.assertNotIn(SENTINEL, r3.stdout + r3.stderr)
                self.assertNotIn("Traceback", r3.stderr)

                # guest_installer_gate.py: 0o555 --install-root, PII --fixture-dir
                r4 = _run([sys.executable, guest_inst, "--fixture-dir", str(tdp), "--install-root", str(ro / "nested" / "inst")])
                self.assertEqual(r4.returncode, 2)
                self.assertNotIn("Traceback", r4.stderr)
                self.assertEqual(list(ro.iterdir()), [])

                r5 = _run([sys.executable, guest_inst, "--fixture-dir", f"C:\\Users\\{SENTINEL}\\fix"])
                self.assertEqual(r5.returncode, 2)
                self.assertNotIn(SENTINEL, r5.stdout + r5.stderr)
                self.assertNotIn("Traceback", r5.stderr)

                # npp_desktop_test.py: FIFO & PII --verdict-only, 0o555 writable-dir helper
                r6 = _run([sys.executable, npp_test, "--verdict-only", str(fifo)])
                self.assertNotEqual(r6.returncode, 0)
                self.assertNotIn("Traceback", r6.stderr)

                r7 = _run([sys.executable, npp_test, "--verdict-only", f"/Users/{SENTINEL}/npp"])
                self.assertNotEqual(r7.returncode, 0)
                self.assertNotIn(SENTINEL, r7.stdout + r7.stderr)
                self.assertNotIn("Traceback", r7.stderr)

                npp_mod = _load_mod("compat/apps/desktop/npp_desktop_test.py", "_test_npp_ro")
                with self.assertRaises(PermissionError):
                    npp_mod._ensure_dir_writable(ro / "nested" / "out", "out")
                self.assertEqual(list(ro.iterdir()), [])

                # guest_npp.py: bad subcmd with PII
                r8 = _run([sys.executable, guest_npp, f"/home/{SENTINEL}/bad"])
                self.assertNotEqual(r8.returncode, 0)
                self.assertNotIn(SENTINEL, r8.stdout + r8.stderr)
                self.assertNotIn("Traceback", r8.stderr)
            finally:
                os.chmod(ro, 0o755)
                os.chmod(unr, 0o600)


if __name__ == "__main__":
    unittest.main()
