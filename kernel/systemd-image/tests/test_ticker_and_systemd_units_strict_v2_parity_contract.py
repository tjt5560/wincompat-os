#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict v2 bare-metal parity contract for
kernel/systemd-image/open-hook-compare/ticker.c and the desktop/guest systemd
units, drop-ins, and tmpfiles configs.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
IMG_DIR = REPO / "kernel" / "systemd-image"

STUB_WINDOWS_H = """\
#ifndef WCOS_STUB_WINDOWS_H
#define WCOS_STUB_WINDOWS_H
#include <stddef.h>
#include <stdint.h>
typedef uint32_t DWORD;
typedef uint64_t ULONGLONG;
typedef void *HANDLE;
typedef int BOOL;
#define TRUE 1
#define FALSE 0
#define WINAPI
#define INFINITE 0xFFFFFFFFU
#define WAIT_OBJECT_0 0U
static ULONGLONG _stub_ticks = 1000;
static inline ULONGLONG GetTickCount64(void) { _stub_ticks += 2000; return _stub_ticks; }
static inline HANDLE CreateEventW(void *a, BOOL b, BOOL c, const void *d) {
    (void)a; (void)b; (void)c; (void)d; return (HANDLE)1;
}
static inline BOOL CloseHandle(HANDLE h) { (void)h; return 1; }
static inline void Sleep(DWORD ms) { (void)ms; }
static inline HANDLE CreateThread(
    void *a, size_t b, DWORD (*fn)(void *), void *arg, DWORD f, DWORD *id
) {
    (void)a; (void)b; (void)f;
    if (id) *id = 1;
    (void)fn(arg);
    return (HANDLE)1;
}
static inline DWORD WaitForSingleObject(HANDLE h, DWORD ms) { (void)h; (void)ms; return WAIT_OBJECT_0; }
static inline BOOL GetExitCodeThread(HANDLE h, DWORD *code) { (void)h; if (code) *code = 0; return 1; }
#endif
"""


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
    }


class TestTickerAndSystemdUnitsStrictV2Parity(unittest.TestCase):
    def test_ticker_c_compiles_strict_and_refuses_bad_args_without_pii_echo(self) -> None:
        gcc = shutil.which("gcc")
        if not gcc:
            self.skipTest("gcc not installed")
        src = IMG_DIR / "open-hook-compare" / "ticker.c"
        self.assertIn("SPDX-License-Identifier: MIT", src.read_text(encoding="utf-8")[:300])

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            arch = root / "archive"
            arch.mkdir()
            self.assertFalse((arch / ".git").exists())
            c_copy = arch / "ticker.c"
            shutil.copy2(src, c_copy)
            (arch / "windows.h").write_text(STUB_WINDOWS_H, encoding="utf-8")
            bin_path = arch / "ticker"

            comp = subprocess.run(
                [gcc, "-O2", "-Wall", "-Wextra", "-Werror", f"-I{arch}", "-o", str(bin_path), str(c_copy)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(comp.returncode, 0, f"gcc failed: {comp.stderr}")

            ok_run = subprocess.run(
                [str(bin_path), "1"], capture_output=True, text=True, env=_clean_env(), timeout=10,
            )
            self.assertEqual(ok_run.returncode, 0, ok_run.stderr)
            self.assertIn("TICK READY", ok_run.stdout)
            self.assertIn("TICK DONE server_gap_ms=", ok_run.stdout)

            bad_cases = [
                ["0"],
                ["-1"],
                ["3601"],
                ["99999999999999999999"],
                [""],
                ["  "],
                ["1\n2"],
                ["1", "2"],
                ["/home/alice_tk/secret"],
                ["C:\\Users\\bob_tk\\secret"],
            ]
            for args in bad_cases:
                r = subprocess.run(
                    [str(bin_path), *args], capture_output=True, text=True, env=_clean_env(), timeout=10,
                )
                self.assertEqual(r.returncode, 2, f"ticker should refuse {args!r}: rc={r.returncode}")
                self.assertNotIn("alice_tk", r.stdout + r.stderr)
                self.assertNotIn("bob_tk", r.stdout + r.stderr)

    def test_desktop_and_guest_units_dropins_and_tmpfiles_hardening(self) -> None:
        audited_files = (
            "desktop/wcos-desktop.service",
            "desktop/launcher.conf",
            "desktop/wcos-app-display.tmpfiles.conf",
            "desktop/wcos-desktop.pam",
            "guest/10-wcos-desktop-data.conf",
            "guest/10-wcos-efi-ready.bless-boot.conf",
            "guest/10-wcos-firewall-required.network-pre.conf",
            "guest/10-wcos-privatetmp.conf",
            "guest/10-wcos-watchdog.conf",
            "guest/wcos.slice",
            "guest/wcos.tmpfiles.conf",
        )
        for rel in audited_files:
            p = IMG_DIR / rel
            self.assertTrue(p.is_file(), f"missing {rel}")
            text = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:300], rel)
            self.assertNotRegex(text, r"(?i)(/home/[A-Za-z0-9._-]+|[A-Z]:[/\\]+Users[/\\]+)", rel)
            self.assertNotRegex(text, r"\b0?(777|666)\b", f"world-writable mode in {rel}")

        # wcos-desktop.service (DN-0002 invariants)
        desk = (IMG_DIR / "desktop/wcos-desktop.service").read_text(encoding="utf-8")
        for needle in (
            "User=wcos-user",
            "TTYPath=/dev/tty1",
            "StandardInput=null",
            "Conflicts=getty@tty1.service",
            "XDG_SESSION_TYPE=wayland",
            "StartLimitIntervalSec=",
            "StartLimitBurst=",
            "Restart=always",
        ):
            self.assertIn(needle, desk)

        # launcher.conf & wcos-app-display.tmpfiles.conf (DN-0003 invariants)
        launcher = (IMG_DIR / "desktop/launcher.conf").read_text(encoding="utf-8")
        self.assertIn('run_as = "wcos-app"', launcher)
        self.assertIn('display = "wayland"', launcher)

        app_tmp = (IMG_DIR / "desktop/wcos-app-display.tmpfiles.conf").read_text(encoding="utf-8")
        self.assertIn("d /run/wcos-app-display 2710 wcos-user wcos-app -", app_tmp)

        pam = (IMG_DIR / "desktop/wcos-desktop.pam").read_text(encoding="utf-8")
        self.assertRegex(pam, r"auth\s+requisite\s+pam_deny\.so")
        self.assertRegex(pam, r"password\s+requisite\s+pam_deny\.so")
        self.assertIn("pam_systemd.so", pam)

        # Drop-ins
        fw_drop = (IMG_DIR / "guest/10-wcos-firewall-required.network-pre.conf").read_text(encoding="utf-8")
        self.assertIn("Requires=wcos-firewall.service", fw_drop)
        self.assertIn("After=wcos-firewall.service", fw_drop)

        efi_drop = (IMG_DIR / "guest/10-wcos-efi-ready.bless-boot.conf").read_text(encoding="utf-8")
        self.assertIn("ExecStartPre=/usr/libexec/wcos/wcos-efi-ready", efi_drop)
        self.assertIn("TimeoutStartSec=360", efi_drop)

        ptmp_drop = (IMG_DIR / "guest/10-wcos-privatetmp.conf").read_text(encoding="utf-8")
        self.assertIn("PrivateTmp=disconnected", ptmp_drop)

        wd_drop = (IMG_DIR / "guest/10-wcos-watchdog.conf").read_text(encoding="utf-8")
        self.assertIn("WatchdogDevice=/dev/watchdog0", wd_drop)
        self.assertIn("RuntimeWatchdogSec=30s", wd_drop)
        self.assertIn("RebootWatchdogSec=2min", wd_drop)

        data_drop = (IMG_DIR / "guest/10-wcos-desktop-data.conf").read_text(encoding="utf-8")
        self.assertIn("Requires=wcos-data-mount.service", data_drop)
        self.assertIn("After=wcos-data-mount.service wcos-open-gate.service", data_drop)

        # wcos.slice: bounded resources, strictly no Delegate=
        sl = (IMG_DIR / "guest/wcos.slice").read_text(encoding="utf-8")
        self.assertIn("TasksMax=", sl)
        self.assertIn("MemoryHigh=", sl)
        self.assertIn("MemoryMax=", sl)
        self.assertIsNone(re.search(r"^\s*Delegate\s*=", sl, re.MULTILINE))

        # wcos.tmpfiles.conf: private state dirs 0700
        wt = (IMG_DIR / "guest/wcos.tmpfiles.conf").read_text(encoding="utf-8")
        self.assertIn("d /var/lib/wcos-app 0700 wcos-app wcos-app -", wt)
        self.assertIn("d /var/lib/wcos/fw 0700 root root -", wt)
        self.assertIn("d /run/wcos-sec 0700 root root -", wt)


if __name__ == "__main__":
    unittest.main()
