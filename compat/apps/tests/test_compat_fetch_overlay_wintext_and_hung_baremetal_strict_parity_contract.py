#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live USB / offline fail-closed strict-parity contract
for fetch-apps.sh, overlay-boot.sh, wcos-wintext.c, and wcos-hung.c.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[3]
FETCH_APPS = REPO / "compat/apps/fetch-apps.sh"
OVERLAY_BOOT = REPO / "compat/apps/overlay-boot.sh"
WINTEXT_C = REPO / "compat/apps/helpers/wcos-wintext.c"
HUNG_C = REPO / "compat/launcher/hung/wcos-hung.c"


class CompatFetchOverlayWintextHungBaremetalContractTest(unittest.TestCase):
    def test_spdx_headers_and_shell_syntax(self) -> None:
        for p in (FETCH_APPS, OVERLAY_BOOT, WINTEXT_C, HUNG_C):
            src = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src, str(p))
        for sh in (FETCH_APPS, OVERLAY_BOOT):
            proc = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, f"bash -n {sh}: {proc.stderr}")
            src = sh.read_text(encoding="utf-8")
            self.assertIn("set -euo pipefail", src, str(sh))
            self.assertIn("umask 077", src, str(sh))

    def test_fetch_apps_readonly_dir_symlink_fifo_traversal_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fa-bm-") as td:
            ro_dir = pathlib.Path(td) / "ro-apps"
            ro_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o555)
            cache_dir = pathlib.Path(td) / "cache"
            cache_dir.mkdir(mode=0o700)
            try:
                env = dict(os.environ, WCOS_APPS_DIR=str(ro_dir), WCOS_APPS_CACHE=str(cache_dir))
                proc_ro = subprocess.run(["bash", str(FETCH_APPS)], env=env, capture_output=True, text=True, timeout=15)
                self.assertEqual(proc_ro.returncode, 2)
                self.assertIn("read-only directory", proc_ro.stderr)
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            fifo = pathlib.Path(td) / "not-a-dir.fifo"
            os.mkfifo(str(fifo))
            env_fifo = dict(os.environ, WCOS_APPS_DIR=str(fifo), WCOS_APPS_CACHE=str(cache_dir))
            proc_fifo = subprocess.run(["bash", str(FETCH_APPS)], env=env_fifo, capture_output=True, text=True, timeout=15)
            self.assertEqual(proc_fifo.returncode, 2)

            link = pathlib.Path(td) / "link-apps"
            os.symlink(str(cache_dir), str(link))
            env_sym = dict(os.environ, WCOS_APPS_DIR=str(link), WCOS_APPS_CACHE=str(cache_dir))
            proc_sym = subprocess.run(["bash", str(FETCH_APPS)], env=env_sym, capture_output=True, text=True, timeout=15)
            self.assertEqual(proc_sym.returncode, 2)

            env_pii = dict(os.environ, WCOS_APPS_DIR="/home/alice-demo/sub/../escape", WCOS_APPS_CACHE=str(cache_dir))
            proc_pii = subprocess.run(["bash", str(FETCH_APPS)], env=env_pii, capture_output=True, text=True, timeout=15)
            self.assertEqual(proc_pii.returncode, 2)
            self.assertNotIn("alice-demo", proc_pii.stderr)

    def test_overlay_boot_judge_fifo_symlink_unreadable_and_pii_scrub(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ob-bm-") as td:
            fifo = pathlib.Path(td) / "console.fifo"
            os.mkfifo(str(fifo))
            proc_fifo = subprocess.run(
                ["bash", str(OVERLAY_BOOT), "--judge", str(fifo)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc_fifo.returncode, 2)

            real_log = pathlib.Path(td) / "real.log"
            real_log.write_text("WCOS-CPU avx2 0 of 4\n", encoding="utf-8")
            link = pathlib.Path(td) / "link.log"
            os.symlink(str(real_log), str(link))
            proc_sym = subprocess.run(
                ["bash", str(OVERLAY_BOOT), "--judge", str(link)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc_sym.returncode, 2)

            unreadable = pathlib.Path(td) / "unreadable.log"
            unreadable.write_text("WCOS-CPU avx2 0 of 4\n", encoding="utf-8")
            os.chmod(unreadable, 0o000)
            try:
                proc_unr = subprocess.run(
                    ["bash", str(OVERLAY_BOOT), "--judge", str(unreadable)],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(proc_unr.returncode, 2)
                self.assertIn("INVALID unreadable", proc_unr.stdout)
            finally:
                os.chmod(unreadable, 0o600)

            proc_pii = subprocess.run(
                ["bash", str(OVERLAY_BOOT), "--judge", "/home/bob-demo/sub/../console.log"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc_pii.returncode, 2)
            self.assertNotIn("bob-demo", proc_pii.stdout)
            self.assertNotIn("bob-demo", proc_pii.stderr)

    def test_wintext_and_hung_c_bounds_and_ub_guards(self) -> None:
        wt = WINTEXT_C.read_text(encoding="utf-8")
        self.assertIn("WINTEXT_MAX_ARG_WCHARS", wt)
        self.assertIn("WINTEXT_MAX_TIMEOUT_SECS", wt)
        self.assertIn('if (!s) s = (const unsigned char *)"";', wt)
        self.assertIn("if (GetWindowTextW(g_found, buf, 512) <= 0) buf[0] = L'\\0';", wt)
        self.assertIn("if (GetClassNameW(g_found, buf, 512) <= 0) buf[0] = L'\\0';", wt)
        self.assertIn("if (GetClassNameW(g_sci, buf, 128) <= 0) buf[0] = L'\\0';", wt)

        hg = HUNG_C.read_text(encoding="utf-8")
        self.assertIn("WCOS_HUNG_MAX_NAME", hg)
        self.assertIn("ch == L':'", hg)
        self.assertIn("if (argc != 2 || !argv[1] || !valid_exe_name(argv[1])) return 2;", hg)
        self.assertIn("if (hung < UINT_MAX) hung++;", hg)
        self.assertIn("if (fine < UINT_MAX) fine++;", hg)


if __name__ == "__main__":
    unittest.main()
