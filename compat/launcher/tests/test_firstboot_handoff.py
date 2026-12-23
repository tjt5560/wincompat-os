#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host unit tests for offline first-boot Wine prefix & .exe/.msi file-association handoff."""

from __future__ import annotations

import errno
import importlib.machinery
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO_ROOT / "compat" / "launcher"
sys.path.insert(0, str(LAUNCHER_DIR))

import wcos_firstboot as fb  # noqa: E402


def _load_script(name: str, path: pathlib.Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class FirstBootHandoffTests(unittest.TestCase):
    def test_fresh_session_offline_skeleton_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fb-skel-") as td:
            home = pathlib.Path(td) / "home"
            home.mkdir(mode=0o700)
            prefix = home / ".wcos" / "prefix"

            res = fb.init_offline_prefix(str(home), str(prefix))
            self.assertEqual(res["mode"], "skeleton")
            self.assertTrue(prefix.is_dir())
            self.assertEqual(stat.S_IMODE(prefix.stat().st_mode), 0o700)
            self.assertTrue((prefix / "drive_c").is_dir())
            self.assertEqual(os.readlink(prefix / "dosdevices" / "c:"), "../drive_c")
            self.assertEqual(os.readlink(prefix / "dosdevices" / "z:"), "/")

            # Offline guardrails: Gecko/Mono + winemenubuilder suppressed
            user_reg = (prefix / "user.reg").read_text(encoding="utf-8")
            self.assertTrue(user_reg.startswith("WINE REGISTRY Version 2"))
            self.assertIn('"mscoree"=""', user_reg)
            self.assertIn('"mshtml"=""', user_reg)
            self.assertIn('"winemenubuilder.exe"=""', user_reg)

            marker = json.loads((prefix / fb.OFFLINE_MARKER).read_text(encoding="utf-8"))
            self.assertEqual(marker["schema"], "wcos-offline-prefix-v1")
            self.assertFalse(marker["network_downloads"])
            self.assertEqual(marker["winedlloverrides"], fb.OFFLINE_WINEDLLOVERRIDES)

            # Offline env helper scrubs proxies and sets WINEDLLOVERRIDES
            env = fb.offline_wine_env(str(home), str(prefix))
            self.assertEqual(env["WINEDLLOVERRIDES"], fb.OFFLINE_WINEDLLOVERRIDES)
            self.assertEqual(env["http_proxy"], "")
            self.assertEqual(env["https_proxy"], "")
            self.assertEqual(env["no_proxy"], "*")
            self.assertNotIn("DISPLAY", env)
            self.assertNotIn("WAYLAND_DISPLAY", env)

            # Once system.reg exists, subsequent init returns "existing" without clobbering
            (prefix / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            res2 = fb.init_offline_prefix(str(home), str(prefix))
            self.assertEqual(res2["mode"], "existing")

    def test_template_copy_fast_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fb-tpl-") as td:
            base = pathlib.Path(td)
            home = base / "home"
            home.mkdir(mode=0o700)
            tpl = base / "template"
            tpl.mkdir()
            (tpl / ".wcos-template-version").write_text("wine-10.0\n", encoding="utf-8")
            (tpl / "system.reg").write_text("WINE REGISTRY Version 2\n", encoding="utf-8")
            (tpl / "drive_c").mkdir()
            (tpl / "dosdevices").mkdir()
            os.symlink("../drive_c", tpl / "dosdevices" / "c:")

            fake_wine = base / "fake-wine"
            fake_wine.write_text("#!/bin/sh\necho wine-10.0\n", encoding="utf-8")
            fake_wine.chmod(0o755)

            prefix = home / ".wcos" / "prefix"
            res = fb.init_offline_prefix(str(home), str(prefix), template_dir=str(tpl), wine_bin=str(fake_wine))
            self.assertEqual(res["mode"], "template")
            self.assertTrue((prefix / "system.reg").is_file())
            self.assertFalse((prefix / fb.COPY_MARK).exists())
            self.assertTrue((prefix / fb.OFFLINE_MARKER).is_file())

    def test_fail_closed_on_missing_readonly_symlink_and_corrupt_prefix(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fb-err-") as td:
            base = pathlib.Path(td)

            # 1. Missing home
            with self.assertRaises(fb.PrefixError) as ctx:
                fb.validate_prefix_dir(str(base / "no-home"), str(base / "no-home" / ".wcos" / "prefix"))
            self.assertEqual(ctx.exception.code, "app-data-missing")
            self.assertEqual(ctx.exception.errno, errno.ENOENT)

            # 2. Symlinked prefix
            home = base / "home"
            (home / ".wcos").mkdir(parents=True)
            real_dir = base / "outside"
            real_dir.mkdir()
            sym_prefix = home / ".wcos" / "prefix"
            sym_prefix.symlink_to(real_dir)
            with self.assertRaises(fb.PrefixError) as ctx:
                fb.validate_prefix_dir(str(home), str(sym_prefix))
            self.assertEqual(ctx.exception.code, "prefix-corrupt")
            sym_prefix.unlink()

            # 3. Prefix is a regular file
            sym_prefix.write_text("not a dir", encoding="utf-8")
            with self.assertRaises(fb.PrefixError) as ctx:
                fb.validate_prefix_dir(str(home), str(sym_prefix))
            self.assertEqual(ctx.exception.code, "prefix-corrupt")
            sym_prefix.unlink()

            # 4. Corrupt / 0-byte / garbage / symlinked system.reg
            sym_prefix.mkdir()
            (sym_prefix / "system.reg").write_bytes(b"")
            with self.assertRaises(fb.PrefixError) as ctx:
                fb.validate_prefix_dir(str(home), str(sym_prefix))
            self.assertEqual(ctx.exception.code, "prefix-corrupt")

            (sym_prefix / "system.reg").write_bytes(b"NOT A WINE REGISTRY FILE AT ALL")
            with self.assertRaises(fb.PrefixError) as ctx:
                fb.validate_prefix_dir(str(home), str(sym_prefix))
            self.assertEqual(ctx.exception.code, "prefix-corrupt")
            (sym_prefix / "system.reg").unlink()

            # 5. Unwritable (0o500) prefix directory
            sym_prefix.chmod(0o500)
            try:
                if os.geteuid() != 0:
                    with self.assertRaises(fb.PrefixError) as ctx:
                        fb.validate_prefix_dir(str(home), str(sym_prefix))
                    self.assertEqual(ctx.exception.code, "app-data-unwritable")
            finally:
                sym_prefix.chmod(0o700)

            # 6. wcos-run-helper check_app_data_dir delegates to validate_prefix_dir
            helper = _load_script("wcos_run_helper_fb", LAUNCHER_DIR / "wcos-run-helper")
            (sym_prefix / "system.reg").write_bytes(b"CORRUPT")
            with self.assertRaises(OSError) as ctx:
                helper.check_app_data_dir(str(home), str(sym_prefix))
            self.assertEqual(ctx.exception.errno, errno.EINVAL)

    def test_file_associations_and_xdg_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fb-mime-") as td:
            xdg = pathlib.Path(td) / "share"
            apps_dir = xdg / "applications"
            apps_dir.mkdir(parents=True)
            # Pre-seed an unrelated user MIME association to verify preservation
            (apps_dir / "mimeapps.list").write_text(
                "[Default Applications]\ntext/plain=org.example.Editor.desktop\n",
                encoding="utf-8",
            )

            res = fb.install_file_associations(xdg)
            desktop = pathlib.Path(res["desktop_file"])
            self.assertTrue(desktop.is_file())
            dt = desktop.read_text(encoding="utf-8")
            self.assertIn("Exec=/usr/bin/wcos-open start %f", dt)
            self.assertIn("application/vnd.microsoft.portable-executable", dt)
            self.assertIn("application/x-msi", dt)

            ma = pathlib.Path(res["mimeapps"]).read_text(encoding="utf-8")
            self.assertIn("text/plain=org.example.Editor.desktop", ma)
            for mt in fb.ALL_WINDOWS_MIME_TYPES:
                self.assertIn(f"{mt}={fb.DESKTOP_ENTRY_NAME}", ma)

            xml = pathlib.Path(res["mime_package"]).read_text(encoding="utf-8")
            self.assertIn('pattern="*.exe"', xml)
            self.assertIn('pattern="*.msi"', xml)

            # Symlinked XDG_DATA_HOME refused fail-closed
            sym_xdg = pathlib.Path(td) / "sym-share"
            sym_xdg.symlink_to(xdg)
            with self.assertRaises(ValueError):
                fb.install_file_associations(sym_xdg)

    def test_wcos_open_init_session_and_exe_vs_msi_dispatch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fb-cli-") as td:
            base = pathlib.Path(td)
            home = base / "home"
            home.mkdir(mode=0o700)
            xdg = base / "xdg-data"
            state = base / "xdg-state"
            env = dict(os.environ, HOME=str(home), XDG_DATA_HOME=str(xdg), XDG_STATE_HOME=str(state))

            # 1. wcos-open init-session --json
            proc = subprocess.run(
                [sys.executable, str(LAUNCHER_DIR / "wcos-open"), "init-session", "--json", "--home", str(home)],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout.strip())
            self.assertEqual(payload["event"], "session_initialized")
            self.assertEqual(payload["prefix_mode"], "skeleton")
            self.assertFalse(payload["network_downloads"])
            self.assertEqual(payload["offline_overrides"], fb.OFFLINE_WINEDLLOVERRIDES)
            self.assertTrue(pathlib.Path(payload["desktop_file"]).is_file())
            self.assertTrue(pathlib.Path(payload["mimeapps"]).is_file())
            self.assertTrue(pathlib.Path(payload["mime_package"]).is_file())

            # 2. wcos-open start and status on .msi -> refused fail-closed (exit 2, msi-unsupported)
            msi_file = base / "installer.msi"
            msi_file.write_bytes(fb.OLE2_MSI_MAGIC + b"\x00" * 64)
            for subcmd in ("start", "status"):
                p_msi = subprocess.run(
                    [sys.executable, str(LAUNCHER_DIR / "wcos-open"), subcmd, str(msi_file)],
                    capture_output=True,
                    text=True,
                    env=env,
                    check=False,
                )
                self.assertEqual(p_msi.returncode, 2, p_msi.stderr)
                ev = json.loads(p_msi.stdout.strip())
                self.assertEqual(ev["event"], "refused")
                self.assertEqual(ev["code"], "msi-unsupported")
                self.assertEqual(ev["kind"], "msi")

            # 3. classify_windows_target on valid MZ .exe vs non-MZ vs corrupt/empty
            exe_file = base / "sample.exe"
            exe_file.write_bytes(b"MZ" + b"\x00" * 64)
            c_exe = fb.classify_windows_target(str(exe_file))
            self.assertEqual(c_exe["kind"], "exe")
            self.assertTrue(c_exe["supported"])

            txt_file = base / "readme.exe"
            txt_file.write_bytes(b"plain text")
            c_txt = fb.classify_windows_target(str(txt_file))
            self.assertEqual(c_txt["code"], "not-mz")
            self.assertFalse(c_txt["supported"])

            empty_file = base / "empty.exe"
            empty_file.write_bytes(b"")
            c_empty = fb.classify_windows_target(str(empty_file))
            self.assertEqual(c_empty["code"], "empty")
            self.assertFalse(c_empty["supported"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
