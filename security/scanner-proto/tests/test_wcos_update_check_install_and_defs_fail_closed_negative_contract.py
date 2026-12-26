#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative/edge-case contract tests for
wcos_update_check.py, wcos_update_install.py, and wcos_defs.py.

Standalone executable (0755, zero PYTHONPATH, HOME=/nonexistent, temp dirs only).
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[3]
PROTO = REPO / "security" / "scanner-proto"
UPDATE_CHECK_PY = PROTO / "wcos_update_check.py"
UPDATE_INSTALL_PY = PROTO / "wcos_update_install.py"
WCOS_DEFS_PY = PROTO / "wcos_defs.py"


def _load_mod(name: str, path: Path):
    if str(PROTO) not in sys.path:
        sys.path.insert(0, str(PROTO))
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C.UTF-8",
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    env.pop("PYTHONPATH", None)
    return env


def _run_cli(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=30,
    )


class WcosUpdateCheckFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_update_check_neg_contract", UPDATE_CHECK_PY)

    def test_parse_source_settings_check_and_cli_fail_closed(self) -> None:
        m = self.mod
        # Case-insensitive + /root user-path scrubbing
        self.assertNotIn("alice", m._scrub_user_path("/users/" + "alice/setting.json"))
        self.assertNotIn("bob", m._scrub_user_path("c:\\users\\" + "bob\\setting.json"))
        self.assertNotIn("secret", m._scrub_user_path("/root/" + "secret/setting.json"))

        # parse_source rejects non-HTTPS, query, fragment, userinfo, bad port, traversal, oversized
        for bad_url in (
            "http://example.invalid/defs",
            "https://example.invalid/defs?id=1",
            "https://example.invalid/defs#frag",
            "https://user@example.invalid/defs",
            "https://example.invalid:0/defs",
            "https://example.invalid:65536/defs",
            "https://example.invalid/defs/../other",
            "https://example.invalid/" + "a" * 520,
            123,
        ):
            with self.assertRaises(m.CheckError):
                m.parse_source(bad_url)

        with tempfile.TemporaryDirectory(prefix="wcos-uc-neg-") as td:
            root = Path(td)
            sdir = root / "setting"
            sdir.mkdir()
            sym_dir = root / "sym-dir"
            sym_dir.symlink_to(sdir)
            sfile = sdir / m.SETTING_NAME

            # Duplicate JSON key, NaN, unknown key, invalid mode -> CheckError
            for bad_body in (
                '{"mode": "automatic", "mode": "off", "mirror": null}',
                '{"mode": "automatic", "mirror": NaN}',
                '{"mode": "automatic", "mirror": null, "extra": 1}',
                '{"mode": "bogus", "mirror": null}',
                "[]",
            ):
                sfile.write_text(bad_body, encoding="utf-8")
                with self.assertRaises(m.CheckError):
                    m.read_setting(str(sdir))

            # change_setting rejects bogus mode
            sfile.unlink()
            with self.assertRaises(m.CheckError) as cm_mode:
                m.change_setting(str(sdir), mode="bogus")
            self.assertEqual(cm_mode.exception.code, "bad_setting")

            # Direct read_setting / take_request scrub user paths
            fake_dir = "/users/" + "carol/../setting"
            with self.assertRaises(m.CheckError) as cm_rs:
                m.read_setting(fake_dir)
            self.assertNotIn("carol", str(cm_rs.exception))
            with self.assertRaises(m.CheckError) as cm_tr:
                m.take_request(fake_dir)
            self.assertNotIn("carol", str(cm_tr.exception))

            # Symlinked request marker rejected
            req = sdir / m.REQUEST_NAME
            req.symlink_to(sdir)
            with self.assertRaises(m.CheckError):
                m.take_request(str(sdir))
            req.unlink()

            # Direct check() rejects unsafe store/keys_dir when a mirror is set
            m.change_setting(str(sdir), mode="automatic", mirror="https://example.invalid/defs")
            with self.assertRaises(m.CheckError) as cm_st:
                m.check(str(sdir), "/proc/self", str(sdir))
            self.assertEqual(cm_st.exception.code, "bad_source")
            with self.assertRaises(m.CheckError) as cm_ky:
                m.check(str(sdir), str(sdir), str(sym_dir))
            self.assertEqual(cm_ky.exception.code, "bad_source")

            # CLI fails closed on symlink --setting-dir, /proc --store, bad mirror, and scrubs output
            for cli_args in (
                ["settings", "--setting-dir", str(sym_dir)],
                ["run", "--setting-dir", str(sdir), "--store", "/proc/self", "--keys", str(sdir)],
                ["mirror", "http://example.invalid/defs", "--setting-dir", str(sdir)],
            ):
                cp = _run_cli(UPDATE_CHECK_PY, cli_args)
                self.assertEqual(cp.returncode, 2)
                doc = json.loads(cp.stdout)
                self.assertEqual(doc["state"], "failed")

            cp_scrub = _run_cli(UPDATE_CHECK_PY, ["settings", "--setting-dir", fake_dir])
            self.assertEqual(cp_scrub.returncode, 2)
            self.assertNotIn("carol", cp_scrub.stdout)


class WcosUpdateInstallFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_update_install_neg_contract", UPDATE_INSTALL_PY)
        cls.defs = cls.mod.d

    def test_install_and_cli_fail_closed(self) -> None:
        m = self.mod
        d = self.defs
        with tempfile.TemporaryDirectory(prefix="wcos-ui-neg-") as td:
            root = Path(td)
            dl = root / "dl"
            store = root / "store"
            keys = root / "keys"
            for p in (dl, store, keys):
                p.mkdir()
            reg = root / "plain"
            reg.write_text("x", encoding="utf-8")
            sym = root / "sym"
            sym.symlink_to(dl)

            # Rejects symlink, /proc, and regular-file download_dir
            for bad_dl in (str(sym), "/proc/self", str(reg)):
                with self.assertRaises(d.DefinitionsError):
                    m.install(bad_dl, str(store), str(keys))

            # Scrubs user path in DefinitionsError
            fake_dl = "/users/" + "dana/../dl"
            with self.assertRaises(d.DefinitionsError) as cm:
                m.install(fake_dl, str(store), str(keys))
            self.assertNotIn("dana", str(cm.exception))

            # Symlink ready marker fails closed and is unlinked
            ready = dl / "ready"
            ready.symlink_to(reg)
            with self.assertRaises(d.DefinitionsError):
                m.install(str(dl), str(store), str(keys))
            self.assertFalse(ready.exists() or ready.is_symlink())

            # Directory ready marker fails closed
            ready.mkdir()
            with self.assertRaises(d.DefinitionsError):
                m.install(str(dl), str(store), str(keys))
            ready.rmdir()

            # Symlink set directory fails closed
            ready.write_bytes(b"")
            (dl / "set").symlink_to(store)
            with self.assertRaises(d.DefinitionsError):
                m.install(str(dl), str(store), str(keys))

            # CLI fails closed and scrubs user path in JSON output
            cp = _run_cli(
                UPDATE_INSTALL_PY,
                ["--download-dir", fake_dl, "--store", str(store), "--keys", str(keys)],
            )
            self.assertEqual(cp.returncode, 2)
            self.assertNotIn("dana", cp.stdout)


class WcosDefsFailClosedNegativeContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_mod("wcos_defs_cli_neg_contract", WCOS_DEFS_PY)
        cls.defs = cls.mod.d

    def test_safe_path_and_cli_fail_closed(self) -> None:
        m = self.mod
        d = self.defs
        self.assertNotIn("erin", m._scrub_user_path("/users/" + "erin/keys"))
        self.assertNotIn("secret", m._scrub_user_path("/root/" + "secret/keys"))

        with tempfile.TemporaryDirectory(prefix="wcos-defs-neg-") as td:
            root = Path(td)
            reg = root / "plain"
            reg.write_text("x", encoding="utf-8")
            sym = root / "link"
            sym.symlink_to(reg)
            fifo = root / "pipe"
            os.mkfifo(fifo)
            d1 = root / "dir1"
            d1.mkdir()

            for bad in (
                "",
                "   ",
                "a\x00b",
                "a\x07b",
                str(root / ".." / "x"),
                "/proc/self",
                str(sym),
                str(fifo),
                str(reg / "nested" / "leaf"),
            ):
                with self.assertRaises(d.DefinitionsError):
                    m._check_safe_path(bad, "--keys")

            # CLI rejects symlink --keys, /proc --source, directory --rust-verifier, and scrubs stderr
            for cli_args in (
                ["verify", "--keys", str(sym), "--source", str(d1)],
                ["verify", "--keys", str(d1), "--source", "/proc/self"],
                ["apply", "--keys", str(d1), "--source", str(d1), "--store", str(d1), "--rust-verifier", str(d1)],
            ):
                cp = _run_cli(WCOS_DEFS_PY, cli_args)
                self.assertEqual(cp.returncode, 2)
                self.assertIn("wcos-defs:", cp.stderr)

            fake_keys = "/users/" + "frank/../keys"
            cp_scrub = _run_cli(WCOS_DEFS_PY, ["verify", "--keys", fake_keys, "--source", str(d1)])
            self.assertEqual(cp_scrub.returncode, 2)
            self.assertNotIn("frank", cp_scrub.stderr)


class StaticHygieneAndModeContractTests(unittest.TestCase):
    def test_spdx_official_source_and_modes(self) -> None:
        uc = _load_mod("wcos_uc_static_chk", UPDATE_CHECK_PY)
        self.assertEqual(uc.OFFICIAL_SOURCE, "")
        for path, want_mode in (
            (UPDATE_CHECK_PY, 0o644),
            (UPDATE_INSTALL_PY, 0o644),
            (WCOS_DEFS_PY, 0o755),
        ):
            text = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", text, f"missing SPDX in {path.name}")
            self.assertNotIn("shell=True", text, f"shell=True forbidden in {path.name}")
            mode = stat.S_IMODE(os.lstat(path).st_mode)
            self.assertEqual(mode, want_mode, f"{path.name} mode drifted to {oct(mode)}")
        for offline_path in (UPDATE_INSTALL_PY, WCOS_DEFS_PY):
            text = offline_path.read_text(encoding="utf-8")
            for net_tok in ("import urllib", "import requests", "import http.client", "import socket"):
                self.assertNotIn(net_tok, text, f"network import {net_tok!r} in {offline_path.name}")


if __name__ == "__main__":
    unittest.main()
