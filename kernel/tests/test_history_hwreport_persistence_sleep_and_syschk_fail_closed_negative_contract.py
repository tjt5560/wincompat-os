#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Standalone offline fail-closed negative contract tests for kernel/systemd-image
wcos_file_history.py, wcos_hw_report.py, wcos_live_persistence.py,
wcos_sleep_check.py, and wcos_system_check.py."""

from __future__ import annotations

import ast
import importlib.util
import os
from pathlib import Path
import py_compile
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
IMG_DIR = REPO / "kernel" / "systemd-image"

FILE_HISTORY = IMG_DIR / "wcos_file_history.py"
HW_REPORT = IMG_DIR / "wcos_hw_report.py"
LIVE_PERSIST = IMG_DIR / "wcos_live_persistence.py"
SLEEP_CHECK = IMG_DIR / "wcos_sleep_check.py"
SYSTEM_CHECK = IMG_DIR / "wcos_system_check.py"

TARGETS = (FILE_HISTORY, HW_REPORT, LIVE_PERSIST, SLEEP_CHECK, SYSTEM_CHECK)
FORBIDDEN_NET_IMPORTS = {
    "http",
    "http.client",
    "urllib",
    "urllib.request",
    "socket",
    "requests",
    "aiohttp",
    "httpx",
    "ftplib",
    "smtplib",
    "xmlrpc",
}
PII_SAMPLES = (
    ("/root/SecretRootAcct/file.json", "SecretRootAcct"),
    ("/Home/MixedCaseUser/file.json", "MixedCaseUser"),
    ("C:\\Users\\WinSecretUser\\file.json", "WinSecretUser"),
)


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["HOME"] = "/nonexistent"
    return env


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(),
        timeout=20,
        check=False,
    )


class TestHistoryHwreportPersistenceSleepAndSyschkFailClosedNegativeContract(unittest.TestCase):
    def test_spdx_syntax_and_zero_network_imports(self) -> None:
        for path in (*TARGETS, Path(__file__).resolve()):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], msg=str(path))
            py_compile.compile(str(path), doraise=True)
            tree = ast.parse(src, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS, msg=str(path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS, msg=str(path))

    def test_wcos_file_history_fail_closed_and_pii_scrubbing(self) -> None:
        mod = _load_module(FILE_HISTORY, "wcos_fh_neg_mod")
        for sample, leaked in PII_SAMPLES:
            self.assertNotIn(leaked, mod._redact_user_path(sample))

        with self.assertRaises(ValueError) as ctx:
            mod._assert_safe_root(Path("/root/SecretRootAcct/../data"), "data_root")
        self.assertNotIn("SecretRootAcct", str(ctx.exception))

        with tempfile.TemporaryDirectory(prefix="wcos-fh-neg-") as td:
            root = Path(td)
            data_dir = root / "data"
            data_dir.mkdir()
            (data_dir / "doc.txt").write_text("hello\n", encoding="utf-8")
            backup_dir = root / "backup"
            sym_dir = root / "sym"
            sym_dir.symlink_to(data_dir)
            blocker = root / "blocker"
            blocker.write_text("x", encoding="utf-8")
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)

            for args in (
                ("snapshot", "--data-root", str(sym_dir), "--backup-root", str(backup_dir)),
                ("snapshot", "--data-root", str(sym_dir / "sub"), "--backup-root", str(backup_dir)),
                ("snapshot", "--data-root", str(blocker / "sub"), "--backup-root", str(backup_dir)),
                ("snapshot", "--data-root", str(root / ".." / "esc"), "--backup-root", str(backup_dir)),
                ("snapshot", "--data-root", str(fifo), "--backup-root", str(backup_dir)),
                ("snapshot", "--data-root", "/etc", "--backup-root", str(backup_dir)),
            ):
                res = _run_py(FILE_HISTORY, *args)
                self.assertNotEqual(res.returncode, 0, msg=f"args={args}")
            self.assertFalse(backup_dir.exists())

            # Oversized / malformed manifest fails closed
            snaps = backup_dir / "snapshots" / "20261226T153500Z-deadbeef"
            snaps.mkdir(parents=True)
            (snaps / "manifest.json").write_text(
                "{" + (" " * (mod.MAX_MANIFEST_BYTES + 64)) + "}", encoding="utf-8"
            )
            with self.assertRaises(ValueError):
                mod._load_manifest(snaps)
            (snaps / "manifest.json").write_text("{bad-json", encoding="utf-8")
            with self.assertRaises(ValueError):
                mod._load_manifest(snaps)

            pii_res = _run_py(
                FILE_HISTORY,
                "snapshot",
                "--data-root",
                "/root/SecretRootAcct/../data",
                "--backup-root",
                str(root / "unused-backup"),
            )
            self.assertNotEqual(pii_res.returncode, 0)
            self.assertNotIn("SecretRootAcct", pii_res.stderr)

    def test_wcos_hw_report_fail_closed_and_pii_scrubbing(self) -> None:
        mod = _load_module(HW_REPORT, "wcos_hwr_neg_mod")
        for sample, leaked in PII_SAMPLES:
            self.assertNotIn(leaked, mod.scrub_text(sample))

        with self.assertRaises(ValueError) as ctx:
            mod._check_safe_out_path(Path("/root/SecretRootAcct/../report.json"))
        self.assertNotIn("SecretRootAcct", str(ctx.exception))

        with tempfile.TemporaryDirectory(prefix="wcos-hwr-neg-") as td:
            root = Path(td)
            reg = root / "reg.txt"
            reg.write_text("x", encoding="utf-8")
            sym_out = root / "sym.json"
            sym_out.symlink_to(reg)
            sym_dir = root / "symdir"
            sym_dir.symlink_to(root)
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)

            for bad_out in (
                str(sym_out),
                str(sym_dir / "out.json"),
                str(reg / "out.json"),
                str(root / ".." / "out.json"),
                str(fifo),
                "/dev/null",
            ):
                res = _run_py(HW_REPORT, "--out", bad_out)
                self.assertEqual(res.returncode, 2, msg=f"bad_out={bad_out} stderr={res.stderr!r}")

            pii_res = _run_py(HW_REPORT, "--out", "/root/SecretRootAcct/../report.json")
            self.assertEqual(pii_res.returncode, 2)
            self.assertNotIn("SecretRootAcct", pii_res.stderr)

    def test_wcos_live_persistence_fail_closed_and_pii_scrubbing(self) -> None:
        mod = _load_module(LIVE_PERSIST, "wcos_lp_neg_mod")
        for sample, leaked in PII_SAMPLES:
            self.assertNotIn(leaked, mod._redact_user_path(sample))

        with self.assertRaises(ValueError) as ctx:
            mod._validate_persist_root(Path("/root/SecretRootAcct/../persist"))
        self.assertNotIn("SecretRootAcct", str(ctx.exception))

        with tempfile.TemporaryDirectory(prefix="wcos-lp-neg-") as td:
            root = Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            sym_dir.symlink_to(real_dir)
            blocker = root / "blocker"
            blocker.write_text("x", encoding="utf-8")
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)

            for bad_root in (
                str(sym_dir),
                str(sym_dir / "sub"),
                str(blocker / "sub"),
                str(root / ".." / "persist"),
                str(fifo),
                "/etc",
            ):
                res = _run_py(LIVE_PERSIST, "init", "--persist-root", bad_root)
                self.assertNotEqual(res.returncode, 0, msg=f"bad_root={bad_root}")

            # Oversized / malformed PERSISTENCE.json fails closed
            pdir = root / "pdir"
            pdir.mkdir()
            (pdir / "PERSISTENCE.json").write_text(
                "{" + (" " * (mod.MAX_META_BYTES + 64)) + "}", encoding="utf-8"
            )
            self.assertEqual(mod.get_status(pdir)["status"], "corrupted")
            (pdir / "PERSISTENCE.json").write_text("{not-json", encoding="utf-8")
            self.assertEqual(mod.get_status(pdir)["status"], "corrupted")

            pii_res = _run_py(LIVE_PERSIST, "status", "--persist-root", "/root/SecretRootAcct/../persist")
            self.assertNotEqual(pii_res.returncode, 0)
            self.assertNotIn("SecretRootAcct", pii_res.stderr)

    def test_wcos_sleep_check_fail_closed_and_pii_scrubbing(self) -> None:
        mod = _load_module(SLEEP_CHECK, "wcos_sc_neg_mod")
        for sample, leaked in PII_SAMPLES:
            self.assertNotIn(leaked, mod._redact_user_path(sample))

        with self.assertRaises(ValueError) as ctx:
            mod._assert_safe_sysfs_root(Path("/root/SecretRootAcct/../sys"))
        self.assertNotIn("SecretRootAcct", str(ctx.exception))

        with tempfile.TemporaryDirectory(prefix="wcos-sc-neg-") as td:
            root = Path(td)
            real_dir = root / "sys"
            real_dir.mkdir()
            sym_dir = root / "sym-sys"
            sym_dir.symlink_to(real_dir)
            blocker = root / "blocker"
            blocker.write_text("x", encoding="utf-8")
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)
            unreadable = root / "no-read"
            unreadable.mkdir()
            os.chmod(unreadable, 0o000)
            try:
                for bad_sys in (
                    str(sym_dir),
                    str(sym_dir / "sub"),
                    str(blocker / "sub"),
                    str(root / ".." / "sys"),
                    str(fifo),
                    str(unreadable),
                ):
                    res = _run_py(SLEEP_CHECK, "--sysfs-root", bad_sys)
                    self.assertNotEqual(res.returncode, 0, msg=f"bad_sys={bad_sys}")
            finally:
                os.chmod(unreadable, 0o700)

            pii_res = _run_py(SLEEP_CHECK, "--sysfs-root", "/root/SecretRootAcct/../sys")
            self.assertNotEqual(pii_res.returncode, 0)
            self.assertNotIn("SecretRootAcct", pii_res.stderr)

    def test_wcos_system_check_fail_closed_and_pii_scrubbing(self) -> None:
        mod = _load_module(SYSTEM_CHECK, "wcos_sysc_neg_mod")
        for sample, leaked in PII_SAMPLES:
            self.assertNotIn(leaked, mod.scrub_text(sample))

        with self.assertRaises(mod.SystemCheckError) as ctx:
            mod._assert_no_traversal_or_symlink(Path("/root/SecretRootAcct/../out"), "out_dir")
        self.assertNotIn("SecretRootAcct", str(ctx.exception))

        with tempfile.TemporaryDirectory(prefix="wcos-sysc-neg-") as td:
            root = Path(td)
            real_dir = root / "out"
            real_dir.mkdir()
            sym_dir = root / "sym-out"
            sym_dir.symlink_to(real_dir)
            blocker = root / "blocker"
            blocker.write_text("x", encoding="utf-8")
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)

            for args in (
                ("--out-dir", str(sym_dir)),
                ("--out-dir", str(sym_dir / "sub")),
                ("--out-dir", str(blocker / "sub")),
                ("--out-dir", str(root / ".." / "out")),
                ("--out-dir", str(fifo)),
                ("--out-dir", "/dev"),
                ("--out-dir", str(real_dir), "--timestamp", "not-a-timestamp"),
                ("--out-dir", str(real_dir), "--dmesg-file", str(fifo)),
            ):
                res = _run_py(SYSTEM_CHECK, *args)
                self.assertNotEqual(res.returncode, 0, msg=f"args={args} stderr={res.stderr!r}")

            self.assertEqual(list(real_dir.iterdir()), [])

            pii_res = _run_py(SYSTEM_CHECK, "--out-dir", "/root/SecretRootAcct/../out")
            self.assertNotEqual(pii_res.returncode, 0)
            self.assertNotIn("SecretRootAcct", pii_res.stderr)


if __name__ == "__main__":
    unittest.main()
