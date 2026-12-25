#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only boundary contract for fetch-apps.sh, overlay-boot.sh,
watch_opens.py, guest_npp.py, and npp_desktop_test.py.

Verifies fail-closed rejection of:
  - symlinks and symlinked ancestor directories
  - parent (`..`) traversal and raw/resolved `/dev`, `/proc`, `/sys` paths
  - FIFOs (O_NONBLOCK + S_ISREG) and invalid/non-positive CLI flags
  - duplicate JSON keys and non-finite (`NaN`/`Infinity`) JSON constants
  - directory output targets, plus SPDX headers and zero-network AST hygiene
    on the Python test/guest helpers
"""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
FETCH_APPS_SH = REPO_ROOT / "compat" / "apps" / "fetch-apps.sh"
OVERLAY_BOOT_SH = REPO_ROOT / "compat" / "apps" / "overlay-boot.sh"
WATCH_OPENS_PY = REPO_ROOT / "compat" / "launcher" / "guest" / "child-start" / "watch_opens.py"
GUEST_NPP_PY = REPO_ROOT / "compat" / "apps" / "desktop" / "guest_npp.py"
NPP_DESKTOP_PY = REPO_ROOT / "compat" / "apps" / "desktop" / "npp_desktop_test.py"

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
)


def _load(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestFetchOverlayWatchAndDesktopNppBoundaryContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.watch = _load("watch_opens_bc", WATCH_OPENS_PY)
        cls.guest = _load("guest_npp_bc", GUEST_NPP_PY)
        cls.npp = _load("npp_desktop_test_bc", NPP_DESKTOP_PY)

    def test_spdx_syntax_and_offline_ast_hygiene(self) -> None:
        for sh_path in (FETCH_APPS_SH, OVERLAY_BOOT_SH):
            head = "\n".join(sh_path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier:", head, str(sh_path))
            r = subprocess.run(["bash", "-n", str(sh_path)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)

        for py_path in (WATCH_OPENS_PY, GUEST_NPP_PY, NPP_DESKTOP_PY):
            src = py_path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", "\n".join(src.splitlines()[:5]), str(py_path))
            tree = ast.parse(src, filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES, str(py_path))
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES, str(py_path))

    def test_fetch_apps_shell_env_path_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-fa-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym"
            os.symlink(real_dir, sym_dir)

            bad_paths = [
                str(sym_dir),
                str(sym_dir / "nested"),
                str(root / ".." / "escape"),
                "/proc/self/fd",
            ]
            for bad in bad_paths:
                env = dict(os.environ, WCOS_APPS_DIR=bad, WCOS_APPS_CACHE=str(real_dir))
                r = subprocess.run(["bash", str(FETCH_APPS_SH)], env=env, capture_output=True, text=True)
                self.assertEqual(r.returncode, 2, f"expected rc=2 for WCOS_APPS_DIR={bad}: {r.stderr}")

            # Verify ZIP symlink rejection & HTTPS-only guard are present in script
            script_src = FETCH_APPS_SH.read_text(encoding="utf-8")
            self.assertIn("stat.S_ISLNK", script_src)
            self.assertIn('startswith("https://")', script_src)

    def test_overlay_boot_judge_and_flag_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ob-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            log_ok = real_dir / "console.log"
            log_ok.write_text(
                "WCOS-CPU avx2 4 of 4\n"
                "PHASE1-NONROOT: uid 1000 PASS\n"
                "WCOS-WINE: summary 2 passed, 0 failed\n",
                encoding="utf-8",
            )
            sym_log = root / "link.log"
            os.symlink(log_ok, sym_log)
            sym_dir = root / "link_dir"
            os.symlink(real_dir, sym_dir)
            fifo = root / "console.fifo"
            os.mkfifo(fifo)

            # Valid --judge passes cleanly
            r_ok = subprocess.run(
                ["bash", str(OVERLAY_BOOT_SH), "--judge", str(log_ok), "--cpu", "max"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
            self.assertIn("OVERLAY-BOOT: PASS", r_ok.stdout)

            # Unsafe --judge paths fail closed with rc=2
            for bad in (sym_log, sym_dir / "console.log", root / ".." / "escape.log", pathlib.Path("/proc/version"), fifo):
                r = subprocess.run(
                    ["bash", str(OVERLAY_BOOT_SH), "--judge", str(bad)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 2, f"expected rc=2 for {bad}: {r.stdout} {r.stderr}")

            # Bad --timeout / --cpu rejected with rc=64
            r_to = subprocess.run(["bash", str(OVERLAY_BOOT_SH), "--timeout", "0", "--judge", str(log_ok)], capture_output=True, text=True)
            self.assertEqual(r_to.returncode, 64)
            r_cpu = subprocess.run(["bash", str(OVERLAY_BOOT_SH), "--cpu", "max;id", "--judge", str(log_ok)], capture_output=True, text=True)
            self.assertEqual(r_cpu.returncode, 64)

    def test_watch_opens_path_and_cli_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-wo-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            target = real_dir / "sample.bin"
            target.write_bytes(b"MZ")
            sym_file = root / "sym.bin"
            os.symlink(target, sym_file)
            sym_dir = root / "sym_dir"
            os.symlink(real_dir, sym_dir)
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)

            for bad in (
                "",
                "bad\x00path",
                str(sym_file),
                str(sym_dir / "sample.bin"),
                str(root / ".." / "etc" / "passwd"),
                "/proc/version",
                str(fifo),
            ):
                with self.assertRaises(ValueError, msg=f"expected refusal for {bad!r}"):
                    self.watch._assert_safe_watch_path(bad)

            self.assertEqual(self.watch.main(["--", "true"]), 2)
            self.assertEqual(self.watch.main([str(target), "--"]), 2)
            self.assertEqual(self.watch.main([str(sym_file), "--", "true"]), 2)

    def test_guest_npp_and_npp_desktop_test_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-npp-bc-") as td:
            root = pathlib.Path(td)
            real_dir = root / "real"
            real_dir.mkdir()
            pinned = real_dir / "pinned.exe"
            pinned.write_bytes(b"MZtest")
            pinned_sha = hashlib.sha256(b"MZtest").hexdigest()
            manifest = real_dir / "expected.json"
            manifest.write_text(json.dumps({str(pinned): pinned_sha}), encoding="utf-8")

            sym_file = root / "link.json"
            os.symlink(manifest, sym_file)
            sym_dir = root / "link_dir"
            os.symlink(real_dir, sym_dir)
            fifo = root / "pipe.fifo"
            os.mkfifo(fifo)
            dup = root / "dup.json"
            dup.write_text('{"a": "1", "a": "2"}\n', encoding="utf-8")
            nan_f = root / "nan.json"
            nan_f.write_text('{"a": NaN}\n', encoding="utf-8")

            # Valid manifest passes
            self.assertEqual(self.guest.files(manifest), [])

            # Unsafe manifests fail closed
            for bad in (sym_file, sym_dir / "expected.json", root / ".." / "etc" / "passwd", pathlib.Path("/proc/version"), fifo, dup, nan_f):
                with self.assertRaises(ValueError, msg=f"guest_npp expected refusal for {bad}"):
                    self.guest.files(bad)

            # npp_desktop_test CLI & verdict boundaries
            self.assertEqual(self.npp.main(["--timeout", "0"]), 2)
            self.assertEqual(self.npp.main(["--verdict-only", str(sym_dir)]), 2)
            self.assertEqual(self.npp.main(["--verdict-only", str(root / ".." / "escape")]), 2)
            self.assertEqual(self.npp.main(["--image", "/proc/version"]), 2)

            # Verdict directory containing a symlinked serial.log fails closed
            vdir = root / "verdict_bad"
            vdir.mkdir()
            os.symlink(manifest, vdir / "serial.log")
            self.assertEqual(self.npp.main(["--verdict-only", str(vdir)]), 2)

            # Atomic write sets 0600 and refuses directory / symlink targets
            out_f = root / "out.bin"
            self.npp._atomic_write_bytes(out_f, b"ok", mode=0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_f).st_mode), 0o600)
            with self.assertRaises(ValueError):
                self.npp._atomic_write_bytes(real_dir, b"no", mode=0o600)
            with self.assertRaises(ValueError):
                self.npp._atomic_write_bytes(sym_file, b"no", mode=0o600)


if __name__ == "__main__":
    unittest.main()
