#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only strict boundary-parity contract for notready_broker.py + peloader/COMPATIBILITY_LIST audit.

Covers:
  - compat/launcher/tests/notready_broker.py (umask 0o077, fail-closed CLI arg & --log path
    validation, lstat symlink/special-file/non-dir-ancestor refusal, fd cleanup on not-ready
    and empty-mode scans, exit 2 on unsafe inputs)
  - 100% strict-parity inventory audit across tracked compat/launcher/ and compat/peloader/ helpers
  - Zero corpus-metadata drift audit for docs/compat/COMPATIBILITY_LIST.md vs corpus.toml and
    compat_center.json

Zero network, zero QEMU, host-only.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import py_compile
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
NOTREADY_BROKER = REPO / "compat" / "launcher" / "tests" / "notready_broker.py"
CORPUS_TOML = REPO / "compat" / "apps" / "corpus.toml"
COMPAT_CENTER_JSON = REPO / "compat" / "apps" / "compat_center.json"
COMPAT_LIST_MD = REPO / "docs" / "compat" / "COMPATIBILITY_LIST.md"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
        "urllib",
        "urllib3",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
        "asyncio",
    }
)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestNotreadyBrokerPeloaderAndCompatListStrictParityContract(unittest.TestCase):
    def test_notready_broker_static_strict_parity_and_zero_network(self) -> None:
        self.assertTrue(NOTREADY_BROKER.is_file())
        self.assertTrue(bool(NOTREADY_BROKER.stat().st_mode & stat.S_IXUSR))
        py_compile.compile(str(NOTREADY_BROKER), doraise=True)

        src = NOTREADY_BROKER.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MIT", src[:200])
        for token in (
            "os.umask(0o077)",
            "os.lstat(",
            "S_ISFIFO",
            "S_ISSOCK",
            "S_ISBLK",
            "S_ISCHR",
            "self._close(fds)",
            "fb.main()",
        ):
            self.assertIn(token, src, f"notready_broker.py missing {token!r}")

        for py_path in (NOTREADY_BROKER, Path(__file__)):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)

    def test_notready_broker_cli_fail_closed_exit_2(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-nr-contract-") as td:
            td_path = Path(td)
            real_file = td_path / "real.jsonl"
            real_file.write_text("", encoding="utf-8")
            sym_file = td_path / "sym.jsonl"
            os.symlink(real_file, sym_file)

            real_dir = td_path / "realdir"
            real_dir.mkdir()
            sym_dir = td_path / "symdir"
            os.symlink(real_dir, sym_dir)

            fifo_path = td_path / "pipe.jsonl"
            os.mkfifo(fifo_path)

            bad_invocations = [
                ["--spawn-bus", "--log", ""],
                ["--spawn-bus", "--log", "   "],
                ["--spawn-bus", "--log=../escape.jsonl"],
                ["--spawn-bus", "--log", "/dev/null"],
                ["--spawn-bus", "--log", "/proc/self/fd/1"],
                ["--spawn-bus", "--log", str(sym_file)],
                ["--spawn-bus", "--log", str(sym_dir / "out.jsonl")],
                ["--spawn-bus", "--log", str(real_file / "child.jsonl")],
                ["--spawn-bus", "--log", str(real_dir)],
                ["--spawn-bus", "--log", str(fifo_path)],
                ["--spawn-bus", "--log", str(td_path / "bad\nname.jsonl")],
                ["--address", ""],
                ["--address", "   "],
                ["--address=unix:path=/tmp/bad\naddr"],
                ["--spawn-bus", "--mode", ""],
                ["--spawn-bus", "--mode", "   "],
                ["--spawn-bus", "--mode=bogus-mode"],
                ["--spawn-bus", "--defs-version", ""],
                ["--spawn-bus", "--defs-version", "   "],
                ["--spawn-bus", "--defs-version", "v1\n2"],
            ]
            for args in bad_invocations:
                r = subprocess.run(
                    [sys.executable, str(NOTREADY_BROKER), *args],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                self.assertEqual(
                    r.returncode,
                    2,
                    f"expected exit 2 for {args!r}, got rc={r.returncode} stderr={r.stderr!r}",
                )

    def test_notready_broker_scan_closes_fds_and_returns_notready(self) -> None:
        mod = _load_module("wcos_notready_broker_under_test", NOTREADY_BROKER)
        fb = mod.fb
        broker = fb.FakeBroker(modes=("not-ready", "clean"))
        req = mod.Message(
            destination=fb.NAME,
            path=fb.PATH,
            interface=fb.IFACE,
            member="Scan",
            signature="ha{sv}",
            body=[0, {}],
            serial=1,
        )

        # 1. Explicit not-ready mode must close passed fds and return NotReady error.
        rfd, wfd = os.pipe()
        try:
            reply = broker._scan(req, [rfd])
        finally:
            os.close(wfd)
        self.assertEqual(reply.error_name, fb.ERR + "NotReady")
        with self.assertRaises(OSError):
            os.fstat(rfd)
        self.assertEqual(broker.calls[-1]["mode"], "not-ready")

        # 2. Empty modes list must also fail closed with NotReady and close passed fds.
        broker.modes = []
        rfd2, wfd2 = os.pipe()
        try:
            reply2 = broker._scan(req, [rfd2])
        finally:
            os.close(wfd2)
        self.assertEqual(reply2.error_name, fb.ERR + "NotReady")
        with self.assertRaises(OSError):
            os.fstat(rfd2)

    def test_launcher_and_peloader_100pct_tracked_source_parity_audit(self) -> None:
        expected_launcher_py = {
            "compat/launcher/firstboot_migrate.py",
            "compat/launcher/guest/child-start/watch_opens.py",
            "compat/launcher/installer_preflight.py",
            "compat/launcher/live_compat_check.py",
            "compat/launcher/phase5_compat_preflight.py",
            "compat/launcher/profile_bridge.py",
            "compat/launcher/wcos_d3d.py",
            "compat/launcher/wcos_firstboot.py",
            "compat/launcher/wcos_scan.py",
        }
        expected_launcher_c = {
            "compat/launcher/guest/child-start/child.c",
            "compat/launcher/guest/child-start/childstart.c",
            "compat/launcher/guest/child-start/parent.c",
            "compat/launcher/hung/wcos-hung.c",
        }
        expected_peloader_sources = {
            "compat/peloader/src/loader.c",
            "compat/peloader/src/main.c",
            "compat/peloader/src/pe.c",
            "compat/peloader/src/win32.c",
            "compat/peloader/tests/cli_tests.sh",
            "compat/peloader/tests/fuzz_pe.c",
            "compat/peloader/tests/fuzz_run.sh",
            "compat/peloader/tests/test_pe.c",
            "compat/peloader/tests/test_pe_dirs.c",
            "compat/peloader/tests/test_delay_binding.c",
            "compat/peloader/tests/test_win32_k32_batch.c",
            "compat/peloader/tests/test_win32_k32_io.c",
            "compat/peloader/tests/test_win32_shlwapi.c",
            "compat/peloader/tests/test_win32_bcrypt.c",
            "compat/peloader/tests/test_win32_msimg32.c",
            "compat/peloader/tests/test_win32_shlwapi_registry.c",
            "compat/peloader/tests/test_win32_wininet.c",
            "compat/peloader/tests/test_win32_failclosed.c",
            "compat/peloader/tests/test_win32_oleaut32.c",
            "compat/peloader/tests/test_win32_uia_offline.c",
            "compat/peloader/tests/test_win32_gdiplus_lifecycle.c",
            "compat/peloader/tests/test_win32_gdiplus_create.c",
            "compat/peloader/tests/test_win32_gdiplus_query.c",
            "compat/peloader/tests/test_win32_gdiplus_state.c",
            "compat/peloader/tests/test_win32_gdiplus_transform.c",
            "compat/peloader/tests/test_win32_gdiplus_image_text.c",
            "compat/peloader/tests/test_win32_gdiplus_drawing.c",
            "compat/peloader/tests/test_win32_winscp_delay.c",
            "compat/peloader/tests/test_win32_winscp_remaining.c",
            "compat/peloader/tests/test_win32_7za_advapi_user32.c",
            "compat/peloader/tests/test_win32_7za_oleaut32.c",
            "compat/peloader/tests/test_win32_msvcrt_memory.c",
            "compat/peloader/tests/test_win32_msvcrt_alloc.c",
            "compat/peloader/tests/test_win32_kernel32_time.c",
            "compat/peloader/tests/test_win32_kernel32_virtual.c",
            "compat/peloader/tests/test_win32_msvcrt_stdio.c",
            "compat/peloader/tests/test_win32_msvcrt_startup.c",
            "compat/peloader/tests/test_win32_kernel32_fs.c",
            "compat/peloader/tests/test_win32_kernel32_find.c",
            "compat/peloader/tests/test_win32_kernel32_filepos.c",
            "compat/peloader/tests/test_win32_kernel32_sysinfo.c",
            "compat/peloader/tests/test_win32_kernel32_mapsync.c",
            "compat/peloader/tests/test_win32_kernel32_threads.c",
            "compat/peloader/tests/test_win32_msvcrt_startup_extra.c",
            "compat/peloader/tests/test_win32_kernel32_console.c",
            "compat/peloader/tests/test_win32_kernel32_module_proc.c",
            "compat/peloader/tests/test_win32_kernel32_fs_volume.c",
            "compat/peloader/tests/test_win32_msvcrt_crt_eh.c",
            "compat/peloader/tests/test_win32_oleaut32_user32_7za.c",
            "compat/peloader/tests/test_win32_teb_gs_stackprobe.c",
            "compat/peloader/tests/test_win32_imm32.c",
            "compat/peloader/tests/test_win32_dwmapi.c",
            "compat/peloader/tests/test_win32_user32.c",
            "compat/peloader/tests/test_win32_uxtheme.c",
            "compat/peloader/tests/test_win32_crypt32.c",
            "compat/peloader/fixtures/src/hello_crt.c",
            "compat/peloader/fixtures/src/hello_min.c",
            "compat/peloader/fixtures/src/msgbox.c",
            "compat/peloader/fixtures/src/unimpl.c",
            "compat/peloader/tools/corpus_coverage.py",
        }

        ls = subprocess.run(
            ["git", "-C", str(REPO), "ls-files", "compat/launcher/", "compat/peloader/"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        tracked = set(ls.stdout.splitlines())

        actual_launcher_py = {
            p for p in tracked if p.startswith("compat/launcher/") and p.endswith(".py") and "/tests/" not in p
        }
        actual_launcher_c = {
            p for p in tracked if p.startswith("compat/launcher/") and p.endswith(".c") and "/tests/" not in p
        }
        actual_peloader_sources = {
            p
            for p in tracked
            if p.startswith("compat/peloader/")
            and (p.endswith(".c") or p.endswith(".sh") or p.startswith("compat/peloader/tools/"))
        }

        self.assertEqual(actual_launcher_py, expected_launcher_py, "uncovered compat/launcher Python module")
        self.assertEqual(actual_launcher_c, expected_launcher_c, "uncovered compat/launcher C module")
        self.assertEqual(actual_peloader_sources, expected_peloader_sources, "uncovered compat/peloader source")

        for rel in sorted(expected_launcher_py | {"compat/peloader/tools/corpus_coverage.py"}):
            path = REPO / rel
            py_compile.compile(str(path), doraise=True)
            head = path.read_text(encoding="utf-8")[:250]
            self.assertIn("SPDX-License-Identifier:", head, rel)

        for rel in ("compat/peloader/tests/cli_tests.sh", "compat/peloader/tests/fuzz_run.sh"):
            chk = subprocess.run(["bash", "-n", str(REPO / rel)], capture_output=True, text=True, check=False)
            self.assertEqual(chk.returncode, 0, f"bash -n {rel}: {chk.stderr}")

    def test_compatibility_list_zero_corpus_metadata_drift(self) -> None:
        corpus = tomllib.loads(CORPUS_TOML.read_text(encoding="utf-8"))
        center = json.loads(COMPAT_CENTER_JSON.read_text(encoding="utf-8"))
        md = COMPAT_LIST_MD.read_text(encoding="utf-8")

        corpus_entries = list(corpus.get("app", [])) + list(corpus.get("bundle", []))
        center_apps = center.get("apps", [])
        corpus_ids = {e["id"] for e in corpus_entries}
        center_by_id = {a["id"]: a for a in center_apps}

        self.assertEqual(len(corpus_entries), 24)
        self.assertEqual(corpus_ids, set(center_by_id.keys()))

        works_ids = {a["id"] for a in center_apps if str(a.get("status", "")).lower() == "works"}
        unstable_ids = {a["id"] for a in center_apps if str(a.get("status", "")).lower() == "unstable"}
        self.assertEqual(len(works_ids), 23)
        self.assertEqual(len(unstable_ids), 1)
        self.assertIn(f"**{len(works_ids)} Works**", md)
        self.assertIn(f"**{len(unstable_ids)} Unstable**", md)
        self.assertIn(f"({len(corpus_entries)} total pinned entries", md)

        # Every Works app appears as a row in Verified Works Apps with matching name/version/arch/kind.
        works_section = md.split("## Verified Works Apps", 1)[1].split("## Known Unstable Apps", 1)[0]
        for app_id in sorted(works_ids):
            app = center_by_id[app_id]
            expected_row = (
                f"| `{app_id}` | {app['name']} | {app['version']} | {app['arch']} | {app['kind']} |"
            )
            self.assertIn(expected_row, works_section, f"drift in Verified Works Apps for {app_id}")

        # Every Unstable app appears in Known Unstable Apps, and every graceful alternative ID is Works.
        unstable_section = md.split("## Known Unstable Apps", 1)[1].split("## Graceful Alternatives", 1)[0]
        for app_id in sorted(unstable_ids):
            self.assertIn(f"| `{app_id}` |", unstable_section)

        alt_section = md.split("## Graceful Alternatives", 1)[1].split("## Exporting an Opt-In", 1)[0]
        referenced_alt_ids = set(re.findall(r"\(`([a-z0-9._-]+)`\)", alt_section))
        self.assertGreaterEqual(len(referenced_alt_ids), 10)
        self.assertTrue(
            referenced_alt_ids.issubset(works_ids),
            f"non-Works alternative IDs in COMPATIBILITY_LIST.md: {referenced_alt_ids - works_ids}",
        )


if __name__ == "__main__":
    unittest.main()
