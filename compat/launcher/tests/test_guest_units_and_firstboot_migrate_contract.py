#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for firstboot_migrate.py and guest launcher unit bundles.

Covers (without duplicating test_launcher_shell_harnesses_and_notready_broker_contract.py
or test_guest_desktop_installer_gate_and_child_start_unit.py):
  - compat/launcher/firstboot_migrate.py
  - compat/launcher/guest/child-start/{Makefile,README.md,parent.c,child.c,childstart.c,watch_opens.py}
  - compat/launcher/guest/launch-scan-units/{wcos-launch-scan.service,wcos-launch-scan,standin-wine,standin-wineserver}
  - compat/launcher/guest/phase1-scopes-units/{wcos-phase1-scopes.service,wcos-phase1-scopes,standin}

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import configparser
import importlib.util
import json
import os
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO = Path(__file__).resolve().parents[3]
LAUNCHER_DIR = REPO / "compat" / "launcher"
GUEST_DIR = LAUNCHER_DIR / "guest"

FIRSTBOOT_MIGRATE = LAUNCHER_DIR / "firstboot_migrate.py"

CHILD_START_DIR = GUEST_DIR / "child-start"
CHILD_START_MAKEFILE = CHILD_START_DIR / "Makefile"
CHILD_START_README = CHILD_START_DIR / "README.md"
CHILD_START_PARENT_C = CHILD_START_DIR / "parent.c"
CHILD_START_CHILD_C = CHILD_START_DIR / "child.c"
CHILD_START_DLL_C = CHILD_START_DIR / "childstart.c"
CHILD_START_WATCH = CHILD_START_DIR / "watch_opens.py"

LAUNCH_SCAN_DIR = GUEST_DIR / "launch-scan-units"
LAUNCH_SCAN_SERVICE = LAUNCH_SCAN_DIR / "etc/systemd/system/wcos-launch-scan.service"
LAUNCH_SCAN_BIN = LAUNCH_SCAN_DIR / "usr/local/sbin/wcos-launch-scan"
LAUNCH_SCAN_WINE = LAUNCH_SCAN_DIR / "usr/libexec/wcos-launchscan/standin-wine"
LAUNCH_SCAN_WINESERVER = LAUNCH_SCAN_DIR / "usr/libexec/wcos-launchscan/standin-wineserver"

PHASE1_DIR = GUEST_DIR / "phase1-scopes-units"
PHASE1_SERVICE = PHASE1_DIR / "etc/systemd/system/wcos-phase1-scopes.service"
PHASE1_BIN = PHASE1_DIR / "usr/local/sbin/wcos-phase1-scopes"
PHASE1_STANDIN = PHASE1_DIR / "usr/libexec/wcos-scopetest/standin"

PY_TARGETS = (
    FIRSTBOOT_MIGRATE,
    CHILD_START_WATCH,
    LAUNCH_SCAN_BIN,
    PHASE1_BIN,
)
SH_STANDINS = (LAUNCH_SCAN_WINE, LAUNCH_SCAN_WINESERVER, PHASE1_STANDIN)
C_SOURCES = (CHILD_START_PARENT_C, CHILD_START_CHILD_C, CHILD_START_DLL_C)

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
FORBIDDEN_URL_SCHEMES = ("http://", "https://", "ftp://", "file://")
# Assemble EICAR sentinel at runtime so no raw EICAR string exists in repo source.
EICAR_PREFIX = "".join(("X5O!P%@", "AP[4\\PZX54(P^)", "7CC)7}$EICAR"))


def _is_executable(path: Path) -> bool:
    return bool(path.stat().st_mode & stat.S_IXUSR)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {name} from {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _parse_unit(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str  # preserve systemd key case
    cp.read_string(path.read_text(encoding="utf-8"))
    return cp


class TestGuestUnitsAndFirstbootMigrateContract(unittest.TestCase):
    def test_firstboot_migrate_readonly_idempotent_and_fail_closed(self) -> None:
        self.assertTrue(FIRSTBOOT_MIGRATE.is_file())
        self.assertTrue(_is_executable(FIRSTBOOT_MIGRATE))
        py_compile.compile(str(FIRSTBOOT_MIGRATE), doraise=True)

        r_help = subprocess.run(
            [sys.executable, str(FIRSTBOOT_MIGRATE), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(r_help.returncode, 0, r_help.stderr)

        fm = _load_module("wcos_firstboot_migrate_contract", FIRSTBOOT_MIGRATE)
        self.assertEqual(fm.SCHEMA, "wcos-firstboot-migrate-v1")
        self.assertEqual(fm.MAX_SCAN_DEPTH, 4)
        self.assertEqual(fm.MAX_ENTRIES_PER_FOLDER, 5000)
        self.assertEqual(fm.FORBIDDEN_SYSTEM_PREFIXES, ("/dev", "/proc", "/sys"))
        self.assertEqual(fm.REQUIRED_OFFLINE_DLLS, ("mscoree", "mshtml", "winemenubuilder.exe"))
        self.assertEqual(
            set(fm.CORE_CORPUS_IDS.keys()),
            {"notepadpp", "7zip", "putty", "winscp", "sumatrapdf"},
        )

        # Read-only, privacy-safe, idempotent scan of a synthetic Windows profile.
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            prof = tpath / "Users" / "Tester"
            (prof / "Desktop").mkdir(parents=True)
            (prof / "Downloads").mkdir(parents=True)
            (prof / "Documents").mkdir(parents=True)

            note = prof / "Desktop" / "private_tax_note.txt"
            exe = prof / "Downloads" / "sample_installer.exe"
            note.write_text("hello world", encoding="utf-8")
            exe.write_bytes(b"MZ" + b"\x00" * 62)
            os.symlink("/etc/hosts", prof / "Documents" / "escape_link")

            before_entries = sorted(str(p.relative_to(prof)) for p in prof.rglob("*"))

            h1 = fm.build_firstboot_handoff(windows_profile_dir=prof)
            h2 = fm.build_firstboot_handoff(windows_profile_dir=prof)
            self.assertEqual(h1, h2, "build_firstboot_handoff must be deterministic/idempotent")

            after_entries = sorted(str(p.relative_to(prof)) for p in prof.rglob("*"))
            self.assertEqual(before_entries, after_entries, "profile tree must remain untouched")

            self.assertTrue(h1["ok"], h1["errors"])
            self.assertEqual(h1["schema"], "wcos-firstboot-migrate-v1")
            wdata = h1["windows_user_data"]
            self.assertIs(wdata["read_only"], True)
            self.assertIs(wdata["ntfs_modified"], False)
            self.assertEqual(wdata["totals"]["files"], 2)
            self.assertEqual(wdata["totals"]["exe_count"], 1)
            self.assertEqual(wdata["totals"]["skipped_symlinks"], 1)

            # Aggregate counts only: no personal filenames leaked into handoff JSON.
            serialized = json.dumps(h1)
            self.assertNotIn("private_tax_note.txt", serialized)
            self.assertNotIn("sample_installer.exe", serialized)
            self.assertNotIn("escape_link", serialized)

            # Atomic 0600 write & fail-closed symlink/system-path refusals.
            out_file = tpath / "handoff.json"
            fm.write_handoff_json(h1, out_file)
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)

            sym_out = tpath / "sym-out.json"
            os.symlink(str(out_file), str(sym_out))
            with self.assertRaises(ValueError):
                fm.write_handoff_json(h1, sym_out)
            with self.assertRaises(ValueError):
                fm.write_handoff_json(h1, Path("/dev/null"))

            # Fail-closed profile refusals.
            bad_sys = fm.inspect_windows_user_data(Path("/proc"))
            self.assertFalse(bad_sys["ok"])
            sym_prof = tpath / "sym-profile"
            os.symlink(str(prof), str(sym_prof))
            bad_sym = fm.inspect_windows_user_data(sym_prof)
            self.assertFalse(bad_sym["ok"])

        # Live CLI checks (--json pass, --out /dev/null fail-closed rc=2).
        r_json = subprocess.run(
            [sys.executable, str(FIRSTBOOT_MIGRATE), "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(r_json.returncode, 0, r_json.stderr)
        payload = json.loads(r_json.stdout)
        self.assertEqual(payload["schema"], "wcos-firstboot-migrate-v1")
        self.assertTrue(payload["ok"])

        r_bad = subprocess.run(
            [sys.executable, str(FIRSTBOOT_MIGRATE), "--out", "/dev/null"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(r_bad.returncode, 2)

    def test_launch_scan_and_phase1_scopes_systemd_units_and_nonroot_invariants(self) -> None:
        unit_pairs = (
            (LAUNCH_SCAN_SERVICE, LAUNCH_SCAN_BIN, "/usr/local/sbin/wcos-launch-scan"),
            (PHASE1_SERVICE, PHASE1_BIN, "/usr/local/sbin/wcos-phase1-scopes"),
        )
        for svc_path, bin_path, expected_exec in unit_pairs:
            self.assertTrue(svc_path.is_file(), f"missing {svc_path}")
            self.assertTrue(bin_path.is_file(), f"missing {bin_path}")
            self.assertTrue(_is_executable(bin_path), f"{bin_path.name} must be executable")
            py_compile.compile(str(bin_path), doraise=True)

            cp = _parse_unit(svc_path)
            self.assertIn("Unit", cp)
            self.assertIn("Service", cp)
            after = cp["Unit"].get("After", "")
            for dep in (
                "dbus.service",
                "multi-user.target",
                "wcos-firewall.service",
                "boot-complete.target",
            ):
                self.assertIn(dep, after, f"{svc_path.name} missing After={dep}")
            self.assertEqual(cp["Unit"].get("Before"), "wcos-selftest.service")
            self.assertEqual(cp["Service"].get("Type"), "oneshot")
            self.assertEqual(cp["Service"].get("ExecStart"), expected_exec)
            self.assertEqual(cp["Service"].get("StandardOutput"), "journal+console")
            self.assertEqual(cp["Service"].get("StandardError"), "journal+console")
            self.assertGreater(int(cp["Service"].get("TimeoutStartSec", "0")), 0)

        # wcos-launch-scan non-root & scope invariants
        ls_text = LAUNCH_SCAN_BIN.read_text(encoding="utf-8")
        for token in (
            "wcos-user",
            "runuser",
            "/usr/bin/wcos-run",
            "reason=scope",
            "126",
            "app-",
            ".scope",
        ):
            self.assertIn(token, ls_text, f"wcos-launch-scan missing {token!r}")

        # wcos-phase1-scopes non-root UID 1001 & wcos.slice invariants
        p1_text = PHASE1_BIN.read_text(encoding="utf-8")
        for token in (
            "APP_UID = 1001",
            'SLICE = "wcos.slice"',
            'HELPER = "/usr/libexec/wcos/wcos-run-helper"',
            'STANDIN = "/usr/libexec/wcos-scopetest/standin"',
        ):
            self.assertIn(token, p1_text, f"wcos-phase1-scopes missing {token!r}")

        # All 3 shell standins executable and valid POSIX sh syntax
        for sh_path in SH_STANDINS:
            self.assertTrue(sh_path.is_file(), f"missing {sh_path}")
            self.assertTrue(_is_executable(sh_path), f"{sh_path.name} must be executable")
            r_sh = subprocess.run(
                ["sh", "-n", str(sh_path)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(r_sh.returncode, 0, f"sh -n {sh_path.name} failed: {r_sh.stderr}")

    def test_child_start_sources_makefile_and_watch_opens_contract(self) -> None:
        self.assertTrue(CHILD_START_MAKEFILE.is_file())
        mk = CHILD_START_MAKEFILE.read_text(encoding="utf-8")
        for token in (
            "x86_64-w64-mingw32-gcc",
            "-Wall -Wextra -Werror",
            "-Wl,--no-insert-timestamp",
            "parent.exe",
            "child.exe",
            "childstart.dll",
        ):
            self.assertIn(token, mk, f"child-start/Makefile missing {token!r}")

        parent_c = CHILD_START_PARENT_C.read_text(encoding="utf-8")
        child_c = CHILD_START_CHILD_C.read_text(encoding="utf-8")
        dll_c = CHILD_START_DLL_C.read_text(encoding="utf-8")
        self.assertIn("CreateProcessW", parent_c)
        self.assertIn("childstart.dll", parent_c)
        self.assertIn("CHILDSTART OK", parent_c)
        self.assertTrue("return 7" in child_c or ("CHILDSTART_EXIT_CODE 7" in child_c and "return CHILDSTART_EXIT_CODE" in child_c))
        self.assertTrue("return 42" in dll_c or ("CHILDSTART_EXPORT_VALUE 42" in dll_c and "return CHILDSTART_EXPORT_VALUE" in dll_c))

        # watch_opens.py syntax & notify-only fanotify invariant (no blocking *_PERM mark)
        self.assertTrue(CHILD_START_WATCH.is_file())
        py_compile.compile(str(CHILD_START_WATCH), doraise=True)
        wo = CHILD_START_WATCH.read_text(encoding="utf-8")
        self.assertIn("FAN_OPEN | FAN_OPEN_EXEC", wo)
        self.assertNotIn("FAN_OPEN_PERM |", wo)
        self.assertNotIn("FAN_OPEN_EXEC_PERM |", wo)

        # README parity
        rd = CHILD_START_README.read_text(encoding="utf-8")
        for token in ("parent.exe", "child.exe", "childstart.dll", "watch_opens.py", "FAN_OPEN_EXEC_PERM"):
            self.assertIn(token, rd, f"child-start/README.md missing {token!r}")

    def test_spdx_headers_and_zero_hardcoded_urls_or_secrets(self) -> None:
        mpl_files = (FIRSTBOOT_MIGRATE, *SH_STANDINS, Path(__file__))
        mit_files = (
            CHILD_START_MAKEFILE,
            *C_SOURCES,
            CHILD_START_WATCH,
            LAUNCH_SCAN_BIN,
            PHASE1_BIN,
        )
        for p in mpl_files:
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                p.read_text(encoding="utf-8")[:300],
                f"{p.relative_to(REPO)} missing MPL-2.0 SPDX",
            )
        for p in mit_files:
            self.assertIn(
                "SPDX-License-Identifier: MIT",
                p.read_text(encoding="utf-8")[:300],
                f"{p.relative_to(REPO)} missing MIT SPDX",
            )

        all_text_targets = (
            *PY_TARGETS,
            *SH_STANDINS,
            *C_SOURCES,
            CHILD_START_MAKEFILE,
            CHILD_START_README,
            LAUNCH_SCAN_SERVICE,
            PHASE1_SERVICE,
        )
        for p in all_text_targets:
            text = p.read_text(encoding="utf-8")
            lower = text.lower()
            for scheme in FORBIDDEN_URL_SCHEMES:
                self.assertNotIn(scheme, lower, f"{p.relative_to(REPO)} contains {scheme!r}")
            self.assertNotIn("BEGIN PRIVATE KEY", text, p.name)
            self.assertNotIn("BEGIN RSA PRIVATE KEY", text, p.name)
            self.assertNotIn(EICAR_PREFIX, text, f"{p.relative_to(REPO)} must not store raw EICAR")

    def test_zero_network_ast_invariants(self) -> None:
        for py_path in (*PY_TARGETS, Path(__file__)):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(
                            root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports {root!r}"
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(
                        root, FORBIDDEN_NET_MODULES, f"{py_path.name} imports from {root!r}"
                    )


if __name__ == "__main__":
    unittest.main()
