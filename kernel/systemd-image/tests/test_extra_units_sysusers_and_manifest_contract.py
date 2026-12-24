#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for extra-units, sysusers/tmpfiles, build_manifest, and set_status_gids.

Covers:
  - kernel/systemd-image/guest/wcos-extra-units.service
  - kernel/systemd-image/guest/wcos-users.sysusers.conf
  - kernel/systemd-image/guest/wcos.tmpfiles.conf
  - kernel/systemd-image/wine/wcos-users.sysusers.conf
  - kernel/systemd-image/build_manifest.py
  - kernel/systemd-image/set_status_gids.py

Purely host-side and offline (zero network, zero QEMU, zero sudo).
"""

from __future__ import annotations

import ast
import configparser
import json
import os
import py_compile
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
EXTRA_UNITS_SVC = REPO_ROOT / "kernel/systemd-image/guest/wcos-extra-units.service"
GUEST_SYSUSERS = REPO_ROOT / "kernel/systemd-image/guest/wcos-users.sysusers.conf"
GUEST_TMPFILES = REPO_ROOT / "kernel/systemd-image/guest/wcos.tmpfiles.conf"
WINE_SYSUSERS = REPO_ROOT / "kernel/systemd-image/wine/wcos-users.sysusers.conf"
BUILD_MANIFEST = REPO_ROOT / "kernel/systemd-image/build_manifest.py"
SET_STATUS_GIDS = REPO_ROOT / "kernel/systemd-image/set_status_gids.py"

ALL_TARGETS = (
    EXTRA_UNITS_SVC,
    GUEST_SYSUSERS,
    GUEST_TMPFILES,
    WINE_SYSUSERS,
    BUILD_MANIFEST,
    SET_STATUS_GIDS,
)

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "paramiko",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
    }
)


def _parse_unit(path: Path) -> configparser.ConfigParser:
    cfg = configparser.ConfigParser(interpolation=None, strict=False)
    cfg.optionxform = str
    cfg.read_string(path.read_text(encoding="utf-8"))
    return cfg


def _non_comment_lines(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


class TestExtraUnitsSysusersAndManifestContract(unittest.TestCase):
    def test_scripts_executable_syntax_spdx_and_cli_help(self) -> None:
        """Verify executable bits, py_compile, SPDX headers, --help, and fail-closed CLI usage."""
        for path in ALL_TARGETS:
            self.assertTrue(path.is_file(), f"missing {path.relative_to(REPO_ROOT)}")

        for script, expected_spdx in (
            (BUILD_MANIFEST, "SPDX-License-Identifier: MIT"),
            (SET_STATUS_GIDS, "SPDX-License-Identifier: MPL-2.0"),
            (Path(__file__), "SPDX-License-Identifier: MPL-2.0"),
        ):
            self.assertTrue(os.access(script, os.X_OK), f"{script.name} must be executable")
            head = "\n".join(script.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(expected_spdx, head, f"{script.name} missing {expected_spdx}")
            py_compile.compile(str(script), doraise=True)

        help_res = subprocess.run(
            [sys.executable, str(BUILD_MANIFEST), "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(help_res.returncode, 0, help_res.stderr)

        no_rootfs = subprocess.run(
            [sys.executable, str(BUILD_MANIFEST), "--output", "/tmp/unused-manifest.json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(no_rootfs.returncode, 2)
        self.assertIn("--rootfs is required", no_rootfs.stderr)

        no_args_gids = subprocess.run(
            [sys.executable, str(SET_STATUS_GIDS)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(no_args_gids.returncode, 2)

    def test_wcos_extra_units_service_and_tmpfiles_contract(self) -> None:
        """Verify wcos-extra-units.service early ordering and wcos.tmpfiles.conf directory modes."""
        cfg = _parse_unit(EXTRA_UNITS_SVC)
        self.assertEqual(cfg["Unit"]["DefaultDependencies"], "no")
        self.assertEqual(cfg["Unit"]["After"], "local-fs.target")
        self.assertIn("sysinit.target", cfg["Unit"]["Before"])
        self.assertIn("shutdown.target", cfg["Unit"]["Before"])
        self.assertEqual(cfg["Unit"]["Conflicts"], "shutdown.target")
        self.assertEqual(cfg["Service"]["Type"], "oneshot")
        self.assertEqual(cfg["Service"]["RemainAfterExit"], "yes")
        self.assertEqual(cfg["Service"]["ExecStart"], "/usr/libexec/wcos/wcos-extra-units")
        self.assertEqual(cfg["Service"]["StandardOutput"], "journal+console")
        self.assertEqual(cfg["Service"]["StandardError"], "journal+console")
        self.assertEqual(cfg["Service"]["TimeoutStartSec"], "120")
        self.assertEqual(cfg["Install"]["WantedBy"], "sysinit.target")
        self.assertTrue((REPO_ROOT / "kernel/systemd-image/guest/wcos-extra-units").is_file())

        entries: dict[str, tuple[str, str, str, str]] = {}
        for line in _non_comment_lines(GUEST_TMPFILES):
            parts = line.split()
            self.assertEqual(len(parts), 6, f"unexpected tmpfiles line: {line}")
            kind, dpath, mode, user, group, age = parts
            self.assertEqual(kind, "d")
            self.assertTrue(dpath.startswith("/"))
            self.assertRegex(mode, r"^0[0-7]{3}$")
            self.assertEqual(age, "-")
            entries[dpath] = (mode, user, group, age)

        expected_dirs = {
            "/var/lib/wcos-app": ("0700", "wcos-app", "wcos-app", "-"),
            "/var/lib/wcos": ("0755", "root", "root", "-"),
            "/var/lib/wcos/fw": ("0700", "root", "root", "-"),
            "/run/wcos": ("0755", "root", "root", "-"),
            "/run/wcos-sec": ("0700", "root", "root", "-"),
        }
        self.assertEqual(entries, expected_dirs)

    def test_guest_and_wine_sysusers_isolation_contract(self) -> None:
        """Verify guest/wine sysusers keep wcos-app out of wcos-users and wcos-user out of sudo."""
        guest_lines = _non_comment_lines(GUEST_SYSUSERS)
        self.assertEqual(guest_lines, ["g wcos-users -"])

        wine_lines = _non_comment_lines(WINE_SYSUSERS)
        self.assertEqual(
            wine_lines,
            [
                "g wcos-users -",
                'u wcos-user 1002 "WCOS test user" /home/wcos-user /bin/sh',
                "m wcos-user wcos-users",
            ],
        )
        for line in wine_lines:
            self.assertNotIn("wcos-app", line)
            self.assertNotRegex(line, r"\b(sudo|adm|wheel)\b")

    def test_set_status_gids_and_build_manifest_live_invariants(self) -> None:
        """Exercise set_status_gids.py happy/fail-closed paths and verify build_manifest.py specs."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "etc/wcos/security").mkdir(parents=True)
            (root / "etc/group").write_text(
                "root:x:0:\nwcos-users:x:991:wcos-user\nwcos-app:x:1001:\n",
                encoding="utf-8",
            )
            (root / "etc/passwd").write_text(
                "root:x:0:0:root:/root:/bin/bash\n"
                "wcos-app:x:1001:1001:WCOS app:/var/lib/wcos-app:/usr/sbin/nologin\n"
                "wcos-user:x:1002:1002:WCOS test user:/home/wcos-user:/bin/sh\n",
                encoding="utf-8",
            )
            broker = root / "etc/wcos/security/broker.json"
            broker.write_text('{"mode": "guest"}\n', encoding="utf-8")

            ok = subprocess.run(
                [sys.executable, str(SET_STATUS_GIDS), str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("status_gids: wcos-users is 991", ok.stdout)
            updated = json.loads(broker.read_text(encoding="utf-8"))
            self.assertEqual(updated["status_gids"], [991])

            # Fail closed if wcos-app is added to wcos-users
            (root / "etc/group").write_text(
                "root:x:0:\nwcos-users:x:991:wcos-user,wcos-app\nwcos-app:x:1001:\n",
                encoding="utf-8",
            )
            bad = subprocess.run(
                [sys.executable, str(SET_STATUS_GIDS), str(root)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad.returncode, 1)
            self.assertIn("wcos-app is in wcos-users", bad.stderr)

            # Fail closed when verifying a nonexistent manifest
            bad_manifest = subprocess.run(
                [
                    sys.executable,
                    str(BUILD_MANIFEST),
                    "--rootfs",
                    str(root),
                    "--verify",
                    str(root / "missing-manifest.json"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_manifest.returncode, 1)

        bm_text = BUILD_MANIFEST.read_text(encoding="utf-8")
        for marker in (
            "SCHEMA_VERSION = 1",
            "O_NOFOLLOW",
            '"desktop-metadata"',
            '"gpu-tiers"',
            '"wcos-d3d"',
            '"wcos-explorer"',
            '"wcos-hung"',
            '"wcos-open"',
            '"wcos-open-gate"',
            '"wcos-open-gate-config"',
            '"wcos-run-helper"',
            '"wcos-shell"',
        ):
            self.assertIn(marker, bm_text, f"build_manifest.py missing {marker}")

    def test_zero_network_ast_and_secret_hygiene(self) -> None:
        """Verify zero forbidden network imports and zero URLs/secrets across all 6 targets."""
        for py_file in (BUILD_MANIFEST, SET_STATUS_GIDS, Path(__file__)):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        for path in ALL_TARGETS:
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"https?://", f"{path.name} must not hardcode URLs")
            self.assertNotRegex(text, r"\b(curl|wget)\b", f"{path.name} must not invoke curl/wget")
            self.assertNotIn("BEGIN PRIVATE KEY", text, f"secret marker in {path.name}")
            self.assertNotIn("ghp_", text, f"token marker in {path.name}")


if __name__ == "__main__":
    unittest.main()
