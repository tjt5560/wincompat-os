#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity contract for kernel/boot/ and kernel/systemd-image/{desktop,guest,wine}/."""

from __future__ import annotations

import ast
import json
import os
import py_compile
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TARGET_DIRS = (
    "kernel/boot/",
    "kernel/systemd-image/desktop/",
    "kernel/systemd-image/guest/",
    "kernel/systemd-image/wine/",
)
FORBIDDEN_PY_NET = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "http",
    "ftplib",
    "smtplib",
})
PII_PATH_RE = re.compile(
    r"""(?:/home/(?!wcos-user\b|wcos-app\b)[A-Za-z0-9._-]+|[A-Za-z]:\\Users\\[^\s`"']+)"""
)


def _tracked_files() -> tuple[list[Path], list[Path]]:
    out = subprocess.check_output(
        ["git", "ls-files", *TARGET_DIRS],
        cwd=REPO_ROOT,
        text=True,
    )
    non_tests: list[Path] = []
    tests: list[Path] = []
    for rel in out.splitlines():
        if not rel.strip():
            continue
        p = REPO_ROOT / rel
        if "/tests/" in rel:
            tests.append(p)
        else:
            non_tests.append(p)
    return non_tests, tests


class TestBootAndSystemdImageSubdirsOfflineParityContract(unittest.TestCase):
    def test_spdx_exec_modes_syntax_and_zero_pii_across_all_tracked_files(self) -> None:
        non_tests, tests = _tracked_files()
        self.assertGreaterEqual(len(non_tests), 58)
        self.assertGreaterEqual(len(tests), 21)

        for path in non_tests:
            rel = path.relative_to(REPO_ROOT).as_posix()
            txt = path.read_text(encoding="utf-8")
            if path.suffix not in (".md", ".json"):
                self.assertIn(
                    "SPDX-License-Identifier:",
                    txt[:400],
                    f"{rel}: missing SPDX header",
                )
            self.assertIsNone(PII_PATH_RE.search(txt), f"{rel}: hardcoded user-profile path")
            shebang = txt.splitlines()[0] if txt.startswith("#!") else ""
            if shebang:
                self.assertTrue(os.access(path, os.X_OK), f"{rel}: shebang file must be 0755")
            if path.suffix == ".sh" or ("sh" in shebang and "python" not in shebang):
                cmd = ["bash", "-n", str(path)] if "bash" in shebang else ["sh", "-n", str(path)]
                res = subprocess.run(cmd, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, f"{rel}: syntax check failed: {res.stderr}")
            elif path.suffix == ".py" or "python" in shebang:
                py_compile.compile(str(path), doraise=True)
                tree = ast.parse(txt, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name.split(".", 1)[0], FORBIDDEN_PY_NET, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_PY_NET, rel)

        for path in tests:
            rel = path.relative_to(REPO_ROOT).as_posix()
            txt = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", txt[:400], f"{rel}: missing SPDX")
            if txt.startswith("#!"):
                self.assertTrue(os.access(path, os.X_OK), f"{rel}: test with shebang must be 0755")

    def test_boot_qemu_offline_isolation_and_case_insensitive_pii_scrub(self) -> None:
        for name in ("run-qemu.sh", "wine-boot-test.sh"):
            txt = (REPO_ROOT / "kernel/boot" / name).read_text(encoding="utf-8")
            self.assertIn("-nic none", txt, f"{name}: missing -nic none offline-by-default isolation")

        wine_test = (REPO_ROOT / "kernel/boot/wine-boot-test.sh").read_text(encoding="utf-8")
        self.assertIn('booting $(_scrub_path "$K") + $(_scrub_path "$IMG")', wine_test)

        boot_dir = REPO_ROOT / "kernel/boot"
        scrub_scripts = [
            p for p in sorted(boot_dir.glob("*.sh"))
            if "_scrub_path()" in p.read_text(encoding="utf-8")
        ]
        self.assertGreaterEqual(len(scrub_scripts), 10)
        for p in scrub_scripts:
            txt = p.read_text(encoding="utf-8")
            self.assertIn("#gI'", txt, f"{p.name}: _scrub_path must use case-insensitive #gI")
            self.assertNotRegex(
                txt,
                r"s#[^\n]*(?:Users|home|/root)[^\n]*#g'",
                f"{p.name}: case-sensitive #g PII sed rule found",
            )

    def test_systemd_image_desktop_guest_wine_fail_closed_and_hygiene(self) -> None:
        # Zero external URLs anywhere in guest runtime desktop/guest/wine subtrees
        for sub in ("desktop", "guest", "wine"):
            for path in sorted((REPO_ROOT / "kernel/systemd-image" / sub).iterdir()):
                if not path.is_file():
                    continue
                txt = path.read_text(encoding="utf-8")
                self.assertNotRegex(
                    txt,
                    r"https?://",
                    f"{path.relative_to(REPO_ROOT)}: unexpected external URL in guest runtime file",
                )
                if path.name.endswith(".tmpfiles.conf"):
                    for line in txt.splitlines():
                        s = line.strip()
                        if s and not s.startswith("#"):
                            parts = s.split()
                            if len(parts) >= 3 and re.match(r"^0?[0-7]{3}$", parts[2]):
                                self.assertEqual(
                                    int(parts[2], 8) & 0o002,
                                    0,
                                    f"{path.name}: world-writable tmpfiles entry: {line}",
                                )
                if path.name.endswith(".service"):
                    self.assertIn("ExecStart=", txt, f"{path.name}: missing ExecStart=")

        # Last-resort firewall drops inbound by default
        nft = (REPO_ROOT / "kernel/systemd-image/guest/firewall-last-resort.nft").read_text(
            encoding="utf-8"
        )
        for token in (
            "# SPDX-License-Identifier: MPL-2.0",
            "table inet wcos_fw",
            "policy drop;",
            'iifname "lo" accept',
            "ct state established,related accept",
        ):
            self.assertIn(token, nft)

        # Sudoers drop-in stays strictly least-privilege
        sudoers = (REPO_ROOT / "kernel/systemd-image/wine/wcos-launcher.sudoers").read_text(
            encoding="utf-8"
        )
        for token in (
            "# SPDX-License-Identifier: MPL-2.0",
            "Cmnd_Alias WCOS_RUN = /usr/libexec/wcos/wcos-run-helper",
            'env_reset, !setenv, !use_pty, !requiretty, secure_path="/usr/bin:/bin"',
            "%wcos-users ALL = (root) NOPASSWD: WCOS_RUN",
        ):
            self.assertIn(token, sudoers)

        # binfmt_misc PE magic and shell-handoff pins schema
        binfmt = (REPO_ROOT / "kernel/systemd-image/wine/wcos-wine.binfmt.conf").read_text(
            encoding="utf-8"
        )
        self.assertIn("MZ", binfmt)

        pins = json.loads(
            (REPO_ROOT / "kernel/systemd-image/desktop/shell-handoff.pins.json").read_text(
                encoding="utf-8"
            )
        )
        for key in ("schema_version", "shell_rev", "wcos-explorer", "wcos-shell"):
            self.assertIn(key, pins)


if __name__ == "__main__":
    unittest.main()
