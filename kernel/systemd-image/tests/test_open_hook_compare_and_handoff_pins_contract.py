#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for open-hook-compare, shell handoff pins, wcos-fw-live, and Phase 1 closeout.

Covers:
  - kernel/systemd-image/desktop/shell-handoff.pins.json
  - kernel/systemd-image/guest/wcos-fw-live
  - kernel/systemd-image/wine/wcos-wine.tmpfiles.conf
  - kernel/systemd-image/open-hook-compare/open_hook.c
  - kernel/systemd-image/open-hook-compare/ticker.c
  - kernel/systemd-image/open-hook-compare/open-hook-guest-test.sh
  - kernel/systemd-image/open-hook-compare/guest-root/etc/systemd/system/wcos-open-hook.service
  - kernel/systemd-image/open-hook-compare/guest-root/usr/local/sbin/wcos-open-hook
  - kernel/PHASE1_CLOSEOUT.md

Purely host-side and offline (zero network, zero QEMU, zero sudo).
"""

from __future__ import annotations

import ast
import configparser
import json
import os
import py_compile
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PINS_JSON = REPO_ROOT / "kernel/systemd-image/desktop/shell-handoff.pins.json"
FW_LIVE = REPO_ROOT / "kernel/systemd-image/guest/wcos-fw-live"
WINE_TMPFILES = REPO_ROOT / "kernel/systemd-image/wine/wcos-wine.tmpfiles.conf"
OPEN_HOOK_C = REPO_ROOT / "kernel/systemd-image/open-hook-compare/open_hook.c"
TICKER_C = REPO_ROOT / "kernel/systemd-image/open-hook-compare/ticker.c"
OPEN_HOOK_TEST_SH = REPO_ROOT / "kernel/systemd-image/open-hook-compare/open-hook-guest-test.sh"
OPEN_HOOK_SVC = (
    REPO_ROOT
    / "kernel/systemd-image/open-hook-compare/guest-root/etc/systemd/system/wcos-open-hook.service"
)
OPEN_HOOK_PY = (
    REPO_ROOT / "kernel/systemd-image/open-hook-compare/guest-root/usr/local/sbin/wcos-open-hook"
)
PHASE1_CLOSEOUT = REPO_ROOT / "kernel/PHASE1_CLOSEOUT.md"

ALL_TARGETS = (
    PINS_JSON,
    FW_LIVE,
    WINE_TMPFILES,
    OPEN_HOOK_C,
    TICKER_C,
    OPEN_HOOK_TEST_SH,
    OPEN_HOOK_SVC,
    OPEN_HOOK_PY,
    PHASE1_CLOSEOUT,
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


class TestOpenHookCompareAndHandoffPinsContract(unittest.TestCase):
    def test_shell_handoff_pins_json_and_wine_tmpfiles_contract(self) -> None:
        """Verify shell-handoff.pins.json schema/digests and wcos-wine.tmpfiles.conf modes."""
        data = json.loads(PINS_JSON.read_text(encoding="utf-8"))
        self.assertEqual(data.get("schema_version"), 1)
        self.assertRegex(str(data.get("shell_rev", "")), r"^[0-9a-f]{7,40}$")
        for key in ("wcos-shell", "wcos-explorer"):
            entry = data.get(key)
            self.assertIsInstance(entry, dict, f"missing {key} entry")
            self.assertTrue(str(entry.get("filename", "")).startswith(f"{key}-"))
            self.assertRegex(str(entry.get("sha256", "")), r"^[0-9a-f]{64}$")
            self.assertIsInstance(entry.get("size_bytes"), int)
            self.assertGreater(entry["size_bytes"], 0)

        entries: dict[str, tuple[str, str, str, str]] = {}
        for line in WINE_TMPFILES.read_text(encoding="utf-8").splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            parts = s.split()
            self.assertEqual(len(parts), 6, f"unexpected tmpfiles line: {s}")
            kind, dpath, mode, user, group, age = parts
            self.assertEqual(kind, "d")
            self.assertTrue(dpath.startswith("/"))
            self.assertRegex(mode, r"^0[0-7]{3}$")
            self.assertEqual(age, "-")
            entries[dpath] = (mode, user, group, age)

        expected = {
            "/run/wcos/launcher": ("0755", "root", "root", "-"),
            "/var/lib/wcos-app/.wcos": ("0700", "wcos-app", "wcos-app", "-"),
            "/var/lib/wcos-app/.wcos/prefix": ("0700", "wcos-app", "wcos-app", "-"),
            "/home/wcos-user": ("0750", "wcos-user", "wcos-user", "-"),
        }
        self.assertEqual(entries, expected)

    def test_wcos_fw_live_syntax_and_fail_closed_behavior(self) -> None:
        """Verify wcos-fw-live sh -n syntax and live chain check pass/fail-closed behavior."""
        self.assertTrue(os.access(FW_LIVE, os.X_OK), "wcos-fw-live must be executable")
        self.assertEqual(FW_LIVE.read_text(encoding="utf-8").splitlines()[0], "#!/bin/sh")
        sh_chk = subprocess.run(["sh", "-n", str(FW_LIVE)], capture_output=True, text=True, check=False)
        self.assertEqual(sh_chk.returncode, 0, sh_chk.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            fake_nft = Path(tmp) / "fake-nft"
            # Healthy input drop chain
            fake_nft.write_text(
                '#!/bin/sh\nprintf \'%s\' \'{"nftables":[{"chain":{"family":"inet","table":"wcos_fw","name":"input","type":"filter","hook":"input","prio":0,"policy":"drop"}}]}\'\n',
                encoding="utf-8",
            )
            fake_nft.chmod(0o755)
            env = {**os.environ, "WCOS_NFT": str(fake_nft)}
            ok = subprocess.run([str(FW_LIVE), "chain"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(ok.stdout.strip(), "ok")

            # Fail-closed on policy=accept
            fake_nft.write_text(
                '#!/bin/sh\nprintf \'%s\' \'{"nftables":[{"chain":{"family":"inet","table":"wcos_fw","name":"input","type":"filter","hook":"input","prio":0,"policy":"accept"}}]}\'\n',
                encoding="utf-8",
            )
            bad_pol = subprocess.run([str(FW_LIVE), "chain"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(bad_pol.returncode, 1)
            self.assertEqual(bad_pol.stdout.strip(), "live-input-prio0-policy-accept")

            # Fail-closed on invalid JSON
            fake_nft.write_text("#!/bin/sh\nprintf 'not-json'\n", encoding="utf-8")
            bad_json = subprocess.run([str(FW_LIVE), "chain"], env=env, capture_output=True, text=True, check=False)
            self.assertEqual(bad_json.returncode, 1)
            self.assertEqual(bad_json.stdout.strip(), "live-no-table")

    def test_open_hook_compare_sources_unit_and_syntax_contract(self) -> None:
        """Verify open-hook-compare C/shell/Python syntax, SPDX, unit, and fail-closed CLI."""
        for c_file in (OPEN_HOOK_C, TICKER_C):
            text = c_file.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MIT", "\n".join(text.splitlines()[:5]))
            for hdr in ("<sys/socket.h>", "<netinet/in.h>", "<winsock2.h>", "<winhttp.h>", "<curl/curl.h>"):
                self.assertNotIn(hdr, text, f"{c_file.name} must not include {hdr}")

        gcc_res = subprocess.run(
            ["gcc", "-Wall", "-Wextra", "-fsyntax-only", str(OPEN_HOOK_C)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(gcc_res.returncode, 0, gcc_res.stderr)

        mingw = shutil.which("x86_64-w64-mingw32-gcc")
        if mingw:
            mg_res = subprocess.run(
                [mingw, "-Wall", "-Wextra", "-fsyntax-only", str(TICKER_C)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(mg_res.returncode, 0, mg_res.stderr)

        self.assertTrue(os.access(OPEN_HOOK_TEST_SH, os.X_OK))
        sh_text = OPEN_HOOK_TEST_SH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MIT", "\n".join(sh_text.splitlines()[:5]))
        self.assertIn("set -euo pipefail", sh_text)
        bash_chk = subprocess.run(["bash", "-n", str(OPEN_HOOK_TEST_SH)], capture_output=True, text=True, check=False)
        self.assertEqual(bash_chk.returncode, 0, bash_chk.stderr)
        usage = subprocess.run([str(OPEN_HOOK_TEST_SH)], capture_output=True, text=True, check=False)
        self.assertEqual(usage.returncode, 2)

        cfg = configparser.ConfigParser(interpolation=None, strict=False)
        cfg.optionxform = str
        cfg.read_string(OPEN_HOOK_SVC.read_text(encoding="utf-8"))
        self.assertFalse(cfg.has_section("Install"), "test-only extra unit must omit [Install]")
        self.assertEqual(cfg["Unit"]["Before"], "wcos-selftest.service")
        self.assertEqual(cfg["Service"]["Type"], "oneshot")
        self.assertEqual(cfg["Service"]["ExecStart"], "/usr/bin/python3 /usr/local/sbin/wcos-open-hook")
        self.assertEqual(cfg["Service"]["StandardOutput"], "journal+console")
        self.assertEqual(cfg["Service"]["StandardError"], "journal+console")
        self.assertEqual(cfg["Service"]["TimeoutStartSec"], "3600")

        self.assertTrue(os.access(OPEN_HOOK_PY, os.X_OK))
        self.assertIn("SPDX-License-Identifier: MIT", "\n".join(OPEN_HOOK_PY.read_text(encoding="utf-8").splitlines()[:5]))
        py_compile.compile(str(OPEN_HOOK_PY), doraise=True)

    def test_phase1_closeout_doc_invariants(self) -> None:
        """Verify kernel/PHASE1_CLOSEOUT.md covers all 6 Phase 1 exits cleanly."""
        text = PHASE1_CLOSEOUT.read_text(encoding="utf-8")
        self.assertIn("# Phase 1 close-out: Reliable Guest Environment", text)
        for n in range(1, 7):
            self.assertIn(f"## Exit {n}:", text, f"PHASE1_CLOSEOUT.md missing Exit {n} section")
        self.assertNotIn("/Users/", text)
        self.assertNotIn("C:\\Users\\", text)

    def test_zero_network_ast_spdx_and_hygiene(self) -> None:
        """Verify MPL-2.0 SPDX on test, zero-network AST, and zero URLs/secrets across all 9 files."""
        self.assertIn(
            "SPDX-License-Identifier: MPL-2.0",
            "\n".join(Path(__file__).read_text(encoding="utf-8").splitlines()[:5]),
        )
        for py_file in (OPEN_HOOK_PY, Path(__file__)):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        for path in ALL_TARGETS:
            self.assertTrue(path.is_file(), f"missing {path.relative_to(REPO_ROOT)}")
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"https?://", f"{path.name} must not hardcode URLs")
            self.assertNotRegex(text, r"\b(curl|wget)\b", f"{path.name} must not invoke curl/wget")
            self.assertNotIn("BEGIN PRIVATE KEY", text, f"secret marker in {path.name}")
            self.assertNotIn("ghp_", text, f"token marker in {path.name}")


if __name__ == "__main__":
    unittest.main()
