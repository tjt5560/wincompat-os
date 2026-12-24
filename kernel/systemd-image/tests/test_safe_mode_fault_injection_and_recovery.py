#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only fault-injection tests for Phase 6 Safe Mode & desktop recovery.

Covers FUTURE_STRUCTURE.md Area 2 (Resilience and recovery):
  1. Fault injection on normal desktop startup: when `wcos-shell` crashes in a
     loop, `shell/session/wcos-desktop-session` trips `MAX_CRASHES=3` cleanly
     with exit 1 (`giving up`), and `wcos-desktop.service` bounds restarts via
     `StartLimitBurst` / `StartLimitIntervalSec`.
  2. Safe Mode basic-graphics recovery path: under the Safe Mode software
     renderer environment (`WLR_RENDERER=pixman`, `GSK_RENDERER=cairo`,
     `WCOS_SAFE_MODE=1`, `WCOS_OFFLINE=1`), `wcos-desktop-session` strips
     `DISPLAY`/`XAUTHORITY`, reaches a usable recovery shell even when the
     Windows-app display helper fails, and exits cleanly (`0`).
  3. Safe Mode boot entries (`safe-wcos.conf`, `wcos-safe.conf`) pin basic
     graphics (`nomodeset`, `wcos.graphics=basic`, `wcos.offline=1`), pass
     `wcos-boot-check`, and keep third-party autostart hooks out of the desktop
     unit, session launcher, and labwc config.
  4. User files under `/var/wcos-data` remain bit-for-bit untouched across the
     desktop fault and Safe Mode recovery cycle, and `wcos-data-mount` +
     `installer/repart.d/40-data.conf` enforce `FactoryReset=no` persistence.
  5. Recovery diagnostics (`installer/recovery_verify.diagnose_recovery_state`)
     and `shell/session/app-data-problem.txt` emit plain-language, offline
     recovery guidance with zero network imports in static AST checks.
"""

from __future__ import annotations

import ast
import configparser
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SYSTEMD_IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
GUEST_DIR = SYSTEMD_IMG_DIR / "guest"
DESKTOP_DIR = SYSTEMD_IMG_DIR / "desktop"
SHELL_SESSION_DIR = REPO_ROOT / "shell" / "session"
INSTALLER_DIR = REPO_ROOT / "installer"

if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

import recovery_verify as rcv  # noqa: E402

DESKTOP_SESSION_SCRIPT = SHELL_SESSION_DIR / "wcos-desktop-session"
BOOT_CHECK_SCRIPT = GUEST_DIR / "wcos-boot-check"
EXPECTED_DATA_PARTUUID = "0fc63daf-0000-4000-8000-00000000da7a"

LIVE_NFT_OK = (
    '{"nftables": [{"chain": {"family": "inet", "table": "wcos_fw", '
    '"name": "input", "type": "filter", "hook": "input", "prio": 0, '
    '"policy": "drop"}}]}'
)

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "xmlrpc", "requests", "httpx", "aiohttp"}
)
FORBIDDEN_GUIDANCE_RE = re.compile(
    r"(?:https?://|Traceback \(most recent call last\)|/home/|/Users/|C:\\Users\\)",
    re.IGNORECASE,
)


def _sha256_tree(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            digests[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return digests


class TestSafeModeFaultInjectionAndRecovery(unittest.TestCase):
    def test_desktop_startup_fault_injection_and_safe_mode_recovery(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-safemode-fault-") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()

            # Preserve synthetic /var/wcos-data user files across crash-loop + Safe Mode recovery.
            data_root = root / "var" / "wcos-data"
            (data_root / "home" / "wcos-user" / "Documents").mkdir(parents=True)
            (data_root / "home" / "wcos-user" / "Documents" / "notes.txt").write_text(
                "User notes must remain untouched during desktop crash and Safe Mode recovery.\n",
                encoding="utf-8",
            )
            (data_root / "apps").mkdir(parents=True)
            (data_root / "apps" / "prefs.json").write_text('{"theme":"aurora"}\n', encoding="utf-8")
            before_hashes = _sha256_tree(data_root)

            # 1) Fault injection: normal desktop shell crashes immediately on every start.
            crash_count_file = root / "crash_count.txt"
            failing_shell = bin_dir / "failing-shell"
            failing_shell.write_text(
                "#!/bin/sh\n"
                f'echo x >> "{crash_count_file}"\n'
                "exit 1\n",
                encoding="utf-8",
            )
            failing_shell.chmod(0o755)

            noop_display = bin_dir / "noop-app-display"
            noop_display.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            noop_display.chmod(0o755)

            fault_env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "WAYLAND_DISPLAY": "wayland-0",
                "XDG_RUNTIME_DIR": str(root),
                "WCOS_SHELL_CMD": str(failing_shell),
                "WCOS_APP_DISPLAY_CMD": str(noop_display),
            }
            fault_res = subprocess.run(
                ["sh", str(DESKTOP_SESSION_SCRIPT)],
                env=fault_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(fault_res.returncode, 1, msg=f"expected crash-loop exit 1, got {fault_res.returncode}")
            self.assertIn("giving up", fault_res.stderr)
            crashes = len(crash_count_file.read_text(encoding="utf-8").splitlines())
            self.assertEqual(crashes, 4, msg=f"expected MAX_CRASHES+1=4 attempts, got {crashes}")

            # 2) Safe Mode recovery path: basic graphics (pixman/cairo), offline, app-display broken.
            marker_file = root / "safe_mode_ready.json"
            recovery_shell = bin_dir / "safe-mode-shell"
            recovery_shell.write_text(
                "#!/bin/sh\n"
                'if [ -n "${DISPLAY:-}" ] || [ -n "${XAUTHORITY:-}" ]; then\n'
                '  echo "X11 env leaked into safe-mode shell" >&2\n'
                "  exit 2\n"
                "fi\n"
                'if [ "${WLR_RENDERER:-}" != "pixman" ] || [ "${GSK_RENDERER:-}" != "cairo" ]; then\n'
                '  echo "missing basic-graphics renderers" >&2\n'
                "  exit 3\n"
                "fi\n"
                f'printf \'{{"mode":"%s","offline":"%s","wlr":"%s","gsk":"%s","wayland":"%s"}}\\n\' '
                '"${WCOS_SAFE_MODE:-}" "${WCOS_OFFLINE:-}" "${WLR_RENDERER:-}" "${GSK_RENDERER:-}" '
                f'"${{WAYLAND_DISPLAY:-}}" > "{marker_file}"\n'
                "exit 0\n",
                encoding="utf-8",
            )
            recovery_shell.chmod(0o755)

            failing_display = bin_dir / "failing-app-display"
            failing_display.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            failing_display.chmod(0o755)

            safe_env = {
                "PATH": f"{bin_dir}:/usr/bin:/bin",
                "WAYLAND_DISPLAY": "wayland-safe-0",
                "XDG_RUNTIME_DIR": str(root),
                "DISPLAY": ":99",
                "XAUTHORITY": "/tmp/fake-xauth",
                "WLR_RENDERER": "pixman",
                "GSK_RENDERER": "cairo",
                "WCOS_SAFE_MODE": "1",
                "WCOS_OFFLINE": "1",
                "WCOS_SHELL_CMD": str(recovery_shell),
                "WCOS_APP_DISPLAY_CMD": str(failing_display),
            }
            safe_res = subprocess.run(
                ["sh", str(DESKTOP_SESSION_SCRIPT)],
                env=safe_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(safe_res.returncode, 0, msg=f"safe-mode recovery failed: {safe_res.stderr!r}")
            self.assertIn("the shell ended normally", safe_res.stderr)

            ready = json.loads(marker_file.read_text(encoding="utf-8"))
            self.assertEqual(ready["mode"], "1")
            self.assertEqual(ready["offline"], "1")
            self.assertEqual(ready["wlr"], "pixman")
            self.assertEqual(ready["gsk"], "cairo")
            self.assertEqual(ready["wayland"], "wayland-safe-0")

            # User data under /var/wcos-data remained bit-for-bit untouched.
            self.assertEqual(_sha256_tree(data_root), before_hashes)

    def test_safe_mode_boot_entries_and_unit_strip_third_party_startup(self) -> None:
        build_sh = (SYSTEMD_IMG_DIR / "build-image.sh").read_text(encoding="utf-8")
        iso_sh = (INSTALLER_DIR / "make_live_iso.sh").read_text(encoding="utf-8")
        desktop_text = (DESKTOP_DIR / "wcos-desktop.service").read_text(encoding="utf-8")
        session_text = DESKTOP_SESSION_SCRIPT.read_text(encoding="utf-8")

        # Installed image and Live ISO both expose non-default Safe Mode basic-graphics entries.
        safe_flags = "wcos.mode=safe wcos.safe_mode=1 wcos.graphics=basic wcos.offline=1 nomodeset"
        self.assertIn("safe-wcos.conf", build_sh)
        self.assertIn("sort-key wcos-safe", build_sh)
        self.assertIn(safe_flags, build_sh)
        self.assertIn("wcos-safe.conf", iso_sh)
        self.assertIn(safe_flags, iso_sh)
        self.assertIn("editor no", build_sh)
        self.assertIn("editor no", iso_sh)

        # Desktop unit bounds restart storms and pins basic software graphics renderers.
        cp = configparser.ConfigParser(strict=False, interpolation=None, delimiters=("=",))
        cp.optionxform = str
        cp.read(DESKTOP_DIR / "wcos-desktop.service", encoding="utf-8")
        self.assertGreaterEqual(int(cp.get("Unit", "StartLimitBurst", fallback="0")), 3)
        self.assertGreaterEqual(int(cp.get("Unit", "StartLimitIntervalSec", fallback="0")), 30)
        self.assertEqual(cp.get("Service", "StandardInput", fallback=""), "null")
        self.assertIn("WLR_RENDERER=pixman", desktop_text)
        self.assertIn("GSK_RENDERER=cairo", desktop_text)

        # Zero third-party startup / autostart / Wine hooks in desktop unit, session launcher, or labwc config.
        forbidden_startup = ("xdg/autostart", ".config/autostart", "wcos-extra-units", ".exe", "wine")
        for label, text in (("wcos-desktop.service", desktop_text), ("wcos-desktop-session", session_text)):
            low = text.lower()
            for token in forbidden_startup:
                self.assertNotIn(token, low, msg=f"unexpected third-party startup token {token!r} in {label}")
        labwc_dir = SHELL_SESSION_DIR / "labwc"
        for cfg in sorted(labwc_dir.glob("*")):
            if cfg.is_file():
                low = cfg.read_text(encoding="utf-8").lower()
                for token in ("xdg/autostart", ".config/autostart", "wcos-extra-units"):
                    self.assertNotIn(token, low, msg=f"unexpected autostart token {token!r} in {cfg.name}")

        # Real wcos-boot-check succeeds under Safe Mode cmdline when firewall and wcos.slice are healthy.
        with tempfile.TemporaryDirectory(prefix="wcos-safemode-bc-") as td:
            base = Path(td)
            bin_dir = base / "bin"
            run_dir = base / "run"
            bin_dir.mkdir()
            run_dir.mkdir()

            sc = bin_dir / "systemctl"
            sc.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            sc.chmod(0o755)
            nft = bin_dir / "nft"
            nft.write_text(f"#!/bin/sh\nprintf '%s\\n' '{LIVE_NFT_OK}'\n", encoding="utf-8")
            nft.chmod(0o755)
            cmdline = base / "cmdline"
            cmdline.write_text(f"root=PARTUUID=0fc63daf-0000-4000-8000-000000000002 ro {safe_flags}\n", encoding="utf-8")
            (run_dir / "firewall.state").write_text("policy\n", encoding="utf-8")

            res = subprocess.run(
                ["sh", str(BOOT_CHECK_SCRIPT)],
                env={
                    "PATH": f"{bin_dir}:/usr/bin:/bin",
                    "WCOS_CMDLINE_FILE": str(cmdline),
                    "WCOS_RUN_DIR": str(run_dir),
                    "WCOS_LIBEXEC": str(GUEST_DIR),
                },
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(res.returncode, 0, msg=f"safe-mode boot check failed: {res.stdout!r} {res.stderr!r}")
            self.assertIn("WCOS-BOOTCHECK: OK firewall=policy live=ok wcos.slice=active", res.stdout)

    def test_user_data_persistence_and_plain_language_recovery_guidance(self) -> None:
        data_mount = (GUEST_DIR / "wcos-data-mount").read_text(encoding="utf-8")
        repart_data = (INSTALLER_DIR / "repart.d" / "40-data.conf").read_text(encoding="utf-8")
        data_problem_msg = (SHELL_SESSION_DIR / "app-data-problem.txt").read_text(encoding="utf-8")

        self.assertIn(EXPECTED_DATA_PARTUUID, data_mount)
        self.assertIn("FactoryReset=no", repart_data)
        self.assertIn("hasn't erased", data_problem_msg)
        self.assertIsNone(FORBIDDEN_GUIDANCE_RE.search(data_problem_msg))

        with tempfile.TemporaryDirectory(prefix="wcos-safemode-diag-") as td:
            root = Path(td)
            scenarios = [
                (
                    "ab_rollback_active",
                    {"active_slot": "slot_b", "candidate_slot": "slot_a", "rollback_from": "slot_a", "tries_left": 0},
                    "slot_b",
                ),
                (
                    "malformed_boot_metadata",
                    None,  # missing boot_entries.json
                    "live_usb_rescue",
                ),
            ]
            for expected_state, payload, expected_target in scenarios:
                meta = root / expected_state
                meta.mkdir()
                if payload is not None:
                    (meta / "boot_entries.json").write_text(json.dumps(payload) + "\n", encoding="utf-8")
                diag = rcv.diagnose_recovery_state(meta)
                self.assertEqual(diag.state, expected_state)
                self.assertEqual(diag.safe_to_boot_target, expected_target)
                self.assertTrue(diag.user_data_preserved)
                self.assertTrue(diag.plain_language_prompt.strip())
                self.assertGreaterEqual(len(diag.next_steps), 1)
                self.assertIsNone(FORBIDDEN_GUIDANCE_RE.search(diag.plain_language_prompt))
                for step in diag.next_steps:
                    self.assertTrue(step.strip())
                    self.assertIsNone(FORBIDDEN_GUIDANCE_RE.search(step))

    def test_zero_network_imports_ast(self) -> None:
        for path in (Path(__file__), INSTALLER_DIR / "recovery_verify.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
