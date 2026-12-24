#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 6 service supervision & non-destructive restore points.

Covers FUTURE_STRUCTURE.md Area 2 (Resilience and recovery):
  1. Core desktop and security systemd units enforce automatic restart
     supervision (`Restart=on-failure` or `Restart=always`), bounded
     `RestartSec` (<= 2.0 s), start-limit / fdstore policies, and strict
     filesystem hardening (`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`).
  2. Hardware watchdog and boot-blessing units (`10-wcos-watchdog.conf`,
     `wcos-boot-check.service`, `wcos-firewall.service`) enforce bounded
     hang recovery and fail-closed networking without write access to user data.
  3. Update, rollback, and data-mount paths (`wcos-update-install.service`,
     `wcos-data-mount`, `wcos-data-umount`, `installer/repart.d/40-data.conf`)
     never format, fsck, or wipe `/var/wcos-data` user files.
  4. Simulated settings restore-point + A/B slot rollback preserves every file
     under `/var/wcos-data` bit-for-bit while restoring system settings and
     reporting `ab_rollback_active` with `user_data_preserved=True`.
  5. Static AST check confirms zero network imports.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SYSTEMD_IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
GUEST_DIR = SYSTEMD_IMG_DIR / "guest"
DESKTOP_DIR = SYSTEMD_IMG_DIR / "desktop"
SEC_SYSTEMD_DIR = REPO_ROOT / "security" / "scanner-proto" / "systemd"
INSTALLER_DIR = REPO_ROOT / "installer"

if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

import recovery_verify as rcv  # noqa: E402

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "xmlrpc", "requests", "httpx", "aiohttp"}
)
_DESTRUCTIVE_CMD_RE = re.compile(
    r"\b(?:rm\s+-[a-zA-Z]*r[a-zA-Z]*f|rm\s+-[a-zA-Z]*f[a-zA-Z]*r|mkfs\.[a-z0-9]+|wipefs|shred|(?:e2)?fsck)\b"
)


def _parse_unit(path: Path) -> dict[str, dict[str, list[str]]]:
    """Minimal systemd unit parser preserving repeated keys per section."""
    sections: dict[str, dict[str, list[str]]] = {}
    current: str | None = None
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, {})
            continue
        if current is not None and "=" in line:
            key, val = line.split("=", 1)
            sections[current].setdefault(key.strip(), []).append(val.strip())
    return sections


def _unit_val(unit: dict[str, dict[str, list[str]]], section: str, key: str) -> str:
    vals = unit.get(section, {}).get(key, [])
    return vals[-1] if vals else ""


def _parse_duration_sec(raw: str) -> float:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(ms|s|min|m)?", raw.strip())
    if not m:
        raise ValueError(f"unsupported systemd duration: {raw!r}")
    num = float(m.group(1))
    unit = m.group(2) or "s"
    if unit == "ms":
        return num / 1000.0
    if unit in ("min", "m"):
        return num * 60.0
    return num


def _exec_lines(script_path: Path) -> str:
    return "\n".join(
        ln
        for ln in script_path.read_text(encoding="utf-8").splitlines()
        if not ln.lstrip().startswith("#") and not ln.lstrip().startswith("log ")
    )


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class TestServiceSupervisionAndRestorePoints(unittest.TestCase):
    def test_core_unit_supervision_and_bounded_restart_sec(self) -> None:
        # 1) Security broker: Restart=on-failure, bounded RestartSec <= 2.0s, bounded burst
        broker = _parse_unit(SEC_SYSTEMD_DIR / "wcos-security-broker.service")
        self.assertEqual(_unit_val(broker, "Service", "Restart"), "on-failure")
        broker_restart_sec = _parse_duration_sec(_unit_val(broker, "Service", "RestartSec"))
        self.assertGreater(broker_restart_sec, 0.0)
        self.assertLessEqual(broker_restart_sec, 2.0)
        self.assertGreater(_parse_duration_sec(_unit_val(broker, "Unit", "StartLimitIntervalSec")), 0.0)
        self.assertGreaterEqual(int(_unit_val(broker, "Unit", "StartLimitBurst")), 3)
        self.assertEqual(_unit_val(broker, "Service", "Slice"), "system.slice")
        self.assertEqual(_unit_val(broker, "Service", "ProtectSystem"), "strict")
        self.assertEqual(_unit_val(broker, "Service", "ProtectHome"), "read-only")
        self.assertEqual(_unit_val(broker, "Service", "PrivateTmp"), "disconnected")

        # 2) Open-gate fanotify daemon: Restart=always, bounded RestartSec <= 2.0s, fdstore retained
        gate = _parse_unit(SEC_SYSTEMD_DIR / "wcos-open-gate.service")
        self.assertEqual(_unit_val(gate, "Service", "Restart"), "always")
        gate_restart_sec = _parse_duration_sec(_unit_val(gate, "Service", "RestartSec"))
        self.assertGreater(gate_restart_sec, 0.0)
        self.assertLessEqual(gate_restart_sec, 2.0)
        self.assertEqual(_unit_val(gate, "Unit", "StartLimitIntervalSec"), "0")
        self.assertGreaterEqual(int(_unit_val(gate, "Service", "FileDescriptorStoreMax")), 1)
        self.assertEqual(_unit_val(gate, "Service", "ProtectSystem"), "strict")
        self.assertEqual(_unit_val(gate, "Service", "ProtectHome"), "read-only")
        self.assertEqual(_unit_val(gate, "Service", "PrivateTmp"), "disconnected")

        # 3) Desktop compositor/shell supervisor: Restart=always, bounded RestartSec <= 2.0s
        desktop = _parse_unit(DESKTOP_DIR / "wcos-desktop.service")
        self.assertEqual(_unit_val(desktop, "Service", "Restart"), "always")
        desktop_restart_sec = _parse_duration_sec(_unit_val(desktop, "Service", "RestartSec"))
        self.assertGreater(desktop_restart_sec, 0.0)
        self.assertLessEqual(desktop_restart_sec, 2.0)
        self.assertGreater(_parse_duration_sec(_unit_val(desktop, "Unit", "StartLimitIntervalSec")), 0.0)
        self.assertGreaterEqual(int(_unit_val(desktop, "Unit", "StartLimitBurst")), 3)
        self.assertEqual(_unit_val(desktop, "Service", "StandardInput"), "null")

    def test_watchdog_and_boot_blessing_supervision(self) -> None:
        watchdog = _parse_unit(GUEST_DIR / "10-wcos-watchdog.conf")
        self.assertEqual(_unit_val(watchdog, "Manager", "WatchdogDevice"), "/dev/watchdog0")
        runtime_wd = _parse_duration_sec(_unit_val(watchdog, "Manager", "RuntimeWatchdogSec"))
        reboot_wd = _parse_duration_sec(_unit_val(watchdog, "Manager", "RebootWatchdogSec"))
        self.assertGreater(runtime_wd, 0.0)
        self.assertLessEqual(runtime_wd, 60.0)
        self.assertGreater(reboot_wd, 0.0)
        self.assertLessEqual(reboot_wd, 300.0)

        boot_check = _parse_unit(GUEST_DIR / "wcos-boot-check.service")
        self.assertIn("boot-complete.target", _unit_val(boot_check, "Unit", "Before").split())
        self.assertIn("boot-complete.target", _unit_val(boot_check, "Install", "RequiredBy").split())
        self.assertIn("wcos-firewall.service", _unit_val(boot_check, "Unit", "Requires").split())

        fw = _parse_unit(GUEST_DIR / "wcos-firewall.service")
        self.assertIn("network-pre.target", _unit_val(fw, "Unit", "Before").split())
        self.assertTrue(_unit_val(fw, "Service", "ExecStopPost"), "firewall must fail-closed on stop-post")
        self.assertEqual(_unit_val(fw, "Service", "ProtectSystem"), "strict")
        fw_rw = " ".join(fw.get("Service", {}).get("ReadWritePaths", []))
        self.assertNotIn("/var/wcos-data", fw_rw)
        self.assertNotIn("/home", fw_rw)

    def test_update_rollback_and_restore_paths_preserve_wcos_data(self) -> None:
        # Update installer unit must never have write access to /var/wcos-data or /home.
        upd = _parse_unit(SEC_SYSTEMD_DIR / "wcos-update-install.service")
        self.assertEqual(_unit_val(upd, "Service", "ProtectSystem"), "strict")
        self.assertEqual(_unit_val(upd, "Service", "ProtectHome"), "yes")
        self.assertEqual(_unit_val(upd, "Service", "PrivateTmp"), "disconnected")
        upd_rw = " ".join(upd.get("Service", {}).get("ReadWritePaths", []))
        self.assertNotIn("/var/wcos-data", upd_rw)
        self.assertNotIn("/home", upd_rw)

        # Data-mount unit orders before desktop/open-gate and fails to a clear problem handler.
        dm_unit = _parse_unit(GUEST_DIR / "wcos-data-mount.service")
        self.assertEqual(_unit_val(dm_unit, "Unit", "OnFailure"), "wcos-data-problem.service")
        before_tokens = _unit_val(dm_unit, "Unit", "Before").split()
        self.assertIn("wcos-desktop.service", before_tokens)
        self.assertIn("wcos-open-gate.service", before_tokens)

        dd_dropin = _parse_unit(GUEST_DIR / "10-wcos-desktop-data.conf")
        self.assertIn("wcos-data-mount.service", _unit_val(dd_dropin, "Unit", "Requires").split())

        # Data mount/umount scripts must never execute destructive wipe/format/fsck commands.
        for script in (GUEST_DIR / "wcos-data-mount", GUEST_DIR / "wcos-data-umount"):
            code = _exec_lines(script)
            self.assertIsNone(
                _DESTRUCTIVE_CMD_RE.search(code),
                msg=f"destructive command found in {script.name}",
            )

        # Repart definition for persistent user data forbids FactoryReset.
        repart_data = (INSTALLER_DIR / "repart.d" / "40-data.conf").read_text(encoding="utf-8")
        self.assertIn("Label=wcos-data", repart_data)
        self.assertIn("FactoryReset=no", repart_data)

    def test_simulated_restore_point_and_slot_rollback_preserves_user_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-restore-pt-") as td:
            root = Path(td)
            wcos_data = root / "var" / "wcos-data"
            user_doc = wcos_data / "home" / "wcos-user" / "Documents" / "budget.txt"
            wine_reg = wcos_data / "wcos-app" / ".wcos" / "prefix" / "user.reg"
            user_doc.parent.mkdir(parents=True)
            wine_reg.parent.mkdir(parents=True)
            user_doc.write_text("Personal budget notes - never delete on rollback.\n", encoding="utf-8")
            wine_reg.write_text("WINE REGISTRY Version 2\n[Software\\\\Example]\n", encoding="utf-8")

            pre_doc_sha = _sha256_file(user_doc)
            pre_reg_sha = _sha256_file(wine_reg)

            # Simulate system settings restore point created before an update.
            etc_wcos = root / "etc" / "wcos"
            rp_dir = etc_wcos / "restore-points"
            rp_dir.mkdir(parents=True)
            settings_path = etc_wcos / "settings.json"
            restore_pt = rp_dir / "pre-update.json"
            original_settings = {"theme": "aurora", "telemetry": False, "update_channel": "stable"}
            restore_pt.write_text(json.dumps(original_settings, sort_keys=True) + "\n", encoding="utf-8")
            settings_path.write_text(
                json.dumps({"theme": "broken-candidate", "telemetry": False}, sort_keys=True) + "\n",
                encoding="utf-8",
            )

            # Apply restore point (atomic replace of system settings only; /var/wcos-data untouched).
            tmp_restore = etc_wcos / ".settings.json.tmp"
            tmp_restore.write_bytes(restore_pt.read_bytes())
            tmp_restore.replace(settings_path)

            # Record A/B slot rollback metadata and diagnose recovery state.
            meta_dir = root / "meta"
            meta_dir.mkdir()
            (meta_dir / "boot_entries.json").write_text(
                json.dumps(
                    {
                        "active_slot": "slot_b",
                        "candidate_slot": "slot_a",
                        "tries_left": 0,
                        "rollback_from": "slot_a",
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            self.assertEqual(json.loads(settings_path.read_text(encoding="utf-8")), original_settings)
            self.assertTrue(user_doc.is_file())
            self.assertTrue(wine_reg.is_file())
            self.assertEqual(_sha256_file(user_doc), pre_doc_sha)
            self.assertEqual(_sha256_file(wine_reg), pre_reg_sha)

            diag = rcv.diagnose_recovery_state(meta_dir)
            self.assertEqual(diag.state, "ab_rollback_active")
            self.assertTrue(diag.ab_rollback_active)
            self.assertTrue(diag.user_data_preserved)
            self.assertEqual(diag.safe_to_boot_target, "slot_b")

    def test_zero_network_imports_ast(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"), filename=str(__file__))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
