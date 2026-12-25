#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only bare-metal Live ISO & System Check readiness audit contract test.

Verifies (zero network, zero QEMU):
  1. All 8 kernel/config/hardware/*.config fragments have strict MPL-2.0 SPDX,
     zero malformed lines, zero duplicate/conflicting keys, and zero overrides
     contradicting kernel/config/wcos.config.
  2. kernel/systemd-image/wcos-system-check wrapper enforces strict shell
     hygiene (set -euo pipefail, IFS=$'\\n\\t', umask 077, bash -n).
  3. wcos_system_check.py handles completely missing DMI/sysfs/proc/dev nodes
     cleanly and writes 0600 report.json + summary.txt inside a 0700 bundle dir.
  4. Read-only USB mounts (both chmod 0500 and simulated EROFS when os.access
     reports writable, e.g. root on a read-only filesystem) cleanly fall back
     to Desktop and then tmp_dir without leaving stray probe files.
  5. PII scrubbing removes IPv4, IPv6, MAC, UUID, email, serial numbers,
     hostnames, Wi-Fi SSID/ESSID/BSSID, Linux/macOS/Windows home & media user
     paths, and sensitive disk/hardware ID keys from both report.json and
     summary.txt.
  6. Fail-closed exit 2 on unsafe paths (empty, traversal, symlink, FIFO,
     non-directory ancestor) and zero network imports.
"""

from __future__ import annotations

import ast
import errno
import importlib.util
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[3]
WRAPPER = REPO_ROOT / "kernel/systemd-image/wcos-system-check"
SYSCHECK = REPO_ROOT / "kernel/systemd-image/wcos_system_check.py"
BASE_CONFIG = REPO_ROOT / "kernel/config/wcos.config"
HW_CONFIG_DIR = REPO_ROOT / "kernel/config/hardware"

EXPECTED_FRAGMENTS = (
    "00-base-modules-firmware.config",
    "10-gpu.config",
    "20-wifi-bluetooth.config",
    "30-ethernet.config",
    "40-storage-buses.config",
    "50-audio.config",
    "60-input-gaming-webcam.config",
    "70-acpi-power-printers.config",
)
FORBIDDEN_NET_MODULES = frozenset(
    {"socket", "http", "urllib", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "xmlrpc"}
)


def _load_syscheck():
    spec = importlib.util.spec_from_file_location("wcos_system_check_audit", SYSCHECK)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["wcos_system_check_audit"] = mod
    spec.loader.exec_module(mod)
    return mod


def _parse_kconfig(path: Path) -> tuple[dict[str, str], list[tuple[int, str]], list[tuple[str, str, str]]]:
    kv: dict[str, str] = {}
    malformed: list[tuple[int, str]] = []
    dups: list[tuple[str, str, str]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            m = re.match(r"^#\s+(CONFIG_[A-Z0-9_]+)\s+is not set$", s)
            if m:
                k = m.group(1)
                if k in kv:
                    dups.append((k, kv[k], "n"))
                kv[k] = "n"
            continue
        m = re.match(r"^(CONFIG_[A-Z0-9_]+)=(y|m|n|\"[^\"]*\"|\d+|0x[0-9a-fA-F]+)$", s)
        if not m:
            malformed.append((lineno, s))
            continue
        k, v = m.group(1), m.group(2)
        if k in kv:
            dups.append((k, kv[k], v))
        kv[k] = v
    return kv, malformed, dups


class TestBaremetalLiveIsoAndSystemCheckReadinessAudit(unittest.TestCase):
    def test_hardware_fragments_spdx_syntax_uniqueness_and_base_consistency(self) -> None:
        files = sorted(p.name for p in HW_CONFIG_DIR.glob("*.config"))
        self.assertEqual(tuple(files), EXPECTED_FRAGMENTS)

        base_kv, _, _ = _parse_kconfig(BASE_CONFIG)
        all_seen: dict[str, tuple[str, str]] = {}
        for name in EXPECTED_FRAGMENTS:
            fpath = HW_CONFIG_DIR / name
            text = fpath.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text, name)
            kv, malformed, intra_dups = _parse_kconfig(fpath)
            self.assertEqual(malformed, [], f"malformed lines in {name}: {malformed}")
            self.assertEqual(intra_dups, [], f"duplicate keys inside {name}: {intra_dups}")
            self.assertGreater(len(kv), 0, f"empty fragment {name}")
            for k, v in kv.items():
                if k in all_seen:
                    self.fail(f"duplicate key {k} across {all_seen[k][0]} and {name}")
                all_seen[k] = (name, v)
                if k in base_kv and base_kv[k] != v:
                    self.fail(f"{name} contradicts wcos.config on {k}: base={base_kv[k]} vs frag={v}")

    def test_wrapper_strict_hygiene_and_bash_n(self) -> None:
        self.assertTrue(WRAPPER.is_file())
        text = WRAPPER.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("#!/usr/bin/env bash\n"))
        self.assertIn("SPDX-License-Identifier: MPL-2.0", text)
        self.assertIn("set -euo pipefail", text)
        self.assertIn("IFS=$'\\n\\t'", text)
        self.assertIn("umask 077", text)
        res = subprocess.run(["bash", "-n", str(WRAPPER)], capture_output=True, text=True, timeout=15)
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_missing_dmi_and_empty_sysfs_proc_dev_resilience(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ("sys", "proc", "dev", "out"):
                (root / name).mkdir()
            res = subprocess.run(
                [
                    "bash",
                    str(WRAPPER),
                    "--out-dir",
                    str(root / "out"),
                    "--sysfs-root",
                    str(root / "sys"),
                    "--proc-root",
                    str(root / "proc"),
                    "--dev-root",
                    str(root / "dev"),
                    "--no-live-dmesg",
                    "--timestamp",
                    "20261225T073100Z",
                    "--json",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["schema"], "wcos-system-check-v1")
            self.assertTrue(payload["offline_only"])
            self.assertFalse(payload["telemetry_enabled"])
            self.assertTrue(payload["pii_scrubbed"])

            bundle = root / "out" / "wcos-system-check-20261225T073100Z"
            self.assertEqual(stat.S_IMODE(bundle.stat().st_mode), 0o700)
            for fname in ("report.json", "summary.txt"):
                fpath = bundle / fname
                self.assertTrue(fpath.is_file())
                self.assertEqual(stat.S_IMODE(fpath.stat().st_mode), 0o600)

    def test_readonly_usb_falls_back_to_desktop_and_tmp(self) -> None:
        mod = _load_syscheck()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            usb_ro = root / "usb_ro"
            desktop = root / "Desktop"
            tmp_fb = root / "tmp_fb"
            usb_ro.mkdir(mode=0o500)
            desktop.mkdir(mode=0o700)
            tmp_fb.mkdir(mode=0o700)
            try:
                base, persistence = mod.choose_output_base(
                    out_dir=None,
                    usb_mounts=(usb_ro,),
                    desktop_dir=desktop,
                    tmp_dir=tmp_fb,
                )
                self.assertEqual(base, desktop)
                self.assertEqual(persistence, "desktop")
                # No stray probe files left on Desktop
                self.assertEqual(list(desktop.iterdir()), [])

                # Make Desktop read-only too -> must fall back to tmp_fb
                desktop.chmod(0o500)
                base2, persistence2 = mod.choose_output_base(
                    out_dir=None,
                    usb_mounts=(usb_ro,),
                    desktop_dir=desktop,
                    tmp_dir=tmp_fb,
                )
                self.assertEqual(base2, tmp_fb)
                self.assertEqual(persistence2, "tmp")

                # Simulate EROFS even when os.access reports writable (e.g., root on ro mount)
                desktop.chmod(0o700)
                usb_ro.chmod(0o700)
                real_open = os.open

                def _erofs_on_usb(path, flags, *args, **kwargs):
                    if str(path).startswith(str(usb_ro)):
                        raise OSError(errno.EROFS, "Read-only file system")
                    return real_open(path, flags, *args, **kwargs)

                with mock.patch.object(os, "open", side_effect=_erofs_on_usb):
                    base3, persistence3 = mod.choose_output_base(
                        out_dir=None,
                        usb_mounts=(usb_ro,),
                        desktop_dir=desktop,
                        tmp_dir=tmp_fb,
                    )
                self.assertEqual(base3, desktop)
                self.assertEqual(persistence3, "desktop")
            finally:
                usb_ro.chmod(0o700)
                desktop.chmod(0o700)

    def test_pii_scrubbing_completeness_in_bundle_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for name in ("sys", "proc", "dev", "out"):
                (root / name).mkdir()
            dmesg_file = root / "dmesg.log"
            dmesg_file.write_text(
                "\n".join(
                    [
                        "iwlwifi 0000:02:00.0: associated SSID=\"SecretHomeWiFi\" BSSID=aa:bb:cc:dd:ee:ff",
                        "iwlwifi: ESSID:CorpOfficeNet ipv4 192.168.1.42 ipv6 fe80::1a2b:3c4d:5e6f:7890",
                        "usb 1-2: SerialNumber: SN9988776655 owner=alice.smith@example.org",
                        "amdgpu: user path /home/jdoe/logs /var/home/ksmith/tmp /run/media/mlee/usb C:\\Users\\RJones\\Desktop",
                        "kernel: host_name=my-private-laptop uuid 123e4567-e89b-12d3-a456-426614174000",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                [
                    sys.executable,
                    str(SYSCHECK),
                    "--out-dir",
                    str(root / "out"),
                    "--sysfs-root",
                    str(root / "sys"),
                    "--proc-root",
                    str(root / "proc"),
                    "--dev-root",
                    str(root / "dev"),
                    "--dmesg-file",
                    str(dmesg_file),
                    "--timestamp",
                    "20261225T073200Z",
                    "--quiet",
                ],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            bundle = root / "out" / "wcos-system-check-20261225T073200Z"
            report_text = (bundle / "report.json").read_text(encoding="utf-8")
            summary_text = (bundle / "summary.txt").read_text(encoding="utf-8")

            for leak in (
                "SecretHomeWiFi",
                "CorpOfficeNet",
                "aa:bb:cc:dd:ee:ff",
                "192.168.1.42",
                "fe80::1a2b:3c4d:5e6f:7890",
                "SN9988776655",
                "alice.smith@example.org",
                "/home/jdoe",
                "/var/home/ksmith",
                "/run/media/mlee",
                "RJones",
                "my-private-laptop",
                "123e4567-e89b-12d3-a456-426614174000",
            ):
                self.assertNotIn(leak, report_text, f"PII leaked in report.json: {leak}")
                self.assertNotIn(leak, summary_text, f"PII leaked in summary.txt: {leak}")

            # Non-PII hardware identifiers must survive scrubbing
            self.assertIn("iwlwifi", report_text)
            self.assertIn("amdgpu", report_text)

            # Sensitive dict keys must be redacted
            mod = _load_syscheck()
            scrubbed = mod.scrub_obj(
                {
                    "bssid": "11:22:33:44:55:66",
                    "ssid": "MyWiFi",
                    "partuuid": "0000-1111",
                    "wwid": "nvme.eui.1234",
                    "eui64": "0011223344556677",
                    "driver": "iwlwifi",
                }
            )
            for k in ("bssid", "ssid", "partuuid", "wwid", "eui64"):
                self.assertEqual(scrubbed[k], "<redacted>", k)
            self.assertEqual(scrubbed["driver"], "iwlwifi")

    def test_fail_closed_boundaries_and_zero_network_imports(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            not_a_dir = root / "plainfile"
            not_a_dir.write_text("x", encoding="utf-8")
            fifo = root / "pipe"
            os.mkfifo(fifo)
            sym = root / "sym"
            sym.symlink_to(root)

            for bad in ("", "   ", "/tmp/../etc", str(not_a_dir / "child"), str(fifo), str(sym)):
                res = subprocess.run(
                    ["bash", str(WRAPPER), "--out-dir", bad, "--no-live-dmesg"],
                    cwd=str(REPO_ROOT),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(res.returncode, 2, f"expected rc=2 for {bad!r}, got {res.returncode}")

        for py_path in (SYSCHECK, Path(__file__)):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
