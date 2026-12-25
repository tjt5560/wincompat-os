#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for offline PII-scrubbed wcos-hw-report diagnostic bundler."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
MOD_PATH = REPO_ROOT / "kernel/systemd-image/wcos_hw_report.py"
CLI_SHIM = REPO_ROOT / "kernel/systemd-image/wcos-hw-report"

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


def _load_mod():
    spec = importlib.util.spec_from_file_location("wcos_hw_report_test_mod", MOD_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["wcos_hw_report_test_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


def _build_synthetic_host(root: Path) -> dict[str, Path]:
    sysfs = root / "sys"
    proc = root / "proc"
    dev = root / "dev"
    esp = root / "efi"
    for d in (sysfs, proc, dev, esp):
        d.mkdir(parents=True, exist_ok=True)

    # 1. proc/cpuinfo, meminfo, cmdline (with a UUID & username to verify scrubbing)
    (proc / "cpuinfo").write_text(
        "processor\t: 0\nvendor_id\t: AuthenticAMD\nmodel name\t: Generic x86_64 Test CPU\n"
        "flags\t\t: lm sse4_2 avx2\n",
        encoding="utf-8",
    )
    (proc / "meminfo").write_text("MemTotal:       16384000 kB\nMemAvailable:   12000000 kB\n", encoding="utf-8")
    (proc / "cmdline").write_text(
        "root=PARTUUID=4f68bce3-0000-4000-8000-0000000000a1 rw quiet wcos.tester=/home/alice/run\n",
        encoding="utf-8",
    )

    # 2. sysfs PCI AMD GPU + EFI + sleep + DRM display
    gpu = sysfs / "bus/pci/devices/0000:03:00.0"
    gpu.mkdir(parents=True)
    (gpu / "class").write_text("0x030000\n", encoding="utf-8")
    (gpu / "vendor").write_text("0x1002\n", encoding="utf-8")
    (gpu / "device").write_text("0x15bf\n", encoding="utf-8")
    (sysfs / "firmware/efi").mkdir(parents=True)
    (sysfs / "power").mkdir(parents=True)
    (sysfs / "power/state").write_text("freeze mem disk\n", encoding="utf-8")
    (sysfs / "power/mem_sleep").write_text("s2idle [deep]\n", encoding="utf-8")

    conn = sysfs / "class/drm/card0-DP-1"
    conn.mkdir(parents=True)
    (conn / "status").write_text("connected\n", encoding="utf-8")
    (conn / "modes").write_text("2560x1440\n1920x1080\n", encoding="utf-8")

    # 3. ESP A/B BLS entries
    (esp / "loader/entries").mkdir(parents=True)
    (esp / "EFI/wcos").mkdir(parents=True)
    (esp / "EFI/wcos/bzImage-a").write_bytes(b"kernel-a")
    (esp / "EFI/wcos/bzImage-b").write_bytes(b"kernel-b")
    (esp / "loader/loader.conf").write_text("default wcos-a.conf\ntimeout 5\n", encoding="utf-8")
    (esp / "loader/entries/wcos-a.conf").write_text(
        "title WCOS Slot A (current)\nlinux /EFI/wcos/bzImage-a\n"
        "options root=PARTUUID=4f68bce3-0000-4000-8000-0000000000a1 rw quiet\n",
        encoding="utf-8",
    )
    (esp / "loader/entries/wcos-b.conf").write_text(
        "title WCOS Slot B (previous)\nlinux /EFI/wcos/bzImage-b\n"
        "options root=PARTUUID=4f68bce3-0000-4000-8000-0000000000b2 rw quiet\n",
        encoding="utf-8",
    )

    # 4. Firmware manifest
    fw_manifest = root / "FIRMWARE_MANIFEST.json"
    fw_manifest.write_text(
        json.dumps(
            {
                "schema": "wcos-firmware-bundle-v1",
                "offline_only": True,
                "telemetry_enabled": False,
                "upstream_tag": "20261224",
                "categories": {
                    "gpu": [{"path": "amdgpu/gc.bin.zst"}],
                    "wifi": [{"path": "iwlwifi.ucode.zst"}],
                    "bluetooth": [{"path": "intel/ibt.sfi.zst"}],
                    "sof_audio": [{"path": "intel/sof/sof.ri.zst"}],
                },
            }
        ),
        encoding="utf-8",
    )

    return {
        "sysfs": sysfs,
        "proc": proc,
        "dev": dev,
        "esp": esp,
        "fw_manifest": fw_manifest,
    }


class TestWcosHwReport(unittest.TestCase):
    def test_collects_all_four_probes_and_firmware_manifest(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwrep-") as td:
            root = Path(td)
            h = _build_synthetic_host(root)
            out_file = root / "out/hw-report.json"

            res = subprocess.run(
                [
                    "bash",
                    str(CLI_SHIM),
                    "--sysfs",
                    str(h["sysfs"]),
                    "--proc",
                    str(h["proc"]),
                    "--dev",
                    str(h["dev"]),
                    "--disk",
                    str(root),
                    "--esp",
                    str(h["esp"]),
                    "--firmware-manifest",
                    str(h["fw_manifest"]),
                    "--out",
                    str(out_file),
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            self.assertTrue(out_file.is_file())
            self.assertEqual(stat.S_IMODE(out_file.stat().st_mode), 0o600)

            doc = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(doc["schema"], "wcos-hw-report-v1")
            self.assertIs(doc["offline_only"], True)
            self.assertIs(doc["telemetry_enabled"], False)
            self.assertIs(doc["pii_scrubbed"], True)

            sec = doc["sections"]
            self.assertEqual(set(sec.keys()), {"hwcheck", "sleep", "display", "ab_rollback", "firmware"})
            self.assertIn("gpus", sec["hwcheck"])
            self.assertEqual(sec["sleep"]["active_mem_sleep"], "deep")
            self.assertEqual(sec["display"]["connected_count"], 1)
            self.assertEqual(len(sec["display"]["outputs"]), 1)
            self.assertEqual(sec["ab_rollback"]["active_slot"], "a")
            self.assertIs(sec["ab_rollback"]["rollback_available"], True)
            self.assertIs(sec["firmware"]["present"], True)
            self.assertEqual(sec["firmware"]["blob_count"], 4)

            # UUIDs and /home/alice from cmdline must NOT appear anywhere in output JSON.
            raw_json = out_file.read_text(encoding="utf-8")
            self.assertNotIn("4f68bce3-0000-4000-8000-0000000000a1", raw_json)
            self.assertNotIn("/home/alice", raw_json)

            # --summary mode
            sum_res = subprocess.run(
                [
                    "bash",
                    str(CLI_SHIM),
                    "--sysfs",
                    str(h["sysfs"]),
                    "--proc",
                    str(h["proc"]),
                    "--dev",
                    str(h["dev"]),
                    "--disk",
                    str(root),
                    "--esp",
                    str(h["esp"]),
                    "--firmware-manifest",
                    str(h["fw_manifest"]),
                    "--summary",
                ],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(sum_res.returncode, 0, msg=sum_res.stderr)
            self.assertIn("WCOS-HW-REPORT: schema=wcos-hw-report-v1", sum_res.stdout)
            self.assertIn("firmware_blobs=4", sum_res.stdout)

    def test_scrubs_serials_macs_uuids_hostnames_usernames_emails_and_ips(self) -> None:
        mod = _load_mod()
        dirty = {
            "product_serial": "PF3X99123",
            "hostname": "tjt-workstation-01",
            "username": "jdoe",
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "nested": {
                "note": (
                    "Host secret-host-99 MAC 11-22-33-44-55-66 "
                    "UUID 123e4567-e89b-12d3-a456-426614174000 "
                    "Serial Number: SN-99481-XYZ S/N=ABC12345 "
                    "email tester@example.com IP 192.168.1.42 "
                    "paths /home/alice/log /Users/bob/Desktop C:\\Users\\charlie\\AppData"
                ),
                "kernel_version": "7.3.9-wcos",
                "driver": "amdgpu",
            },
        }
        cleaned = mod.scrub_value(dirty, extra_tokens=("secret-host-99",))
        dumped = json.dumps(cleaned)

        self.assertEqual(cleaned["product_serial"], "<redacted>")
        self.assertEqual(cleaned["hostname"], "<redacted>")
        self.assertEqual(cleaned["username"], "<redacted>")
        self.assertEqual(cleaned["mac_address"], "<redacted>")

        for forbidden in (
            "PF3X99123",
            "tjt-workstation-01",
            "jdoe",
            "aa:bb:cc:dd:ee:ff",
            "11-22-33-44-55-66",
            "123e4567-e89b-12d3-a456-426614174000",
            "SN-99481-XYZ",
            "ABC12345",
            "secret-host-99",
            "tester@example.com",
            "192.168.1.42",
            "/home/alice",
            "/Users/bob",
            "charlie",
        ):
            self.assertNotIn(forbidden, dumped)

        # Preserve legitimate non-PII diagnostic fields.
        self.assertEqual(cleaned["nested"]["kernel_version"], "7.3.9-wcos")
        self.assertEqual(cleaned["nested"]["driver"], "amdgpu")

    def test_refuses_symlink_and_unsafe_out_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwrep-sec-") as td:
            root = Path(td)
            h = _build_synthetic_host(root)

            real_out = root / "real.json"
            real_out.write_text("orig", encoding="utf-8")
            link_out = root / "link.json"
            link_out.symlink_to(real_out)

            real_dir = root / "real-dir"
            real_dir.mkdir()
            link_dir = root / "link-dir"
            link_dir.symlink_to(real_dir)

            for bad_out in (str(link_out), str(link_dir / "out.json"), "/dev/null", "/proc/wcos.json", "/sys/wcos.json"):
                res = subprocess.run(
                    [
                        "bash",
                        str(CLI_SHIM),
                        "--sysfs",
                        str(h["sysfs"]),
                        "--proc",
                        str(h["proc"]),
                        "--dev",
                        str(h["dev"]),
                        "--disk",
                        str(root),
                        "--esp",
                        str(h["esp"]),
                        "--out",
                        bad_out,
                    ],
                    cwd=REPO_ROOT,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 2, msg=f"expected exit 2 for {bad_out}: {res.stderr}")
            self.assertEqual(real_out.read_text(encoding="utf-8"), "orig")

    def test_spdx_bash_syntax_and_zero_network_ast(self) -> None:
        syn = subprocess.run(["bash", "-n", str(CLI_SHIM)], capture_output=True, text=True)
        self.assertEqual(syn.returncode, 0, msg=syn.stderr)
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(CLI_SHIM.read_text(encoding="utf-8").splitlines()[:5]))

        for py_path in (MOD_PATH, Path(__file__)):
            src = py_path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
            tree = ast.parse(src, filename=py_path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

    def test_sleep_check_read_text_handles_non_root_permission_error(self) -> None:
        import importlib.util

        sc_path = REPO_ROOT / "kernel" / "systemd-image" / "wcos_sleep_check.py"
        spec = importlib.util.spec_from_file_location("wcos_sleep_check_perm", sc_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory(prefix="wcos-perm-") as td:
            locked = Path(td) / "locked"
            locked.mkdir()
            secret_file = locked / "slp_s0_residency_usec"
            secret_file.write_text("12345\n", encoding="utf-8")
            os.chmod(locked, 0o000)
            try:
                # Non-root PermissionError around is_file()/is_symlink() must return None cleanly.
                if os.geteuid() != 0:
                    self.assertIsNone(mod._read_text(secret_file))
            finally:
                os.chmod(locked, 0o700)

        # Bare-host non-root run of wcos_hw_report.py --summary must succeed cleanly (exit 0).
        r = subprocess.run(
            [sys.executable, str(MOD_PATH), "--summary"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("WCOS-HW-REPORT:", r.stdout)

    def test_refuses_dotdot_traversal_to_dev_with_exit_2_and_uses_o_nofollow(self) -> None:
        src = MOD_PATH.read_text(encoding="utf-8")
        self.assertIn("O_NOFOLLOW", src)
        self.assertIn("resolve(strict=False)", src)

        with tempfile.TemporaryDirectory(prefix="wcos-trav-") as td:
            root = Path(td)
            traversal = root / ".." / ".." / ".." / "dev" / "null"
            r = subprocess.run(
                [sys.executable, str(MOD_PATH), "--summary", "--out", str(traversal)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r.returncode, 2, f"expected exit 2, got {r.returncode}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
