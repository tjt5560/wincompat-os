#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only Live USB builder & persistence PARTUUID lockstep contract tests.

Verifies:
  1) Pinned wcos-persist (0fc63daf-0000-4000-8000-000000009e51) and wcos-data
     (0fc63daf-0000-4000-8000-00000000da7a) PARTUUID lockstep across
     installer/live_usb_builder.py, kernel/systemd-image/wcos_live_persistence.py,
     and installer/repart.d/40-data.conf.
  2) Byte-deterministic live_usb_builder.py build-usb --dry-run plans with zero writes.
  3) Fail-closed exit 2 refusal of non-removable/system block devices (/dev/sda,
     /dev/nvme0n1, /dev/null, /proc, /sys) and symlink targets.
  4) Strict MPL-2.0 SPDX headers and AST zero-network imports.

Zero network, zero sudo, zero QEMU.
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LIVE_USB_BUILDER = REPO_ROOT / "installer" / "live_usb_builder.py"
LIVE_PERSISTENCE = REPO_ROOT / "kernel" / "systemd-image" / "wcos_live_persistence.py"
REPART_DATA = REPO_ROOT / "installer" / "repart.d" / "40-data.conf"

EXPECTED_PERSIST_PARTUUID = "0fc63daf-0000-4000-8000-000000009e51"
EXPECTED_DATA_PARTUUID = "0fc63daf-0000-4000-8000-00000000da7a"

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


def _run_builder(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(LIVE_USB_BUILDER), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class TestLiveUsbPersistencePartuuidLockstep(unittest.TestCase):
    def test_pinned_partuuid_lockstep_across_builder_persistence_and_repart(self) -> None:
        builder_src = LIVE_USB_BUILDER.read_text(encoding="utf-8")
        persist_src = LIVE_PERSISTENCE.read_text(encoding="utf-8")
        repart_src = REPART_DATA.read_text(encoding="utf-8")

        self.assertIn(EXPECTED_PERSIST_PARTUUID, builder_src)
        self.assertIn(EXPECTED_DATA_PARTUUID, builder_src)
        self.assertRegex(
            persist_src,
            rf'PERSIST_PARTUUID\s*=\s*"{re.escape(EXPECTED_PERSIST_PARTUUID)}"',
        )
        self.assertIn(f"UUID={EXPECTED_DATA_PARTUUID}", repart_src)

    def test_dry_run_is_byte_deterministic_and_writes_zero_files(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-liveusb-dry-") as td:
            root = Path(td)
            out_img = root / "live-usb.img"
            out_man = root / "live-usb-manifest.json"

            r1 = _run_builder(
                "build-usb",
                "--dry-run",
                "--output-image",
                str(out_img),
                "--manifest-out",
                str(out_man),
                "--json",
            )
            r2 = _run_builder(
                "build-usb",
                "--dry-run",
                "--output-image",
                str(out_img),
                "--manifest-out",
                str(out_man),
                "--json",
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(r1.stdout, r2.stdout, "dry-run output must be byte-identical")
            self.assertFalse(out_img.exists(), "dry-run must not create output image")
            self.assertFalse(out_man.exists(), "dry-run must not create manifest")

            plan = json.loads(r1.stdout)
            self.assertEqual(plan["schema"], "wcos-live-usb-build-v1")
            self.assertTrue(plan["ok"])
            self.assertTrue(plan["dry_run"])
            self.assertEqual(plan["pinned_partuuids"]["wcos-persist"], EXPECTED_PERSIST_PARTUUID)
            self.assertEqual(plan["pinned_partuuids"]["wcos-data"], EXPECTED_DATA_PARTUUID)
            self.assertGreaterEqual(len(plan["partitions"]), 3)

    def test_refuses_system_block_devices_and_symlink_targets_fail_closed(self) -> None:
        for unsafe in ("/dev/sda", "/dev/nvme0n1", "/dev/null", "/proc/version", "/sys/block/sda"):
            r = _run_builder("build-usb", "--dry-run", "--output-image", unsafe, "--json")
            self.assertEqual(r.returncode, 2, f"expected exit 2 refusing {unsafe}, got {r.returncode}")

        with tempfile.TemporaryDirectory(prefix="wcos-liveusb-sym-") as td:
            root = Path(td)
            real_img = root / "real.img"
            sym_img = root / "sym.img"
            os.symlink(real_img, sym_img)

            r_sym_img = _run_builder("build-usb", "--dry-run", "--output-image", str(sym_img), "--json")
            self.assertEqual(r_sym_img.returncode, 2)

            sym_man = root / "sym-manifest.json"
            os.symlink(root / "real-manifest.json", sym_man)
            r_sym_man = _run_builder(
                "build-usb",
                "--dry-run",
                "--output-image",
                str(root / "safe.img"),
                "--manifest-out",
                str(sym_man),
                "--json",
            )
            self.assertEqual(r_sym_man.returncode, 2)

    def test_spdx_and_zero_network_ast(self) -> None:
        for path in (Path(__file__), LIVE_USB_BUILDER, LIVE_PERSISTENCE):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
            tree = ast.parse(src, filename=path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
