#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only functional contract test for Kconfig fragment merge & security symbol invariants.

Verifies:
  - Zero intra-fragment duplicate or conflicting keys across wcos.config,
    gpu-hardware.config, and all 8 hardware/*.config fragments.
  - Zero contradictory =y/=m/'is not set' collisions across hardware fragments,
    against wcos.config, or between gpu-hardware.config and the merged output.
  - Byte-for-byte deterministic output from merge_hardware_config.py --merge.
  - Preservation of all required security/hardening symbols (fanotify, BPF-LSM,
    Landlock, nftables, lockdown/yama/safesetid, LSM list) and zero dm-verity disables.
  - Fail-closed non-zero exit from merge_hardware_config.py --check on a synthetic
    contradictory security symbol override in a temp dir.

Zero network, zero QEMU, zero PYTHONPATH.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CONFIG_DIR = REPO_ROOT / "kernel/config"
BASE_CONFIG = CONFIG_DIR / "wcos.config"
GPU_CONFIG = CONFIG_DIR / "gpu-hardware.config"
HW_DIR = CONFIG_DIR / "hardware"
MERGE_SCRIPT = CONFIG_DIR / "merge_hardware_config.py"

SET_RE = re.compile(r"^(CONFIG_[A-Z0-9_]+)=(.+)$")
UNSET_RE = re.compile(r"^#\s+(CONFIG_[A-Z0-9_]+)\s+is not set$")

REQUIRED_SECURITY_SYMBOLS = {
    "CONFIG_FANOTIFY": "y",
    "CONFIG_FANOTIFY_ACCESS_PERMISSIONS": "y",
    "CONFIG_BPF_SYSCALL": "y",
    "CONFIG_BPF_JIT": "y",
    "CONFIG_BPF_LSM": "y",
    "CONFIG_CGROUP_BPF": "y",
    "CONFIG_NF_TABLES": "y",
    "CONFIG_NF_TABLES_INET": "y",
    "CONFIG_NFT_CT": "y",
    "CONFIG_NFT_SOCKET": "y",
    "CONFIG_NFT_REJECT": "y",
    "CONFIG_NFT_REJECT_INET": "y",
    "CONFIG_NFT_LIMIT": "y",
    "CONFIG_NFT_LOG": "y",
    "CONFIG_SECURITY_LANDLOCK": "y",
    "CONFIG_SECURITY_YAMA": "y",
    "CONFIG_SECURITY_LOCKDOWN_LSM": "y",
    "CONFIG_SECURITY_SAFESETID": "y",
    "CONFIG_LSM": '"landlock,lockdown,yama,safesetid,integrity,bpf"',
}
NO_DISABLE_VERITY_SYMBOLS = (
    "CONFIG_DM_VERITY",
    "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG",
    "CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG_FORCE",
    "CONFIG_BLK_DEV_DM",
)


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _parse_kconfig(path: Path) -> tuple[dict[str, str], list[tuple[int, str, str, str]]]:
    entries: dict[str, str] = {}
    dups: list[tuple[int, str, str, str]] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        m = SET_RE.match(line)
        if m:
            k, v = m.group(1), m.group(2)
        else:
            m2 = UNSET_RE.match(line)
            if not m2:
                continue
            k, v = m2.group(1), "n"
        if k in entries:
            dups.append((lineno, k, entries[k], v))
        entries[k] = v
    return entries, dups


class TestKconfigDeterministicMergeAndSecurityCollisionContract(unittest.TestCase):
    def test_zero_intra_fragment_dups_and_zero_cross_fragment_collisions(self) -> None:
        hw_files = sorted(HW_DIR.glob("*.config"))
        self.assertEqual(len(hw_files), 8, "expected 8 hardware fragments")

        all_files = [BASE_CONFIG, GPU_CONFIG, *hw_files]
        parsed: dict[Path, dict[str, str]] = {}
        for path in all_files:
            entries, dups = _parse_kconfig(path)
            self.assertEqual(dups, [], f"duplicate keys inside {path.relative_to(REPO_ROOT)}: {dups}")
            for sym in NO_DISABLE_VERITY_SYMBOLS:
                self.assertNotEqual(entries.get(sym), "n", f"{path.name} must not disable {sym}")
            parsed[path] = entries

        base_map = parsed[BASE_CONFIG]
        gpu_map = parsed[GPU_CONFIG]
        seen_hw: dict[str, tuple[str, str]] = {}
        for path in hw_files:
            for k, v in parsed[path].items():
                if k in seen_hw:
                    prev_src, prev_v = seen_hw[k]
                    self.assertEqual(
                        prev_v,
                        v,
                        f"cross-fragment collision on {k}: {prev_src}={prev_v} vs {path.name}={v}",
                    )
                seen_hw[k] = (path.name, v)
                if k in base_map:
                    self.assertEqual(
                        base_map[k],
                        v,
                        f"hardware fragment {path.name} conflicts with wcos.config on {k}",
                    )

        for k, v in gpu_map.items():
            if k in base_map:
                self.assertEqual(base_map[k], v, f"gpu-hardware.config conflicts with wcos.config on {k}")
            if k in seen_hw:
                self.assertEqual(seen_hw[k][1], v, f"gpu-hardware.config conflicts with {seen_hw[k][0]} on {k}")

    def test_deterministic_merge_preserves_security_symbols(self) -> None:
        env = _clean_env()
        with tempfile.TemporaryDirectory() as td:
            out1 = Path(td) / "merged1.config"
            out2 = Path(td) / "merged2.config"
            r1 = subprocess.run(
                [sys.executable, str(MERGE_SCRIPT), "--merge", "--out", str(out1)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            r2 = subprocess.run(
                [sys.executable, str(MERGE_SCRIPT), "--merge", "--out", str(out2)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r2.returncode, 0, r2.stderr)
            self.assertEqual(out1.read_bytes(), out2.read_bytes(), "merge_hardware_config.py must be deterministic")

            merged_map, merged_dups = _parse_kconfig(out1)
            self.assertEqual(merged_dups, [], f"merged config has duplicate keys: {merged_dups}")
            for sym, expected in REQUIRED_SECURITY_SYMBOLS.items():
                self.assertEqual(
                    merged_map.get(sym),
                    expected,
                    f"merged config dropped or altered required security symbol {sym}",
                )

    def test_merge_check_fails_closed_on_contradictory_security_override(self) -> None:
        env = _clean_env()
        with tempfile.TemporaryDirectory() as td:
            bad_hw = Path(td) / "hw"
            bad_hw.mkdir()
            (bad_hw / "99-bad.config").write_text(
                "# SPDX-License-Identifier: MPL-2.0\n# CONFIG_SECURITY_LANDLOCK is not set\n",
                encoding="utf-8",
            )
            rc = subprocess.run(
                [
                    sys.executable,
                    str(MERGE_SCRIPT),
                    "--check",
                    "--base",
                    str(BASE_CONFIG),
                    "--hardware-dir",
                    str(bad_hw),
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(rc.returncode, 0, "merge_hardware_config.py --check must reject conflicting security override")


if __name__ == "__main__":
    unittest.main()
