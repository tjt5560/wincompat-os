# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only fail-closed boundary contract test for sleep-check, firmware-staging,
build-manifest, and hardware-preflight tools.

Covers:
  - kernel/systemd-image/wcos_sleep_check.py
  - kernel/systemd-image/stage_firmware.py
  - kernel/systemd-image/build_manifest.py
  - kernel/systemd-image/wcos-hwcheck.py

Verifies symlink / '..' traversal / /dev|/proc|/sys refusal, atomic writes,
deterministic JSON output, malformed-input fail-closed behavior, and strict
SPDX / zero-network / zero-shell=True invariants.
"""

from __future__ import annotations

import ast
import hashlib
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
IMG_DIR = REPO_ROOT / "kernel" / "systemd-image"
SLEEP_CHECK = IMG_DIR / "wcos_sleep_check.py"
STAGE_FW = IMG_DIR / "stage_firmware.py"
BUILD_MANIFEST = IMG_DIR / "build_manifest.py"
HWCHECK = IMG_DIR / "wcos-hwcheck.py"
THIS_TEST = Path(__file__).resolve()

NETWORK_MODULES = frozenset(
    {
        "asyncio",
        "ftplib",
        "http",
        "httpx",
        "imaplib",
        "poplib",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
        "urllib3",
        "xmlrpc",
    }
)


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _make_minimal_rootfs(root: Path) -> None:
    """Create a minimal synthetic desktop rootfs matching build_manifest.py specs."""
    files = {
        "usr/lib/wcos/desktop_metadata.py": b"# desktop metadata\n",
        "usr/lib/wcos/gpu_tiers.py": b"# gpu tiers\n",
        "usr/libexec/wcos/wcos_d3d.py": b"# wcos d3d\n",
        "usr/lib/wcos/wcos-hung.exe": b"MZ-TEST-HUNG",
        "usr/bin/wcos-open": b"#!/bin/sh\necho open\n",
        "usr/lib/wcos/security/wcos_open_gate.py": b"# open gate\n",
        "etc/wcos/security/open-gate.json": b'{"enabled": false}\n',
        "usr/libexec/wcos/wcos-run-helper": b"#!/bin/sh\necho run-helper\n",
        "usr/libexec/wcos/wcos-shell": b"#!/bin/sh\necho shell\n",
        "usr/libexec/wcos/archive_scan_hook.py": b"# fake desktop security file\n",
        "usr/libexec/wcos/wcos_security_status_publisher.py": b"# fake desktop security file\n",
        "etc/systemd/system/wcos-security-status.service": b"# fake desktop security file\n",
        "usr/lib/tmpfiles.d/wcos-security-status.conf": b"# fake desktop security file\n",
        "etc/systemd/system/wcos-desktop.service": b"# fake desktop security file\n",
        "etc/wcos/security/broker.json": b"# fake desktop security file\n",
        "usr/lib/wcos/security/rules/hashes.json": b"# fake desktop security file\n",
        "usr/lib/wcos/security/rules/wcos-test.yar": b"# fake desktop security file\n",
        "usr/lib/wcos/security/amsi_stub.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/app_permissions.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/app_receipts.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/archive_scan.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/behavioural_cli.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/behavioural_rules.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/crash_rollback.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/definitions.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/engine_worker.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/ipc.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/quarantine.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/sandbox.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/security_center_status.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/wcos_broker.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/wcos_dbus.py": b"# fake desktop security file\n",
        "usr/lib/wcos/security/wcos_scan.py": b"# fake desktop security file\n",
    }
    for rel, content in files.items():
        dst = root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(content)
    link = root / "etc/systemd/system/multi-user.target.wants/wcos-security-status.service"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to("/etc/systemd/system/wcos-security-status.service")


def _make_valid_firmware_bundle(fw_dir: Path) -> None:
    """Create a minimal valid redistributable firmware bundle for stage_firmware.py."""
    lib_fw = fw_dir / "lib" / "firmware"
    lic_dir = fw_dir / "licenses"
    lic_dir.mkdir(parents=True, exist_ok=True)
    (fw_dir / "WHENCE").write_text(
        "Driver: amdgpu\nFile: amdgpu/gc_11_0_0_me.bin.zst\nLicence: Redistributable (LICENCE.amdgpu)\n",
        encoding="utf-8",
    )
    spec = {
        "gpu": [("amdgpu/gc_11_0_0_me.bin.zst", b"zstd-amdgpu-blob", "licenses/LICENCE.amdgpu")],
        "wifi": [("iwlwifi-ty-a0-gf-a0-89.ucode.zst", b"zstd-iwlwifi-blob", "licenses/LICENCE.iwlwifi")],
        "bluetooth": [("intel/ibt-0040-0041.sfi.zst", b"zstd-ibt-blob", "licenses/LICENCE.ibt")],
        "sof_audio": [("intel/sof/sof-adl.ri.zst", b"zstd-sof-blob", "licenses/LICENCE.sof")],
    }
    categories: dict[str, list[dict[str, object]]] = {}
    for cat, items in spec.items():
        entries: list[dict[str, object]] = []
        for rel_path, payload, lic_rel in items:
            blob_path = lib_fw / rel_path
            blob_path.parent.mkdir(parents=True, exist_ok=True)
            blob_path.write_bytes(payload)
            lic_path = fw_dir / lic_rel
            lic_path.parent.mkdir(parents=True, exist_ok=True)
            lic_path.write_text(f"Redistributable test license for {lic_path.name}\n", encoding="utf-8")
            entries.append(
                {
                    "path": rel_path,
                    "sha256": _sha256_bytes(payload),
                    "license_file": lic_rel,
                    "redistributable": True,
                }
            )
        categories[cat] = entries

    manifest = {
        "schema": "wcos-firmware-bundle-v1",
        "offline_only": True,
        "telemetry_enabled": False,
        "upstream_tag": "20261201",
        "whence_file": "WHENCE",
        "categories": categories,
    }
    (fw_dir / "FIRMWARE_MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _make_hwcheck_fixture(base: Path) -> tuple[Path, Path, Path]:
    sysfs = base / "sys"
    proc = base / "proc"
    dev = base / "dev"
    for d in (sysfs, proc, dev):
        d.mkdir(parents=True, exist_ok=True)

    (proc / "meminfo").write_text("MemTotal:       8388608 kB\n", encoding="utf-8")
    (proc / "cpuinfo").write_text(
        "processor\t: 0\n"
        "model name\t: Generic x86_64 Test CPU\n"
        "flags\t\t: fpu sse sse2 sse4_2 popcnt cx16 lahf_lm ssse3 sse4_1\n",
        encoding="utf-8",
    )
    gpu_dir = sysfs / "bus" / "pci" / "devices" / "0000:00:02.0"
    gpu_dir.mkdir(parents=True, exist_ok=True)
    (gpu_dir / "class").write_text("0x030000\n", encoding="utf-8")
    (gpu_dir / "vendor").write_text("0x1af4\n", encoding="utf-8")
    (gpu_dir / "device").write_text("0x1050\n", encoding="utf-8")
    return sysfs, proc, dev


class SleepFirmwareManifestHwcheckBoundaryContractTests(unittest.TestCase):
    def test_sleep_check_fail_closed_boundaries_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs = root / "sys"
            (sysfs / "power").mkdir(parents=True)
            (sysfs / "power" / "state").write_text("freeze mem\n", encoding="utf-8")
            (sysfs / "power" / "mem_sleep").write_text("[s2idle] deep\n", encoding="utf-8")

            # Deterministic probe JSON across repeated runs
            r1 = _run_py(SLEEP_CHECK, "--sysfs-root", str(sysfs), "--json", "probe")
            r2 = _run_py(SLEEP_CHECK, "--sysfs-root", str(sysfs), "--json", "probe")
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r1.stdout, r2.stdout)
            parsed = json.loads(r1.stdout)
            self.assertEqual(parsed["status"], "ready")
            self.assertEqual(parsed["active_mem_sleep"], "s2idle")

            # Symlinked sysfs root refused
            sym_sys = root / "sym-sys"
            sym_sys.symlink_to(sysfs)
            r_sym = _run_py(SLEEP_CHECK, "--sysfs-root", str(sym_sys), "--json", "probe")
            self.assertEqual(r_sym.returncode, 2)

            # '..' traversal in sysfs root refused
            r_trav = _run_py(SLEEP_CHECK, "--sysfs-root", str(sysfs / "power" / ".."), "--json", "probe")
            self.assertEqual(r_trav.returncode, 2)

            # evaluate-cycle malformed inputs refused (NaN, Inf, >100%, <0%, <=0 duration, negative s0ix)
            bad_eval_cases = [
                ("--before-pct", "nan", "--after-pct", "90", "--duration-sec", "3600", "--resume-ms", "500"),
                ("--before-pct", "inf", "--after-pct", "90", "--duration-sec", "3600", "--resume-ms", "500"),
                ("--before-pct", "105", "--after-pct", "90", "--duration-sec", "3600", "--resume-ms", "500"),
                ("--before-pct", "90", "--after-pct", "-1", "--duration-sec", "3600", "--resume-ms", "500"),
                ("--before-pct", "90", "--after-pct", "89", "--duration-sec", "0", "--resume-ms", "500"),
                ("--before-pct", "90", "--after-pct", "89", "--duration-sec", "3600", "--resume-ms", "-1"),
                (
                    "--before-pct", "90", "--after-pct", "89", "--duration-sec", "3600",
                    "--resume-ms", "500", "--s0ix-before-us", "-10", "--s0ix-after-us", "100",
                ),
            ]
            for args in bad_eval_cases:
                res = _run_py(SLEEP_CHECK, "--json", "evaluate-cycle", *args)
                self.assertEqual(res.returncode, 2, f"expected rc=2 for {args}, got {res.returncode}")

            # Deterministic evaluate-cycle output
            e1 = _run_py(
                SLEEP_CHECK, "--json", "evaluate-cycle",
                "--before-pct", "90", "--after-pct", "88",
                "--duration-sec", "3600", "--resume-ms", "450",
            )
            e2 = _run_py(
                SLEEP_CHECK, "--json", "evaluate-cycle",
                "--before-pct", "90", "--after-pct", "88",
                "--duration-sec", "3600", "--resume-ms", "450",
            )
            self.assertEqual(e1.returncode, 0, e1.stderr)
            self.assertEqual(e1.stdout, e2.stdout)

    def test_stage_firmware_fail_closed_boundaries_atomic_write_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fw_dir = root / "fw"
            rootfs = root / "rootfs"
            rootfs.mkdir()
            _make_valid_firmware_bundle(fw_dir)

            # Virtual/system roots and '..' traversal refused
            for bad_root in ("/dev", "/proc", "/sys", str(root / "fw" / ".." / "fw")):
                res = _run_py(STAGE_FW, "verify", "--firmware-dir", bad_root)
                self.assertNotEqual(res.returncode, 0, f"expected refusal for {bad_root}")

            # Symlinked ancestor directory refused
            real_parent = root / "real_parent"
            real_parent.mkdir()
            real_fw = real_parent / "fw"
            _make_valid_firmware_bundle(real_fw)
            sym_parent = root / "sym_parent"
            sym_parent.symlink_to(real_parent)
            res_anc = _run_py(STAGE_FW, "verify", "--firmware-dir", str(sym_parent / "fw"))
            self.assertNotEqual(res_anc.returncode, 0)

            # Malformed / NaN / duplicate-key FIRMWARE_MANIFEST.json refused
            for bad_name, bad_payload in (
                ("nan", '{"schema": "wcos-firmware-bundle-v1", "offline_only": true, "x": NaN}'),
                ("dup", '{"schema": "wcos-firmware-bundle-v1", "schema": "wcos-firmware-bundle-v1"}'),
                ("truncated", '{"schema": "wcos-firmware-bundle-v1"'),
            ):
                bad_fw = root / f"bad_fw_{bad_name}"
                _make_valid_firmware_bundle(bad_fw)
                (bad_fw / "FIRMWARE_MANIFEST.json").write_text(bad_payload, encoding="utf-8")
                res_bad = _run_py(STAGE_FW, "verify", "--firmware-dir", str(bad_fw))
                self.assertNotEqual(res_bad.returncode, 0, f"expected refusal for {bad_name}")

            # Deterministic verify & stage JSON + atomic write + 0644 mode + no temp residue
            v1 = _run_py(STAGE_FW, "verify", "--firmware-dir", str(fw_dir))
            v2 = _run_py(STAGE_FW, "verify", "--firmware-dir", str(fw_dir))
            self.assertEqual(v1.returncode, 0, v1.stderr)
            self.assertEqual(v1.stdout, v2.stdout)

            s1 = _run_py(STAGE_FW, "stage", "--firmware-dir", str(fw_dir), "--rootfs", str(rootfs))
            s2 = _run_py(STAGE_FW, "stage", "--firmware-dir", str(fw_dir), "--rootfs", str(rootfs))
            self.assertEqual(s1.returncode, 0, s1.stderr)
            self.assertEqual(s1.stdout, s2.stdout)

            staged_blob = rootfs / "usr" / "lib" / "firmware" / "amdgpu" / "gc_11_0_0_me.bin.zst"
            self.assertTrue(staged_blob.is_file() and not staged_blob.is_symlink())
            self.assertEqual(stat.S_IMODE(staged_blob.stat().st_mode), 0o644)
            leftovers = list((rootfs / "usr" / "lib" / "firmware" / "amdgpu").glob(".wcos-fw-*.tmp"))
            self.assertEqual(leftovers, [])

            # Refuses overwriting a symlinked destination
            staged_blob.unlink()
            decoy = root / "decoy"
            decoy.write_bytes(b"DECOY")
            staged_blob.symlink_to(decoy)
            s_sym = _run_py(STAGE_FW, "stage", "--firmware-dir", str(fw_dir), "--rootfs", str(rootfs))
            self.assertNotEqual(s_sym.returncode, 0)
            self.assertEqual(decoy.read_bytes(), b"DECOY")

    def test_build_manifest_fail_closed_boundaries_atomic_write_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rootfs = root / "rootfs"
            _make_minimal_rootfs(rootfs)
            out1 = root / "m1.json"
            out2 = root / "m2.json"

            # Deterministic byte-for-byte manifest generation + clean verify roundtrip
            g1 = _run_py(BUILD_MANIFEST, "--rootfs", str(rootfs), "--output", str(out1))
            g2 = _run_py(BUILD_MANIFEST, "--rootfs", str(rootfs), "--output", str(out2))
            self.assertEqual(g1.returncode, 0, g1.stderr)
            self.assertEqual(g2.returncode, 0, g2.stderr)
            self.assertEqual(out1.read_bytes(), out2.read_bytes())
            self.assertEqual(stat.S_IMODE(out1.stat().st_mode), 0o644)
            self.assertEqual(list(root.glob(".manifest.*.tmp")), [])

            v_ok = _run_py(BUILD_MANIFEST, "--verify", str(out1), "--rootfs", str(rootfs))
            self.assertEqual(v_ok.returncode, 0, v_ok.stderr)

            # Virtual/system paths & '..' traversal refused for rootfs and output
            for bad_out in ("/dev/null", "/proc/self/fd/1", "/sys/kernel/notes", str(root / "sub" / ".." / "x.json")):
                res = _run_py(BUILD_MANIFEST, "--rootfs", str(rootfs), "--output", bad_out)
                self.assertNotEqual(res.returncode, 0, f"expected refusal for output={bad_out}")

            for bad_rf in ("/dev", "/proc", "/sys", str(root / "rootfs" / ".." / "rootfs")):
                res = _run_py(BUILD_MANIFEST, "--rootfs", bad_rf, "--output", str(root / "bad.json"))
                self.assertNotEqual(res.returncode, 0, f"expected refusal for rootfs={bad_rf}")

            # Symlinked ancestor directory refused
            real_dir = root / "real_out"
            real_dir.mkdir()
            sym_dir = root / "sym_out"
            sym_dir.symlink_to(real_dir)
            res_anc = _run_py(BUILD_MANIFEST, "--rootfs", str(rootfs), "--output", str(sym_dir / "m.json"))
            self.assertNotEqual(res_anc.returncode, 0)

            # Duplicate keys and NaN refused on --verify
            for bad_name, payload in (
                ("nan", '{"schema_version": 1, "bad": NaN}'),
                ("dup", '{"schema_version": 1, "schema_version": 1}'),
                ("broken", '{not-json'),
            ):
                bad_m = root / f"bad_{bad_name}.json"
                bad_m.write_text(payload, encoding="utf-8")
                res_v = _run_py(BUILD_MANIFEST, "--verify", str(bad_m), "--rootfs", str(rootfs))
                self.assertNotEqual(res_v.returncode, 0, f"expected refusal for {bad_name}")

    def test_wcos_hwcheck_fail_closed_boundaries_and_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sysfs, proc, dev = _make_hwcheck_fixture(root)

            # Deterministic byte-for-byte JSON output across repeated runs
            base_args = (
                "--json",
                "--sysfs", str(sysfs),
                "--proc", str(proc),
                "--dev", str(dev),
                "--disk-path", str(root),
                "--disk-total-gib", "64",
                "--disk-free-gib", "40",
            )
            r1 = _run_py(HWCHECK, *base_args)
            r2 = _run_py(HWCHECK, *base_args)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertEqual(r1.stdout, r2.stdout)

            # Symlinked probe roots refused (exit 2)
            sym_sys = root / "sym_sys"
            sym_sys.symlink_to(sysfs)
            r_sym = _run_py(
                HWCHECK, "--json",
                "--sysfs", str(sym_sys), "--proc", str(proc), "--dev", str(dev),
                "--disk-path", str(root), "--disk-total-gib", "64", "--disk-free-gib", "40",
            )
            self.assertEqual(r_sym.returncode, 2)
            self.assertFalse(json.loads(r_sym.stdout)["ok"])

            # '..' traversal refused (exit 2)
            r_trav = _run_py(
                HWCHECK, "--json",
                "--sysfs", str(sysfs / "bus" / ".."), "--proc", str(proc), "--dev", str(dev),
                "--disk-path", str(root), "--disk-total-gib", "64", "--disk-free-gib", "40",
            )
            self.assertEqual(r_trav.returncode, 2)

            # Negative and non-finite numeric flags refused (exit 2)
            for extra in (
                ("--min-ram-mib", "-1"),
                ("--min-disk-gib", "-5"),
                ("--min-disk-gib", "nan"),
                ("--disk-total-gib", "inf"),
                ("--disk-free-gib", "-2"),
            ):
                res = _run_py(
                    HWCHECK, "--json",
                    "--sysfs", str(sysfs), "--proc", str(proc), "--dev", str(dev),
                    "--disk-path", str(root), *extra,
                )
                self.assertEqual(res.returncode, 2, f"expected rc=2 for {extra}, got {res.returncode}")

    def test_spdx_zero_network_and_zero_shell_true_invariants(self) -> None:
        strict_mpl_targets = (SLEEP_CHECK, STAGE_FW, HWCHECK, THIS_TEST)
        all_targets = (*strict_mpl_targets, BUILD_MANIFEST)

        for path in strict_mpl_targets:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")

        bm_head = "\n".join(BUILD_MANIFEST.read_text(encoding="utf-8").splitlines()[:5])
        self.assertTrue(
            "SPDX-License-Identifier: MIT" in bm_head or "SPDX-License-Identifier: MPL-2.0" in bm_head,
            f"missing approved SPDX in {BUILD_MANIFEST}",
        )

        for path in all_targets:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, NETWORK_MODULES, f"network import {top} in {path}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, NETWORK_MODULES, f"network import {top} in {path}")
                elif isinstance(node, ast.Call):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            self.fail(f"shell=True forbidden in {path}")


if __name__ == "__main__":
    unittest.main()
