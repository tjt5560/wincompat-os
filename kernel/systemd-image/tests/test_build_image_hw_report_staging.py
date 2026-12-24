#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for wcos-hw-report staging in kernel/systemd-image/build-image.sh."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
BUILD_IMAGE = REPO_ROOT / "kernel/systemd-image/build-image.sh"
HW_REPORT_SHIM = REPO_ROOT / "kernel/systemd-image/wcos-hw-report"
HW_REPORT_MOD = REPO_ROOT / "kernel/systemd-image/wcos_hw_report.py"
MAKE_LIVE_ISO = REPO_ROOT / "installer/make_live_iso.sh"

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


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _tree_digest(root: Path) -> dict[str, tuple[str, int]]:
    out: dict[str, tuple[str, int]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            out[p.relative_to(root).as_posix()] = (_sha256_file(p), stat.S_IMODE(p.stat().st_mode))
    return out


def _env_with_fake_kernel(base: Path) -> dict[str, str]:
    k = base / "fake-bzImage-wcos"
    if not k.exists():
        k.write_bytes(b"fake-kernel")
    env = os.environ.copy()
    env["KERNEL"] = str(k)
    env.pop("WCOS_FIRMWARE_DIR", None)
    env.pop("WCOS_HARDWARE_MODULES_DIR", None)
    return env


def _make_minimal_sys(root: Path) -> dict[str, Path]:
    sysfs = root / "sys"
    proc = root / "proc"
    dev = root / "dev"
    esp = root / "efi"
    for d in (sysfs, proc, dev, esp):
        d.mkdir(parents=True, exist_ok=True)
    (proc / "cpuinfo").write_text("processor\t: 0\nmodel name\t: Generic x86_64 Test CPU\nflags\t\t: lm\n", encoding="utf-8")
    (proc / "meminfo").write_text("MemTotal:       8192000 kB\nMemAvailable:   6000000 kB\n", encoding="utf-8")
    (proc / "cmdline").write_text("rw quiet\n", encoding="utf-8")
    (sysfs / "power").mkdir(parents=True)
    (sysfs / "power/state").write_text("freeze mem\n", encoding="utf-8")
    (sysfs / "power/mem_sleep").write_text("s2idle [deep]\n", encoding="utf-8")
    (sysfs / "class/drm").mkdir(parents=True)
    return {"sysfs": sysfs, "proc": proc, "dev": dev, "esp": esp}


class TestBuildImageHwReportStaging(unittest.TestCase):
    def test_stage_hw_report_permissions_help_and_live_execution_from_staged_rootfs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwrep-stage-") as td:
            root = Path(td)
            env = _env_with_fake_kernel(root)
            rootfs = root / "rootfs"
            rootfs.mkdir()

            st = subprocess.run(
                ["bash", str(BUILD_IMAGE), "--stage-hw-report-only", str(rootfs)],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(st.returncode, 0, msg=st.stdout + st.stderr)
            self.assertIn(
                "STAGE-HW-REPORT: bin=/usr/bin/wcos-hw-report mod=/usr/bin/wcos_hw_report.py siblings=4 mode=0755",
                st.stdout,
            )

            expected_files = [
                (REPO_ROOT / "kernel/systemd-image/wcos-hw-report", rootfs / "usr/bin/wcos-hw-report"),
                (REPO_ROOT / "kernel/systemd-image/wcos_hw_report.py", rootfs / "usr/bin/wcos_hw_report.py"),
                (REPO_ROOT / "kernel/systemd-image/wcos-hwcheck.py", rootfs / "usr/libexec/wcos/wcos-hwcheck.py"),
                (REPO_ROOT / "kernel/systemd-image/wcos_sleep_check.py", rootfs / "usr/libexec/wcos/wcos_sleep_check.py"),
                (REPO_ROOT / "kernel/systemd-image/wcos_display_caps.py", rootfs / "usr/libexec/wcos/wcos_display_caps.py"),
                (REPO_ROOT / "kernel/systemd-image/wcos_ab_rollback.py", rootfs / "usr/libexec/wcos/wcos_ab_rollback.py"),
            ]
            for src, dst in expected_files:
                self.assertTrue(dst.is_file(), f"missing staged file {dst}")
                self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o755, f"expected 0755 on {dst}")
                self.assertEqual(_sha256_file(src), _sha256_file(dst))

            # Execute --help directly from the staged rootfs (outside repo dir).
            staged_bin = rootfs / "usr/bin/wcos-hw-report"
            hlp = subprocess.run([str(staged_bin), "--help"], cwd=root, capture_output=True, text=True)
            self.assertEqual(hlp.returncode, 0, msg=hlp.stdout + hlp.stderr)
            self.assertIn("wcos-hw-report", hlp.stdout)
            self.assertIn("--out", hlp.stdout)
            self.assertIn("--summary", hlp.stdout)

            # Execute full diagnostic collection directly from staged rootfs using /usr/libexec/wcos siblings.
            syn = _make_minimal_sys(root)
            run = subprocess.run(
                [
                    str(staged_bin),
                    "--sysfs",
                    str(syn["sysfs"]),
                    "--proc",
                    str(syn["proc"]),
                    "--dev",
                    str(syn["dev"]),
                    "--disk",
                    str(root),
                    "--esp",
                    str(syn["esp"]),
                    "--summary",
                ],
                cwd=root,
                capture_output=True,
                text=True,
            )
            self.assertEqual(run.returncode, 0, msg=run.stdout + run.stderr)
            self.assertIn("WCOS-HW-REPORT: schema=wcos-hw-report-v1 offline_only=True pii_scrubbed=True", run.stdout)

    def test_dry_run_and_staging_byte_for_byte_determinism(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwrep-det-") as td:
            root = Path(td)
            env = _env_with_fake_kernel(root)

            # Repeated --dry-run runs must be byte-for-byte identical.
            d1 = subprocess.run(["bash", str(BUILD_IMAGE), "--dry-run"], cwd=REPO_ROOT, env=env, capture_output=True, text=True)
            d2 = subprocess.run(["bash", str(BUILD_IMAGE), "--dry-run"], cwd=REPO_ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(d1.returncode, 0, msg=d1.stdout + d1.stderr)
            self.assertEqual(d1.stdout, d2.stdout)
            self.assertIn("hw_report_bin=/usr/bin/wcos-hw-report", d1.stdout)
            self.assertIn("hw_report_mod=/usr/bin/wcos_hw_report.py", d1.stdout)
            self.assertIn("hw_report_mode=0755", d1.stdout)

            fake_k = root / "bzImage-wcos"
            fake_i = root / "initramfs.cpio.gz"
            fake_e = root / "systemd-bootx64.efi"
            fake_k.write_bytes(b"det-k")
            fake_i.write_bytes(b"det-i")
            fake_e.write_bytes(b"det-e")

            trees: list[dict[str, tuple[str, int]]] = []
            manifests: list[str] = []
            for idx in (1, 2):
                rf = root / f"rootfs-{idx}"
                st_dir = root / f"iso-stage-{idx}"
                rf.mkdir()
                r = subprocess.run(
                    ["bash", str(BUILD_IMAGE), f"--stage-hw-report-only={rf}"],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 0, msg=r.stdout + r.stderr)

                iso = subprocess.run(
                    [
                        "bash",
                        str(MAKE_LIVE_ISO),
                        "--dry-run",
                        "--version",
                        "0.1.0-hwrep-det",
                        "--kernel",
                        str(fake_k),
                        "--initramfs",
                        str(fake_i),
                        "--efi-boot",
                        str(fake_e),
                        "--rootfs-dir",
                        str(rf),
                        "--stage-dir",
                        str(st_dir),
                        "--out-dir",
                        str(root / f"iso-out-{idx}"),
                    ],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(iso.returncode, 0, msg=iso.stdout + iso.stderr)
                trees.append(_tree_digest(rf))
                manifests.append((st_dir / "iso-root/live/WCOS_LIVE_MANIFEST.json").read_text(encoding="utf-8"))

            self.assertEqual(trees[0], trees[1])
            self.assertEqual(manifests[0], manifests[1])
            doc = json.loads(manifests[0])
            self.assertEqual(doc["schema"], "wcos-live-iso-manifest-v1")
            self.assertIs(doc["offline_only"], True)

    def test_refuses_symlinks_and_unsafe_stage_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-hwrep-sec-") as td:
            root = Path(td)
            env = _env_with_fake_kernel(root)

            real_rf = root / "real-rf"
            real_rf.mkdir()
            link_rf = root / "link-rf"
            link_rf.symlink_to(real_rf)

            rf_bad_bin = root / "rf-bad-bin"
            (rf_bad_bin / "usr").mkdir(parents=True)
            (rf_bad_bin / "usr/bin").symlink_to(real_rf)

            for bad in (str(link_rf), str(rf_bad_bin), "/dev/shm", "/proc", "/sys"):
                r = subprocess.run(
                    ["bash", str(BUILD_IMAGE), "--stage-hw-report-only", bad],
                    cwd=REPO_ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(r.returncode, 2, msg=f"expected exit 2 for {bad}: {r.stderr}")

    def test_spdx_bash_syntax_and_zero_network_ast(self) -> None:
        for sh in (BUILD_IMAGE, HW_REPORT_SHIM):
            syn = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True)
            self.assertEqual(syn.returncode, 0, msg=f"{sh}: {syn.stderr}")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(sh.read_text(encoding="utf-8").splitlines()[:5]))

        for py_path in (HW_REPORT_MOD, Path(__file__)):
            src = py_path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
            tree = ast.parse(src, filename=py_path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
