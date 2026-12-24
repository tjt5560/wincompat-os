#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for live_usb_builder, kvm_dualboot_proof, and phase6_demo_proof.

Covers:
  - installer/live_usb_builder.py
  - installer/kvm_dualboot_proof.py
  - installer/phase6_demo_proof.py

Purely host-side and offline (zero network, zero QEMU, zero sudo).
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import py_compile
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
LIVE_USB_BUILDER = REPO_ROOT / "installer/live_usb_builder.py"
KVM_DUALBOOT_PROOF = REPO_ROOT / "installer/kvm_dualboot_proof.py"
PHASE6_DEMO_PROOF = REPO_ROOT / "installer/phase6_demo_proof.py"

ALL_TARGETS = (
    LIVE_USB_BUILDER,
    KVM_DUALBOOT_PROOF,
    PHASE6_DEMO_PROOF,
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


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestLiveUsbDualbootAndPhase6DemoProofContract(unittest.TestCase):
    def test_scripts_executable_syntax_spdx_and_cli_help(self) -> None:
        """Verify executable bits, py_compile, SPDX headers, and --help exit 0."""
        expected_spdx = (
            (LIVE_USB_BUILDER, "SPDX-License-Identifier: MPL-2.0"),
            (KVM_DUALBOOT_PROOF, "SPDX-License-Identifier: MIT"),
            (PHASE6_DEMO_PROOF, "SPDX-License-Identifier: MPL-2.0"),
            (Path(__file__), "SPDX-License-Identifier: MPL-2.0"),
        )
        for path, spdx in expected_spdx:
            self.assertTrue(path.is_file(), f"missing {path.relative_to(REPO_ROOT)}")
            self.assertTrue(os.access(path, os.X_OK), f"{path.name} must be executable")
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(spdx, head, f"{path.name} missing {spdx}")
            py_compile.compile(str(path), doraise=True)

        for script in ALL_TARGETS:
            res = subprocess.run(
                [sys.executable, str(script), "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{script.name} --help failed: {res.stderr}")

        for subcmd in ("build-usb", "unattended-install", "verify-ab-update"):
            res = subprocess.run(
                [sys.executable, str(LIVE_USB_BUILDER), subcmd, "--help"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"live_usb_builder {subcmd} --help failed: {res.stderr}")

    def test_kvm_dualboot_proof_dry_run_0600_evidence_and_fail_closed(self) -> None:
        """Verify kvm_dualboot_proof --dry-run writes 0600 JSONs and fails closed on unsafe args."""
        with tempfile.TemporaryDirectory() as tmp:
            ev_dir = Path(tmp) / "evidence"
            res = subprocess.run(
                [sys.executable, str(KVM_DUALBOOT_PROOF), "--dry-run", "--evidence-dir", str(ev_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("KVM-DUALBOOT-PROOF (dry-run): PASS", res.stdout)

            expected_files = (
                "timed_install.json",
                "dual_boot_runs.json",
                "offline_firstboot.json",
                "power_loss_recovery.json",
                "kvm_dualboot_summary.json",
            )
            for fname in expected_files:
                fpath = ev_dir / fname
                self.assertTrue(fpath.is_file(), f"missing dry-run evidence {fname}")
                mode = stat.S_IMODE(fpath.stat().st_mode)
                self.assertEqual(mode, 0o600, f"{fname} mode must be 0600, got {oct(mode)}")

            summary = json.loads((ev_dir / "kvm_dualboot_summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary.get("schema"), "wcos-kvm-dualboot-proof-v1")
            self.assertEqual(len(summary["power_loss_recovery"]["phases_tested"]), 3)

            # Fail closed on forbidden /dev path
            bad_dev = subprocess.run(
                [sys.executable, str(KVM_DUALBOOT_PROOF), "--dry-run", "--evidence-dir", "/dev/null"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_dev.returncode, 2)
            self.assertIn("refused forbidden system path", bad_dev.stderr)

            # Fail closed when --kvm-run omits --kernel / --initramfs
            missing_k = subprocess.run(
                [sys.executable, str(KVM_DUALBOOT_PROOF), "--kvm-run", "--evidence-dir", str(ev_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(missing_k.returncode, 2)
            self.assertIn("--kvm-run requires --kernel and --initramfs", missing_k.stderr)

    def test_phase6_demo_proof_0600_output_and_fail_closed_guards(self) -> None:
        """Verify phase6_demo_proof.py 0600 atomic writer and fail-closed path/accel guards."""
        mod = _load_module("phase6_demo_proof_contract", PHASE6_DEMO_PROOF)
        self.assertEqual(mod.SCHEMA_VERSION, "wcos-phase6-demo-evidence-v1")
        self.assertEqual(mod.FORBIDDEN_PREFIXES, ("/dev/", "/proc/", "/sys/"))

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            out_json = tdir / "evidence.json"
            mod._atomic_write_json(out_json, {"schema": mod.SCHEMA_VERSION, "ok": True}, mode=0o600)
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)

            dummy_iso = tdir / "iso.log"
            dummy_wine = tdir / "wine.log"
            dummy_meta = tdir / "meta.json"
            dummy_iso.write_text("boot\n", encoding="utf-8")
            dummy_wine.write_text("wine\n", encoding="utf-8")
            dummy_meta.write_text("{}\n", encoding="utf-8")

            # Refuse symlink input
            sym_iso = tdir / "sym-iso.log"
            sym_iso.symlink_to(dummy_iso)
            bad_sym = subprocess.run(
                [
                    sys.executable,
                    str(PHASE6_DEMO_PROOF),
                    "--iso-log",
                    str(sym_iso),
                    "--wine-log",
                    str(dummy_wine),
                    "--meta",
                    str(dummy_meta),
                    "--out",
                    str(tdir / "out.json"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_sym.returncode, 2)
            self.assertIn("refusing symlink", bad_sym.stderr)

            # Refuse /dev/null output
            bad_out = subprocess.run(
                [
                    sys.executable,
                    str(PHASE6_DEMO_PROOF),
                    "--iso-log",
                    str(dummy_iso),
                    "--wine-log",
                    str(dummy_wine),
                    "--meta",
                    str(dummy_meta),
                    "--out",
                    "/dev/null",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_out.returncode, 2)

            # Refuse non-KVM/non-bare-metal accel
            bad_accel = subprocess.run(
                [
                    sys.executable,
                    str(PHASE6_DEMO_PROOF),
                    "--iso-log",
                    str(dummy_iso),
                    "--wine-log",
                    str(dummy_wine),
                    "--meta",
                    str(dummy_meta),
                    "--accel",
                    "tcg",
                    "--out",
                    str(tdir / "out2.json"),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_accel.returncode, 2)

        text = PHASE6_DEMO_PROOF.read_text(encoding="utf-8")
        self.assertIn("O_NOFOLLOW", text)
        self.assertIn("mode=0o600", text)

    def test_live_usb_builder_offline_budget_and_fail_closed_guards(self) -> None:
        """Verify live_usb_builder.py budget/trust markers and fail-closed /dev refusal."""
        text = LIVE_USB_BUILDER.read_text(encoding="utf-8")
        for marker in (
            "MAX_INSTALL_BUDGET_SECONDS = 900.0",
            "assert_safe_temp_image_path",
            "verify_pe_cert_table=True",
            '"wcos-live-usb-build-v1"',
        ):
            self.assertIn(marker, text, f"live_usb_builder.py missing {marker}")

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            bad_dev = subprocess.run(
                [
                    sys.executable,
                    str(LIVE_USB_BUILDER),
                    "build-usb",
                    "--usb-tree",
                    str(tdir),
                    "--keys-dir",
                    str(tdir),
                    "--output-image",
                    "/dev/null",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_dev.returncode, 2)

    def test_zero_network_ast_and_secret_url_hygiene(self) -> None:
        """Verify zero forbidden network imports and zero hardcoded URLs or secrets."""
        for py_file in (*ALL_TARGETS, Path(__file__)):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=py_file.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)

        for path in ALL_TARGETS:
            text = path.read_text(encoding="utf-8")
            self.assertNotRegex(text, r"https?://", f"{path.name} must not hardcode URLs")
            self.assertNotRegex(text, r"\b(curl|wget)\b", f"{path.name} must not invoke curl/wget")
            self.assertNotIn("BEGIN PRIVATE KEY", text, f"secret marker in {path.name}")
            self.assertNotIn("ghp_", text, f"token marker in {path.name}")


if __name__ == "__main__":
    unittest.main()
