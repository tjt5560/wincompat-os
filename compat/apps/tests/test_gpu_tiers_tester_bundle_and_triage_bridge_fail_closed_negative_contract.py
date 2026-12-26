#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative & edge-case contract test for:
- compat/apps/gpu_tiers.py
- compat/apps/tester_bundle.py
- compat/apps/triage_bridge.py

Runs under HOME=/nonexistent with zero PYTHONPATH, temp dirs only, zero QEMU,
zero network, and zero host-state mutation.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

GPU_TIERS_SCRIPT = REPO_ROOT / "compat" / "apps" / "gpu_tiers.py"
TESTER_BUNDLE_SCRIPT = REPO_ROOT / "compat" / "apps" / "tester_bundle.py"
TRIAGE_BRIDGE_SCRIPT = REPO_ROOT / "compat" / "apps" / "triage_bridge.py"

FORBIDDEN_NET_IMPORTS = {
    "urllib",
    "http",
    "requests",
    "socket",
    "ftplib",
    "smtplib",
    "aiohttp",
    "httpx",
    "xmlrpc",
    "ssl",
}


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "LC_ALL": "C",
        "LANG": "C",
    }


def _run_py(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        env=_clean_env(),
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def _sample_user_paths() -> list[str]:
    win_prefix = "C:" + "\\" + "Users" + "\\" + "sampleuser" + "\\" + "AppData"
    return [
        "/" + "home" + "/sampleuser/secret.json",
        "/" + "Users" + "/sampleuser/secret.json",
        "/" + "root" + "/secret.json",
        "/" + "media" + "/sampleuser/usb",
        win_prefix,
    ]


class TestGpuTiersTesterBundleAndTriageBridgeFailClosed(unittest.TestCase):
    def test_01_spdx_headers_and_zero_network_imports(self) -> None:
        for script in (GPU_TIERS_SCRIPT, TESTER_BUNDLE_SCRIPT, TRIAGE_BRIDGE_SCRIPT):
            text = script.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", text[:400], f"missing MPL-2.0 header: {script}")
            tree = ast.parse(text, filename=str(script))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{script} imports forbidden {top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, FORBIDDEN_NET_IMPORTS, f"{script} imports forbidden {top}")

        shell_json = REPO_ROOT / "shell" / "native" / "src" / "json.rs"
        sec_json = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
        self.assertEqual(shell_json.read_bytes(), sec_json.read_bytes(), "json.rs parity mismatch")

    def test_02_gpu_tiers_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import gpu_tiers

        for sample in _sample_user_paths():
            scrubbed = gpu_tiers._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        for bad_tier in (None, "", "unknown", 123, ["Full"]):
            self.assertEqual(gpu_tiers.tier_info(bad_tier)["tier"], "Unsupported")

        for bad_entry in (
            "not-a-dict",
            {"id": "a", "gpu_tier": "Bogus"},
            {"id": "a", "d3d_backend": "metal"},
            {"id": "a", "gpu_tier": "none", "d3d_backend": "wined3d"},
            {"id": "a", "gpu_tier": "Desktop-only", "d3d_backend": "dxvk"},
            {"id": "a", "gpu_fallback_note": "bad\nline"},
        ):
            with self.assertRaises(ValueError):
                gpu_tiers.gpu_metadata_for_app(bad_entry)  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory(prefix="wcos-gpu-neg-") as td:
            root = Path(td)
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "hw.fifo"
            os.mkfifo(str(fifo))
            valid_hw = real_dir / "valid.json"
            valid_hw.write_text(
                json.dumps(
                    {
                        "gpus": {
                            "best_tier": "Full",
                            "devices": [
                                {"tier": "Full", "vendor": "AMD", "driver_active": "amdgpu"},
                                {"tier": "Full", "vendor": "NVIDIA", "driver_active": "nouveau", "optional_package": "nvidia"},
                            ],
                        }
                    }
                ),
                encoding="utf-8",
            )
            sym_file = root / "sym.json"
            sym_file.symlink_to(valid_hw)

            for bad_mb in (0, -1, True, False):
                with self.assertRaises(ValueError):
                    gpu_tiers.read_hwcheck_report(valid_hw, max_bytes=bad_mb)  # type: ignore[arg-type]

            for bad_path in (
                "",
                "   ",
                str(root / "bad\x01file.json"),
                str(root / ".." / "escape.json"),
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel/notes",
                str(sym_file),
                str(sym_dir / "valid.json"),
                str(fifo),
                str(real_dir),
                str(reg_file / "child.json"),
            ):
                with self.assertRaises((ValueError, OSError), msg=f"path {bad_path!r} should fail closed"):
                    gpu_tiers.read_hwcheck_report(bad_path)

            for name, payload in (
                ("trunc.json", '{"gpus":'),
                ("nan.json", '{"gpus": {"best_tier": NaN}}'),
                ("dup.json", '{"gpus": {"best_tier": "Full", "best_tier": "Full"}}'),
                ("nogpus.json", '{"cpu": {}}'),
                ("badutf8.json", b"\xff\xfe"),
            ):
                p = root / name
                if isinstance(payload, bytes):
                    p.write_bytes(payload)
                else:
                    p.write_text(payload, encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"corrupt {name} must fail closed"):
                    gpu_tiers.read_hwcheck_report(p)

            unreadable = root / "unreadable.json"
            unreadable.write_text('{"gpus": {"best_tier": "Full"}}', encoding="utf-8")
            os.chmod(str(unreadable), 0o000)
            try:
                with self.assertRaises(ValueError):
                    gpu_tiers.read_hwcheck_report(unreadable)
            finally:
                os.chmod(str(unreadable), 0o600)

            parsed = gpu_tiers.read_hwcheck_report(valid_hw)
            self.assertEqual(parsed["best_tier"], "Full")
            self.assertEqual(parsed["active_driver"], "amdgpu")
            self.assertTrue(parsed["hybrid_gpu"])

    def test_03_tester_bundle_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import tester_bundle

        for sample in _sample_user_paths():
            scrubbed = tester_bundle._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        for bad_args in (["--unknown-flag"], [], ["stage"], ["verify"]):
            proc = _run_py(TESTER_BUNDLE_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2, f"expected rc=2 for {bad_args}, got {proc.returncode}")
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-tb-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "tb.fifo"
            os.mkfifo(str(fifo))

            bad_paths = [
                "",
                "   ",
                str(root / "bad\x01dir"),
                str(root / ".." / "escape"),
                "/proc/self",
                "/dev/null",
                "/sys/kernel",
                str(sym_dir),
                str(sym_dir / "nested"),
                str(fifo),
                str(reg_file),
                str(reg_file / "nested"),
            ]
            for bad_p in bad_paths:
                for subcmd in ("stage", "verify"):
                    proc = _run_py(TESTER_BUNDLE_SCRIPT, [subcmd, bad_p])
                    self.assertNotEqual(proc.returncode, 0, f"{subcmd} {bad_p!r} should fail closed")
                    self.assertNotIn("Traceback", proc.stderr)

            # Read-only dir refused on stage
            ro_dir = root / "ro_stage"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)
            try:
                proc = _run_py(TESTER_BUNDLE_SCRIPT, ["stage", str(ro_dir / "out")])
                self.assertEqual(proc.returncode, 2, f"read-only stage must fail closed: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)
            finally:
                os.chmod(str(ro_dir), 0o700)

            # Clean offline stage + verify
            bundle = root / "bundle"
            proc_st = _run_py(TESTER_BUNDLE_SCRIPT, ["stage", str(bundle), "--json"])
            self.assertEqual(proc_st.returncode, 0, proc_st.stderr)
            self.assertTrue(json.loads(proc_st.stdout)["ok"])

            proc_ver = _run_py(TESTER_BUNDLE_SCRIPT, ["verify", str(bundle), "--json"])
            self.assertEqual(proc_ver.returncode, 0, proc_ver.stderr)
            ver_data = json.loads(proc_ver.stdout)
            self.assertTrue(ver_data["ok"])
            self.assertTrue(ver_data["cli_verified"])

            # Tamper 1: extra unexpected file
            extra = bundle / "stray.txt"
            extra.write_text("stray", encoding="utf-8")
            proc_extra = _run_py(TESTER_BUNDLE_SCRIPT, ["verify", str(bundle)])
            self.assertEqual(proc_extra.returncode, 1)
            extra.unlink()

            # Tamper 2: SHA-256 mismatch
            cc_file = bundle / "compat_center.json"
            orig_cc = cc_file.read_bytes()
            cc_file.write_bytes(orig_cc + b" ")
            proc_sha = _run_py(TESTER_BUNDLE_SCRIPT, ["verify", str(bundle)])
            self.assertEqual(proc_sha.returncode, 1)

            # Tamper 3: re-signed compat_center.json with NaN must return ok=False cleanly (no ValueError crash)
            nan_bytes = b'{"apps": [], "x": NaN}\n'
            cc_file.write_bytes(nan_bytes)
            manifest_path = bundle / "MANIFEST.sha256"
            orig_manifest = manifest_path.read_text(encoding="utf-8")
            new_sha = hashlib.sha256(nan_bytes).hexdigest()
            patched_lines = [
                f"{new_sha}  compat_center.json" if ln.endswith("  compat_center.json") else ln
                for ln in orig_manifest.splitlines()
            ]
            manifest_path.write_text("\n".join(patched_lines) + "\n", encoding="utf-8")
            proc_nan = _run_py(TESTER_BUNDLE_SCRIPT, ["verify", str(bundle), "--json"])
            self.assertEqual(proc_nan.returncode, 1, f"NaN compat_center must return rc=1 cleanly: {proc_nan.stderr}")
            self.assertNotIn("Traceback", proc_nan.stderr)
            self.assertFalse(json.loads(proc_nan.stdout)["ok"])

            # Restore and check mode-0000 payload file
            cc_file.write_bytes(orig_cc)
            manifest_path.write_text(orig_manifest, encoding="utf-8")
            os.chmod(str(cc_file), 0o000)
            try:
                proc_m0 = _run_py(TESTER_BUNDLE_SCRIPT, ["verify", str(bundle)])
                self.assertEqual(proc_m0.returncode, 1)
                self.assertNotIn("Traceback", proc_m0.stderr)
            finally:
                os.chmod(str(cc_file), 0o644)

            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")

    def test_04_triage_bridge_fail_closed_and_baseline_contracts(self) -> None:
        from compat.apps import compat_report, triage_bridge

        for sample in _sample_user_paths():
            scrubbed = triage_bridge._scrub_user_path(sample)
            self.assertNotIn("sampleuser", scrubbed)
            self.assertNotIn("/root/", scrubbed)

        for bad_args in (["--unknown-flag"], []):
            proc = _run_py(TRIAGE_BRIDGE_SCRIPT, bad_args)
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-trb-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME\n", encoding="utf-8")
            reg_file = root / "regular.txt"
            reg_file.write_text("not-a-dir\n", encoding="utf-8")
            real_dir = root / "real"
            real_dir.mkdir()
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(real_dir)
            fifo = root / "trb.fifo"
            os.mkfifo(str(fifo))

            # Build valid compat report and valid hw report
            valid_compat_payload = compat_report.build_report_preview(
                app_id="putty-0.85",
                app_version="0.85",
                wcos_version="preview-test",
                wine_version="wine-10.0",
                observed_status="works",
                comment="Offline triage bridge smoke",
                gpu_tier="Full",
            )
            valid_compat = real_dir / "compat.json"
            valid_compat.write_text(json.dumps(valid_compat_payload), encoding="utf-8")

            valid_hw_obj = {
                "schema": "wcos-hw-report-v1",
                "offline_only": True,
                "telemetry_enabled": False,
                "pii_scrubbed": True,
                "sections": {
                    "hwcheck": {"overall": "pass", "gpu": {"tier": "Full", "driver_default": "amdgpu"}},
                    "sleep": {"status": "pass"},
                    "display": {"connected_count": 1, "outputs": ["DP-1"]},
                    "ab_rollback": {"active_slot": "A", "rollback_available": True},
                    "firmware": {"blob_count": 0},
                },
            }
            valid_hw = real_dir / "hw.json"
            valid_hw.write_text(json.dumps(valid_hw_obj), encoding="utf-8")

            sym_compat = root / "sym_compat.json"
            sym_compat.symlink_to(valid_compat)

            bad_paths = [
                "",
                "   ",
                str(root / "bad\x01.json"),
                str(root / ".." / "escape.json"),
                "/proc/self/environ",
                "/dev/null",
                "/sys/kernel/notes",
                str(sym_compat),
                str(sym_dir / "compat.json"),
                str(fifo),
                str(reg_file / "nested.json"),
            ]
            for bad_p in bad_paths:
                proc = _run_py(TRIAGE_BRIDGE_SCRIPT, ["--compat-report", bad_p])
                self.assertEqual(proc.returncode, 2, f"--compat-report {bad_p!r} should fail closed: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Unsafe --compat-center refused
            proc_cc = _run_py(
                TRIAGE_BRIDGE_SCRIPT,
                ["--compat-report", str(valid_compat), "--compat-center", "/proc/self/environ"],
            )
            self.assertEqual(proc_cc.returncode, 2)
            self.assertNotIn("Traceback", proc_cc.stderr)

            # Corrupt / policy-violating hw_report cases
            bad_hw_cases = [
                ("trunc", '{"schema": "wcos-hw-report-v1"'),
                ("nan", '{"schema": "wcos-hw-report-v1", "x": NaN}'),
                ("dup", '{"schema": "wcos-hw-report-v1", "schema": "wcos-hw-report-v1"}'),
                ("nonobj", "[1, 2, 3]"),
                ("badschema", json.dumps({**valid_hw_obj, "schema": "wrong-v0"})),
                ("online", json.dumps({**valid_hw_obj, "offline_only": False})),
                ("telemetry", json.dumps({**valid_hw_obj, "telemetry_enabled": True})),
                ("unscrubbed", json.dumps({**valid_hw_obj, "pii_scrubbed": False})),
                (
                    "boolcount",
                    json.dumps(
                        {
                            **valid_hw_obj,
                            "sections": {**valid_hw_obj["sections"], "display": {"connected_count": True}},
                        }
                    ),
                ),
                (
                    "serial_pii",
                    json.dumps(
                        {
                            **valid_hw_obj,
                            "sections": {
                                **valid_hw_obj["sections"],
                                "hwcheck": {"overall": "pass", "note": "board_" + "serial=SN99887766"},
                            },
                        }
                    ),
                ),
            ]
            for label, payload in bad_hw_cases:
                hwp = root / f"hw_{label}.json"
                hwp.write_text(payload, encoding="utf-8")
                proc = _run_py(
                    TRIAGE_BRIDGE_SCRIPT,
                    ["--compat-report", str(valid_compat), "--hw-report", str(hwp)],
                )
                self.assertEqual(proc.returncode, 2, f"hw case {label} must fail closed: {proc.stderr}")
                self.assertNotIn("Traceback", proc.stderr)

            # Read-only --out dir refused
            ro_dir = root / "ro_out"
            ro_dir.mkdir()
            os.chmod(str(ro_dir), 0o500)
            try:
                proc_ro = _run_py(
                    TRIAGE_BRIDGE_SCRIPT,
                    ["--compat-report", str(valid_compat), "--out", str(ro_dir / "summary.json")],
                )
                self.assertEqual(proc_ro.returncode, 2)
                self.assertNotIn("Traceback", proc_ro.stderr)
            finally:
                os.chmod(str(ro_dir), 0o700)

            # Clean offline baseline: JSON + Markdown + atomic 0600 --out
            out_json = root / "merged.json"
            proc_ok = _run_py(
                TRIAGE_BRIDGE_SCRIPT,
                [
                    "--compat-report",
                    str(valid_compat),
                    "--hw-report",
                    str(valid_hw),
                    "--format",
                    "json",
                    "--out",
                    str(out_json),
                ],
            )
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            self.assertEqual(stat.S_IMODE(out_json.stat().st_mode), 0o600)
            merged = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(merged["schema"], "wcos-compat-triage-bridge-v1")
            self.assertTrue(merged["offline_only"])
            self.assertFalse(merged["telemetry_enabled"])
            self.assertTrue(merged["pii_verified_clean"])
            self.assertEqual(merged["gpu_tier_match"], "match")

            proc_md = _run_py(
                TRIAGE_BRIDGE_SCRIPT,
                [
                    "--compat-report",
                    str(valid_compat),
                    "--hw-report",
                    str(valid_hw),
                    "--format",
                    "markdown",
                ],
            )
            self.assertEqual(proc_md.returncode, 0, proc_md.stderr)
            self.assertIn("putty-0.85", proc_md.stdout)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME\n")


if __name__ == "__main__":
    unittest.main()
