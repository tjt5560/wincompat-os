#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Functional fail-closed negative security contract test for:
- security/scanner-proto/archive_scan.py
- security/scanner-proto/archive_scan_hook.py
- security/firewall/fw_policy.py
- security/firewall/wcos_fw.py

Runs completely offline under HOME=/nonexistent env -u PYTHONPATH with zero
filesystem side effects outside its temporary scratch directory.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCANNER_DIR = REPO_ROOT / "security" / "scanner-proto"
FIREWALL_DIR = REPO_ROOT / "security" / "firewall"

if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))
if str(FIREWALL_DIR) not in sys.path:
    sys.path.insert(0, str(FIREWALL_DIR))

import archive_scan  # noqa: E402
import archive_scan_hook  # noqa: E402
import fw_policy  # noqa: E402
import wcos_fw  # noqa: E402


def _make_zip(entries: list[tuple[str, bytes]], compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compress) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _tree_snapshot(root: Path) -> set[str]:
    return {str(p.relative_to(root)) for p in root.rglob("*")}


VALID_POLICY_BASE = (
    'version = 1\n'
    'unlisted_apps = "allow"\n'
    '\n'
    '[inbound]\n'
    'allow_icmpv6_nd = true\n'
    'allow_dhcp_client = true\n'
    '\n'
    '[outbound]\n'
    'default = "allow"\n'
    'deny_mode = "reject"\n'
    '\n'
    '[logging]\n'
    'log_drops = true\n'
    'rate_per_second = 5\n'
    'burst = 10\n'
    '\n'
    '[wineserver]\n'
    'network = "deny"\n'
)


class ArchiveScanAndFirewallFailClosedNegativeContractTest(unittest.TestCase):
    def test_archive_zip_slip_path_traversal_fail_closed_zero_side_effects(self) -> None:
        traversal_names = (
            "../escaped.txt",
            "sub/../../pwn.exe",
            "/etc/passwd",
            "..\\win\\pwn.dll",
        )
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            zips: list[tuple[str, Path]] = []
            for idx, bad_name in enumerate(traversal_names):
                zp = td_path / f"slip_{idx}.zip"
                zp.write_bytes(_make_zip([(bad_name, b"synthetic-non-malicious")]))
                zips.append((bad_name, zp))

            before = _tree_snapshot(td_path)
            parent_escaped = td_path.parent / "escaped.txt"
            self.assertFalse(parent_escaped.exists())

            for bad_name, zp in zips:
                with self.assertRaises(ValueError) as ctx:
                    archive_scan_hook.inspect_archive_readonly(zp)
                self.assertIn("path traversal rejected", str(ctx.exception).lower())

                cp1 = subprocess.run(
                    [sys.executable, str(SCANNER_DIR / "archive_scan_hook.py"), "inspect", str(zp)],
                    capture_output=True,
                    text=True,
                    env=_clean_env(),
                    check=False,
                )
                cp2 = subprocess.run(
                    [sys.executable, str(SCANNER_DIR / "archive_scan_hook.py"), "inspect", str(zp)],
                    capture_output=True,
                    text=True,
                    env=_clean_env(),
                    check=False,
                )
                self.assertEqual(cp1.returncode, 2, f"expected exit 2 for {bad_name!r}, got {cp1.returncode}")
                self.assertEqual((cp1.returncode, cp1.stdout, cp1.stderr), (cp2.returncode, cp2.stdout, cp2.stderr))
                self.assertIn("path traversal rejected", cp1.stderr.lower())

                # archive_scan inspects in memory without extracting to disk
                res = archive_scan.scan_archive_file(str(zp), lambda blob: [])
                self.assertIsInstance(res, dict)
                self.assertEqual(res.get("format"), "zip")

            self.assertFalse(parent_escaped.exists(), "zip-slip created a file outside scratch dir")
            self.assertEqual(_tree_snapshot(td_path), before, "archive inspection left unexpected filesystem side effects")

    def test_archive_nested_depth_exhaustion_and_expansion_ratio_bomb_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)

            # 1. Nested archive depth exhaustion (6 levels vs max_depth=3)
            nested = _make_zip([("leaf.txt", b"leaf")])
            for lvl in range(6):
                nested = _make_zip([(f"lvl_{lvl}.zip", nested)])
            p_nest = td_path / "nested.zip"
            p_nest.write_bytes(nested)

            # 2. Oversized expansion ratio (2 MiB zeros deflated -> ~1000x ratio)
            p_bomb = td_path / "bomb.zip"
            p_bomb.write_bytes(_make_zip([("bomb.bin", b"\x00" * (2 * 1024 * 1024))]))

            before = _tree_snapshot(td_path)

            lim_depth = archive_scan.Limits(max_depth=3)
            r_nest_1 = archive_scan.scan_archive_file(str(p_nest), lambda blob: [], limits=lim_depth)
            r_nest_2 = archive_scan.scan_archive_file(str(p_nest), lambda blob: [], limits=lim_depth)
            self.assertEqual(r_nest_1, r_nest_2, "depth exhaustion result must be deterministic")
            nest_codes = {p.get("code") for p in r_nest_1.get("problems", [])}
            self.assertTrue(
                any("depth" in str(c).lower() for c in nest_codes),
                f"expected depth-limit problem code, got: {r_nest_1.get('problems')}",
            )
            self.assertLessEqual(r_nest_1.get("max_depth", 0), 3)

            # Oversized expansion ratio in archive_scan_hook (Python API + CLI)
            with self.assertRaises(ValueError) as ctx_bomb:
                archive_scan_hook.inspect_archive_readonly(p_bomb)
            self.assertIn("ratio", str(ctx_bomb.exception).lower())

            cp_bomb = subprocess.run(
                [sys.executable, str(SCANNER_DIR / "archive_scan_hook.py"), "inspect", str(p_bomb)],
                capture_output=True,
                text=True,
                env=_clean_env(),
                check=False,
            )
            self.assertEqual(cp_bomb.returncode, 2)
            self.assertIn("ratio", cp_bomb.stderr.lower())

            # Oversized expansion ratio in archive_scan.py
            lim_ratio = archive_scan.Limits(max_ratio=20, ratio_floor=64 * 1024)
            r_bomb_1 = archive_scan.scan_archive_file(str(p_bomb), lambda blob: [], limits=lim_ratio)
            r_bomb_2 = archive_scan.scan_archive_file(str(p_bomb), lambda blob: [], limits=lim_ratio)
            self.assertEqual(r_bomb_1, r_bomb_2, "ratio-bomb result must be deterministic")
            bomb_codes = {p.get("code") for p in r_bomb_1.get("problems", [])}
            self.assertTrue(
                any("ratio" in str(c).lower() or "bomb" in str(c).lower() or "limit" in str(c).lower() for c in bomb_codes),
                f"expected ratio-limit problem code, got: {r_bomb_1.get('problems')}",
            )

            self.assertEqual(_tree_snapshot(td_path), before, "negative archive tests left unexpected filesystem side effects")

    def test_firewall_invalid_cidr_port_and_nftables_injection_fail_closed(self) -> None:
        # Sanity check: valid baseline parses cleanly
        baseline = fw_policy.parse_policy(VALID_POLICY_BASE.encode("utf-8"))
        self.assertEqual(baseline.outbound_default, "allow")

        adversarial_policies: list[tuple[str, str]] = [
            (
                "invalid_cidr_in_inbound",
                VALID_POLICY_BASE.replace("[inbound]\n", '[inbound]\nallow_cidr = ["999.999.999.999/99"]\n'),
            ),
            (
                "invalid_port_in_outbound",
                VALID_POLICY_BASE.replace("[outbound]\n", "[outbound]\nallow_ports = [99999]\n"),
            ),
            (
                "newline_injection_app_id",
                VALID_POLICY_BASE + '\n[[app]]\nid = "foo\\nadd rule inet wcos_fw input accept"\naction = "allow"\n',
            ),
            (
                "semicolon_metachar_cgroup",
                VALID_POLICY_BASE + '\n[[app]]\nid = "app1"\ncgroup = "wcos.slice/app1; flush ruleset"\naction = "deny"\n',
            ),
            (
                "nft_braces_injection_app_id",
                VALID_POLICY_BASE + '\n[[app]]\nid = "app1{accept}"\naction = "deny"\n',
            ),
            (
                "cgroup_base_path_traversal",
                'cgroup_base = "../etc"\n' + VALID_POLICY_BASE,
            ),
            (
                "negative_logging_rate",
                VALID_POLICY_BASE.replace("rate_per_second = 5", "rate_per_second = -5"),
            ),
            (
                "action_metachar_injection",
                VALID_POLICY_BASE + '\n[[app]]\nid = "app1"\naction = "accept; flush ruleset"\n',
            ),
        ]

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            state_dir = td_path / "state"
            state_dir.mkdir()

            for label, raw_toml in adversarial_policies:
                raw_bytes = raw_toml.encode("utf-8")
                with self.assertRaises(fw_policy.PolicyError, msg=f"{label} must be rejected") as ctx1:
                    fw_policy.parse_policy(raw_bytes)
                with self.assertRaises(fw_policy.PolicyError, msg=f"{label} rejection must be deterministic") as ctx2:
                    fw_policy.parse_policy(raw_bytes)
                self.assertEqual(str(ctx1.exception), str(ctx2.exception))

                pol_file = td_path / f"{label}.toml"
                pol_file.write_bytes(raw_bytes)
                cp = subprocess.run(
                    [
                        sys.executable,
                        str(FIREWALL_DIR / "wcos_fw.py"),
                        "--state-dir",
                        str(state_dir),
                        "generate",
                        str(pol_file),
                    ],
                    capture_output=True,
                    text=True,
                    env=_clean_env(),
                    check=False,
                )
                self.assertNotEqual(cp.returncode, 0, f"wcos_fw generate unexpectedly succeeded on {label}")
                self.assertEqual(cp.stdout.strip(), "", f"wcos_fw emitted stdout rules on rejected policy {label}")

            self.assertEqual(list(state_dir.iterdir()), [], "wcos_fw generate wrote files to state_dir on rejected policies")

        # Direct nftables script linter must reject metacharacters / injection primitives
        adversarial_scripts = (
            "flush ruleset\n",
            "table inet wcos_fw {\n  chain input {\n    drop; accept\n  }\n}\n",
            'table inet wcos_fw {\n  chain input {\n    log prefix "`id`"\n  }\n}\n',
            "add rule inet wcos_fw input meta nftrace set 1\n",
        )
        for bad_script in adversarial_scripts:
            with self.assertRaises(wcos_fw.FirewallError, msg=f"lint_script must reject: {bad_script!r}"):
                wcos_fw.lint_script(bad_script)

        # Shared cross-team guardrails
        self.assertEqual(
            (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes(),
            (REPO_ROOT / "shell" / "native" / "src" / "json.rs").read_bytes(),
            "security/rust-verifier/src/json.rs must stay byte-identical to shell/native/src/json.rs",
        )
        suite_toml = (REPO_ROOT / "testing" / "smoke" / "suite.toml").read_text(encoding="utf-8")
        self.assertNotIn("PYTHONPATH=", suite_toml)


if __name__ == "__main__":
    unittest.main()
