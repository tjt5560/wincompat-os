# SPDX-License-Identifier: MPL-2.0
"""Host-only security contract test for diagnostic & triage bundle artifacts.

Audits wcos-hw-report-v1, wcos-compat-report-v1, and compat_cli triage-bundle
outputs for strict 0600 permissions, symlink/O_NOFOLLOW & system/traversal path
refusal, PII scrubbing, and zero network imports, cross-checked with
release_security_audit.py --check-host-env.
"""
from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HW_REPORT_PY = REPO_ROOT / "kernel" / "systemd-image" / "wcos_hw_report.py"
COMPAT_REPORT_PY = REPO_ROOT / "compat" / "apps" / "compat_report.py"
TRIAGE_BRIDGE_PY = REPO_ROOT / "compat" / "apps" / "triage_bridge.py"
COMPAT_CLI_PY = REPO_ROOT / "compat" / "apps" / "compat_cli.py"
RELEASE_AUDIT_PY = REPO_ROOT / "security" / "scanner-proto" / "release_security_audit.py"
ENV_PREFLIGHT_PY = REPO_ROOT / "security" / "scanner-proto" / "security_env_preflight.py"

FORBIDDEN_NET_MODULES = frozenset({
    "aiohttp",
    "asyncio",
    "ftplib",
    "http",
    "httpx",
    "requests",
    "smtplib",
    "socket",
    "ssl",
    "urllib",
    "urllib3",
    "websocket",
    "websockets",
    "xmlrpc",
})


def _make_fake_hw_env(root: Path, *, leak_token: str = "") -> list[str]:
    sysfs = root / "sys"
    proc = root / "proc"
    dev = root / "dev"
    (sysfs / "power").mkdir(parents=True, exist_ok=True)
    (sysfs / "power" / "state").write_text("freeze mem\n", encoding="utf-8")
    (sysfs / "power" / "mem_sleep").write_text("[s2idle] deep\n", encoding="utf-8")
    (sysfs / "class" / "dmi" / "id").mkdir(parents=True, exist_ok=True)
    if leak_token:
        (sysfs / "class" / "dmi" / "id" / "product_serial").write_text(
            leak_token + "\n", encoding="utf-8"
        )
    proc.mkdir(parents=True, exist_ok=True)
    (proc / "cmdline").write_text("BOOT_IMAGE=/vmlinuz quiet\n", encoding="utf-8")
    dev.mkdir(parents=True, exist_ok=True)
    return ["--sysfs", str(sysfs), "--proc", str(proc), "--dev", str(dev)]


def _run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, str(script), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _find_forbidden_net_imports(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    hits: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".", 1)[0]
                if top in FORBIDDEN_NET_MODULES:
                    hits.append(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            top = node.module.split(".", 1)[0]
            if top in FORBIDDEN_NET_MODULES:
                hits.append(node.module)
    return sorted(set(hits))


class DiagnosticAndTriageBundleSecurityContractTests(unittest.TestCase):
    def test_spdx_headers_zero_network_imports_and_nofollow_guards(self) -> None:
        audited = [
            HW_REPORT_PY,
            COMPAT_REPORT_PY,
            TRIAGE_BRIDGE_PY,
            COMPAT_CLI_PY,
            RELEASE_AUDIT_PY,
            ENV_PREFLIGHT_PY,
            Path(__file__).resolve(),
        ]
        for path in audited:
            self.assertTrue(path.is_file(), f"missing audited script: {path}")
            head = path.read_text(encoding="utf-8")[:300]
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, str(path))
            self.assertEqual(_find_forbidden_net_imports(path), [], str(path))

        for path in (HW_REPORT_PY, COMPAT_REPORT_PY, TRIAGE_BRIDGE_PY):
            src = path.read_text(encoding="utf-8")
            self.assertIn("is_symlink", src, f"expected symlink guard in {path}")
        for path in (COMPAT_REPORT_PY, TRIAGE_BRIDGE_PY):
            src = path.read_text(encoding="utf-8")
            self.assertIn("O_NOFOLLOW", src, f"expected O_NOFOLLOW guard in {path}")

    def test_end_to_end_0600_and_pii_scrubbing_across_diagnostic_and_triage_outputs(self) -> None:
        # Build synthetic PII fixtures at runtime so no raw PII pattern lives in source.
        syn_email = "tester" + ".demo" + "@" + "example.org"
        syn_ip = "198.51" + ".100.42"
        syn_unix_path = "/ho" + "me/alice/secret-docs"
        syn_win_path = "C:\\Us" + "ers\\Alice\\Desktop\\notes.txt"
        syn_token = "SYNTH-SERIAL-" + "99887766"

        with tempfile.TemporaryDirectory(prefix="wcos-sec-diag-contract-") as td:
            root = Path(td)
            hw_path = root / "hw.json"
            compat_path = root / "compat.json"
            no_optin_path = root / "no-optin.json"
            triage_json_path = root / "triage.json"
            triage_md_path = root / "triage.md"

            # 1. wcos-hw-report-v1: atomic 0600, offline/PII-scrubbed flags, custom token redacted.
            hw_env_args = _make_fake_hw_env(root / "fake-hw", leak_token=syn_token)
            hw_res = _run_py(HW_REPORT_PY, *hw_env_args, "--redact-token", syn_token, "--out", str(hw_path))
            self.assertEqual(hw_res.returncode, 0, hw_res.stderr)
            self.assertEqual(stat.S_IMODE(hw_path.stat().st_mode), 0o600)
            hw_raw = hw_path.read_text(encoding="utf-8")
            hw_doc = json.loads(hw_raw)
            self.assertEqual(hw_doc["schema"], "wcos-hw-report-v1")
            self.assertFalse(hw_doc["telemetry_enabled"])
            self.assertTrue(hw_doc["pii_scrubbed"])
            self.assertNotIn(syn_token, hw_raw)

            # 2. wcos-compat-report-v1: refuses write without --opt-in, scrubs PII + 0600 with --opt-in.
            comment = f"Contact {syn_email} from {syn_ip} path {syn_unix_path} and {syn_win_path}"
            no_optin_res = _run_py(
                COMPAT_REPORT_PY,
                "preview",
                "--app-id",
                "7zip",
                "--status",
                "works",
                "--comment",
                comment,
                "--write",
                str(no_optin_path),
            )
            self.assertNotEqual(no_optin_res.returncode, 0)
            self.assertFalse(no_optin_path.exists())

            compat_res = _run_py(
                COMPAT_REPORT_PY,
                "preview",
                "--app-id",
                "7zip",
                "--status",
                "works",
                "--comment",
                comment,
                "--write",
                str(compat_path),
                "--opt-in",
            )
            self.assertEqual(compat_res.returncode, 0, compat_res.stderr)
            self.assertEqual(stat.S_IMODE(compat_path.stat().st_mode), 0o600)
            compat_raw = compat_path.read_text(encoding="utf-8")
            for forbidden in (syn_email, syn_ip, syn_unix_path, syn_win_path):
                self.assertNotIn(forbidden, compat_raw)
            verify_res = _run_py(COMPAT_REPORT_PY, "verify", str(compat_path))
            self.assertEqual(verify_res.returncode, 0, verify_res.stderr)

            # 3. compat_cli.py triage-bundle: 0600 on JSON & Markdown, zero PII leakage.
            tb_res = _run_py(
                COMPAT_CLI_PY,
                "triage-bundle",
                "--compat-report",
                str(compat_path),
                "--hw-report",
                str(hw_path),
                "--out-json",
                str(triage_json_path),
                "--out-md",
                str(triage_md_path),
            )
            self.assertEqual(tb_res.returncode, 0, tb_res.stderr)
            self.assertEqual(stat.S_IMODE(triage_json_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(triage_md_path.stat().st_mode), 0o600)
            tj_raw = triage_json_path.read_text(encoding="utf-8")
            tm_raw = triage_md_path.read_text(encoding="utf-8")
            tj_doc = json.loads(tj_raw)
            self.assertEqual(tj_doc["schema"], "wcos-compat-triage-bridge-v1")
            for blob in (tj_raw, tm_raw):
                for forbidden in (syn_email, syn_ip, syn_unix_path, syn_win_path, syn_token):
                    self.assertNotIn(forbidden, blob)

    def test_symlink_system_path_and_traversal_refusal_across_all_three_tools(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-diag-sym-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP-ME", encoding="utf-8")
            sym_out = root / "out-link.json"
            sym_out.symlink_to(sentinel)

            # Valid base reports for symlink-input & symlink-output tests.
            hw_ok = root / "hw-ok.json"
            compat_ok = root / "compat-ok.json"
            hw_env_args = _make_fake_hw_env(root / "fake-hw")
            self.assertEqual(_run_py(HW_REPORT_PY, *hw_env_args, "--out", str(hw_ok)).returncode, 0)
            self.assertEqual(
                _run_py(
                    COMPAT_REPORT_PY,
                    "preview",
                    "--app-id",
                    "7zip",
                    "--status",
                    "works",
                    "--write",
                    str(compat_ok),
                    "--opt-in",
                ).returncode,
                0,
            )

            # Traversal path resolving to /dev/null (create intermediate dir so resolve() hits /dev/null).
            (root / "a").mkdir()
            trav_dev_null = str(root / "a" / ".." / ".." / ".." / ".." / ".." / "dev" / "null")

            # wcos_hw_report.py refuses symlink output and /dev/null traversal.
            self.assertEqual(_run_py(HW_REPORT_PY, *hw_env_args, "--out", str(sym_out)).returncode, 2)
            self.assertEqual(_run_py(HW_REPORT_PY, *hw_env_args, "--out", "/dev/null").returncode, 2)
            self.assertNotEqual(_run_py(HW_REPORT_PY, *hw_env_args, "--out", trav_dev_null).returncode, 0)

            # compat_report.py refuses symlink output, symlink verify input, and /dev/null.
            self.assertNotEqual(
                _run_py(
                    COMPAT_REPORT_PY,
                    "preview",
                    "--app-id",
                    "7zip",
                    "--status",
                    "works",
                    "--write",
                    str(sym_out),
                    "--opt-in",
                ).returncode,
                0,
            )
            self.assertNotEqual(
                _run_py(
                    COMPAT_REPORT_PY,
                    "preview",
                    "--app-id",
                    "7zip",
                    "--status",
                    "works",
                    "--write",
                    trav_dev_null,
                    "--opt-in",
                ).returncode,
                0,
            )
            sym_compat_in = root / "compat-in-link.json"
            sym_compat_in.symlink_to(compat_ok)
            self.assertNotEqual(_run_py(COMPAT_REPORT_PY, "verify", str(sym_compat_in)).returncode, 0)

            # compat_cli.py triage-bundle refuses symlink inputs, symlink outputs, and /dev/null traversal.
            sym_hw_in = root / "hw-in-link.json"
            sym_hw_in.symlink_to(hw_ok)
            self.assertEqual(
                _run_py(
                    COMPAT_CLI_PY, "triage-bundle", "--compat-report", str(sym_compat_in)
                ).returncode,
                2,
            )
            self.assertEqual(
                _run_py(
                    COMPAT_CLI_PY,
                    "triage-bundle",
                    "--compat-report",
                    str(compat_ok),
                    "--hw-report",
                    str(sym_hw_in),
                ).returncode,
                2,
            )
            self.assertEqual(
                _run_py(
                    COMPAT_CLI_PY,
                    "triage-bundle",
                    "--compat-report",
                    str(compat_ok),
                    "--out-json",
                    str(sym_out),
                ).returncode,
                2,
            )
            self.assertEqual(
                _run_py(
                    COMPAT_CLI_PY,
                    "triage-bundle",
                    "--compat-report",
                    str(compat_ok),
                    "--out-md",
                    str(sym_out),
                ).returncode,
                2,
            )
            self.assertEqual(
                _run_py(
                    COMPAT_CLI_PY,
                    "triage-bundle",
                    "--compat-report",
                    str(compat_ok),
                    "--out-json",
                    trav_dev_null,
                ).returncode,
                2,
            )

            # Sentinel target must never be modified.
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP-ME")

    def test_triage_bundle_fails_closed_on_tampered_pii_and_telemetry_flags(self) -> None:
        syn_email = "leak" + ".person" + "@" + "example.net"
        with tempfile.TemporaryDirectory(prefix="wcos-sec-diag-tamper-") as td:
            root = Path(td)
            hw_ok = root / "hw-ok.json"
            compat_ok = root / "compat-ok.json"
            out_json = root / "should-not-exist.json"
            hw_env_args = _make_fake_hw_env(root / "fake-hw")
            self.assertEqual(_run_py(HW_REPORT_PY, *hw_env_args, "--out", str(hw_ok)).returncode, 0)
            self.assertEqual(
                _run_py(
                    COMPAT_REPORT_PY,
                    "preview",
                    "--app-id",
                    "7zip",
                    "--status",
                    "works",
                    "--write",
                    str(compat_ok),
                    "--opt-in",
                ).returncode,
                0,
            )

            # Tamper compat report with raw unredacted email.
            c_doc = json.loads(compat_ok.read_text(encoding="utf-8"))
            c_doc["comment"] = f"raw {syn_email}"
            compat_bad = root / "compat-bad.json"
            compat_bad.write_text(json.dumps(c_doc), encoding="utf-8")
            self.assertEqual(
                _run_py(
                    COMPAT_CLI_PY,
                    "triage-bundle",
                    "--compat-report",
                    str(compat_bad),
                    "--out-json",
                    str(out_json),
                ).returncode,
                2,
            )
            self.assertFalse(out_json.exists())

            # Tamper hw report with telemetry_enabled=True / pii_scrubbed=False.
            h_doc = json.loads(hw_ok.read_text(encoding="utf-8"))
            h_doc["telemetry_enabled"] = True
            h_doc["pii_scrubbed"] = False
            hw_bad = root / "hw-bad.json"
            hw_bad.write_text(json.dumps(h_doc), encoding="utf-8")
            self.assertEqual(
                _run_py(
                    COMPAT_CLI_PY,
                    "triage-bundle",
                    "--compat-report",
                    str(compat_ok),
                    "--hw-report",
                    str(hw_bad),
                    "--out-json",
                    str(out_json),
                ).returncode,
                2,
            )
            self.assertFalse(out_json.exists())

    def test_crosscheck_with_release_security_audit_check_host_env(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-sec-diag-audit-") as td:
            audit_out = Path(td) / "release-audit.json"
            res = _run_py(RELEASE_AUDIT_PY, "--check-host-env", "--out", str(audit_out))
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(stat.S_IMODE(audit_out.stat().st_mode), 0o600)
            doc = json.loads(audit_out.read_text(encoding="utf-8"))
            self.assertTrue(doc["passed"], doc)
            self.assertTrue(doc["checks"]["opt_in_reports_and_offline"]["passed"])
            self.assertTrue(doc["checks"]["release_privacy_parity"]["passed"])
            self.assertTrue(doc["checks"]["secret_leak_audit"]["passed"])
            he = doc["checks"]["host_security_env"]
            self.assertTrue(he["passed"], he)
            self.assertEqual(he["failing_checks"], [])
            self.assertEqual(he["host_env_preflight_net_imports"], [])


if __name__ == "__main__":
    unittest.main()
