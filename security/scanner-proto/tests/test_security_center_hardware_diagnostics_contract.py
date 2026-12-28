#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract for optional Security Center hardware security diagnostics."""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_DIR = REPO_ROOT / "security" / "scanner-proto"
STATUS_SCRIPT = PROTO_DIR / "security_center_status.py"
DOC_PATH = REPO_ROOT / "docs" / "security" / "SECURITY_CENTER_HARDWARE_DIAGNOSTICS.md"

_STATUS_MOD = None


def _load_status_module():
    global _STATUS_MOD
    if _STATUS_MOD is not None:
        return _STATUS_MOD
    spec = importlib.util.spec_from_file_location("_wcos_sc_hw_test_mod", STATUS_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    _STATUS_MOD = mod
    return mod


def _write_file(root: Path, rel: str, content: str) -> None:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def _make_hw_root(
    root: Path,
    *,
    aslr: str = "2\n",
    kptr: str = "2\n",
    ptrace: str = "1\n",
    lockdown: str = "none [integrity] confidentiality\n",
    vulns: dict[str, str] | None = None,
) -> Path:
    _write_file(root, "proc/sys/kernel/randomize_va_space", aslr)
    _write_file(root, "proc/sys/kernel/kptr_restrict", kptr)
    _write_file(root, "proc/sys/kernel/yama/ptrace_scope", ptrace)
    _write_file(root, "sys/kernel/security/lockdown", lockdown)
    cpu_vulns = (
        {"meltdown": "Not affected\n", "spectre_v2": "Mitigation: Enhanced / Automatic IBRS\n"}
        if vulns is None
        else vulns
    )
    for name, val in cpu_vulns.items():
        _write_file(root, f"sys/devices/system/cpu/vulnerabilities/{name}", val)
    return root


@contextlib.contextmanager
def _healthy_core(mod):
    with contextlib.ExitStack() as stack:
        for name, value in (
            ("summarize_protection", {"state": "ready", "degraded": False, "degraded_reason": ""}),
            ("summarize_definitions", {"status": "ok"}),
            ("summarize_quarantine", {"corrupt_count": 0}),
            ("summarize_behavioural_alerts", {"by_severity": {}}),
            ("summarize_exclusions", {"status": "ok"}),
        ):
            stack.enter_context(mock.patch.object(mod, name, return_value=value))
        yield


def _run_cli(args: list[str]) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", "-W", "error::ResourceWarning", str(STATUS_SCRIPT), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
        check=False,
    )


class TestSecurityCenterHardwareDiagnosticsContract(unittest.TestCase):
    def test_default_off_unchanged_and_does_not_load_system_check(self) -> None:
        mod = _load_status_module()
        with _healthy_core(mod), mock.patch.object(mod, "summarize_hardware_diagnostics") as m_hw:
            doc = mod.build_status(now_fn=lambda: 2000)
        m_hw.assert_not_called()
        self.assertEqual(doc["schema"], "wcos.security_center.status.v1")
        self.assertEqual(doc["overall"], "protected")
        self.assertEqual(doc["reasons"], [])
        self.assertNotIn("hardware_diagnostics", doc)

        proc = _run_cli([])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cli_doc = json.loads(proc.stdout)
        self.assertNotIn("hardware_diagnostics", cli_doc)
        self.assertFalse(any(r.startswith("hardware_diagnostics_") for r in cli_doc["reasons"]))

    def test_all_pass_synthetic_root_via_api_cli_and_output(self) -> None:
        mod = _load_status_module()
        with tempfile.TemporaryDirectory(prefix="wcos-sc-hw-pass-") as td:
            base = Path(td).resolve()
            hw_root = _make_hw_root(base / "hwroot")
            with _healthy_core(mod):
                baseline = mod.build_status(now_fn=lambda: 2000)
                with_hw = mod.build_status(
                    now_fn=lambda: 2000,
                    hardware_diagnostics=True,
                    hardware_root=hw_root,
                )
            hw = with_hw["hardware_diagnostics"]
            self.assertEqual(hw["schema"], "wcos.security_hardware_diagnostics.v1")
            self.assertEqual(hw["status"], "pass")
            self.assertEqual(hw["counts"], {"pass": 5, "warn": 0, "unknown": 0})
            self.assertEqual(len(hw["checks"]), 5)
            self.assertEqual(with_hw["overall"], baseline["overall"])
            self.assertEqual(with_hw["reasons"], baseline["reasons"])

            out_file = base / "published" / "status.json"
            out_file.parent.mkdir(parents=True, exist_ok=True)
            proc = _run_cli([
                "--hardware-diagnostics",
                "--hardware-root", str(hw_root),
                "--output", str(out_file),
            ])
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, "")
            published = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(published["hardware_diagnostics"], hw)

    def test_warn_and_unknown_synthetic_roots_flag_attention_without_degrading(self) -> None:
        mod = _load_status_module()
        with tempfile.TemporaryDirectory(prefix="wcos-sc-hw-states-") as td:
            base = Path(td).resolve()
            warn_root = _make_hw_root(
                base / "warnroot",
                lockdown="[none] integrity confidentiality\n",
                vulns={"meltdown": "Vulnerable\n"},
            )
            empty_root = base / "emptyroot"
            empty_root.mkdir()

            with _healthy_core(mod):
                warn_doc = mod.build_status(
                    now_fn=lambda: 2000,
                    hardware_diagnostics=True,
                    hardware_root=warn_root,
                )
                unk_doc = mod.build_status(
                    now_fn=lambda: 2000,
                    hardware_diagnostics=True,
                    hardware_root=empty_root,
                )

            self.assertEqual(warn_doc["hardware_diagnostics"]["status"], "warn")
            self.assertEqual(warn_doc["overall"], "attention")
            self.assertIn("hardware_diagnostics_warn", warn_doc["reasons"])

            self.assertEqual(unk_doc["hardware_diagnostics"]["status"], "unknown")
            self.assertEqual(unk_doc["hardware_diagnostics"]["counts"], {"pass": 0, "warn": 0, "unknown": 5})
            self.assertEqual(unk_doc["overall"], "attention")
            self.assertIn("hardware_diagnostics_unknown", unk_doc["reasons"])

    def test_validation_rejects_misuse_and_unsafe_paths(self) -> None:
        mod = _load_status_module()
        with self.assertRaises(ValueError):
            mod.build_status(hardware_diagnostics="yes")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            mod.build_status(hardware_root="/tmp")

        proc = _run_cli(["--hardware-root", "/tmp"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--hardware-root requires --hardware-diagnostics", proc.stderr)

        with tempfile.TemporaryDirectory(prefix="wcos-sc-hw-unsafe-") as td:
            base = Path(td).resolve()
            real_root = _make_hw_root(base / "real")
            link_root = base / "link"
            link_root.symlink_to(real_root)
            with self.assertRaises(ValueError):
                mod.build_status(hardware_diagnostics=True, hardware_root=link_root)

            proc_link = _run_cli(["--hardware-diagnostics", "--hardware-root", str(link_root)])
            self.assertEqual(proc_link.returncode, 2)

            proc_out = _run_cli([
                "--hardware-diagnostics",
                "--hardware-root", str(real_root),
                "--output", str(real_root / "status.json"),
            ])
            self.assertEqual(proc_out.returncode, 2)

    def test_sanitizer_fails_closed_and_strips_extra_fields(self) -> None:
        mod = _load_status_module()
        valid = {
            "schema": "wcos.security_hardware_diagnostics.v1",
            "status": "pass",
            "extra_top": "strip-me",
            "checks": [
                {"id": "address_space_randomization", "status": "pass", "value": "full", "extra": 1},
                {"id": "kernel_pointer_restriction", "status": "pass", "value": "hidden"},
                {"id": "ptrace_restriction", "status": "pass", "value": "restricted"},
                {"id": "kernel_lockdown", "status": "pass", "value": "integrity"},
                {
                    "id": "cpu_vulnerabilities",
                    "status": "pass",
                    "value": "mitigated",
                    "vulnerabilities": [{"name": "meltdown", "state": "mitigated", "raw": "drop"}],
                    "unrecognized_count": 0,
                },
            ],
            "counts": {"pass": 5, "warn": 0, "unknown": 0},
        }
        cleaned = mod._sanitize_hardware_diagnostics(valid)
        self.assertEqual(cleaned["status"], "pass")
        self.assertNotIn("extra_top", cleaned)
        self.assertNotIn("extra", cleaned["checks"][0])
        self.assertNotIn("raw", cleaned["checks"][4]["vulnerabilities"][0])

        for bad in (
            "not-a-dict",
            {**valid, "schema": "wrong"},
            {**valid, "status": "warn"},
            {**valid, "counts": {"pass": 4, "warn": 1, "unknown": 0}},
            {**valid, "checks": valid["checks"][:-1]},
            {
                **valid,
                "checks": [
                    *valid["checks"][:-1],
                    {
                        "id": "cpu_vulnerabilities",
                        "status": "pass",
                        "value": "mitigated",
                        "vulnerabilities": [{"name": "invented_vuln", "state": "mitigated"}],
                        "unrecognized_count": 0,
                    },
                ],
            },
        ):
            res = mod._sanitize_hardware_diagnostics(bad)
            self.assertEqual(res["status"], "unknown")
            self.assertEqual(res["reason"], "diagnostic_unavailable")
            self.assertEqual(res["checks"], [])

    def test_missing_module_returns_hardware_module_unavailable(self) -> None:
        mod = _load_status_module()
        with tempfile.TemporaryDirectory(prefix="wcos-sc-hw-nomod-") as td:
            with mock.patch.object(mod, "PROTO_DIR", td):
                res = mod.summarize_hardware_diagnostics()
        self.assertEqual(res["status"], "unknown")
        self.assertEqual(res["reason"], "hardware_module_unavailable")
        self.assertEqual(res["counts"], {"pass": 0, "warn": 0, "unknown": 0})

    def test_oversized_desktop_fallback_retains_hardware_diagnostics(self) -> None:
        mod = _load_status_module()
        with tempfile.TemporaryDirectory(prefix="wcos-sc-hw-fb-") as td:
            warn_root = _make_hw_root(
                Path(td).resolve() / "warnroot",
                lockdown="[none] integrity confidentiality\n",
            )
            with _healthy_core(mod):
                doc = mod.build_status(
                    now_fn=lambda: 2000,
                    hardware_diagnostics=True,
                    hardware_root=warn_root,
                )
            doc["behavioural_alerts"]["recent"] = [{"id": "a", "detail": "x" * 1024} for _ in range(400)]
            raw = mod._bounded_desktop_status(doc, pretty=False)
            fb = json.loads(raw.decode("utf-8"))
            self.assertIn("hardware_diagnostics", fb)
            self.assertEqual(fb["hardware_diagnostics"]["status"], "warn")
            self.assertIn("hardware_diagnostics_warn", fb["reasons"])

    def test_live_host_cli_smoke_and_doc_exists(self) -> None:
        self.assertTrue(DOC_PATH.is_file(), f"Missing doc: {DOC_PATH}")
        proc = _run_cli(["--hardware-diagnostics"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        doc = json.loads(proc.stdout)
        hw = doc["hardware_diagnostics"]
        self.assertEqual(hw["schema"], "wcos.security_hardware_diagnostics.v1")
        self.assertIn(hw["status"], {"pass", "warn", "unknown"})
        self.assertEqual(len(hw["checks"]), 5)
        self.assertEqual(sum(hw["counts"].values()), 5)


if __name__ == "__main__":
    unittest.main()
