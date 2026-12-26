#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline fail-closed /root PII scrubbing contract for 11 security modules.

Covers:
  - live_usb_trust.py
  - offline_bundle.py
  - privacy_indicators.py
  - security_center_status.py
  - security_system_check.py
  - phase5_security_verify.py
  - release_security_audit.py
  - release_security_preflight.py
  - secret_leak_audit.py
  - security_env_preflight.py
  - wcos_dbus.py

Runs standalone under HOME=/nonexistent with zero PYTHONPATH and temp dirs only.
"""

from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROTO_DIR = Path(__file__).resolve().parent.parent

TARGET_MODULES: tuple[tuple[str, int], ...] = (
    ("live_usb_trust", 0o755),
    ("offline_bundle", 0o755),
    ("privacy_indicators", 0o755),
    ("security_center_status", 0o755),
    ("security_system_check", 0o755),
    ("phase5_security_verify", 0o755),
    ("release_security_audit", 0o755),
    ("release_security_preflight", 0o755),
    ("secret_leak_audit", 0o755),
    ("security_env_preflight", 0o755),
    ("wcos_dbus", 0o644),
)


def _load_module(name: str):
    if str(PROTO_DIR) not in sys.path:
        sys.path.insert(0, str(PROTO_DIR))
    path = PROTO_DIR / f"{name}.py"
    mod_key = f"_contract_{name}"
    spec = importlib.util.spec_from_file_location(mod_key, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_key] = mod
    spec.loader.exec_module(mod)
    return mod


def _synthetic_cases() -> list[tuple[str, tuple[str, ...]]]:
    rt = "/" + "ro" + "ot"
    rt_up = "/" + "RO" + "OT"
    rt_mix = "/" + "Ro" + "ot"
    hm = "/" + "ho" + "me/" + "al" + "ice"
    us = "/" + "Us" + "ers/" + "bo" + "b"
    win_bs = "C:" + "\\" + "Us" + "ers" + "\\" + "al" + "ice"
    win_fs = "C:" + "/" + "Us" + "ers" + "/" + "bo" + "b"
    return [
        (f"cannot read {rt}", (rt,)),
        (f"cannot read {rt}/", (rt,)),
        (f"cannot read {rt}/secret.key: denied", (rt, "secret.key")),
        (f"bad dir {rt_up}", (rt_up,)),
        (f"bad dir {rt_up}/Admin/token.txt", (rt_up, "Admin")),
        (f"refused '{rt_mix}/notes.txt'", (rt_mix, "notes.txt")),
        (f"refused {hm}/doc.txt", ("al" + "ice",)),
        (f"refused {us}/key.pem", ("bo" + "b",)),
        (f"refused {win_bs}\\AppData", ("al" + "ice",)),
        (f"refused {win_fs}/file.bin", ("bo" + "b",)),
    ]


class TrustBundleIndicatorsAuditAndDbusRootPiiContractTests(unittest.TestCase):
    def test_all_eleven_modules_scrub_root_case_insensitively_and_keep_modes(self) -> None:
        cases = _synthetic_cases()
        non_root_path = "/" + "ro" + "otfs/etc/fstab"

        for mod_name, expected_mode in TARGET_MODULES:
            path = PROTO_DIR / f"{mod_name}.py"
            actual_mode = stat.S_IMODE(path.stat().st_mode)
            self.assertEqual(
                actual_mode,
                expected_mode,
                f"{mod_name}.py mode drifted: {oct(actual_mode)} != {oct(expected_mode)}",
            )

            mod = _load_module(mod_name)
            scrub = getattr(mod, "_scrub_user_path")
            for raw, forbidden in cases:
                out = scrub(raw)
                for tok in forbidden:
                    self.assertNotIn(
                        tok.lower(),
                        out.lower(),
                        f"{mod_name}._scrub_user_path leaked {tok!r} in {out!r}",
                    )
            self.assertEqual(
                scrub(non_root_path),
                non_root_path,
                f"{mod_name}._scrub_user_path mangled non-root path {non_root_path!r}",
            )

        pi = _load_module("privacy_indicators")
        rt = "/" + "ro" + "ot"
        rt_up = "/" + "RO" + "OT"
        win_fs = "C:" + "/" + "Us" + "ers" + "/" + "al" + "ice"
        for label in (f"app {rt}", f"app {rt_up}/secret", f"app {win_fs}/bin"):
            cleaned = pi.sanitize_app_label(label)
            self.assertNotIn(rt, cleaned.lower(), f"sanitize_app_label leaked root in {cleaned!r}")
            self.assertNotIn("al" + "ice", cleaned.lower(), f"sanitize_app_label leaked user in {cleaned!r}")

    def test_cli_fail_closed_scrubs_root_paths_under_nonexistent_home(self) -> None:
        rt_path = "/" + "RO" + "OT" + "/nonexistent-wcos-target"
        rt_bare = "/" + "ro" + "ot"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": "/nonexistent",
            "LC_ALL": "C",
        }
        with tempfile.TemporaryDirectory() as td:
            cli_invocations: list[tuple[str, list[str]]] = [
                ("live_usb_trust.py", ["redact-log", "--in", rt_path, "--out", os.path.join(td, "out.log")]),
                ("offline_bundle.py", ["verify", "--bundle", rt_path]),
                ("privacy_indicators.py", ["status", "--state", rt_path]),
                ("security_center_status.py", ["--broker-status", rt_path + "/../../bad"]),
                ("security_system_check.py", ["--rules", rt_path + "/../bad"]),
                ("phase5_security_verify.py", ["verify-iso", "--iso", rt_path]),
                ("release_security_audit.py", ["--repo-root", rt_path]),
                ("release_security_preflight.py", ["--repo-root", rt_path]),
                ("secret_leak_audit.py", ["--repo-root", rt_path]),
                ("security_env_preflight.py", ["--repo-root", rt_path]),
            ]
            for script, args in cli_invocations:
                proc = subprocess.run(
                    [sys.executable, str(PROTO_DIR / script), *args],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{script} unexpectedly succeeded on {rt_path}")
                combined = (proc.stdout + "\n" + proc.stderr).lower()
                self.assertNotIn(
                    rt_bare,
                    combined,
                    f"{script} leaked raw root path in output: {combined!r}",
                )


if __name__ == "__main__":
    unittest.main()
