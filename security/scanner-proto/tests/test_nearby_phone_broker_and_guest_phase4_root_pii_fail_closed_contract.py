#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline fail-closed /root PII scrubbing contract for 5 security modules.

Covers:
  - security/scanner-proto/nearby_drop.py
  - security/scanner-proto/phone_link.py
  - security/scanner-proto/wcos_broker.py
  - security/scanner-proto/guest_phase4_exits/guest_phase4_exit3.py
  - security/scanner-proto/guest_phase4_exits/guest_phase4_exits.py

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

TARGET_MODULES: tuple[tuple[str, Path, int], ...] = (
    ("nearby_drop", PROTO_DIR / "nearby_drop.py", 0o755),
    ("phone_link", PROTO_DIR / "phone_link.py", 0o755),
    ("wcos_broker", PROTO_DIR / "wcos_broker.py", 0o644),
    ("guest_phase4_exit3", PROTO_DIR / "guest_phase4_exits" / "guest_phase4_exit3.py", 0o755),
    ("guest_phase4_exits", PROTO_DIR / "guest_phase4_exits" / "guest_phase4_exits.py", 0o755),
)


def _load_module(name: str, path: Path):
    for d in (str(PROTO_DIR), str(path.parent)):
        if d not in sys.path:
            sys.path.insert(0, d)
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
        (f"cannot read {rt} now", (rt,)),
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


class NearbyPhoneBrokerAndGuestPhase4RootPiiContractTests(unittest.TestCase):
    def test_all_five_modules_scrub_root_case_insensitively_and_preserve_rootfs(self) -> None:
        cases = _synthetic_cases()
        non_root_path = "/" + "ro" + "otfs/etc/fstab"

        for mod_name, path, expected_mode in TARGET_MODULES:
            actual_mode = stat.S_IMODE(path.stat().st_mode)
            self.assertEqual(
                actual_mode,
                expected_mode,
                f"{path.name} mode drifted: {oct(actual_mode)} != {oct(expected_mode)}",
            )

            mod = _load_module(mod_name, path)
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

    def test_cli_fail_closed_scrubs_root_paths_under_nonexistent_home(self) -> None:
        rt_path = "/" + "RO" + "OT" + "/nonexistent-wcos-target"
        rt_bare = "/" + "ro" + "ot"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": "/nonexistent",
            "LC_ALL": "C",
        }
        with tempfile.TemporaryDirectory() as td:
            cli_invocations: list[tuple[Path, list[str]]] = [
                (PROTO_DIR / "nearby_drop.py", ["inspect-bundle", rt_path]),
                (PROTO_DIR / "phone_link.py", ["inspect-session", rt_path]),
                (PROTO_DIR / "guest_phase4_exits" / "guest_phase4_exit3.py", ["--host-selftest", "--fixtures", rt_path]),
                (PROTO_DIR / "guest_phase4_exits" / "guest_phase4_exits.py", ["--fixtures", rt_path]),
            ]
            for script, args in cli_invocations:
                proc = subprocess.run(
                    [sys.executable, str(script), *args],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(proc.returncode, 0, f"{script.name} unexpectedly succeeded on {rt_path}")
                combined = (proc.stdout + "\n" + proc.stderr).lower()
                self.assertNotIn(
                    rt_bare,
                    combined,
                    f"{script.name} leaked raw root path in output: {combined!r}",
                )


if __name__ == "__main__":
    unittest.main()
