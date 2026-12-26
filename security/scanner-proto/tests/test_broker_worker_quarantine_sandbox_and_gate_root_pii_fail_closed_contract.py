#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed /root PII scrubbing & negative contract test for:
  - security/scanner-proto/event_consumer.py
  - security/scanner-proto/ipc.py
  - security/scanner-proto/engine_worker.py
  - security/scanner-proto/guest_session.py
  - security/scanner-proto/license_inventory.py
  - security/scanner-proto/quarantine.py
  - security/scanner-proto/sandbox.py
  - security/scanner-proto/precompiled_rules.py
  - security/scanner-proto/wcos_open_gate.py

Runs with HOME=/nonexistent, zero PYTHONPATH, temp dirs only, zero network/QEMU.
"""
from __future__ import annotations

import importlib.util
import os
import pathlib
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
PROTO_DIR = HERE.parent

TARGET_FILES = (
    ("event_consumer", PROTO_DIR / "event_consumer.py", 0o644),
    ("ipc", PROTO_DIR / "ipc.py", 0o644),
    ("engine_worker", PROTO_DIR / "engine_worker.py", 0o644),
    ("guest_session", PROTO_DIR / "guest_session.py", 0o755),
    ("license_inventory", PROTO_DIR / "license_inventory.py", 0o755),
    ("quarantine", PROTO_DIR / "quarantine.py", 0o644),
    ("sandbox", PROTO_DIR / "sandbox.py", 0o644),
    ("precompiled_rules", PROTO_DIR / "precompiled_rules.py", 0o755),
    ("wcos_open_gate", PROTO_DIR / "wcos_open_gate.py", 0o755),
)


def _load_mod(name: str, path: pathlib.Path):
    if str(PROTO_DIR) not in sys.path:
        sys.path.insert(0, str(PROTO_DIR))
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _clean_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": "/nonexistent",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _synth_samples() -> tuple[str, ...]:
    u = "al" + "ice"
    return (
        "/ro" + "ot",
        "/RO" + "OT",
        "/ro" + "ot/" + u + "/secret.dat",
        "/RO" + "OT/" + u + "/secret.dat",
        "/ho" + "me/" + u + "/secret.dat",
        "/Ho" + "me/" + u + "/secret.dat",
        "/Us" + "ers/" + u + "/secret.dat",
        "/us" + "ers/" + u + "/secret.dat",
        "C:\\Us" + "ers\\" + u + "\\secret.dat",
        "C:/Us" + "ers/" + u + "/secret.dat",
        "c:/us" + "ers/" + u + "/secret.dat",
    )


class TestAllNineModulesRootPiiScrubbing(unittest.TestCase):
    def test_root_and_user_paths_scrubbed_case_insensitively(self) -> None:
        u = "al" + "ice"
        samples = _synth_samples()
        for mod_name, path, expected_mode in TARGET_FILES:
            with self.subTest(module=mod_name):
                self.assertEqual(stat.S_IMODE(os.lstat(str(path)).st_mode), expected_mode)
                mod = _load_mod(f"root_pii_{mod_name}", path)
                scrub = getattr(mod, "_scrub_user_path")
                for sample in samples:
                    out = scrub(f"failed opening {sample} (errno=13)")
                    self.assertNotIn(u, out.lower(), f"{mod_name} leaked user for {sample!r}: {out!r}")
                    self.assertNotIn("/ro" + "ot", out.lower(), f"{mod_name} leaked /root for {sample!r}: {out!r}")


class TestCliFailClosedRootScrubbing(unittest.TestCase):
    def test_cli_errors_fail_closed_and_scrub_root_paths(self) -> None:
        u = "al" + "ice"
        root_bad = "/ro" + "ot/" + u + "/../missing.dat"
        with tempfile.TemporaryDirectory(prefix="wcos-rootpii-neg-") as tmp:
            td = pathlib.Path(tmp)
            reg = td / "reg.bin"
            reg.write_bytes(b"hello")
            sym = td / "sym.bin"
            sym.symlink_to(reg)

            cli_invocations = (
                (PROTO_DIR / "license_inventory.py", ["--repo-root", root_bad]),
                (PROTO_DIR / "license_inventory.py", ["--repo-root", str(sym)]),
                (PROTO_DIR / "precompiled_rules.py", ["compile", "--rules-dir", root_bad, "--out", str(td / "out.yarc")]),
                (PROTO_DIR / "wcos_open_gate.py", ["run", "--config", root_bad]),
                (PROTO_DIR / "wcos_open_gate.py", ["run", "--config", str(sym)]),
            )
            for script, argv in cli_invocations:
                with self.subTest(script=script.name, argv=argv):
                    cp = subprocess.run(
                        [sys.executable, str(script), *argv],
                        env=_clean_env(),
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertNotEqual(cp.returncode, 0, f"expected non-zero for {script.name} {argv}")
                    self.assertNotIn("Traceback", cp.stderr)
                    self.assertNotIn(u, cp.stderr.lower())
                    self.assertNotIn("/ro" + "ot", cp.stderr.lower())


if __name__ == "__main__":
    unittest.main()
