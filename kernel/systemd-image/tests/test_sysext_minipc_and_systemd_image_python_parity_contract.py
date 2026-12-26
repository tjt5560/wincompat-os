#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract test for kernel/sysext/, kernel/minipc/, and systemd-image Python tools.

Locks offline invariants for:
  - kernel/sysext/
  - kernel/minipc/
  - kernel/systemd-image/{build_manifest.py,stage_firmware.py,set_status_gids.py}

Zero network, zero QEMU, zero PYTHONPATH.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCOPE_PATHS = (
    "kernel/sysext",
    "kernel/minipc",
    "kernel/systemd-image/build_manifest.py",
    "kernel/systemd-image/stage_firmware.py",
    "kernel/systemd-image/set_status_gids.py",
)
MIT_ALLOWED = {"kernel/systemd-image/build_manifest.py"}
NET_MODULES = {
    "urllib",
    "http",
    "requests",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
    "httpx",
    "aiohttp",
}
FORBIDDEN_HOST_TOKENS = (
    "/home/" + "box",
    "/cursor/" + "stores/",
    "/workspace/" + "wincompat-os",
)


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestSysextMinipcAndSystemdImagePythonParityContract(unittest.TestCase):
    def _tracked_files(self) -> list[str]:
        out = subprocess.check_output(
            ["git", "-C", str(REPO_ROOT), "ls-files", "--", *SCOPE_PATHS],
            text=True,
        )
        return [ln.strip() for ln in out.splitlines() if ln.strip()]

    def test_tracked_files_spdx_exec_modes_syntax_and_zero_net_or_host_path(self) -> None:
        files = self._tracked_files()
        self.assertGreaterEqual(len(files), 20)

        for rel in files:
            path = REPO_ROOT / rel
            text = path.read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:10])
            first = text.splitlines()[0] if text.splitlines() else ""
            mode = stat.S_IMODE(path.stat().st_mode)

            if rel in MIT_ALLOWED:
                self.assertIn("SPDX-License-Identifier: MIT", head, rel)
            else:
                self.assertIn("SPDX-License-Identifier: MPL-2.0", head, rel)

            if first.startswith("#!"):
                self.assertTrue(bool(mode & 0o111), f"{rel} has shebang but mode {oct(mode)}")

            for tok in FORBIDDEN_HOST_TOKENS:
                self.assertNotIn(tok, text, f"forbidden host path token in {rel}")

            if rel.endswith(".py"):
                tree = ast.parse(text, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            self.assertNotIn(alias.name.split(".")[0], NET_MODULES, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".")[0], NET_MODULES, rel)

            if rel.endswith(".sh") or (first.startswith("#!") and ("bash" in first or "/sh" in first)):
                shell = "bash" if "bash" in first else "sh"
                rc = subprocess.run([shell, "-n", str(path)], capture_output=True, text=True, check=False)
                self.assertEqual(rc.returncode, 0, f"{shell} -n failed for {rel}: {rc.stderr}")

    def test_build_manifest_and_stage_firmware_deterministic_invariants(self) -> None:
        env = _clean_env()
        bm_path = REPO_ROOT / "kernel/systemd-image/build_manifest.py"
        sf_path = REPO_ROOT / "kernel/systemd-image/stage_firmware.py"
        pins_path = REPO_ROOT / "kernel/systemd-image/desktop/shell-handoff.pins.json"

        for script in (bm_path, sf_path):
            rc = subprocess.run(
                [sys.executable, str(script), "--help"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(rc.returncode, 0, f"--help failed for {script.name}: {rc.stderr}")

        bm = _load_module("wcos_build_manifest_audit", bm_path)
        pins = bm.load_pins(pins_path)
        self.assertEqual(pins["schema_version"], 1)
        self.assertTrue(pins["shell_rev"])
        for key in ("wcos-shell", "wcos-explorer"):
            self.assertEqual(len(pins[key]["sha256"]), 64)
            self.assertGreater(pins[key]["size_bytes"], 0)

        sample = {"z": 1, "a": {"b": 2, "a": 3}}
        s1 = bm.serialize_manifest(sample)
        s2 = bm.serialize_manifest(sample)
        self.assertEqual(s1, s2)
        self.assertLess(s1.index('"a"'), s1.index('"z"'))

        sf = _load_module("wcos_stage_firmware_audit", sf_path)
        self.assertEqual(sf.SCHEMA_VERSION, "wcos-firmware-bundle-v1")
        self.assertEqual(sf.REQUIRED_CATEGORIES, ("gpu", "wifi", "bluetooth", "sof_audio"))
        with self.assertRaises(ValueError):
            sf._validate_relpath("../escape.bin", "blob")
        with self.assertRaises(ValueError):
            sf._validate_relpath("/etc/passwd", "blob")

    def test_set_status_gids_deterministic_rootfs_roundtrip_and_fail_closed(self) -> None:
        env = _clean_env()
        script = REPO_ROOT / "kernel/systemd-image/set_status_gids.py"

        with tempfile.TemporaryDirectory(prefix="wcos-gids-") as td:
            rootfs = Path(td)
            (rootfs / "etc/wcos/security").mkdir(parents=True)
            (rootfs / "etc/group").write_text(
                "root:x:0:\nwcos-users:x:990:wcos-user\nwcos-app:x:991:\n",
                encoding="utf-8",
            )
            (rootfs / "etc/passwd").write_text(
                "root:x:0:0:root:/root:/bin/sh\nwcos-user:x:1000:1000::/home/wcos-user:/bin/sh\nwcos-app:x:991:991::/:/usr/sbin/nologin\n",
                encoding="utf-8",
            )
            broker_json = rootfs / "etc/wcos/security/broker.json"
            broker_json.write_text(json.dumps({"status_gids": []}) + "\n", encoding="utf-8")

            ok = subprocess.run(
                [sys.executable, str(script), str(rootfs)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, f"set_status_gids failed: {ok.stderr}")
            updated = json.loads(broker_json.read_text(encoding="utf-8"))
            self.assertEqual(updated["status_gids"], [990])

            # Fail closed if wcos-app is erroneously placed in wcos-users.
            (rootfs / "etc/group").write_text(
                "root:x:0:\nwcos-users:x:990:wcos-user,wcos-app\nwcos-app:x:991:\n",
                encoding="utf-8",
            )
            bad = subprocess.run(
                [sys.executable, str(script), str(rootfs)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad.returncode, 0, "must fail closed when wcos-app is in wcos-users")


if __name__ == "__main__":
    unittest.main()
