#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline parity & SPDX contract for kernel/systemd-image subdirs, .gitignore, pins JSON, and udev rules."""

from __future__ import annotations

import ast
import json
import os
import py_compile
import re
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SI_DIR = REPO_ROOT / "kernel/systemd-image"
FORBIDDEN_PY_NET = frozenset({
    "urllib",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "http",
    "ftplib",
    "smtplib",
    "socket",
})
HOST_BOX_RE = re.compile(r"/home/" + r"box\b")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REV_RE = re.compile(r"^[0-9a-f]{7,40}$")


def _tracked_files() -> list[str]:
    res = subprocess.run(
        [
            "git",
            "ls-files",
            "kernel/systemd-image/.gitignore",
            "kernel/systemd-image/desktop/",
            "kernel/systemd-image/guest/",
            "kernel/systemd-image/udev/",
            "kernel/systemd-image/wine/",
            "kernel/systemd-image/open-hook-compare/",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    return [f for f in res.stdout.splitlines() if f]


class TestSystemdImageSubdirsPinsJsonAndUdevParityContract(unittest.TestCase):
    def test_all_tracked_files_spdx_modes_syntax_and_zero_net_or_host_path(self) -> None:
        files = _tracked_files()
        self.assertGreaterEqual(len(files), 49)

        for rel in files:
            p = REPO_ROOT / rel
            txt = p.read_text(encoding="utf-8", errors="replace")
            self.assertIsNone(HOST_BOX_RE.search(txt), f"{rel}: leaked host path")
            if not rel.endswith(".json"):
                self.assertIn("SPDX-License-Identifier:", txt[:250], f"{rel}: missing SPDX")
            if txt.startswith("#!"):
                self.assertTrue(os.access(p, os.X_OK), f"{rel}: shebang file must be 0755")

            if rel.endswith(".py"):
                py_compile.compile(str(p), doraise=True)
                tree = ast.parse(txt, filename=rel)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for a in node.names:
                            self.assertNotIn(a.name.split(".", 1)[0], FORBIDDEN_PY_NET, rel)
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        self.assertNotIn(node.module.split(".", 1)[0], FORBIDDEN_PY_NET, rel)
            elif rel.endswith(".sh") or (
                txt.startswith("#!") and ("/sh" in txt.splitlines()[0] or "bash" in txt.splitlines()[0])
            ):
                shell_bin = "bash" if "bash" in txt.splitlines()[0] else "sh"
                r = subprocess.run([shell_bin, "-n", str(p)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{rel}: {shell_bin} -n failed: {r.stderr}")

    def test_shell_handoff_pins_json_schema_and_pin_parity(self) -> None:
        pins_path = SI_DIR / "desktop/shell-handoff.pins.json"
        data = json.loads(pins_path.read_text(encoding="utf-8"))
        self.assertEqual(data.get("schema_version"), 1)
        shell_rev = data.get("shell_rev", "")
        self.assertRegex(shell_rev, REV_RE)

        for key in ("wcos-shell", "wcos-explorer"):
            entry = data.get(key)
            self.assertIsInstance(entry, dict, f"missing {key} pin entry")
            fname = entry.get("filename", "")
            self.assertTrue(fname.startswith(f"{key}-"), f"{key}: unexpected filename {fname}")
            self.assertRegex(entry.get("sha256", ""), SHA256_RE, f"{key}: invalid sha256")
            size_bytes = entry.get("size_bytes")
            self.assertIsInstance(size_bytes, int)
            self.assertGreater(size_bytes, 0)

        self.assertTrue(
            data["wcos-shell"]["filename"].endswith(f"-{shell_rev}"),
            "wcos-shell filename must match shell_rev",
        )

        self.assertIn("shell-handoff.pins.json", (SI_DIR / "build-image.sh").read_text(encoding="utf-8"))
        self.assertIn("shell-handoff.pins.json", (SI_DIR / "build_manifest.py").read_text(encoding="utf-8"))

    def test_udev_gaming_hid_rules_least_privilege_hygiene(self) -> None:
        rules_path = SI_DIR / "udev/70-wcos-gaming-hid.rules"
        txt = rules_path.read_text(encoding="utf-8")
        self.assertIn("# SPDX-License-Identifier: MPL-2.0", txt[:200])
        active_rules = [
            ln.strip()
            for ln in txt.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertGreaterEqual(len(active_rules), 10)
        for rule in active_rules:
            self.assertIn('MODE="0660"', rule, f"rule missing MODE=0660: {rule}")
            self.assertIn('TAG+="uaccess"', rule, f"rule missing TAG+=uaccess: {rule}")
            self.assertNotIn("0666", rule, f"world-writable rule forbidden: {rule}")
            self.assertNotIn("RUN+", rule, f"RUN+= shell hook forbidden: {rule}")
            self.assertNotIn("uinput", rule, f"/dev/uinput must not be opened in udev rules: {rule}")


if __name__ == "__main__":
    unittest.main()
