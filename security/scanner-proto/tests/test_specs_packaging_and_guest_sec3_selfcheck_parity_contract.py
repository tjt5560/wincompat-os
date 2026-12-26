#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract test: security/{M1_SPEC.md,M2_M4_ROADMAP.md} and
security/scanner-proto/{install-extras.sh,packaging.json,guest/sec3-units/,
guest/selfcheck-units/} SPDX, modes, shell/Python/JSON cleanliness, DN-0005
open_gate default-off packaging parity, test-only systemd unit invariants,
and zero host-path/PII hygiene.
"""

from __future__ import annotations

import ast
import configparser
import json
import py_compile
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTO_ROOT = REPO_ROOT / "security/scanner-proto"

FORBIDDEN_PY_NET = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "httpx",
        "aiohttp",
        "ftplib",
        "smtplib",
        "ssl",
        "xmlrpc",
    }
)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]*)?\)")


def _strict_json_loads(text: str) -> object:
    def _no_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k}")
            out[k] = v
        return out

    return json.loads(text, object_pairs_hook=_no_dups)


def _tracked_scope() -> list[str]:
    out = subprocess.check_output(
        [
            "git",
            "-C",
            str(REPO_ROOT),
            "ls-files",
            "security/M1_SPEC.md",
            "security/M2_M4_ROADMAP.md",
            "security/scanner-proto/install-extras.sh",
            "security/scanner-proto/packaging.json",
            "security/scanner-proto/guest/sec3-units/",
            "security/scanner-proto/guest/selfcheck-units/",
        ],
        text=True,
    )
    return [line for line in out.splitlines() if line]


class TestSpecsPackagingAndGuestSec3SelfcheckParityContract(unittest.TestCase):
    def test_all_8_files_spdx_modes_syntax_and_zero_host_paths(self) -> None:
        files = _tracked_scope()
        self.assertGreaterEqual(len(files), 8)
        host_token = "/home/" + "box"

        with tempfile.TemporaryDirectory() as tmpdir:
            for rel in files:
                path = REPO_ROOT / rel
                self.assertTrue(path.is_file(), f"missing file: {rel}")
                text = path.read_text(encoding="utf-8")
                self.assertNotIn(host_token, text, f"host path leaked in {rel}")

                mode = path.stat().st_mode & 0o777
                if text.startswith("#!"):
                    self.assertEqual(mode, 0o755, f"shebang script {rel} has mode {oct(mode)}")
                else:
                    self.assertEqual(mode, 0o644, f"non-shebang file {rel} has mode {oct(mode)}")

                if rel.endswith(".json"):
                    _strict_json_loads(text)
                    continue

                head = text[:512]
                self.assertTrue(
                    "SPDX-License-Identifier: MPL-2.0" in head
                    or "SPDX-License-Identifier: MIT" in head,
                    f"missing MPL-2.0/MIT SPDX header in {rel}",
                )

                if rel.endswith(".md"):
                    top = text.splitlines()[:5]
                    self.assertTrue(any(ln.startswith("# ") for ln in top), f"{rel} missing top # heading")
                    self.assertTrue(any("<!-- SPDX-License-Identifier: MPL-2.0 -->" in ln for ln in top))
                    for target in MD_LINK_RE.findall(text):
                        if target.startswith(("http://", "https://", "mailto:")):
                            continue
                        resolved = (path.parent / target).resolve()
                        self.assertTrue(resolved.exists(), f"broken relative link in {rel}: {target}")
                elif text.startswith("#!/usr/bin/env python3") or text.startswith("#!/usr/bin/python3"):
                    tree = ast.parse(text, filename=str(path))
                    imported: set[str] = set()
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Import):
                            for alias in node.names:
                                imported.add(alias.name.split(".")[0])
                        elif isinstance(node, ast.ImportFrom) and node.module:
                            imported.add(node.module.split(".")[0])
                    self.assertEqual(imported & FORBIDDEN_PY_NET, set(), f"network import in {rel}")
                    out_pyc = Path(tmpdir) / (rel.replace("/", "_") + ".pyc")
                    py_compile.compile(str(path), cfile=str(out_pyc), doraise=True)
                elif text.startswith("#!/bin/sh") or text.startswith("#!/usr/bin/env bash") or rel.endswith(".sh"):
                    shell_bin = "bash" if "bash" in text.splitlines()[0] else "sh"
                    proc = subprocess.run([shell_bin, "-n", str(path)], capture_output=True, text=True, check=False)
                    self.assertEqual(proc.returncode, 0, f"{shell_bin} -n failed on {rel}: {proc.stderr}")

    def test_packaging_json_files_exist_and_dn0005_open_gate_disabled_by_default(self) -> None:
        data = _strict_json_loads((PROTO_ROOT / "packaging.json").read_text(encoding="utf-8"))
        assert isinstance(data, dict)
        self.assertEqual(data["schema"], 1)
        comps = data["components"]
        assert isinstance(comps, dict)

        open_gate = comps["open_gate"]
        self.assertIs(open_gate["enabled_by_default"], False)
        self.assertEqual(open_gate["enable_units"], [])

        for comp_name, comp in comps.items():
            for entry in comp["files"]:
                src = PROTO_ROOT / entry["src"]
                self.assertTrue(src.is_file(), f"packaging.json {comp_name} missing src: {entry['src']}")
                self.assertTrue(entry["dest"].startswith("/"), f"non-absolute dest: {entry['dest']}")
                self.assertRegex(entry["mode"], r"^0[0-7]{3}$")

    def test_guest_sec3_and_selfcheck_units_are_test_only_oneshot_with_tracked_entrypoints(self) -> None:
        expected = [
            (
                "security/scanner-proto/guest/sec3-units/etc/systemd/system/wcos-sec3.service",
                "security/scanner-proto/guest/sec3-units/usr/local/sbin/wcos-sec3",
                "/usr/local/sbin/wcos-sec3",
            ),
            (
                "security/scanner-proto/guest/selfcheck-units/etc/systemd/system/wcos-selfcheck-time.service",
                "security/scanner-proto/guest/selfcheck-units/usr/local/sbin/wcos-selfcheck-time",
                "/usr/local/sbin/wcos-selfcheck-time",
            ),
        ]
        for unit_rel, bin_rel, sbin_path in expected:
            cfg = configparser.ConfigParser(interpolation=None, strict=False)
            cfg.read_string((REPO_ROOT / unit_rel).read_text(encoding="utf-8"))
            self.assertIn("test-only, injected with --extra-units", cfg.get("Unit", "Description"))
            self.assertEqual(cfg.get("Unit", "Before"), "wcos-selftest.service")
            self.assertEqual(cfg.get("Service", "Type"), "oneshot")
            self.assertEqual(cfg.get("Service", "StandardOutput"), "journal+console")
            self.assertEqual(cfg.get("Service", "StandardError"), "journal+console")
            timeout = int(cfg.get("Service", "TimeoutStartSec"))
            self.assertGreater(timeout, 0)
            self.assertLessEqual(timeout, 600)
            self.assertIn(sbin_path, cfg.get("Service", "ExecStart"))
            self.assertEqual((REPO_ROOT / bin_rel).stat().st_mode & 0o777, 0o755)


if __name__ == "__main__":
    unittest.main()
