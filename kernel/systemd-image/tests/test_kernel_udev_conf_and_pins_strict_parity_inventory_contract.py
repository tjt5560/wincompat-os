#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only inventory regression guard for tracked kernel udev rules, sysusers/tmpfiles/systemd confs, and shell-handoff pins."""

from __future__ import annotations

import ast
import json
import re
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
URL_RE = re.compile(r"https?://\S+", re.IGNORECASE)
WORLD_WRITABLE_MODE_RE = re.compile(r"(?:^|\s|\"|=)0?(?:666|777)(?:\s|\"|,|$)")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class TestKernelUdevConfAndPinsStrictParityInventory(unittest.TestCase):
    def test_self_zero_network_imports_and_spdx(self) -> None:
        src = Path(__file__).read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        tree = ast.parse(src, filename=__file__)
        forbidden = {"urllib", "urllib.request", "http", "http.client", "socket", "requests", "httpx"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name, forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module, forbidden)

    def test_hundred_percent_udev_rules_and_conf_spdx_permissions_and_zero_urls(self) -> None:
        rules = sorted(
            subprocess.check_output(
                ["git", "ls-files", "kernel/systemd-image/**/*.rules"],
                cwd=REPO,
                text=True,
            ).splitlines()
        )
        confs = sorted(
            subprocess.check_output(
                ["git", "ls-files", "kernel/systemd-image/**/*.conf"],
                cwd=REPO,
                text=True,
            ).splitlines()
        )
        self.assertGreaterEqual(len(rules), 1)
        self.assertGreaterEqual(len(confs), 14)

        for rel in rules + confs:
            src = (REPO / rel).read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src, f"missing SPDX in {rel}")
            self.assertEqual(URL_RE.findall(src), [], f"forbidden URL in {rel}")
            for lineno, raw in enumerate(src.splitlines(), 1):
                st = raw.strip()
                if not st or st.startswith("#"):
                    continue
                self.assertIsNone(
                    WORLD_WRITABLE_MODE_RE.search(st),
                    f"world-writable mode in {rel}:{lineno}: {st}",
                )

        for rel in rules:
            src = (REPO / rel).read_text(encoding="utf-8")
            rule_lines = [ln.strip() for ln in src.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            self.assertTrue(rule_lines, f"no active udev rules in {rel}")
            for ln in rule_lines:
                self.assertIn("=", ln, f"invalid udev rule syntax in {rel}: {ln}")

    def test_shell_handoff_pins_json_valid_and_zero_urls(self) -> None:
        rel = "kernel/systemd-image/desktop/shell-handoff.pins.json"
        raw = (REPO / rel).read_text(encoding="utf-8")
        self.assertEqual(URL_RE.findall(raw), [], f"forbidden URL in {rel}")
        data = json.loads(raw)
        self.assertIsInstance(data, dict)
        for key in ("schema_version", "shell_rev", "wcos-shell", "wcos-explorer"):
            self.assertIn(key, data, f"missing key {key} in {rel}")
        for binary in ("wcos-shell", "wcos-explorer"):
            entry = data[binary]
            self.assertIsInstance(entry, dict)
            sha = entry.get("sha256", "")
            self.assertRegex(sha, SHA256_RE, f"invalid sha256 for {binary} in {rel}")


if __name__ == "__main__":
    unittest.main()
