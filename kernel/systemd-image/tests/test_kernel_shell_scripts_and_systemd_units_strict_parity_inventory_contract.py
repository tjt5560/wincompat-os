#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only inventory regression guard for 100% of tracked kernel/**/*.sh scripts, wcos-system-check, and kernel systemd units."""

from __future__ import annotations

import ast
import re
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
# wcos-wine-tests.sh is a POSIX sh corpus test runner that intentionally uses `set -u`
# (without `-e`) so every app check executes and contributes to the final PASS/FAIL summary.
POSIX_SET_U_ONLY_ALLOWLIST = frozenset({
    "kernel/boot/guest/wcos-wine-tests.sh",
})

HARDENED_UNITS = frozenset({
    "kernel/systemd-image/guest/wcos-boot-check.service",
    "kernel/systemd-image/guest/wcos-data-problem.service",
    "kernel/systemd-image/guest/wcos-firewall.service",
    "kernel/systemd-image/guest/wcos-heartbeat.service",
    "kernel/systemd-image/guest/wcos-hwcheck.service",
})

FORBIDDEN_EXEC_PATTERNS = (
    re.compile(r"\bcurl\b"),
    re.compile(r"\bwget\b"),
    re.compile(r"\bnc\b"),
    re.compile(r"\bnetcat\b"),
    re.compile(r"/tmp/"),
)


# Each unit type must carry its own type section. Only .service units run commands, so only
# they need Exec* lines; a .timer must name what it activates with an On* trigger.
UNIT_TYPE_SECTION = {".service": "[Service]", ".timer": "[Timer]", ".socket": "[Socket]", ".target": None}


def unit_problems(rel: str, src: str) -> list[str]:
    """Return the structural problems in one tracked unit file (empty list when it is fine)."""
    problems: list[str] = []
    suffix = Path(rel).suffix
    if suffix not in UNIT_TYPE_SECTION:
        return [f"unsupported unit type in {rel}"]
    lines = [ln.strip() for ln in src.splitlines()]
    sections = {ln for ln in lines if ln.startswith("[") and ln.endswith("]")}
    if "[Unit]" not in sections:
        problems.append(f"missing [Unit] section in {rel}")
    wanted = UNIT_TYPE_SECTION[suffix]
    if wanted is not None and wanted not in sections:
        problems.append(f"missing {wanted} section in {rel}")
    for other_suffix, other in UNIT_TYPE_SECTION.items():
        if other is not None and other_suffix != suffix and other in sections:
            problems.append(f"{other} section in a {suffix} unit: {rel}")
    exec_lines = [ln for ln in lines if ln.startswith("Exec")]
    if suffix == ".service" and not exec_lines:
        problems.append(f"no Exec* directive in {rel}")
    if suffix != ".service" and exec_lines:
        problems.append(f"Exec* directive outside a .service unit: {rel}")
    if suffix == ".timer" and not any(re.match(r"On[A-Za-z]+Sec=|OnCalendar=", ln) for ln in lines):
        problems.append(f"timer without an On* trigger in {rel}")
    return problems


class TestKernelShellScriptsAndSystemdUnitsStrictParityInventory(unittest.TestCase):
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

    def test_hundred_percent_kernel_shell_scripts_strict_parity_and_syntax(self) -> None:
        tracked = subprocess.check_output(
            ["git", "ls-files", "kernel/*.sh", "kernel/**/*.sh"],
            cwd=REPO,
            text=True,
        ).splitlines()
        scripts = sorted(set(tracked) | {"kernel/systemd-image/wcos-system-check"})
        self.assertGreaterEqual(len(scripts), 42)

        for rel in scripts:
            p = REPO / rel
            self.assertTrue(p.is_file(), f"missing tracked script: {rel}")
            src = p.read_text(encoding="utf-8")
            first = src.splitlines()[0] if src.splitlines() else ""
            is_posix = first.startswith("#!/bin/sh") or first.startswith("#!/usr/bin/env sh")

            self.assertIn("SPDX-License-Identifier:", src, f"missing SPDX in {rel}")
            self.assertIn("IFS=", src, f"missing IFS= in {rel}")
            self.assertIn("umask 077", src, f"missing umask 077 in {rel}")

            if rel in POSIX_SET_U_ONLY_ALLOWLIST:
                self.assertTrue(is_posix, f"expected POSIX sh for {rel}")
                self.assertIn("set -u", src, f"missing set -u in {rel}")
            elif is_posix:
                self.assertIn("set -eu", src, f"missing set -eu in {rel}")
            else:
                self.assertIn("set -euo pipefail", src, f"missing set -euo pipefail in {rel}")

            cmd = ["sh", "-n", str(p)] if is_posix else ["bash", "-n", str(p)]
            res = subprocess.run(cmd, capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, f"syntax check failed for {rel}: {res.stderr}")

    def test_hundred_percent_kernel_systemd_units_spdx_safe_exec_and_hardening(self) -> None:
        units = sorted(
            subprocess.check_output(
                [
                    "git",
                    "ls-files",
                    "kernel/**/*.service",
                    "kernel/**/*.timer",
                    "kernel/**/*.socket",
                    "kernel/**/*.target",
                ],
                cwd=REPO,
                text=True,
            ).splitlines()
        )
        self.assertGreaterEqual(len(units), 10)

        for rel in units:
            p = REPO / rel
            src = p.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src, f"missing SPDX in {rel}")
            self.assertEqual(unit_problems(rel, src), [])

            exec_lines = [ln.strip() for ln in src.splitlines() if ln.strip().startswith("Exec")]
            for eln in exec_lines:
                rhs = eln.split("=", 1)[1].lstrip("-+@!:")
                self.assertTrue(
                    rhs.startswith("/"),
                    f"Exec* must use an absolute path in {rel}: {eln}",
                )
                for pat in FORBIDDEN_EXEC_PATTERNS:
                    self.assertIsNone(pat.search(rhs), f"forbidden token in {rel}: {eln}")

            if rel in HARDENED_UNITS:
                self.assertIn("NoNewPrivileges=yes", src, f"missing NoNewPrivileges=yes in {rel}")
                self.assertIn("UMask=0077", src, f"missing UMask=0077 in {rel}")


    def test_timer_units_are_checked_for_timer_not_service(self) -> None:
        timer = "# SPDX-License-Identifier: MPL-2.0\n[Unit]\nDescription=x\n\n[Timer]\nOnActiveSec=1s\nUnit=x.service\n\n[Install]\nWantedBy=timers.target\n"
        self.assertEqual(unit_problems("kernel/x.timer", timer), [])
        self.assertIn("missing [Timer] section in kernel/x.timer",
                      unit_problems("kernel/x.timer", timer.replace("[Timer]", "[Service]")))
        self.assertIn("timer without an On* trigger in kernel/x.timer",
                      unit_problems("kernel/x.timer", timer.replace("OnActiveSec=1s\n", "")))
        self.assertIn("Exec* directive outside a .service unit: kernel/x.timer",
                      unit_problems("kernel/x.timer", timer + "ExecStart=/bin/true\n"))

    def test_service_units_still_need_service_section_and_exec(self) -> None:
        svc = "# SPDX-License-Identifier: MPL-2.0\n[Unit]\nDescription=x\n\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n"
        self.assertEqual(unit_problems("kernel/x.service", svc), [])
        self.assertIn("missing [Service] section in kernel/x.service",
                      unit_problems("kernel/x.service", svc.replace("[Service]", "[Timer]")))
        self.assertIn("no Exec* directive in kernel/x.service",
                      unit_problems("kernel/x.service", svc.replace("ExecStart=/usr/bin/true\n", "")))
        self.assertIn("missing [Unit] section in kernel/x.service",
                      unit_problems("kernel/x.service", svc.replace("[Unit]", "")))

    def test_tracked_firewall_collector_timer_passes_unchanged(self) -> None:
        rel = "kernel/systemd-image/desktop/wcos-firewall-collector.timer"
        self.assertEqual(unit_problems(rel, (REPO / rel).read_text(encoding="utf-8")), [])


if __name__ == "__main__":
    unittest.main()
