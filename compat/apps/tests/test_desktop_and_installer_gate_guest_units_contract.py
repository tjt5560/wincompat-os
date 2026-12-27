#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for guest systemd units, wcos-wintext.c, and overlay-boot.sh.

Covers:
  - compat/apps/desktop/wcos-npp-check.service (paired with guest_npp.py & npp_desktop_test.py)
  - compat/apps/gate_installer/wcos-installer-gate.service (paired with guest_installer_gate.py & installer_gate_test.py)
  - compat/apps/helpers/wcos-wintext.c
  - compat/apps/overlay-boot.sh

Complements compat/launcher/tests/test_guest_desktop_installer_gate_and_child_start_unit.py
without duplicating its unit tests.

Zero network, no QEMU, <1 s.
"""

from __future__ import annotations

import ast
import configparser
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
NPP_SERVICE = REPO / "compat" / "apps" / "desktop" / "wcos-npp-check.service"
GUEST_NPP = REPO / "compat" / "apps" / "desktop" / "guest_npp.py"
NPP_RUNNER = REPO / "compat" / "apps" / "desktop" / "npp_desktop_test.py"

GATE_SERVICE = REPO / "compat" / "apps" / "gate_installer" / "wcos-installer-gate.service"
GUEST_GATE = REPO / "compat" / "apps" / "gate_installer" / "guest_installer_gate.py"
GATE_RUNNER = REPO / "compat" / "apps" / "gate_installer" / "installer_gate_test.py"

WINTEXT_C = REPO / "compat" / "apps" / "helpers" / "wcos-wintext.c"
OVERLAY_BOOT = REPO / "compat" / "apps" / "overlay-boot.sh"

PRIMARY_TARGETS = (NPP_SERVICE, GATE_SERVICE, WINTEXT_C, OVERLAY_BOOT)
RUNNER_PY_FILES = (GUEST_NPP, NPP_RUNNER, GUEST_GATE, GATE_RUNNER)

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "requests",
        "ftplib",
        "smtplib",
        "ssl",
        "aiohttp",
        "httpx",
        "xmlrpc",
    }
)


def _parse_unit(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str  # preserve systemd key casing
    cp.read_string(path.read_text(encoding="utf-8"))
    return cp


# Match comments and literals in source order so that, for example, a comment
# marker inside a string does not start a comment.
_C_NONCODE = re.compile(
    r"//(?:\\\n|[^\n])*"
    r"|/\*.*?(?:\*/|\Z)"
    r'|"(?:\\[\s\S]|[^"\\])*"'
    r"|'(?:\\[\s\S]|[^'\\])*'"
    , re.S)


def _c_braces_balanced(text: str) -> bool:
    depth = 0
    for ch in _C_NONCODE.sub(" ", text):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


class TestDesktopAndInstallerGateGuestUnitsContract(unittest.TestCase):
    def test_npp_check_service_and_runner_parity(self) -> None:
        cp = _parse_unit(NPP_SERVICE)
        self.assertIn("Unit", cp)
        self.assertIn("Service", cp)

        unit = cp["Unit"]
        self.assertIn("multi-user.target", unit.get("After", ""))
        self.assertIn("wcos-boot-check.service", unit.get("After", ""))
        self.assertIn("boot-complete.target", unit.get("After", ""))
        self.assertEqual(unit.get("Before"), "wcos-selftest.service")

        svc = cp["Service"]
        self.assertEqual(svc.get("Type"), "oneshot")
        self.assertEqual(svc.get("ExecStart"), "/usr/bin/python3 /usr/local/sbin/wcos-npp check")
        self.assertEqual(svc.get("StandardInput"), "null")
        self.assertEqual(svc.get("StandardOutput"), "journal+console")
        self.assertEqual(svc.get("StandardError"), "journal+console")
        self.assertEqual(svc.get("TimeoutStartSec"), "7200")

        runner_src = NPP_RUNNER.read_text(encoding="utf-8")
        self.assertIn("wcos-npp-check.service", runner_src)
        self.assertIn("usr/local/sbin/wcos-npp", runner_src)
        self.assertIn("etc/systemd/system/wcos-npp-check.service", runner_src)

        guest_src = GUEST_NPP.read_text(encoding="utf-8")
        self.assertIn('"check"', guest_src)

    def test_installer_gate_service_and_runner_parity(self) -> None:
        cp = _parse_unit(GATE_SERVICE)
        for sec in ("Unit", "Service", "Install"):
            self.assertIn(sec, cp)

        unit = cp["Unit"]
        self.assertIn("dbus.service", unit.get("After", ""))
        self.assertIn("wcos-security-broker.service", unit.get("After", ""))
        self.assertIn("wcos-boot-check.service", unit.get("After", ""))
        self.assertEqual(unit.get("Wants"), "wcos-security-broker.service")
        self.assertEqual(unit.get("Before"), "wcos-selftest.service")

        svc = cp["Service"]
        self.assertEqual(svc.get("Type"), "oneshot")
        self.assertEqual(svc.get("Environment"), "PYTHONUNBUFFERED=1")
        self.assertEqual(
            svc.get("ExecStart"),
            "/usr/bin/python3 -u -I -B /usr/local/sbin/wcos-installer-gate "
            "--fixture-dir /usr/local/share/wcos-installer-gate",
        )
        self.assertEqual(svc.get("StandardOutput"), "journal+console")
        self.assertEqual(svc.get("StandardError"), "journal+console")
        self.assertEqual(svc.get("TimeoutStartSec"), "900")
        self.assertEqual(cp["Install"].get("WantedBy"), "multi-user.target")

        runner_src = GATE_RUNNER.read_text(encoding="utf-8")
        self.assertIn("wcos-installer-gate.service", runner_src)
        self.assertIn('"wcos-installer-gate"', runner_src)
        self.assertIn("/etc/systemd/system/wcos-installer-gate.service", runner_src)
        self.assertIn("/usr/local/share/wcos-installer-gate", runner_src)

        guest_src = GUEST_GATE.read_text(encoding="utf-8")
        self.assertIn("--fixture-dir", guest_src)

    def test_c_brace_check_ignores_literals_and_detects_imbalance(self) -> None:
        balanced = [
            "int f(void) { char c = '{'; return c; }",
            'void f(void) { puts("}}{{\\"{"); }',
            "/* { */ int f(void) { // }\n return 0; }",
            r"""int f(void) { char a = '\''; char b = '\\'; return a + b; }""",
            'int f(void) { puts("/*"); return 0; } // "',
        ]
        for text in balanced:
            with self.subTest(text=text):
                self.assertTrue(_c_braces_balanced(text))
        unbalanced = [
            "int f(void) { char c = '}';",
            "int f(void) { } }",
            "} int f(void) {",
            'int f(void) { puts("}");',
            "int f(void) { /* } */",
            "int f(void) { // }\n",
        ]
        for text in unbalanced:
            with self.subTest(text=text):
                self.assertFalse(_c_braces_balanced(text))

    def test_wcos_wintext_c_contract_and_clean_room(self) -> None:
        src = WINTEXT_C.read_text(encoding="utf-8")
        self.assertTrue(_c_braces_balanced(src), "unbalanced braces in wcos-wintext.c")
        self.assertEqual(src.count("("), src.count(")"), "unbalanced parens in wcos-wintext.c")

        for token in (
            "public Win32 API documentation",
            "x86_64-w64-mingw32-gcc",
            "EnumWindows",
            "GetWindowTextW",
            "EnumChildWindows",
            "WM_GETTEXT",
            "WM_CLOSE",
            "PostMessageW",
            "WINTEXT title=",
            "WINTEXT class=",
            "WINTEXT closed=1",
            "WINTEXT closed=0",
        ):
            self.assertIn(token, src, f"wcos-wintext.c missing {token!r}")

        lower = src.lower()
        for forbidden in ("copyright (c) microsoft", "winsock", "ws2_32", "wininet", "winhttp", "sys/socket.h"):
            self.assertNotIn(forbidden, lower, f"wcos-wintext.c contains forbidden {forbidden!r}")

    def test_overlay_boot_sh_syntax_flags_and_judge_behavior(self) -> None:
        self.assertTrue(OVERLAY_BOOT.is_file())
        self.assertTrue(bool(OVERLAY_BOOT.stat().st_mode & stat.S_IXUSR), "overlay-boot.sh must be executable")
        src = OVERLAY_BOOT.read_text(encoding="utf-8")
        self.assertTrue(src.startswith("#!/usr/bin/env bash\n"))
        for token in (
            "set -euo pipefail",
            "-accel tcg",
            "-nographic",
            "-no-reboot",
            "-snapshot",
            "readonly=on",
            "sha256sum",
        ):
            self.assertIn(token, src, f"overlay-boot.sh missing {token!r}")
        for forbidden in ("-netdev user", "-nic user"):
            self.assertNotIn(forbidden, src, f"overlay-boot.sh must stay offline (found {forbidden!r})")

        chk = subprocess.run(
            ["bash", "-n", str(OVERLAY_BOOT)], capture_output=True, text=True, check=False
        )
        self.assertEqual(chk.returncode, 0, chk.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # PASS case
            pass_log = t / "pass.log"
            pass_log.write_text(
                "WCOS-CPU avx2 4 of 4\n"
                "PHASE1-NONROOT: uid 1001 PASS\n"
                "WCOS-WINE: summary 24 passed, 0 failed\n",
                encoding="utf-8",
            )
            r_pass = subprocess.run(
                [str(OVERLAY_BOOT), "--judge", str(pass_log), "--cpu", "max", "--kind", "suite"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_pass.returncode, 0, r_pass.stdout + r_pass.stderr)
            self.assertIn("OVERLAY-BOOT: PASS", r_pass.stdout)

            # FAIL case (failed app in summary)
            fail_log = t / "fail.log"
            fail_log.write_text(
                "WCOS-CPU avx2 4 of 4\n"
                "PHASE1-NONROOT: uid 1001 PASS\n"
                "WCOS-WINE: summary 23 passed, 1 failed\n",
                encoding="utf-8",
            )
            r_fail = subprocess.run(
                [str(OVERLAY_BOOT), "--judge", str(fail_log), "--cpu", "max", "--kind", "suite"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_fail.returncode, 1)
            self.assertIn("OVERLAY-BOOT: FAIL", r_fail.stdout)

            # INVALID case: missing non-root marker
            no_nonroot = t / "no_nonroot.log"
            no_nonroot.write_text(
                "WCOS-CPU avx2 4 of 4\n"
                "WCOS-WINE: summary 24 passed, 0 failed\n",
                encoding="utf-8",
            )
            r_inv1 = subprocess.run(
                [str(OVERLAY_BOOT), "--judge", str(no_nonroot), "--cpu", "max", "--kind", "suite"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_inv1.returncode, 2)
            self.assertIn("OVERLAY-BOOT: INVALID no non-root marker", r_inv1.stdout)

            # INVALID case: AVX2 mismatch when --cpu max,avx2=off requested
            r_inv2 = subprocess.run(
                [str(OVERLAY_BOOT), "--judge", str(pass_log), "--cpu", "max,avx2=off", "--kind", "suite"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(r_inv2.returncode, 2)
            self.assertIn("OVERLAY-BOOT: INVALID guest still reports AVX2", r_inv2.stdout)

    def test_spdx_zero_urls_secrets_and_ast_zero_network(self) -> None:
        for path in (Path(__file__), WINTEXT_C, OVERLAY_BOOT):
            head = path.read_text(encoding="utf-8")[:300]
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"{path.relative_to(REPO)} missing MPL-2.0 SPDX header",
            )
        for path in RUNNER_PY_FILES:
            head = path.read_text(encoding="utf-8")[:300]
            self.assertRegex(
                head,
                r"SPDX-License-Identifier:\s+(MPL-2\.0|MIT)",
                f"{path.relative_to(REPO)} missing SPDX header",
            )

        for py_path in (Path(__file__), *RUNNER_PY_FILES):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            imported_socket = False
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name}: {root}")
                        if root == "socket":
                            imported_socket = True
                elif isinstance(node, ast.ImportFrom) and node.module:
                    root = node.module.split(".")[0]
                    self.assertNotIn(root, FORBIDDEN_NET_MODULES, f"{py_path.name}: {root}")
                    if root == "socket":
                        imported_socket = True
                elif isinstance(node, ast.Attribute):
                    self.assertNotIn(
                        node.attr,
                        {"create_connection", "getaddrinfo", "gethostbyname"},
                        f"{py_path.name}: network socket attr {node.attr}",
                    )
            if imported_socket:
                self.assertEqual(
                    py_path,
                    GUEST_NPP,
                    f"only guest_npp.py may import socket (for local AF_UNIX/pidfd inspection): {py_path.name}",
                )
                self.assertIn("socket.socket(socket.AF_UNIX)", py_path.read_text(encoding="utf-8"))

        for path in PRIMARY_TARGETS:
            lower = path.read_text(encoding="utf-8").lower()
            for forbidden in ("http://", "https://", "curl ", "wget ", "-----begin ", "ghp_", "sk_live_"):
                self.assertNotIn(forbidden, lower, f"{path.name}: unexpected {forbidden!r}")


if __name__ == "__main__":
    unittest.main()
