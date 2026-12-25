#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""100% compat/ strict-parity inventory regression guard (host-only, zero network).

Asserts that every tracked non-test source file under compat/ maintains strict parity:
  - compat/**/*.py: approved SPDX (MPL-2.0, pinned legacy MIT only on notready_broker.py),
    clean py_compile, os.umask(0o077) in every CLI main(), AST zero-network hygiene
    (pinned local-IPC-only allowlist for guest_npp.py QMP socket and wcos_scan.py D-Bus
    asyncio), and coverage by tracked compat/**/*strict_parity*.py contract tests.
  - compat/**/*.sh: MPL-2.0 SPDX, set -euo pipefail (bash) or set -eu (POSIX sh),
    IFS=, umask 077, clean bash -n / sh -n syntax, zero forbidden network commands,
    and coverage by tracked compat/**/*strict_parity*.py contract tests.
  - compat/**/*.c: approved SPDX (MPL-2.0, pinned legacy MIT only on child.c,
    childstart.c, parent.c), zero unsafe unbounded C calls (gets, strcpy, strcat,
    sprintf, vsprintf), and coverage by tracked compat/**/*strict_parity*.py tests.
"""

from __future__ import annotations

import ast
import py_compile
import re
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]

LEGACY_MIT_PY = frozenset(
    {
        "compat/apps/desktop/guest_npp.py",
        "compat/apps/desktop/npp_desktop_test.py",
        "compat/apps/gate_installer/guest_installer_gate.py",
        "compat/apps/gate_installer/installer_gate_test.py",
        "compat/launcher/guest/child-start/watch_opens.py",
        "compat/launcher/notready_broker.py",
    }
)
LEGACY_MIT_C = frozenset(
    {
        "compat/launcher/guest/child-start/child.c",
        "compat/launcher/guest/child-start/childstart.c",
        "compat/launcher/guest/child-start/parent.c",
    }
)

# Pinned local-IPC-only allowlist (zero external network traffic).
LOCAL_IPC_PY_ALLOWLIST: dict[str, frozenset[str]] = {
    "compat/apps/desktop/guest_npp.py": frozenset({"socket"}),
    "compat/launcher/wcos_scan.py": frozenset({"asyncio"}),
}

FORBIDDEN_NET_MODULES = frozenset(
    {
        "socket",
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
        "asyncio",
    }
)

FORBIDDEN_SH_NET_RE = re.compile(
    r"(^|[\s;|&(])(curl|wget|nc|netcat|socat|ssh|scp)\b",
    re.MULTILINE,
)

UNSAFE_C_CALL_RE = re.compile(r"\b(gets|strcpy|strcat|sprintf|vsprintf)\s*\(")


def _tracked_compat_files() -> list[str]:
    out = subprocess.check_output(
        ["git", "ls-files", "compat/"],
        cwd=str(REPO),
        text=True,
        timeout=15,
    )
    return [line.strip() for line in out.splitlines() if line.strip()]


class TestCompatStrictParityInventoryContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tracked = _tracked_compat_files()
        cls.strict_tests = [
            REPO / f
            for f in cls.tracked
            if "strict_parity" in f and f.endswith(".py")
        ]
        # Include self even before git-add during pre-commit verification.
        if Path(__file__).resolve() not in {p.resolve() for p in cls.strict_tests}:
            cls.strict_tests.append(Path(__file__).resolve())
        cls.strict_blob = "\n".join(
            p.read_text(encoding="utf-8", errors="ignore") for p in cls.strict_tests
        )

    def test_all_nontest_compat_python_strict_parity(self) -> None:
        py_files = [
            f
            for f in self.tracked
            if f.endswith(".py") and "tests" not in Path(f).parts
        ]
        self.assertGreaterEqual(len(py_files), 33)
        for rel in py_files:
            path = REPO / rel
            py_compile.compile(str(path), doraise=True)
            src = path.read_text(encoding="utf-8")
            head = src[:300]
            if rel in LEGACY_MIT_PY:
                self.assertIn("SPDX-License-Identifier: MIT", head, rel)
            else:
                self.assertIn("SPDX-License-Identifier: MPL-2.0", head, rel)

            if "def main(" in src:
                self.assertIn("os.umask(0o077)", src, f"{rel} missing os.umask(0o077) in main()")

            allowed = LOCAL_IPC_PY_ALLOWLIST.get(rel, frozenset())
            tree = ast.parse(src, filename=rel)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in FORBIDDEN_NET_MODULES:
                            self.assertIn(top, allowed, f"{rel}: unexpected network import {top!r}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in FORBIDDEN_NET_MODULES:
                        self.assertIn(top, allowed, f"{rel}: unexpected network import {top!r}")

            self.assertIn(
                path.name,
                self.strict_blob,
                f"{rel} is not covered by any compat/**/*strict_parity*.py contract test",
            )

    def test_all_nontest_compat_shell_strict_parity(self) -> None:
        sh_files = [
            f
            for f in self.tracked
            if f.endswith(".sh") and "tests" not in Path(f).parts
        ]
        self.assertGreaterEqual(len(sh_files), 2)
        for rel in sh_files:
            path = REPO / rel
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], rel)
            first_line = src.splitlines()[0] if src else ""
            is_bash = "bash" in first_line
            if is_bash:
                self.assertIn("set -euo pipefail", src, rel)
                syntax_cmd = ["bash", "-n", str(path)]
            else:
                self.assertIn("set -eu", src, rel)
                syntax_cmd = ["sh", "-n", str(path)]
            self.assertIn("IFS=", src, rel)
            self.assertIn("umask 077", src, rel)

            r = subprocess.run(syntax_cmd, capture_output=True, text=True, timeout=10, check=False)
            self.assertEqual(r.returncode, 0, f"{rel} syntax failed: {r.stderr}")

            non_comment = "\n".join(
                ln for ln in src.splitlines() if not ln.lstrip().startswith("#")
            )
            self.assertIsNone(
                FORBIDDEN_SH_NET_RE.search(non_comment),
                f"{rel}: forbidden network command found",
            )
            self.assertIn(
                path.name,
                self.strict_blob,
                f"{rel} is not covered by any compat/**/*strict_parity*.py contract test",
            )

    def test_all_nontest_compat_c_strict_parity(self) -> None:
        c_files = [
            f
            for f in self.tracked
            if f.endswith(".c") and "tests" not in Path(f).parts
        ]
        self.assertGreaterEqual(len(c_files), 13)
        for rel in c_files:
            path = REPO / rel
            src = path.read_text(encoding="utf-8")
            head = src[:300]
            if rel in LEGACY_MIT_C:
                self.assertIn("SPDX-License-Identifier: MIT", head, rel)
            else:
                self.assertIn("SPDX-License-Identifier: MPL-2.0", head, rel)
            self.assertIsNone(
                UNSAFE_C_CALL_RE.search(src),
                f"{rel}: unsafe unbounded C call found",
            )
            self.assertIn(
                path.name,
                self.strict_blob,
                f"{rel} is not covered by any compat/**/*strict_parity*.py contract test",
            )

    def test_self_spdx_and_zero_network_ast(self) -> None:
        src = Path(__file__).read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:250])
        tree = ast.parse(src, filename=str(Path(__file__)))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
