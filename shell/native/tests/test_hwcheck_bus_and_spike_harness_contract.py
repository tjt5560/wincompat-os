#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for hwcheck.rs, security_status_bus.rs, and shell/spike ADR-0003 harness & docs.

Verifies:
  - ``shell/native/src/hwcheck.rs`` fail-closed reader constants (``/run/wcos-hwcheck.json``,
    ``MAX_HWCHECK_BYTES=1 MiB``, ``O_NONBLOCK``, ``O_CLOEXEC``, ``O_NOFOLLOW``) and embedded tests
  - ``shell/native/tests/security_status_bus.rs`` private-bus DN-0001 integration contract
    (``org.wcos.Security1``, ``GetStatus``, ``StatusChanged``, ``SecurityClient``)
  - Zero ``unsafe``, zero ``std::net``/network APIs/URLs, and zero ad copy in Rust string literals
  - ``shell/spike/harness/spike_harness.py`` syntax (``py_compile``), ``--help`` CLI, and
    AST zero-network imports
  - ``shell/spike/{RESULTS.md,RUBRIC.md,TOPLEVELS.md}`` ADR-0003 consistency, local relative
    Markdown link resolution, and ``MPL-2.0`` SPDX headers

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import py_compile
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
HWCHECK_RS = REPO_ROOT / "shell" / "native" / "src" / "hwcheck.rs"
BUS_TEST_RS = REPO_ROOT / "shell" / "native" / "tests" / "security_status_bus.rs"
SPIKE_DIR = REPO_ROOT / "shell" / "spike"
SPIKE_HARNESS = SPIKE_DIR / "harness" / "spike_harness.py"
SPIKE_DOCS = (
    SPIKE_DIR / "RESULTS.md",
    SPIKE_DIR / "RUBRIC.md",
    SPIKE_DIR / "TOPLEVELS.md",
)

FORBIDDEN_PY_NET_IMPORTS = frozenset(
    {
        "urllib",
        "urllib3",
        "requests",
        "http",
        "httpx",
        "aiohttp",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "websocket",
    }
)


def _prod_code(path: Path) -> str:
    return path.read_text(encoding="utf-8").split("#[cfg(test)]", 1)[0]


def _test_count(path: Path) -> int:
    return len(re.findall(r"#\[test\]", path.read_text(encoding="utf-8")))


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestHwcheckBusAndSpikeHarnessContract(unittest.TestCase):
    def test_hwcheck_rs_fail_closed_and_bounds_contract(self) -> None:
        """hwcheck.rs enforces fail-closed O_NOFOLLOW/O_NONBLOCK/O_CLOEXEC and 1 MiB read cap."""
        hw = _prod_code(HWCHECK_RS)
        for needle in (
            'pub const DEFAULT_HWCHECK_PATH: &str = "/run/wcos-hwcheck.json";',
            'pub const ENV_HWCHECK_PATH: &str = "WCOS_HWCHECK_PATH";',
            "pub const MAX_HWCHECK_BYTES: u64 = 1024 * 1024;",
            "const O_NONBLOCK: i32",
            "const O_CLOEXEC: i32",
            "const O_NOFOLLOW: i32",
            "pub enum GpuTier",
            "pub enum D3dBackend",
            "pub struct HwcheckReport",
            "pub struct AppGpuFit",
            "pub fn parse_report",
            "pub fn read_report_from_path",
            "pub fn evaluate_app_gpu",
        ):
            self.assertIn(needle, hw, f"hwcheck.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(HWCHECK_RS), 4)

    def test_security_status_bus_rs_integration_contract(self) -> None:
        """security_status_bus.rs exercises private-bus SecurityClient against org.wcos.Security1."""
        bus = BUS_TEST_RS.read_text(encoding="utf-8")
        for needle in (
            "const FAKE_BROKER_PY: &str",
            "org.wcos.Security1",
            "GetStatus",
            "StatusChanged",
            "SecurityClient",
        ):
            self.assertIn(needle, bus, f"security_status_bus.rs missing {needle!r}")
        self.assertGreaterEqual(_test_count(BUS_TEST_RS), 1)

    def test_rust_targets_zero_unsafe_zero_network_and_quiet_shell(self) -> None:
        """hwcheck.rs and security_status_bus.rs have zero unsafe, zero network APIs/URLs, and zero ad copy."""
        for path in (HWCHECK_RS, BUS_TEST_RS):
            text = path.read_text(encoding="utf-8")
            lower = text.lower()
            rel = path.relative_to(REPO_ROOT)
            for forbidden in (
                "unsafe {",
                "unsafe fn",
                "std::net",
                "tcpstream",
                "udpsocket",
                "reqwest",
                "http://",
                "https://",
                "ws://",
                "wss://",
            ):
                self.assertNotIn(forbidden, lower, f"{rel} contains forbidden token {forbidden!r}")
            for lit in re.findall(r'"(?:\\.|[^"\\])*"', text):
                lit_lower = lit.lower()
                for ad_word in ("sponsored", "suggested", "promoted", "try microsoft"):
                    self.assertNotIn(ad_word, lit_lower, f"{rel} string literal contains ad word {ad_word!r}: {lit}")

    def test_spike_harness_py_syntax_and_zero_network_contract(self) -> None:
        """spike_harness.py compiles cleanly, answers --help, and has zero forbidden network imports."""
        py_compile.compile(str(SPIKE_HARNESS), doraise=True)
        src = SPIKE_HARNESS.read_text(encoding="utf-8")
        for needle in ("def ip_sockets", "def tree_mem_kib", "def wait_ready", "ADR-0003"):
            self.assertIn(needle, src, f"spike_harness.py missing {needle!r}")

        proc = subprocess.run(
            [sys.executable, str(SPIKE_HARNESS), "--help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"spike_harness.py --help failed: {proc.stderr}")

        for py_path in (SPIKE_HARNESS, Path(__file__)):
            bad = _imported_roots(py_path) & FORBIDDEN_PY_NET_IMPORTS
            self.assertEqual(bad, set(), f"{py_path.name} has forbidden network imports: {bad}")

    def test_adr0003_spike_docs_consistency_links_and_spdx(self) -> None:
        """ADR-0003 spike docs resolve all local links and all code targets carry MPL-2.0 SPDX headers."""
        for doc in SPIKE_DOCS:
            text = doc.read_text(encoding="utf-8")
            self.assertIn("ADR-0003", text, f"{doc.name} missing ADR-0003 reference")
            self.assertNotIn("BEGIN PRIVATE KEY", text)
            for raw_target in re.findall(r"\]\(([^)]+)\)", text):
                if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                target_path = raw_target.split("#", 1)[0]
                if not target_path:
                    continue
                resolved = (doc.parent / target_path).resolve()
                self.assertTrue(
                    resolved.exists(),
                    f"{doc.name} has broken local link {raw_target!r} -> {resolved}",
                )
                self.assertTrue(
                    resolved.is_relative_to(REPO_ROOT),
                    f"{doc.name} local link escapes repo: {raw_target!r}",
                )

        results_text = (SPIKE_DIR / "RESULTS.md").read_text(encoding="utf-8")
        self.assertIn("GTK 4", results_text)
        self.assertIn("gtk4-layer-shell", results_text)
        toplevels_text = (SPIKE_DIR / "TOPLEVELS.md").read_text(encoding="utf-8")
        self.assertIn("labwc", toplevels_text)

        for code_path in (HWCHECK_RS, BUS_TEST_RS, SPIKE_HARNESS, Path(__file__)):
            head = "\n".join(code_path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"Missing MPL-2.0 SPDX header in {code_path.relative_to(REPO_ROOT)}",
            )


if __name__ == "__main__":
    unittest.main()
