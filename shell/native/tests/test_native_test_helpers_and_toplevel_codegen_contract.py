#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for native shell test helpers and Wayland toplevel codegen.

Covers:
  - ``shell/native/tests/atspi_nodes.py`` (SPDX, AST/CLI/JSON schema/depth-bound contract,
    caller parity with ``live_shell_test.py``, zero network)
  - ``shell/native/tests/probe_window.py`` (SPDX, AST/GTK 4/CLI flags/PROBE marker contract,
    ``--help`` check when PyGObject is available, caller parity, zero network)
  - ``shell/spike/toplevels/{gen-ext.c,gen-ext.h,gen-wlr.c,gen-wlr.h}`` (git-ignored
    ``wayland-scanner`` artifacts: Makefile rule parity, live regeneration into a temp dir
    against ``protocols/*.xml``, byte-for-byte parity with on-disk ``gen-*.{c,h}`` when
    present, XML interface coverage, and zero-network invariants)

Host-only, zero network, no QEMU, no display server required.
"""

from __future__ import annotations

import ast
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TESTS_DIR = REPO_ROOT / "shell" / "native" / "tests"
ATSPI_PY = TESTS_DIR / "atspi_nodes.py"
PROBE_PY = TESTS_DIR / "probe_window.py"
LIVE_TEST_PY = TESTS_DIR / "live_shell_test.py"

SPIKE_DIR = REPO_ROOT / "shell" / "spike"
SPIKE_GITIGNORE = SPIKE_DIR / ".gitignore"
TOPLEVELS_DIR = SPIKE_DIR / "toplevels"
TOPLEVELS_MAKEFILE = TOPLEVELS_DIR / "Makefile"
PROTOCOLS_DIR = TOPLEVELS_DIR / "protocols"

CODEGEN_SPEC = [
    ("gen-wlr.h", "client-header", PROTOCOLS_DIR / "wlr-foreign-toplevel-management-unstable-v1.xml"),
    ("gen-wlr.c", "private-code", PROTOCOLS_DIR / "wlr-foreign-toplevel-management-unstable-v1.xml"),
    ("gen-ext.h", "client-header", PROTOCOLS_DIR / "ext-foreign-toplevel-list-v1.xml"),
    ("gen-ext.c", "private-code", PROTOCOLS_DIR / "ext-foreign-toplevel-list-v1.xml"),
]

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

FORBIDDEN_C_NET_TOKENS = (
    "<sys/socket.h>",
    "<netdb.h>",
    "<arpa/inet.h>",
    "libcurl",
    "http://",
    "https://",
    "ws://",
    "wss://",
)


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


def _xml_interface_names(xml_path: Path) -> list[str]:
    root = ET.fromstring(xml_path.read_text(encoding="utf-8"))
    return [el.attrib["name"] for el in root.findall("interface") if "name" in el.attrib]


class TestNativeTestHelpersAndToplevelCodegenContract(unittest.TestCase):
    def test_atspi_nodes_helper_contract(self) -> None:
        """atspi_nodes.py parses cleanly, bounds recursion depth, and matches live_shell_test.py."""
        self.assertTrue(ATSPI_PY.is_file(), f"Missing {ATSPI_PY}")
        src = ATSPI_PY.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(ATSPI_PY))

        # Must define walk(node, depth=0) with a bounded recursion guard
        walk_fns = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "walk"]
        self.assertEqual(len(walk_fns), 1, "atspi_nodes.py must define walk()")

        for needle in (
            "import pyatspi",
            '"--press"',
            "depth > 14",
            '"role"',
            '"name"',
            '"text"',
            '"box"',
            "json.dump(out, sys.stdout)",
            "sys.exit(1)",
        ):
            self.assertIn(needle, src, f"atspi_nodes.py missing {needle!r}")

        self.assertEqual(_imported_roots(ATSPI_PY), {"json", "re", "sys", "pyatspi"})

        # Caller parity with live_shell_test.py
        live_src = LIVE_TEST_PY.read_text(encoding="utf-8")
        self.assertIn("atspi_nodes.py", live_src)

    def test_probe_window_helper_contract(self) -> None:
        """probe_window.py uses GTK 4, declares all 6 CLI flags, and prints PROBE state lines."""
        self.assertTrue(PROBE_PY.is_file(), f"Missing {PROBE_PY}")
        src = PROBE_PY.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(PROBE_PY))

        for needle in (
            'gi.require_version("Gtk", "4.0")',
            'gi.require_version("Gdk", "4.0")',
            '"--title"',
            '"--color"',
            '"--maximize"',
            '"--retitle"',
            '"--app-id"',
            '"--ignore-close"',
            'print("PROBE"',
            "close-request",
        ):
            self.assertIn(needle, src, f"probe_window.py missing {needle!r}")

        # Verify all 6 CLI flags via AST add_argument calls
        cli_flags: set[str] = set()
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "add_argument"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                cli_flags.add(node.args[0].value)
        self.assertEqual(
            cli_flags,
            {"--title", "--color", "--maximize", "--retitle", "--app-id", "--ignore-close"},
        )

        # If PyGObject (gi) is importable on this host, verify --help exits 0 without a display
        probe_gi = subprocess.run(
            [sys.executable, "-c", "import gi; gi.require_version('Gtk', '4.0')"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if probe_gi.returncode == 0:
            res = subprocess.run(
                [sys.executable, str(PROBE_PY), "--help"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"probe_window.py --help failed: {res.stderr}")
            for flag in ("--title", "--color", "--maximize", "--retitle", "--app-id", "--ignore-close"):
                self.assertIn(flag, res.stdout)

        # Caller parity with live_shell_test.py
        live_src = LIVE_TEST_PY.read_text(encoding="utf-8")
        self.assertIn("probe_window.py", live_src)

    def test_toplevel_codegen_makefile_gitignore_and_xml_parity(self) -> None:
        """wayland-scanner codegen matches protocols/*.xml and stays git-ignored."""
        gitignore = SPIKE_GITIGNORE.read_text(encoding="utf-8")
        self.assertIn("toplevels/gen-*", gitignore)

        makefile = TOPLEVELS_MAKEFILE.read_text(encoding="utf-8")
        for needle in (
            "GEN = gen-wlr.h gen-wlr.c gen-ext.h gen-ext.c",
            "wayland-scanner client-header $< $@",
            "wayland-scanner private-code $< $@",
        ):
            self.assertIn(needle, makefile, f"Makefile missing {needle!r}")

        scanner = shutil.which("wayland-scanner")
        if scanner:
            with tempfile.TemporaryDirectory(prefix="wcos-wl-scan-") as tmpdir:
                tmp = Path(tmpdir)
                for filename, mode, xml_path in CODEGEN_SPEC:
                    self.assertTrue(xml_path.is_file(), f"Missing XML protocol: {xml_path}")
                    out_file = tmp / filename
                    res = subprocess.run(
                        [scanner, mode, str(xml_path), str(out_file)],
                        capture_output=True,
                        text=True,
                        timeout=15,
                        check=False,
                    )
                    self.assertEqual(res.returncode, 0, f"wayland-scanner failed on {filename}: {res.stderr}")
                    gen_text = out_file.read_text(encoding="utf-8")
                    self.assertIn("Generated by wayland-scanner", gen_text)

                    # Every XML <interface name="..."> must appear in both generated .h and .c
                    for iface in _xml_interface_names(xml_path):
                        self.assertIn(
                            f"{iface}_interface",
                            gen_text,
                            f"{filename} missing interface symbol for {iface}",
                        )

                    # Verify zero network headers/URLs in generated code
                    for bad in FORBIDDEN_C_NET_TOKENS:
                        self.assertNotIn(bad, gen_text, f"Forbidden token {bad!r} in generated {filename}")

                    # If the untracked artifact exists on disk, assert exact byte-for-byte parity
                    disk_file = TOPLEVELS_DIR / filename
                    if disk_file.is_file():
                        self.assertEqual(
                            disk_file.read_bytes(),
                            out_file.read_bytes(),
                            f"On-disk {filename} drifted from protocols/{xml_path.name}",
                        )

    def test_on_disk_codegen_artifacts_hygiene_when_present(self) -> None:
        """Any on-disk gen-*.{c,h} artifacts carry valid include guards, wayland-scanner banners, and interface symbols."""
        for filename, mode, xml_path in CODEGEN_SPEC:
            disk_file = TOPLEVELS_DIR / filename
            if not disk_file.is_file():
                continue
            text = disk_file.read_text(encoding="utf-8")
            self.assertTrue(
                text.splitlines()[0].startswith("/* Generated by wayland-scanner"),
                f"{filename} missing wayland-scanner banner",
            )
            if mode == "client-header":
                self.assertIn('#include "wayland-client.h"', text)
                self.assertRegex(text, re.compile(r"#ifndef [A-Z0-9_]+_CLIENT_PROTOCOL_H"))
            else:
                self.assertIn('#include "wayland-util.h"', text)
            for iface in _xml_interface_names(xml_path):
                self.assertIn(f"{iface}_interface", text)
            for bad in FORBIDDEN_C_NET_TOKENS:
                self.assertNotIn(bad, text)

    def test_spdx_headers_and_ast_zero_network_invariants(self) -> None:
        """First-party helpers and this test carry MPL-2.0 SPDX headers and zero network imports/URLs."""
        for py_path in (ATSPI_PY, PROBE_PY, Path(__file__)):
            text = py_path.read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"Missing MPL-2.0 SPDX header in {py_path.relative_to(REPO_ROOT)}",
            )
            bad_imports = _imported_roots(py_path) & FORBIDDEN_PY_NET_IMPORTS
            self.assertEqual(bad_imports, set(), f"Forbidden network imports in {py_path.name}: {bad_imports}")

        for helper in (ATSPI_PY, PROBE_PY):
            lower = helper.read_text(encoding="utf-8").lower()
            for bad_url in ("http://", "https://", "ws://", "wss://"):
                self.assertNotIn(bad_url, lower, f"Forbidden URL {bad_url!r} in {helper.name}")


if __name__ == "__main__":
    unittest.main()
