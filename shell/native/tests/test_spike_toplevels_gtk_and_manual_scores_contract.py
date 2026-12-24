#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Phase 6 host-only contract tests for shell/spike/{toplevels,gtk} and manual_scores.json.

Covers:
  - shell/spike/toplevels/{toplevels.c,shared_conn.c,Makefile,protocols/*.xml}
  - shell/spike/gtk/{spike_gtk.c,Makefile}
  - shell/spike/harness/manual_scores.json (scored & ranked via scoring.py against ADR-0003)
  - Clean parity with shell/native/Cargo.toml & shell/native/src/toplevels.rs
  - MPL-2.0 SPDX headers on first-party files and zero-network invariants

Host-only, zero network, no QEMU.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import pathlib
import unittest
import xml.etree.ElementTree as ET

REPO = pathlib.Path(__file__).resolve().parents[3]

FORBIDDEN_NET_MODULES = frozenset(
    {
        "http",
        "urllib",
        "requests",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "aiohttp",
        "httpx",
        "websocket",
    }
)

FORBIDDEN_C_NET_TOKENS = (
    "<sys/socket.h>",
    "<netdb.h>",
    "<netinet/in.h>",
    "<arpa/inet.h>",
    "<curl/",
    "<libsoup/",
    "http://",
    "https://",
    "ws://",
    "wss://",
)


def _load_module(name: str, path: pathlib.Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _ast_imported_roots(path: pathlib.Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".", 1)[0])
    return roots


class TestSpikeToplevelsGtkAndManualScoresContract(unittest.TestCase):
    def test_spike_toplevels_protocols_xml_and_makefile_contract(self) -> None:
        base = REPO / "shell/spike/toplevels"
        proto_dir = base / "protocols"
        xml_files = sorted(proto_dir.glob("*.xml"))
        self.assertEqual(
            [p.name for p in xml_files],
            [
                "ext-foreign-toplevel-list-v1.xml",
                "wlr-foreign-toplevel-management-unstable-v1.xml",
            ],
        )

        parsed = {}
        for xml_path in xml_files:
            tree = ET.parse(xml_path)
            root = tree.getroot()
            self.assertEqual(root.tag, "protocol", f"{xml_path.name} root must be <protocol>")
            proto_name = root.attrib.get("name", "")
            self.assertTrue(proto_name)
            copyright_el = root.find("copyright")
            self.assertIsNotNone(copyright_el, f"{xml_path.name} missing <copyright>")
            self.assertIn("is hereby granted", copyright_el.text or "")
            ifaces = {el.attrib.get("name") for el in root.findall("interface")}
            parsed[proto_name] = ifaces

        self.assertIn("zwlr_foreign_toplevel_manager_v1", parsed["wlr_foreign_toplevel_management_unstable_v1"])
        self.assertIn("zwlr_foreign_toplevel_handle_v1", parsed["wlr_foreign_toplevel_management_unstable_v1"])
        self.assertIn("ext_foreign_toplevel_list_v1", parsed["ext_foreign_toplevel_list_v1"])
        self.assertIn("ext_foreign_toplevel_handle_v1", parsed["ext_foreign_toplevel_list_v1"])

        makefile = (base / "Makefile").read_text(encoding="utf-8")
        for token in (
            "protocols/wlr-foreign-toplevel-management-unstable-v1.xml",
            "protocols/ext-foreign-toplevel-list-v1.xml",
            "wayland-scanner client-header",
            "wayland-scanner private-code",
            "all: toplevels shared_conn",
            "wayland-client",
            "gtk4 wayland-client",
        ):
            self.assertIn(token, makefile)

    def test_spike_toplevels_c_sources_and_native_parity(self) -> None:
        base = REPO / "shell/spike/toplevels"
        tl_c = (base / "toplevels.c").read_text(encoding="utf-8")
        sc_c = (base / "shared_conn.c").read_text(encoding="utf-8")

        for token in (
            "#include <wayland-client.h>",
            "zwlr_foreign_toplevel_manager_v1_interface",
            "ext_foreign_toplevel_list_v1_interface",
            "TL GLOBAL",
            "TL BOUND",
            "TL STATE",
        ):
            self.assertIn(token, tl_c)

        for token in (
            "#include <gtk/gtk.h>",
            "#include <gdk/wayland/gdkwayland.h>",
            "gdk_wayland_display_get_wl_display",
            "zwlr_foreign_toplevel_manager_v1",
            "org.wcos.spike.shared",
            "SHARED manager_seen=",
        ):
            self.assertIn(token, sc_c)

        # Clean parity with native GTK 4 shell decision.
        native_tl = (REPO / "shell/native/src/toplevels.rs").read_text(encoding="utf-8")
        self.assertIn("zwlr_foreign_toplevel_manager_v1", native_tl)
        cargo_toml = (REPO / "shell/native/Cargo.toml").read_text(encoding="utf-8")
        for dep in ("gtk4", "gtk4-layer-shell", "gdk4-wayland", "wayland-client", "wayland-protocols-wlr"):
            self.assertIn(dep, cargo_toml)

    def test_spike_gtk_c_and_makefile_contract(self) -> None:
        base = REPO / "shell/spike/gtk"
        gtk_c = (base / "spike_gtk.c").read_text(encoding="utf-8")
        makefile = (base / "Makefile").read_text(encoding="utf-8")

        for token in (
            "PKGS = gtk4 gtk4-layer-shell-0",
            "spike-gtk: spike_gtk.c",
            "pkg-config --cflags --libs $(PKGS)",
        ):
            self.assertIn(token, makefile)

        for token in (
            "#include <gtk/gtk.h>",
            "#include <gtk4-layer-shell.h>",
            "#define N_ITEMS 2000",
            "GTK_LAYER_SHELL_EDGE_BOTTOM",
            "GTK_LAYER_SHELL_EDGE_LEFT",
            "GTK_LAYER_SHELL_EDGE_RIGHT",
            "SPIKE_READY",
            "SPIKE_SEARCH_FRAME_MS",
            "SPIKE_FRAME_INTERVAL_MS",
            "WCOS_SPIKE_TIME",
        ):
            self.assertIn(token, gtk_c)

    def test_manual_scores_json_and_adr0003_ranking_parity(self) -> None:
        raw = (REPO / "shell/spike/harness/manual_scores.json").read_text(encoding="utf-8")
        data = json.loads(raw)
        self.assertEqual(set(data.keys()), {"gtk", "qt", "iced"})

        scoring = _load_module("wcos_spike_scoring_ms", REPO / "shell/spike/harness/scoring.py")

        results = []
        for cand, entry in data.items():
            gates = entry.get("gates")
            self.assertIsInstance(gates, dict, f"{cand} missing gates dict")
            self.assertEqual(set(gates.keys()), set(scoring.GATES))
            for g, v in gates.items():
                self.assertIsInstance(v, bool, f"{cand}.{g} must be bool")
            metrics = {k: v for k, v in entry.items() if k != "gates"}
            results.append(scoring.score_candidate(cand, metrics, gates))

        # Verify gate outcomes match ADR-0003: gtk & qt pass G1..G6; iced fails G4.
        self.assertTrue(all(data["gtk"]["gates"].values()))
        self.assertTrue(all(data["qt"]["gates"].values()))
        self.assertFalse(data["iced"]["gates"]["G4"])

        # Verify gtk has smaller footprint and higher maintenance score than qt and ranks #1.
        self.assertLess(data["gtk"]["footprint_mib"], data["qt"]["footprint_mib"])
        self.assertGreater(data["gtk"]["maintenance_points"], data["qt"]["maintenance_points"])

        ranked = scoring.rank(results)
        self.assertEqual(ranked["order"], ["gtk", "qt"])
        self.assertEqual(ranked["ineligible"], {"iced": {"failed": ["G4"], "untested": []}})

    def test_spdx_headers_and_zero_network_invariants(self) -> None:
        first_party = [
            pathlib.Path(__file__),
            REPO / "shell/spike/toplevels/toplevels.c",
            REPO / "shell/spike/toplevels/shared_conn.c",
            REPO / "shell/spike/toplevels/Makefile",
            REPO / "shell/spike/gtk/spike_gtk.c",
            REPO / "shell/spike/gtk/Makefile",
        ]
        for p in first_party:
            head = "\n".join(p.read_text(encoding="utf-8").splitlines()[:3])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 header in {p}")

        # Zero network APIs or URLs in C sources, Makefiles, and manual_scores.json.
        for p in (
            REPO / "shell/spike/toplevels/toplevels.c",
            REPO / "shell/spike/toplevels/shared_conn.c",
            REPO / "shell/spike/toplevels/Makefile",
            REPO / "shell/spike/gtk/spike_gtk.c",
            REPO / "shell/spike/gtk/Makefile",
            REPO / "shell/spike/harness/manual_scores.json",
        ):
            lower = p.read_text(encoding="utf-8").lower()
            for bad in FORBIDDEN_C_NET_TOKENS:
                self.assertNotIn(bad, lower, f"forbidden network token {bad!r} in {p}")

        # AST zero-network check on this test file.
        bad = _ast_imported_roots(pathlib.Path(__file__)) & FORBIDDEN_NET_MODULES
        self.assertEqual(bad, set(), f"forbidden network imports in test: {bad}")


if __name__ == "__main__":
    unittest.main()
