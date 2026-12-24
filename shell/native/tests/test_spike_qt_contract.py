#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for the Qt 6/QML ADR-0003 toolkit spike files.

Covers all five tracked files under ``shell/spike/qt/``:
- ``CMakeLists.txt``
- ``spike.qrc``
- ``main.cpp``
- ``Taskbar.qml``
- ``StartPopup.qml``

Verifies SPDX headers, zero network imports/APIs/URLs, QML/Qt resource and
CMake build parity, C++/QML syntax hygiene (balanced delimiters and
``Spike`` context-property / Q_INVOKABLE parity), and ADR-0003 harness
protocol parity. Runs strictly host-only with zero network access.
"""

from __future__ import annotations

import ast
import re
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
QT_DIR = REPO_ROOT / "shell" / "spike" / "qt"

CMAKE_PATH = QT_DIR / "CMakeLists.txt"
QRC_PATH = QT_DIR / "spike.qrc"
MAIN_CPP = QT_DIR / "main.cpp"
TASKBAR_QML = QT_DIR / "Taskbar.qml"
START_QML = QT_DIR / "StartPopup.qml"

SPDX_REQUIRED_FILES = [
    CMAKE_PATH,
    MAIN_CPP,
    TASKBAR_QML,
    START_QML,
]

ALL_FIVE_FILES = [
    CMAKE_PATH,
    QRC_PATH,
    MAIN_CPP,
    TASKBAR_QML,
    START_QML,
]

FORBIDDEN_NET_TOKENS = [
    "Qt6::Network",
    "QtNetwork",
    "QNetworkAccessManager",
    "QNetworkRequest",
    "QTcpSocket",
    "QUdpSocket",
    "QWebSocket",
    "XMLHttpRequest",
    "sys/socket.h",
    "netdb.h",
    "arpa/inet.h",
    "libcurl",
    "http://",
    "https://",
    "ws://",
    "wss://",
]

FORBIDDEN_PY_NET_IMPORTS = {
    "urllib",
    "urllib3",
    "requests",
    "http",
    "httpx",
    "aiohttp",
    "socket",
    "ftplib",
    "smtplib",
    "ssl",
}


def strip_c_qml_comments_and_strings(text: str) -> str:
    """Remove // comments, /* */ comments, and double-quoted strings for delimiter balance."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        elif ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n and text[i] != quote:
                if text[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def check_balanced_delimiters(text: str) -> tuple[bool, str]:
    """Verify (), {}, and [] are strictly balanced outside comments/strings."""
    stripped = strip_c_qml_comments_and_strings(text)
    pairs = {")": "(", "}": "{", "]": "["}
    stack: list[str] = []
    for ch in stripped:
        if ch in "({[":
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack[-1] != pairs[ch]:
                return False, f"unexpected closing {ch!r}"
            stack.pop()
    if stack:
        return False, f"unclosed delimiters remaining: {stack!r}"
    return True, "ok"


class TestSpikeQtContract(unittest.TestCase):
    def test_qrc_xml_and_cmake_resource_parity(self) -> None:
        """spike.qrc is valid XML matching QML files on disk and CMakeLists.txt targets."""
        for path in ALL_FIVE_FILES:
            self.assertTrue(path.is_file(), f"Missing Qt spike file: {path}")

        root = ET.fromstring(QRC_PATH.read_text(encoding="utf-8"))
        self.assertEqual(root.tag, "RCC")
        qresources = root.findall("qresource")
        self.assertEqual(len(qresources), 1)
        prefix = qresources[0].attrib.get("prefix")
        self.assertEqual(prefix, "/spike")

        qrc_files = [el.text.strip() for el in qresources[0].findall("file") if el.text]
        self.assertEqual(sorted(qrc_files), ["StartPopup.qml", "Taskbar.qml"])

        disk_qml = sorted(p.name for p in QT_DIR.glob("*.qml"))
        self.assertEqual(disk_qml, sorted(qrc_files))

        # Every qrc:/spike/<name> URL loaded in main.cpp must be declared in spike.qrc
        cpp = MAIN_CPP.read_text(encoding="utf-8")
        loaded_urls = sorted(set(re.findall(r'qrc:/spike/([A-Za-z0-9_.-]+\.qml)', cpp)))
        self.assertEqual(loaded_urls, sorted(qrc_files))

        # CMakeLists.txt must declare spike-qt with main.cpp + spike.qrc, AUTOMOC, AUTORCC
        cmake = CMAKE_PATH.read_text(encoding="utf-8")
        for needle in [
            "project(spike_qt LANGUAGES CXX)",
            "set(CMAKE_CXX_STANDARD 17)",
            "set(CMAKE_AUTOMOC ON)",
            "set(CMAKE_AUTORCC ON)",
            "find_package(Qt6 REQUIRED COMPONENTS Quick QuickControls2 Qml)",
            "find_package(LayerShellQt REQUIRED)",
            "qt_add_executable(spike-qt main.cpp spike.qrc)",
            "Qt6::Quick",
            "Qt6::QuickControls2",
            "Qt6::Qml",
            "LayerShellQt::Interface",
        ]:
            self.assertIn(needle, cmake, f"CMakeLists.txt missing {needle!r}")

    def test_cpp_and_qml_syntax_hygiene_and_spike_binding_parity(self) -> None:
        """C++ and QML sources have balanced delimiters and exact Spike context parity."""
        for path in (MAIN_CPP, TASKBAR_QML, START_QML):
            text = path.read_text(encoding="utf-8")
            ok, msg = check_balanced_delimiters(text)
            self.assertTrue(ok, f"Delimiter imbalance in {path.name}: {msg}")

        cpp = MAIN_CPP.read_text(encoding="utf-8")
        self.assertIn("Q_OBJECT", cpp)
        self.assertIn('#include "main.moc"', cpp)
        self.assertIn('setContextProperty("Spike", &spike)', cpp)
        self.assertIn('QMetaObject::invokeMethod(popupContent, "onFrame")', cpp)

        # Extract Q_PROPERTY names and Q_INVOKABLE method names exposed on Spike
        props = set(re.findall(r"Q_PROPERTY\([^)]+\s+(\w+)\s+READ\s+", cpp))
        invokables = set(re.findall(r"Q_INVOKABLE\s+\S+\s+(\w+)\s*\(", cpp))
        exposed = props | invokables
        self.assertEqual(
            props,
            {"rtl", "vertical", "openAtStart", "scrollBench", "clockText"},
        )
        self.assertEqual(invokables, {"nowNs", "ready", "logLine", "togglePopup"})

        # Every Spike.<member> referenced in QML must exist on the C++ Spike object
        qml_refs: set[str] = set()
        for qml_path in (TASKBAR_QML, START_QML):
            qml_text = qml_path.read_text(encoding="utf-8")
            qml_refs.update(re.findall(r"\bSpike\.(\w+)\b", qml_text))
            self.assertIn("import QtQuick", qml_text)
            self.assertIn("import QtQuick.Controls.Basic", qml_text)
            self.assertIn("import QtQuick.Layouts", qml_text)

        self.assertTrue(qml_refs, "Expected QML files to reference Spike context")
        missing = qml_refs - exposed
        self.assertEqual(missing, set(), f"QML references undefined Spike members: {missing}")

        # StartPopup.qml must define function onFrame() matching invokeMethod in main.cpp
        start_qml = START_QML.read_text(encoding="utf-8")
        self.assertIn("function onFrame()", start_qml)

    def test_harness_protocol_and_layer_shell_contract(self) -> None:
        """Qt spike implements all ADR-0003 harness env vars, markers, and 4-edge anchors."""
        cpp = MAIN_CPP.read_text(encoding="utf-8")
        for needle in [
            "LayerShellQt::Shell::useLayerShell()",
            "WCOS_SPIKE_RTL",
            "WCOS_SPIKE_OPEN",
            "WCOS_SPIKE_SCROLL",
            "WCOS_SPIKE_TIME",
            "WCOS_SPIKE_EDGE",
            "AnchorTop",
            "AnchorBottom",
            "AnchorLeft",
            "AnchorRight",
            "wcos-spike-taskbar",
            "wcos-spike-start",
            "SPIKE_READY",
        ]:
            self.assertIn(needle, cpp, f"main.cpp missing {needle!r}")

        taskbar = TASKBAR_QML.read_text(encoding="utf-8")
        for needle in [
            'Accessible.name: "Start"',
            "Spike.togglePopup()",
            '["Files", "Notes", "Settings"]',
            "Spike.clockText",
            "Qt.RightToLeft",
        ]:
            self.assertIn(needle, taskbar, f"Taskbar.qml missing {needle!r}")

        start_qml = START_QML.read_text(encoding="utf-8")
        for needle in [
            "i < 2000",
            "SPIKE_SEARCH_FRAME_MS",
            "SPIKE_FRAME_INTERVAL_MS",
            "SPIKE_SCROLL_DONE",
            'Accessible.name: "Search apps"',
            "Accessible.List",
            "Accessible.ListItem",
        ]:
            self.assertIn(needle, start_qml, f"StartPopup.qml missing {needle!r}")

    def test_spdx_headers_and_zero_network_invariants(self) -> None:
        """First-party Qt spike files carry MPL-2.0 SPDX headers and zero network APIs/URLs."""
        for path in SPDX_REQUIRED_FILES:
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn(
                "SPDX-License-Identifier: MPL-2.0",
                head,
                f"Missing MPL-2.0 SPDX header in {path.relative_to(REPO_ROOT)}",
            )

        for path in ALL_FIVE_FILES:
            text = path.read_text(encoding="utf-8")
            for tok in FORBIDDEN_NET_TOKENS:
                self.assertNotIn(
                    tok,
                    text,
                    f"Forbidden network token {tok!r} found in {path.relative_to(REPO_ROOT)}",
                )

    def test_self_ast_zero_network_imports(self) -> None:
        """This test module imports zero network libraries."""
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        bad = imported & FORBIDDEN_PY_NET_IMPORTS
        self.assertEqual(bad, set(), f"Forbidden network imports in test module: {bad}")


if __name__ == "__main__":
    unittest.main()
