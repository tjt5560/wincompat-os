#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for AT-SPI timeout resilience in test_dpi_keyboard_live.py."""

import ast
import importlib.util
import pathlib
import subprocess
import unittest
from unittest import mock

TESTS_DIR = pathlib.Path(__file__).resolve().parent
LIVE_TEST_PATH = TESTS_DIR / "test_dpi_keyboard_live.py"

FORBIDDEN_NET_MODULES = frozenset(
    {"urllib", "http", "socket", "ftplib", "smtplib", "requests", "httpx", "aiohttp"}
)


def _load_live_module():
    spec = importlib.util.spec_from_file_location("test_dpi_keyboard_live_mod", LIVE_TEST_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestDpiKeyboardLiveResilience(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = _load_live_module()

    def test_dump_nodes_handles_timeout_and_bad_json(self) -> None:
        with mock.patch.object(
            self.mod.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=["python3"], timeout=8.0),
        ) as m_run:
            self.assertEqual(self.mod.dump_nodes({}, "wcos-shell", frame_title="Personalization", timeout=4.0), [])
            args, kwargs = m_run.call_args
            self.assertEqual(args[0][-3:], ["wcos-shell", "dump", "Personalization"])
            self.assertEqual(kwargs["timeout"], 4.0)

        bad_json = subprocess.CompletedProcess(args=["python3"], returncode=0, stdout="{not-json", stderr="")
        with mock.patch.object(self.mod.subprocess, "run", return_value=bad_json):
            self.assertEqual(self.mod.dump_nodes({}, "wcos-shell"), [])

    def test_activate_node_handles_timeout(self) -> None:
        with mock.patch.object(
            self.mod.subprocess,
            "run",
            side_effect=subprocess.TimeoutExpired(cmd=["python3"], timeout=8.0),
        ):
            self.assertFalse(self.mod.activate_node({}, "wcos-shell", "Personalization"))

    def test_wait_for_atspi_frame_retries_across_transient_timeouts(self) -> None:
        expected = [
            {"role": "frame", "name": "Personalization", "text": "", "visible": True, "focused": False},
            {"role": "push button", "name": "Aurora", "text": "", "visible": True, "focused": True},
        ]
        calls: list[tuple[str, str]] = []

        def fake_dump(env, app_name, frame_title="", timeout=8.0):
            calls.append((app_name, frame_title))
            if len(calls) < 3:
                return []
            return expected

        with (
            mock.patch.object(self.mod, "dump_nodes", side_effect=fake_dump),
            mock.patch.object(self.mod.time, "sleep", return_value=None),
        ):
            got = self.mod.wait_for_atspi_frame({}, "wcos-shell", "Personalization", timeout=5.0)
        self.assertEqual(got, expected)
        self.assertEqual(calls, [("wcos-shell", "Personalization")] * 3)

    def test_wait_for_atspi_frame_reports_attempts_on_deadline(self) -> None:
        clock = iter([0.0, 0.0, 0.1, 0.2, 0.6, 0.6])
        with (
            mock.patch.object(self.mod, "dump_nodes", return_value=[]),
            mock.patch.object(self.mod.time, "monotonic", side_effect=lambda: next(clock, 10.0)),
            mock.patch.object(self.mod.time, "sleep", return_value=None),
        ):
            with self.assertRaises(AssertionError) as ctx:
                self.mod.wait_for_atspi_frame({}, "wcos-shell", "Personalization", timeout=0.5)
        self.assertIn("Personalization", str(ctx.exception))
        self.assertIn("attempts", str(ctx.exception))

    def test_helper_hardening_and_zero_network_invariants(self) -> None:
        src = LIVE_TEST_PATH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("Atspi.set_timeout(", self.mod.AT_SPI_HELPER)
        self.assertIn("if not visible:", self.mod.AT_SPI_HELPER)
        self.assertIn("MAX_DEPTH", self.mod.AT_SPI_HELPER)
        self.assertIn("AT_SPI_BUS_ADDRESS", src)
        self.assertIn("NO_AT_BRIDGE", src)
        # Verify none of the live assertions were relaxed.
        for marker in (
            "for scale in (1.5, 2.0):",
            'wait_for_atspi_frame(env, "wcos-shell", "Personalization")',
            'wait_for_atspi_frame(env, "wcos-shell", "Compatibility Center")',
            'wait_for_atspi_frame(env, "wcos-explorer", "Files")',
            "assert_zero_network(",
        ):
            self.assertIn(marker, src)

        tree = ast.parse(src, filename=str(LIVE_TEST_PATH))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_MODULES)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_MODULES)


if __name__ == "__main__":
    unittest.main()
