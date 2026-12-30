#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host contract: pinned Notepad2 opens, types and saves under Wine's Wayland driver in headless labwc.

The live test skips when Wine, labwc, grim, the Wayland/xkbcommon headers or the
git-ignored pinned zip are missing. The static tests always run.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HOST = ROOT / "compat/apps/wayland_host"
RUNNER = HOST / "notepad2_wayland_host.py"
HELPER = HOST / "wcos_vkbd_type.c"
DOC = ROOT / "docs/compat/GUI_EDITOR_WINDOW_PATH.md"
GUEST_7ZA = ROOT / "compat/peloader/guest_7za_roundtrip/verify_7za_roundtrip.py"
BANNED = ("gets(", "strcpy(", "strcat(", "sprintf(", "system(", "popen(")


def _load_runner():
    sys.path.insert(0, str(HOST))
    try:
        import notepad2_wayland_host as mod  # noqa: PLC0415
    finally:
        sys.path.pop(0)
    return mod


class Notepad2WineWaylandHostContract(unittest.TestCase):
    def test_sources_are_original_and_headless(self) -> None:
        runner = RUNNER.read_text(encoding="utf-8")
        helper = HELPER.read_text(encoding="utf-8")
        self.assertTrue(RUNNER.stat().st_mode & 0o111, "runner must be executable")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", runner.splitlines()[1])
        self.assertIn("SPDX-License-Identifier: MPL-2.0", helper.splitlines()[0])
        for bad in BANNED:
            self.assertNotIn(bad, helper.replace("snprintf(", "").replace("fprintf(", ""), bad)
        # No X: DISPLAY is stripped, the compositor is headless, the driver is forced to wayland.
        self.assertIn('"DISPLAY", "WAYLAND_DISPLAY"', runner)
        self.assertIn('WLR_BACKENDS="headless"', runner)
        self.assertIn('"/d", "wayland"', runner)
        self.assertNotIn("Xvfb", runner)
        self.assertNotRegex(runner, r"\[\s*\"qemu-system|run-uefi-qemu")
        for net in ("import socket", "urllib", "http.client", "requests"):
            self.assertNotIn(net, runner)
        # The helper uploads a full named keymap and presses modifier keys.
        self.assertIn("xkb_keymap_new_from_names", helper)
        self.assertIn("XKB_KEY_Shift_L", helper)
        self.assertIn("XKB_KEY_Control_L", helper)

    def test_host_scripts_strict_parity(self) -> None:
        # notepad2_wayland_host.py and verify_7za_roundtrip.py: MPL-2.0, umask 077 in main(), no network imports.
        for path in (RUNNER, GUEST_7ZA):
            src = path.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", src[:300], path.name)
            self.assertIn("os.umask(0o077)", src, path.name)
            for net in ("import socket", "import urllib", "from urllib", "import http", "import requests"):
                self.assertNotIn(net, src, f"{path.name}: {net}")

    def test_pins_match_candidate_entry(self) -> None:
        mod = _load_runner()
        cand = (ROOT / "compat/apps/candidates.toml").read_text(encoding="utf-8")
        self.assertIn(mod.ZIP_SHA256, cand)
        self.assertIn(mod.EXE_SHA256, cand)
        self.assertTrue(str(mod.ZIP.relative_to(ROOT)).startswith("kernel/boot/work/app-cache/"))

    def test_doc_records_exact_result(self) -> None:
        text = DOC.read_text(encoding="utf-8")
        self.assertIn("## Host run under Wine's Wayland driver (2026-12-29)", text)
        for needle in (
            "`10.0~repack-6`", "`labwc 0.8.3-1`", "no third-party repositories",
            "`Hello from Notepad2 on Wine Wayland` (35 bytes)",
            "Failed to read events from the compositor, terminating process",
            "**What works.**", "**What fails or is missing.**", "Not tested yet",
        ):
            self.assertIn(needle, text, needle)
        self.assertNotIn("Notepad2.exe", (ROOT / "compat/apps/corpus.toml").read_text(encoding="utf-8"))

    def test_live_open_type_save_when_available(self) -> None:
        mod = _load_runner()
        miss = mod.missing_prereqs()
        if miss:
            self.skipTest("missing: " + ", ".join(miss))
        with tempfile.TemporaryDirectory(prefix="wcos-np2-contract-") as td:
            out = Path(td)
            res = subprocess.run([sys.executable, str(RUNNER), "--out", str(out)],
                                 capture_output=True, text=True, timeout=300)
            summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["result"], "PASS", f"{summary} stderr={res.stderr[-800:]!r}")
            self.assertEqual(res.returncode, 0)
            self.assertEqual(summary["x_display_set"], 0)
            for name in ("notepad2-opened.png", "notepad2-typed.png", "notepad2-saved.png"):
                data = (out / name).read_bytes()
                self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"), name)
            self.assertTrue(all(isinstance(v, int) for v in summary["steps"].values()))
            self.assertRegex(json.dumps(summary), re.compile(r'"saved_bytes_match": 1'))


if __name__ == "__main__":
    unittest.main()
