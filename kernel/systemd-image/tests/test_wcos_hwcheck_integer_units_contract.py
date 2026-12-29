#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract: wcos-hwcheck.py --json writes whole numbers only.

The shell reads this report (directly and inside the System Check bundle) with a strict
JSON parser that refuses any number with a fraction or exponent, so sizes are whole MiB.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
HWCHECK = ROOT / "kernel/systemd-image/wcos-hwcheck.py"


def load():
    spec = importlib.util.spec_from_file_location("wcos_hwcheck_int_units", HWCHECK)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def float_paths(doc, path=""):
    found = []
    if isinstance(doc, float):
        found.append(path or ".")
    elif isinstance(doc, dict):
        for key, value in doc.items():
            found += float_paths(value, f"{path}.{key}")
    elif isinstance(doc, list):
        for index, value in enumerate(doc):
            found += float_paths(value, f"{path}[{index}]")
    return found


class HwcheckIntegerUnits(unittest.TestCase):
    def run_json(self, *extra: str) -> dict:
        result = subprocess.run(
            [sys.executable, "-B", str(HWCHECK), "--vm-mode", "--json", *extra],
            capture_output=True, text=True, timeout=60,
        )
        self.assertIn(result.returncode, (0, 1, 2), result.stderr)
        return json.loads(result.stdout)

    def test_json_has_no_floats_and_uses_mib(self) -> None:
        for args in (
            ("--disk-total-gib", "64", "--disk-free-gib", "32"),
            ("--disk-total-gib", "1.5", "--disk-free-gib", "0.333"),
            (),
        ):
            doc = self.run_json(*args)
            self.assertEqual(float_paths(doc), [], args)
            raw = json.dumps(doc)
            self.assertNotIn("_gib", raw)
            for key in ("total_mib", "free_mib", "min_disk_mib"):
                self.assertIs(type(doc["disk"][key]), int, key)
            self.assertIs(type(doc["memory"]["total_mib"]), int)

    def test_values_and_rounding_never_turn_fail_into_pass(self) -> None:
        hw = load()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            d = hw.inspect_disk(root, min_disk_gib=64.0, override_total_gib=64.0, override_free_gib=32.0)
            self.assertEqual((d["total_mib"], d["free_mib"], d["min_disk_mib"]), (65536, 32768, 65536))
            self.assertTrue(d["meets_min"])
            self.assertTrue(d["meets_baremetal_min"])
            # 63.9996 GiB rounds down to 65535 MiB and stays below a 64 GiB minimum.
            d = hw.inspect_disk(root, min_disk_gib=64.0, override_total_gib=63.9996)
            self.assertEqual(d["total_mib"], 65535)
            self.assertFalse(d["meets_min"])
            # A fractional minimum rounds up.
            d = hw.inspect_disk(root, min_disk_gib=0.0005, override_total_gib=0.0)
            self.assertEqual(d["min_disk_mib"], 1)
            self.assertFalse(d["meets_min"])
            d = hw.inspect_disk(root, min_disk_gib=60.0, override_total_gib=59.99)
            self.assertFalse(d["meets_baremetal_min"])

    def test_text_output_still_reports_gib(self) -> None:
        result = subprocess.run(
            [sys.executable, "-B", str(HWCHECK), "--vm-mode",
             "--disk-total-gib", "64", "--disk-free-gib", "32"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertIn("total=64.00 GiB free=32.00 GiB (min=1.00 GiB)", result.stdout)


if __name__ == "__main__":
    unittest.main()
