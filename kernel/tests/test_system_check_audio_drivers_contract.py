# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Host-only contract for comparing saved audio card driver bindings."""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "kernel/systemd-image/wcos_system_check_compare.py"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


FIXTURE = load("audio_contract_compare_fixture", ROOT / "kernel/tests/test_system_check_compare_contract.py")
SC = load("audio_contract_system_check", ROOT / "kernel/systemd-image/wcos_system_check.py")


class SystemCheckAudioDriversContract(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = Path(td.name).resolve()

    def report(self, cards):
        report = FIXTURE.synthetic()
        report["details"]["peripherals"] = {
            "audio": {
                "present": bool(cards),
                "card_count": len(cards),
                "cards": [{"card": card, "id": "PrivateAudioName", "driver": driver}
                          for card, driver in cards],
            }
        }
        return report

    def run_cli(self, before, after):
        a, b = self.root / "before.json", self.root / "after.json"
        a.write_text(json.dumps(before), encoding="utf-8")
        b.write_text(json.dumps(after), encoding="utf-8")
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        return subprocess.run(
            [sys.executable, "-W", "error::ResourceWarning", str(CLI),
             "--before", str(a), "--after", str(b)],
            capture_output=True, text=True, timeout=30, env=env, cwd=self.root,
        )

    def compare(self, before, after):
        result = self.run_cli(before, after)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        return json.loads(result.stdout)

    def test_synthetic_sysfs_binding_changes_are_informational(self):
        sysfs, dev = self.root / "sys", self.root / "dev"
        sound = sysfs / "class/sound"
        dev.mkdir()
        for name in ("card0", "card1"):
            (sound / name / "device").mkdir(parents=True)
            (sound / name / "id").write_text("PrivateAudioName\n", encoding="utf-8")
        drivers = sysfs / "drivers"
        for name in ("snd_synthetic_a", "snd_synthetic_b"):
            (drivers / name).mkdir(parents=True)
        link0 = sound / "card0/device/driver"
        link1 = sound / "card1/device/driver"
        link0.symlink_to(drivers / "snd_synthetic_a")

        before = FIXTURE.synthetic()
        before["details"]["peripherals"] = SC.inspect_peripherals(sysfs_root=sysfs, dev_root=dev)
        link0.unlink()
        link0.symlink_to(drivers / "snd_synthetic_b")
        link1.symlink_to(drivers / "snd_synthetic_a")
        after = FIXTURE.synthetic()
        after["details"]["peripherals"] = SC.inspect_peripherals(sysfs_root=sysfs, dev_root=dev)

        doc = self.compare(before, after)
        self.assertEqual(doc["drivers"]["audio_cards"], {
            "change": "changed",
            "informational": True,
            "cards": [
                {"device": {"card": "card0"}, "change": "changed",
                 "before": {"driver": "snd_synthetic_a", "bound": True},
                 "after": {"driver": "snd_synthetic_b", "bound": True}},
                {"device": {"card": "card1"}, "change": "changed",
                 "before": {"driver": None, "bound": False},
                 "after": {"driver": "snd_synthetic_a", "bound": True}},
            ],
        })
        self.assertEqual(doc["overall_status"], {"change": "unchanged", "before": "pass", "after": "pass"})
        self.assertEqual(doc["checks"], {})
        self.assertEqual(doc["drivers"]["change"], "unchanged")
        self.assertNotIn("PrivateAudioName", json.dumps(doc))

        link0.unlink()
        unbound = copy.deepcopy(after)
        unbound["details"]["peripherals"] = SC.inspect_peripherals(sysfs_root=sysfs, dev_root=dev)
        doc = self.compare(after, unbound)
        self.assertEqual(doc["drivers"]["audio_cards"]["cards"][0]["after"],
                         {"driver": None, "bound": False})
        self.assertEqual(doc["overall_status"]["change"], "unchanged")

    def test_added_and_removed_cards(self):
        before = self.report([("card0", "snd_synthetic_a")])
        after = self.report([("card2", None)])
        cards = self.compare(before, after)["drivers"]["audio_cards"]["cards"]
        self.assertEqual(cards, [
            {"device": {"card": "card0"}, "change": "removed",
             "before": {"driver": "snd_synthetic_a", "bound": True}, "after": None},
            {"device": {"card": "card2"}, "change": "added",
             "before": None, "after": {"driver": None, "bound": False}},
        ])

    def test_order_and_device_strings_do_not_create_changes(self):
        before = self.report([("card0", "snd_synthetic_a"), ("card1", None)])
        after = copy.deepcopy(before)
        cards = after["details"]["peripherals"]["audio"]["cards"]
        cards.reverse()
        cards[0]["id"] = "AnotherPrivateAudioName"
        doc = self.compare(before, after)
        self.assertEqual(doc["drivers"]["audio_cards"],
                         {"change": "unchanged", "informational": True, "cards": []})
        empty = self.report([])
        self.assertEqual(self.compare(empty, empty)["drivers"]["audio_cards"]["change"], "unchanged")

    def test_older_or_incomplete_reports_are_unknown(self):
        current = self.report([("card0", "snd_synthetic_a")])
        variants = [FIXTURE.synthetic()]
        for peripherals in (
            {},
            {"audio": {}},
            {"audio": {"cards": [{"card": "card0"}]}},
            {"audio": {"status": "skip", "cards": []}},
        ):
            old = FIXTURE.synthetic()
            old["details"]["peripherals"] = peripherals
            variants.append(old)
        for old in variants:
            for before, after, left, right in (
                (old, old, "unknown", "unknown"),
                (old, current, "unknown", "available"),
                (current, old, "available", "unknown"),
            ):
                with self.subTest(old=old["details"].get("peripherals"), left=left, right=right):
                    doc = self.compare(before, after)
                    self.assertEqual(doc["drivers"]["audio_cards"], {
                        "change": "unknown", "informational": True, "cards": [],
                        "before": left, "after": right,
                    })
                    self.assertEqual(doc["overall_status"]["change"], "unchanged")
                    self.assertEqual(doc["drivers"]["change"], "unchanged")

    def test_private_fields_are_omitted_and_inputs_unchanged(self):
        before = self.report([("card0", "snd_synthetic_a")])
        after = self.report([("card0", "PrivateAudioSerial")])
        card = after["details"]["peripherals"]["audio"]["cards"][0]
        card.update({
            "serial": "PrivateAudioSerial",
            "manufacturer": "PrivateAudioManufacturer",
            "name": "PrivateAudioDevice",
        })
        doc = self.compare(before, after)
        encoded = json.dumps(doc)
        for value in ("PrivateAudioName", "PrivateAudioSerial", "PrivateAudioManufacturer",
                      "PrivateAudioDevice", '"serial"', '"manufacturer"', '"id"'):
            self.assertNotIn(value, encoded)
        self.assertEqual(json.loads((self.root / "before.json").read_text()), before)
        self.assertEqual(json.loads((self.root / "after.json").read_text()), after)

    def test_invalid_audio_data_is_rejected(self):
        valid = self.report([("card0", "snd_synthetic_a")])
        invalid_cards = [
            None,
            {},
            ["card0"],
            [{"card": "PrivateAudioName", "driver": None}],
            [{"card": "card0", "driver": 3}],
            [{"card": "card0", "driver": ""}],
            [{"card": "card0", "driver": None}, {"card": "card0", "driver": None}],
        ]
        for cards in invalid_cards:
            with self.subTest(cards=cards):
                bad = copy.deepcopy(valid)
                bad["details"]["peripherals"]["audio"]["cards"] = cards
                result = self.run_cli(valid, bad)
                self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("ERROR", result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertNotIn("PrivateAudioName", result.stderr)


if __name__ == "__main__":
    unittest.main()
