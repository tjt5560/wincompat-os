#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only contract tests for WCOS P7-36 non-root gaming HID udev rules."""

from __future__ import annotations

import pathlib
import re
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]
RULES_PATH = REPO_ROOT / "kernel" / "systemd-image" / "udev" / "70-wcos-gaming-hid.rules"
HW_GAMING_FRAG = REPO_ROOT / "kernel" / "config" / "hardware" / "60-input-gaming-webcam.config"
BUILD_IMAGE_SH = REPO_ROOT / "kernel" / "systemd-image" / "build-image.sh"
INSTALL_DESKTOP_SH = REPO_ROOT / "kernel" / "systemd-image" / "desktop" / "install-desktop.sh"

TOKEN_RE = re.compile(
    r'^(?P<key>[A-Z]+(?:\{[^}]+\})?)(?P<op>==|!=|\+=|:=|=)"(?P<val>[^"]*)"$'
)
MATCH_KEYS = {"ACTION", "SUBSYSTEM", "KERNEL", "KERNELS", "DRIVERS", "ENV", "ATTRS"}
ASSIGN_KEYS = {"MODE", "TAG"}


def parse_rules(path: pathlib.Path) -> list[tuple[int, list[tuple[str, str, str]]]]:
    parsed: list[tuple[int, list[tuple[str, str, str]]]] = []
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        tokens: list[tuple[str, str, str]] = []
        for part in [p.strip() for p in line.split(",")]:
            m = TOKEN_RE.match(part)
            if not m:
                raise AssertionError(f"{path}:{lineno}: invalid udev token: {part!r}")
            tokens.append((m.group("key"), m.group("op"), m.group("val")))
        parsed.append((lineno, tokens))
    return parsed


class TestGamingHidUdevContract(unittest.TestCase):
    def test_rules_file_spdx_priority_and_syntax(self) -> None:
        self.assertTrue(RULES_PATH.is_file(), f"missing {RULES_PATH}")
        prefix = int(RULES_PATH.name.split("-", 1)[0])
        self.assertLess(
            prefix,
            73,
            "udev rules must be numbered < 73 so systemd 73-seat-late.rules applies uaccess ACLs",
        )
        text = RULES_PATH.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", text.splitlines()[0])

        rules = parse_rules(RULES_PATH)
        self.assertGreaterEqual(len(rules), 10)
        for lineno, tokens in rules:
            keys = [k.split("{", 1)[0] for k, _, _ in tokens]
            for key, op, val in tokens:
                base = key.split("{", 1)[0]
                if base in MATCH_KEYS:
                    self.assertIn(op, {"==", "!="}, f"line {lineno}: {key} must use == or !=")
                elif base in ASSIGN_KEYS:
                    self.assertIn(op, {"=", "+="}, f"line {lineno}: {key} must use = or +=")
                else:
                    self.fail(f"line {lineno}: unexpected/disallowed udev key {key!r}")
                self.assertTrue(val, f"line {lineno}: empty value for {key!r}")
            self.assertIn("ACTION", keys, f"line {lineno}: missing ACTION match")
            self.assertIn("SUBSYSTEM", keys, f"line {lineno}: missing SUBSYSTEM match")

    def test_non_root_uaccess_security_invariants(self) -> None:
        rule_lines = "\n".join(
            raw.strip()
            for raw in RULES_PATH.read_text(encoding="utf-8").splitlines()
            if raw.strip() and not raw.strip().startswith("#")
        )
        # Never world-writable, never shell execution, never keyboards/mice/uinput
        for forbidden in (
            'MODE="0666"',
            'MODE="0777"',
            'MODE="0664"',
            "RUN+=",
            "RUN=",
            "PROGRAM==",
            "ID_INPUT_KEYBOARD",
            "ID_INPUT_MOUSE",
            "uinput",
            'GROUP="wheel"',
            'GROUP="sudo"',
        ):
            self.assertNotIn(forbidden, rule_lines, f"forbidden token {forbidden!r} in gaming HID rules")

        rules = parse_rules(RULES_PATH)
        for lineno, tokens in rules:
            self.assertIn(("MODE", "=", "0660"), tokens, f"line {lineno}: must set MODE=\"0660\"")
            self.assertIn(("TAG", "+=", "uaccess"), tokens, f"line {lineno}: must set TAG+=\"uaccess\"")

    def test_covers_xpad_playstation_nintendo_and_matches_kernel_fragment(self) -> None:
        rules_text = RULES_PATH.read_text(encoding="utf-8")
        frag_text = HW_GAMING_FRAG.read_text(encoding="utf-8")

        for cfg in (
            "CONFIG_HIDRAW=y",
            "CONFIG_INPUT_JOYDEV=m",
            "CONFIG_JOYSTICK_XPAD=m",
            "CONFIG_HID_PLAYSTATION=m",
            "CONFIG_HID_NINTENDO=m",
            "CONFIG_HID_STEAM=m",
        ):
            self.assertIn(cfg, frag_text, f"missing {cfg} in {HW_GAMING_FRAG}")

        for required in (
            'DRIVERS=="xpad"',
            'DRIVERS=="playstation|sony"',
            'DRIVERS=="nintendo"',
            'DRIVERS=="steam"',
            'ENV{ID_INPUT_JOYSTICK}=="1"',
            'ATTRS{idVendor}=="045e"',
            'ATTRS{idVendor}=="054c"',
            'ATTRS{idVendor}=="057e"',
        ):
            self.assertIn(required, rules_text, f"missing {required} in {RULES_PATH}")

    def test_build_image_wiring_and_logind_seat_handover(self) -> None:
        build_text = BUILD_IMAGE_SH.read_text(encoding="utf-8")
        self.assertIn(
            '"$HERE/udev/70-wcos-gaming-hid.rules" "$DIR/usr/lib/udev/rules.d/70-wcos-gaming-hid.rules"',
            build_text,
        )
        desktop_text = INSTALL_DESKTOP_SH.read_text(encoding="utf-8")
        self.assertIn(
            "wcos-user must not be in a device group; logind hands over the devices",
            desktop_text,
        )


if __name__ == "__main__":
    unittest.main()
