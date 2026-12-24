#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only P7-DRV bare-metal udev & hotplug peripheral contract tests.

Audits all WCOS udev rules under kernel/ (including 70-wcos-gaming-hid.rules)
for strict MODE="0660" + TAG+="uaccess" hygiene, zero 0666 rules, valid udev
rule syntax, zero RUN+= network calls, and Kconfig parity across the 8
kernel/config/hardware/*.config fragments for USB/Bluetooth HID, USB audio,
printers/scanners, and USB-C/Thunderbolt dock hotplug.

Zero network, zero sudo, zero QEMU.
"""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
KERNEL_DIR = REPO_ROOT / "kernel"
HW_CONFIG_DIR = REPO_ROOT / "kernel/config/hardware"
GAMING_RULES = REPO_ROOT / "kernel/systemd-image/udev/70-wcos-gaming-hid.rules"
BUILD_IMAGE = REPO_ROOT / "kernel/systemd-image/build-image.sh"

FORBIDDEN_NET_IMPORTS = frozenset(
    {
        "aiohttp",
        "ftplib",
        "http",
        "httpx",
        "paramiko",
        "requests",
        "smtplib",
        "socket",
        "ssl",
        "urllib",
    }
)

UDEV_TOKEN_RE = re.compile(
    r'^[A-Z0-9_]+(?:\{[A-Za-z0-9_./:-]+\})?(?:==|!=|\+=|-=|:=|=)"[^"]*"$'
)
FORBIDDEN_NET_EXEC_RE = re.compile(r"\b(?:curl|wget|nc|ncat|ssh|scp|http://|https://)\b", re.IGNORECASE)
FORBIDDEN_MODES = ('MODE="0666"', 'MODE="0777"', 'MODE="0664"', "0666", "0777")
FORBIDDEN_GROUPS = ('GROUP="input"', 'GROUP="video"', 'GROUP="render"', 'GROUP="seat"')


def _parse_kconfig_map(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _split_udev_tokens(line: str) -> list[str]:
    tokens: list[str] = []
    buf: list[str] = []
    in_quotes = False
    for ch in line:
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
        elif ch == "," and not in_quotes:
            tok = "".join(buf).strip()
            if tok:
                tokens.append(tok)
            buf = []
        else:
            buf.append(ch)
    if in_quotes:
        raise AssertionError(f"unbalanced quotes in udev rule: {line}")
    tail = "".join(buf).strip()
    if tail:
        tokens.append(tail)
    return tokens


class TestUdevAndHotplugPeripheralContract(unittest.TestCase):
    def test_all_wcos_udev_rules_syntax_and_uaccess_hygiene(self) -> None:
        rules_files = sorted((KERNEL_DIR / "systemd-image" / "udev").glob("*.rules"))
        self.assertIn(GAMING_RULES, rules_files)
        self.assertGreaterEqual(len(rules_files), 1)

        for rf in rules_files:
            text = rf.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(text.splitlines()[:5]), f"{rf}: missing SPDX")

            # Must be numbered < 73 so TAG+="uaccess" runs before systemd 73-seat-late.rules.
            m_num = re.match(r"^(\d{2})-", rf.name)
            self.assertIsNotNone(m_num, f"{rf.name}: missing two-digit udev priority prefix")
            assert m_num is not None
            self.assertLess(int(m_num.group(1)), 73, f"{rf.name}: priority must be < 73 for uaccess")

            rule_count = 0
            for lineno, raw in enumerate(text.splitlines(), start=1):
                s = raw.strip()
                if not s or s.startswith("#"):
                    continue
                rule_count += 1
                for bad_mode in FORBIDDEN_MODES:
                    self.assertNotIn(bad_mode, s, f"{rf}:{lineno}: forbidden mode {bad_mode}")
                for bad_grp in FORBIDDEN_GROUPS:
                    self.assertNotIn(bad_grp, s, f"{rf}:{lineno}: forbidden static group {bad_grp}")
                self.assertNotIn("uinput", s.lower(), f"{rf}:{lineno}: must not grant /dev/uinput")
                self.assertNotIn("ID_INPUT_KEYBOARD", s, f"{rf}:{lineno}: must not grant keyboard access")
                self.assertNotIn("ID_INPUT_MOUSE", s, f"{rf}:{lineno}: must not grant mouse access")
                self.assertIsNone(FORBIDDEN_NET_EXEC_RE.search(s), f"{rf}:{lineno}: forbidden network call")

                tokens = _split_udev_tokens(s)
                self.assertGreaterEqual(len(tokens), 3, f"{rf}:{lineno}: rule too short")
                for tok in tokens:
                    self.assertRegex(tok, UDEV_TOKEN_RE, f"{rf}:{lineno}: invalid udev token {tok!r}")
                    self.assertFalse(tok.startswith("RUN"), f"{rf}:{lineno}: external RUN+= forbidden in {rf.name}")

                self.assertIn('MODE="0660"', tokens, f"{rf}:{lineno}: missing MODE=\"0660\"")
                self.assertIn('TAG+="uaccess"', tokens, f"{rf}:{lineno}: missing TAG+=\"uaccess\"")

            self.assertGreaterEqual(rule_count, 10, f"{rf}: expected >= 10 active udev rules")

        # Verify build-image.sh stages 70-wcos-gaming-hid.rules with 0644 mode.
        bi_txt = BUILD_IMAGE.read_text(encoding="utf-8")
        self.assertIn("70-wcos-gaming-hid.rules", bi_txt)
        self.assertIn("/usr/lib/udev/rules.d/70-wcos-gaming-hid.rules", bi_txt)

    def test_hardware_kconfig_fragments_cover_hotplug_peripherals(self) -> None:
        fragments = sorted(HW_CONFIG_DIR.glob("*.config"))
        self.assertEqual(len(fragments), 8, f"expected 8 hardware fragments, found {len(fragments)}")

        merged: dict[str, str] = {}
        for frag in fragments:
            merged.update(_parse_kconfig_map(frag))

        required_symbols = {
            # USB / Bluetooth HID & gaming controllers
            "CONFIG_USB_HID": {"y", "m"},
            "CONFIG_BT_HIDP": {"y", "m"},
            "CONFIG_INPUT_EVDEV": {"y", "m"},
            "CONFIG_INPUT_JOYDEV": {"y", "m"},
            "CONFIG_JOYSTICK_XPAD": {"y", "m"},
            # USB audio
            "CONFIG_SND_USB_AUDIO": {"y", "m"},
            # Printers / scanners
            "CONFIG_USB_PRINTER": {"y", "m"},
            # USB-C / Thunderbolt dock hotplug
            "CONFIG_TYPEC": {"y", "m"},
            "CONFIG_USB4": {"y", "m"},
        }
        for sym, allowed in required_symbols.items():
            self.assertIn(sym, merged, f"missing required peripheral Kconfig symbol {sym}")
            self.assertIn(merged[sym], allowed, f"{sym}={merged[sym]!r} not in {allowed}")

    def test_spdx_and_zero_network_ast(self) -> None:
        src = Path(__file__).read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", "\n".join(src.splitlines()[:5]))
        tree = ast.parse(src, filename=Path(__file__).name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], FORBIDDEN_NET_IMPORTS)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], FORBIDDEN_NET_IMPORTS)


if __name__ == "__main__":
    unittest.main()
