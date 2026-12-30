#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract: opt-in Notepad2 guest smoke (stage + --check-log pair for the one-boot guest runner).

Covers compat/apps/guest_notepad2_wayland/notepad2_guest_smoke.py (host side) and
notepad2_wayland_guest.py (guest side): strict parity (MPL-2.0, umask 077 in main(), no network
imports), the unprivileged headless unit, pins matching candidates.toml, the serial-log checker
on a good log and on bad logs, the staged overlay layout, and a host rehearsal that runs the
staged guest script for real under headless labwc (skips without Wine, labwc, grim, the
Wayland/xkbcommon headers or the git-ignored pinned zip). No QEMU is started here.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = ROOT / "compat/apps/guest_notepad2_wayland"
HOST = HERE / "notepad2_guest_smoke.py"
GUEST = HERE / "notepad2_wayland_guest.py"
UNIT = HERE / "wcos-notepad2-wayland-test.service"
CANDIDATES = ROOT / "compat/apps/candidates.toml"
CORPUS = ROOT / "compat/apps/corpus.toml"
TAG = "NOTEPAD2-WAYLAND:"
TOOLS = ("wine", "wineserver", "wineboot", "labwc", "grim", "gcc")


def tiny_png() -> bytes:
    def chunk(t: bytes, d: bytes) -> bytes:
        return len(d).to_bytes(4, "big") + t + d + zlib.crc32(t + d).to_bytes(4, "big")
    raw = b"\x00\xff\x00\x00"
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", (1).to_bytes(4, "big") * 2 + b"\x08\x02\x00\x00\x00")
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def good_log(png: bytes | None = None) -> str:
    png = png or tiny_png()
    enc = base64.b64encode(png).decode()
    pre = "[  101.5] wcos-notepad2-wayland-test[412]: "
    lines = [
        "Booting...",
        pre + f"{TAG} PASS tools wine wineserver labwc grim wcos-vkbd-type Notepad2.exe-pin-ok",
        pre + f"{TAG} PASS compositor labwc headless pixman wayland-0",
        pre + f"{TAG} PASS prefix template wine-10.0 Graphics=wayland",
        pre + f"{TAG} PASS notepad-started winewayland.so loaded pid=900",
        pre + f"{TAG} PASS window-drawn colours=300 lit_permille=500",
        pre + f"{TAG} PASS typed",
        pre + f"{TAG} PASS saved 35 bytes",
        pre + f"{TAG} SCREENSHOT sha256={hashlib.sha256(png).hexdigest()} bytes={len(png)}",
        pre + f"{TAG} BEGIN-PNG",
        *(pre + "NPB64 " + enc[i:i + 76] for i in range(0, len(enc), 76)),
        pre + f"{TAG} END-PNG",
        pre + f"\x1b[0;32m{TAG} RESULT GUEST PASS\x1b[0m",
        "WCOS-SELFTEST: failed-units=[]",
        "WCOS-SYSTEMD-OK",
    ]
    return "\n".join(lines) + "\n"


def run_host(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-I", "-B", str(HOST), *args], capture_output=True, text=True,
                          timeout=300, cwd=cwd or ROOT, check=False)


def candidate() -> dict:
    data = tomllib.loads(CANDIDATES.read_text(encoding="utf-8"))
    return next(c for c in data["candidate"] if c["id"] == "notepad2-x64-4.2.25")


class Notepad2GuestSmokeContract(unittest.TestCase):
    def test_strict_parity_of_both_scripts(self) -> None:
        for path in (HOST, GUEST):
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertEqual(path.stat().st_mode & 0o777, 0o755)
                self.assertEqual(text.splitlines()[1], "# SPDX-License-Identifier: MPL-2.0")
                main = text[text.index("def main("):]
                self.assertIn("os.umask(0o077)", main.split("\n\n\n")[0])
                for net in ("import socket", "urllib", "http.client", "import requests", "ftplib"):
                    self.assertNotIn(net, text)
                self.assertNotRegex(text, r"qemu-system|run-uefi-qemu\.sh\"\s*\]")
        self.assertEqual(UNIT.stat().st_mode & 0o777, 0o644)

    def test_guest_side_is_headless_wayland_and_unprivileged(self) -> None:
        g = GUEST.read_text(encoding="utf-8")
        self.assertIn('k not in ("DISPLAY", "WAYLAND_DISPLAY")', g)
        for s in ('WLR_BACKENDS="headless"', 'WLR_RENDERER="pixman"', '"Graphics"="wayland"', "winewayland.so",
                  '"wine", str(EXE)', '"--ctrl", "s"'):
            self.assertIn(s, g)
        self.assertNotIn("Xvfb", g)
        self.assertNotIn("Xwayland", g)
        self.assertNotIn("wtype", g)
        u = UNIT.read_text(encoding="utf-8")
        self.assertIn("User=wcos-user", u)
        self.assertNotIn("User=root", u)
        self.assertIn("Before=wcos-selftest.service", u)
        self.assertIn("After=", u)
        self.assertIn("wcos-notepad-wayland-test.service", u.split("After=")[1].splitlines()[0])
        self.assertIn("ExecStart=/usr/bin/python3 -u -I -B /usr/local/lib/wcos-notepad2-wayland/"
                      "notepad2_wayland_guest.py", u)

    def test_pins_match_candidates_and_stay_out_of_corpus(self) -> None:
        c = candidate()
        for path in (HOST, GUEST):
            self.assertIn(c["member_sha256"], path.read_text(encoding="utf-8"))
        host = HOST.read_text(encoding="utf-8")
        self.assertIn(c["sha256"], host)
        self.assertIn(c["cache_file"], host)
        self.assertNotIn("notepad2", CORPUS.read_text(encoding="utf-8").lower())

    def test_check_log_accepts_a_good_log_and_recovers_the_png(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "serial.log"
            log.write_text(good_log(), encoding="utf-8")
            p = run_host("--check-log", str(log), "--png-out", str(Path(td) / "out.png"))
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("NOTEPAD2-GUEST: PASS log", p.stdout)
            self.assertEqual((Path(td) / "out.png").read_bytes(), tiny_png())

    def test_check_log_rejects_bad_logs(self) -> None:
        good = good_log()
        png = tiny_png()
        bad = {
            "empty": "",
            "missing typed": good.replace(f"{TAG} PASS typed\n", ""),
            "missing saved": good.replace(f"{TAG} PASS saved 35 bytes", f"{TAG} FAIL saved file missing"),
            "no pin": good.replace(" Notepad2.exe-pin-ok", ""),
            "no wayland driver": good.replace("winewayland.so loaded", "started"),
            "result fail": good + f"{TAG} RESULT FAIL\n",
            "no result": good.replace(f"{TAG} RESULT GUEST PASS", ""),
            "failed units": good.replace("failed-units=[]", "failed-units=['x.service']"),
            "no systemd ok": good.replace("WCOS-SYSTEMD-OK", ""),
            "bad png hash": good.replace(hashlib.sha256(png).hexdigest(), "0" * 64),
            "no png": re.sub(r"[^\n]*NPB64 [^\n]*\n", "", good),
            "other smoke's tag": good.replace(TAG, "NOTEPAD-WAYLAND:"),
        }
        with tempfile.TemporaryDirectory() as td:
            for name, text in bad.items():
                with self.subTest(name=name):
                    log = Path(td) / "serial.log"
                    log.write_text(text, encoding="utf-8")
                    p = run_host("--check-log", str(log))
                    self.assertEqual(p.returncode, 1, p.stdout)
                    self.assertIn("NOTEPAD2-GUEST: FAIL", p.stdout)
            p = run_host("--check-log", str(Path(td) / "missing.log"))
            self.assertEqual(p.returncode, 1)

    def test_stage_layout_or_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "stage"
            p = run_host("--stage", str(dest))
            if p.returncode == 77:
                self.assertTrue(p.stdout.startswith("SKIP: "), p.stdout)
                self.assertFalse(dest.exists())
                self.skipTest(p.stdout.strip())
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            lib = dest / "usr/local/lib/wcos-notepad2-wayland"
            unit = dest / "etc/systemd/system/wcos-notepad2-wayland-test.service"
            link = dest / "etc/systemd/system/multi-user.target.wants/wcos-notepad2-wayland-test.service"
            got = sorted(str(q.relative_to(dest)) for q in dest.rglob("*") if not q.is_dir())
            self.assertEqual(got, sorted([
                "etc/systemd/system/multi-user.target.wants/wcos-notepad2-wayland-test.service",
                "etc/systemd/system/wcos-notepad2-wayland-test.service",
                *(f"usr/local/lib/wcos-notepad2-wayland/{n}" for n in
                  ("License.txt", "Notepad2.exe", "manifest.json", "notepad2_wayland_guest.py", "wcos-vkbd-type")),
            ]))
            self.assertEqual(os.readlink(link), "/etc/systemd/system/wcos-notepad2-wayland-test.service")
            for d in [dest, *(q for q in dest.rglob("*") if q.is_dir() and not q.is_symlink())]:
                self.assertEqual(d.stat().st_mode & 0o777, 0o755, str(d))
            self.assertEqual(hashlib.sha256((lib / "Notepad2.exe").read_bytes()).hexdigest(),
                             candidate()["member_sha256"])
            self.assertEqual((lib / "notepad2_wayland_guest.py").read_bytes(), GUEST.read_bytes())
            self.assertEqual(unit.read_bytes(), UNIT.read_bytes())
            self.assertEqual((lib / "wcos-vkbd-type").stat().st_mode & 0o777, 0o755)
            # A second stage into the same directory is refused.
            p2 = run_host("--stage", str(dest))
            self.assertEqual(p2.returncode, 1, p2.stdout)

    def test_host_rehearsal_of_the_guest_script(self) -> None:
        missing = [t for t in TOOLS if shutil.which(t) is None]
        if missing:
            self.skipTest("missing " + " ".join(missing))
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "stage"
            p = run_host("--stage", str(dest))
            if p.returncode == 77:
                self.skipTest(p.stdout.strip())
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            lib = dest / "usr/local/lib/wcos-notepad2-wayland"
            env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY", "PYTHONPATH")}
            env.update(WCOS_NP2_EXE=str(lib / "Notepad2.exe"), WCOS_NP2_VKBD=str(lib / "wcos-vkbd-type"),
                       WCOS_NP2_TEMPLATE=str(Path(td) / "no-template"))
            r = subprocess.run([sys.executable, "-u", "-I", "-B", str(lib / "notepad2_wayland_guest.py")], env=env,
                               capture_output=True, text=True, timeout=900, check=False)
            log = Path(td) / "serial.log"
            log.write_text(r.stdout + "WCOS-SELFTEST: failed-units=[]\nWCOS-SYSTEMD-OK\n", encoding="utf-8")
            self.assertEqual(r.returncode, 0, "\n".join(ln for ln in r.stdout.splitlines() if "NPB64" not in ln))
            c = run_host("--check-log", str(log))
            self.assertEqual(c.returncode, 0, c.stdout)
            self.assertIn(f"{TAG} PASS saved 35 bytes", r.stdout)


if __name__ == "__main__":
    unittest.main()
