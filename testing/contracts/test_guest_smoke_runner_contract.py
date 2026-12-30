#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""Contract for testing/guest/run_guest_smokes.py, with a fake boot runner and fake smokes.

Host-only: no QEMU. The fake boot reads the merged --extra-units tree and writes a serial log
from it, so the runner's staging, single boot, ordered checks, image SHA, WORKBOARD slot claim
and integer-only JSON summary are all exercised end to end.
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "testing/guest"))
import run_guest_smokes as rgs  # noqa: E402

BOARD = """# Workboard

| Owner | Paths | What | Since (America/Toronto) |
|---|---|---|---|
{rows}
## Default ownership

- testing/: Testing
"""

FAKE_STAGE = """import sys, pathlib
name, out = sys.argv[1], pathlib.Path(sys.argv[2])
if name == "skipme":
    sys.exit(77)
if name == "stagefail":
    sys.exit(5)
f = out / "etc/systemd/system" / ("clash.service" if name.startswith("clash") else f"{name}.service")
f.parent.mkdir(parents=True, exist_ok=True)
f.write_text(f"FAKE-SMOKE: {name} PASS\\n")
wants = out / "etc/systemd/system/multi-user.target.wants"
wants.mkdir(parents=True, exist_ok=True)
(wants / f.name).symlink_to(f"/etc/systemd/system/{f.name}")
"""
FAKE_CHECK = """import sys, pathlib
name, log = sys.argv[1], pathlib.Path(sys.argv[2]).read_text()
order = pathlib.Path(sys.argv[3])
order.write_text(order.read_text() + name + "\\n" if order.exists() else name + "\\n")
sys.exit(0 if f"FAKE-SMOKE: {name} PASS" in log and name != "badcheck" else 1)
"""
FAKE_BOOT = """import sys, pathlib
extra, image, serial, mode, marker = (pathlib.Path(a) for a in sys.argv[1:6])
marker.write_text("booted")
lines = [p.read_text() for p in sorted(extra.rglob("*.service")) if not p.is_symlink()]
serial.write_text("".join(lines) + "WCOS-SYSTEMD-OK\\n")
if mode.name == "write-image":
    with image.open("ab") as f:
        f.write(b"x")
sys.exit(3 if mode.name == "boot-fails" else 0)
"""


def walk_values(obj):
    if isinstance(obj, dict):
        for v in obj.values():
            yield from walk_values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from walk_values(v)
    else:
        yield obj


class GuestSmokeRunnerContract(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.d = Path(self._td.name)
        for n, src in (("stage.py", FAKE_STAGE), ("check.py", FAKE_CHECK), ("boot.py", FAKE_BOOT)):
            (self.d / n).write_text(src, encoding="utf-8")
        self.image = self.d / "guest.img"
        self.image.write_bytes(b"\0" * 4096)
        self.board = self.d / "WORKBOARD.md"
        self.serial = self.d / "serial.log"
        self.marker = self.d / "booted"
        self.order = self.d / "order.txt"
        self.out = self.d / "out"

    def tearDown(self) -> None:
        self._td.cleanup()

    def registry(self, names: list[str]) -> Path:
        reg = self.d / "smokes.toml"
        body = ""
        for n in names:
            body += (f'[[smoke]]\nname = "{n}"\nowner = "Testing"\n'
                     f'stage = ["python3", "{self.d / "stage.py"}", "{n}", "{{stage}}"]\n'
                     f'check = ["python3", "{self.d / "check.py"}", "{n}", "{{serial}}", "{self.order}"]\n\n')
        reg.write_text(body, encoding="utf-8")
        return reg

    def go(self, names: list[str], mode: str = "ok", rows: str = "", env: dict | None = None,
           qemu: bool = False) -> tuple[int, str, str]:
        self.board.write_text(BOARD.format(rows=rows), encoding="utf-8")
        before_board = self.board.read_text(encoding="utf-8")
        boot = json.dumps(["python3", str(self.d / "boot.py"), "{extra}", "{image}", str(self.serial),
                           str(self.d / mode), str(self.marker)])
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = rgs.main(["--image", str(self.image), "--out", str(self.out), "--registry",
                           str(self.registry(names)), "--workboard", str(self.board), "--boot-cmd", boot,
                           "--serial", str(self.serial), "--timeout", "60"],
                          qemu_check=lambda: qemu, env={"WCOS_GUEST_SMOKES": "1"} if env is None else env)
        self.assertEqual(self.board.read_text(encoding="utf-8"), before_board, "slot claim was not removed")
        return rc, buf.getvalue(), before_board

    def summary(self) -> dict:
        return json.loads((self.out / "summary.json").read_text(encoding="utf-8"))

    def test_all_smokes_pass_in_one_boot_in_registry_order(self) -> None:
        rc, out, _ = self.go(["alpha", "beta", "gamma"])
        self.assertEqual(rc, 0, out)
        s = self.summary()
        self.assertEqual(s["schema"], "wcos.testing.guest_smokes.v1")
        self.assertEqual((s["result"], s["passed"], s["failed"], s["skipped"]), ("pass", 3, 0, 0))
        self.assertEqual([e["name"] for e in s["smokes"]], ["alpha", "beta", "gamma"])
        self.assertEqual(self.order.read_text().split(), ["alpha", "beta", "gamma"])
        self.assertEqual(s["image_sha256_before"], s["image_sha256_after"])
        self.assertEqual(s["image_unchanged"], 1)
        self.assertEqual(s["boot_exit"], 0)
        self.assertIn("GUEST-SMOKES: PASS passed=3", out)
        self.assertTrue((self.out / "serial.log").is_file())

    def test_wants_symlinks_are_copied_as_links_not_followed(self) -> None:
        seen = []
        real = rgs.merge_tree

        def spy(src, dst):
            r = real(src, dst)
            seen.append(sorted(str(p.relative_to(dst)) for p in dst.rglob("*") if p.is_symlink()))
            for p in dst.rglob("*.service"):
                if p.is_symlink():
                    self.assertTrue(str(p.readlink()).startswith("/etc/systemd/system/"))
            return r
        rgs.merge_tree = spy
        try:
            rc, out, _ = self.go(["alpha", "beta"])
        finally:
            rgs.merge_tree = real
        self.assertEqual(rc, 0, out)
        self.assertEqual(seen[-1], ["etc/systemd/system/multi-user.target.wants/alpha.service",
                                    "etc/systemd/system/multi-user.target.wants/beta.service"])

    def test_summary_is_integers_and_strings_only(self) -> None:
        self.go(["alpha"])
        raw = (self.out / "summary.json").read_text(encoding="utf-8")
        for v in walk_values(json.loads(raw)):
            self.assertIsInstance(v, (int, str), repr(v))
            self.assertNotIsInstance(v, (float, bool))
        self.assertNotIn(str(self.d), raw.replace(str(self.out), ""), "summary leaks host paths")

    def test_slot_is_claimed_during_the_boot(self) -> None:
        seen = []
        real = rgs._run_claimed

        def spy(*a, **k):
            seen.append(self.board.read_text(encoding="utf-8"))
            return real(*a, **k)
        rgs._run_claimed = spy
        try:
            rc, out, _ = self.go(["alpha"])
        finally:
            rgs._run_claimed = real
        self.assertEqual(rc, 0, out)
        self.assertIn("| Testing | HEAVY-JOB SLOT (QEMU), one guest boot |", seen[0])
        self.assertLess(seen[0].index("HEAVY-JOB SLOT"), seen[0].index("## Default ownership"))

    def test_refuses_when_slot_is_held(self) -> None:
        rows = "| Kernel | `kernel/x`, heavy-job slot (guest boots) | rebuild | 2026-12-29 22:00 ET |\n"
        rc, out, _ = self.go(["alpha"], rows=rows)
        self.assertEqual(rc, 3)
        self.assertIn("held by Kernel", out)
        self.assertFalse(self.marker.exists(), "booted while the slot was held")
        self.assertFalse((self.out / "summary.json").exists())

    def test_refuses_when_qemu_is_running(self) -> None:
        rc, out, _ = self.go(["alpha"], qemu=True)
        self.assertEqual(rc, 3)
        self.assertFalse(self.marker.exists())

    def test_not_opted_in_skips_without_touching_anything(self) -> None:
        rc, out, _ = self.go(["alpha"], env={})
        self.assertEqual(rc, 77)
        self.assertIn("SKIP:", out)
        self.assertFalse(self.marker.exists())

    def test_image_change_fails(self) -> None:
        rc, out, _ = self.go(["alpha"], mode="write-image")
        self.assertEqual(rc, 1)
        s = self.summary()
        self.assertEqual(s["image_unchanged"], 0)
        self.assertNotEqual(s["image_sha256_before"], s["image_sha256_after"])
        self.assertIn("guest image changed", s["problems"])

    def test_one_failing_check_fails_the_run_but_others_still_report(self) -> None:
        rc, out, _ = self.go(["alpha", "badcheck", "gamma"])
        self.assertEqual(rc, 1)
        s = self.summary()
        self.assertEqual([e["status"] for e in s["smokes"]], ["pass", "fail", "pass"])
        self.assertEqual((s["passed"], s["failed"]), (2, 1))

    def test_boot_failure_fails(self) -> None:
        rc, out, _ = self.go(["alpha"], mode="boot-fails")
        self.assertEqual(rc, 1)
        self.assertEqual(self.summary()["boot_exit"], 3)

    def test_stage_failure_or_file_clash_stops_before_boot(self) -> None:
        for names in (["alpha", "stagefail"], ["clash1", "clash2"]):
            with self.subTest(names=names):
                if self.marker.exists():
                    self.marker.unlink()
                rc, out, _ = self.go(names)
                self.assertEqual(rc, 1, out)
                self.assertFalse(self.marker.exists(), "booted after a staging problem")
                self.assertEqual(self.summary()["boot_exit"], -1)

    def test_skipped_stage_is_counted_and_not_booted_alone(self) -> None:
        rc, out, _ = self.go(["skipme"])
        self.assertEqual(rc, 1)
        self.assertFalse(self.marker.exists())
        rc, out, _ = self.go(["alpha", "skipme"])
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.summary()["skipped"], 1)

    def test_real_registry_lists_the_7za_round_trip_with_existing_commands(self) -> None:
        smokes = rgs.load_registry(rgs.REGISTRY)
        self.assertEqual(smokes[0]["name"], "compat.guest-7za-roundtrip")
        for s in smokes:
            for argv in (s["stage"], s["check"]):
                scripts = [a for a in argv if a.endswith(".py")]
                self.assertTrue(scripts and all((ROOT / p).is_file() for p in scripts), s["name"])
        text = rgs.REGISTRY.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# SPDX-License-Identifier: MPL-2.0"))
        tomllib.loads(text)

    def test_default_boot_uses_the_throwaway_overlay_runner(self) -> None:
        self.assertEqual(rgs.BOOT[:2], ["bash", "kernel/systemd-image/run-uefi-qemu.sh"])
        self.assertIn("--extra-units", rgs.BOOT)
        src = (ROOT / "testing/guest/run_guest_smokes.py").read_text(encoding="utf-8")
        for banned in ("import socket", "import urllib", "import requests", "float("):
            self.assertNotIn(banned, src)


if __name__ == "__main__":
    unittest.main()
