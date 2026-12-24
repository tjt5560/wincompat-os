#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""wcos-efi-ready with stand-in mountpoint and systemctl commands, and its wiring. No root, no QEMU."""
import pathlib
import subprocess
import tempfile
import unittest

IMG = pathlib.Path(__file__).resolve().parents[1]
READY = IMG / "guest/wcos-efi-ready"


def run(mounted_after, state="inactive", wait="3"):
    """mounted_after: number of start requests before /efi is mounted (None = never) -> (code, output, requests)."""
    with tempfile.TemporaryDirectory() as t:
        t = pathlib.Path(t)
        (t / "asks").write_text("")
        limit = 10**6 if mounted_after is None else mounted_after
        (t / "mountpoint").write_text(f'#!/bin/sh\n[ "$(wc -l < {t}/asks)" -ge {limit} ]\n')
        (t / "systemctl").write_text(f'#!/bin/sh\ncase "$1" in show) echo {state};; start) echo "$*" >> {t}/asks;; esac\n')
        for n in ("mountpoint", "systemctl"):
            (t / n).chmod(0o755)
        r = subprocess.run(["sh", READY], capture_output=True, text=True, timeout=30,
                           env={"PATH": f"{t}:/usr/bin:/bin", "WCOS_EFI_WAIT": wait, "WCOS_EFI_STEP": "0.2"})
        return r.returncode, r.stdout, (t / "asks").read_text().splitlines()


class Ready(unittest.TestCase):
    def test_already_mounted_is_silent(self):
        self.assertEqual(run(0), (0, "", []))

    def test_late_partition_is_mounted_again(self):
        rc, out, asks = run(3)
        self.assertEqual(rc, 0, out)
        self.assertIn("WCOS-EFI: OK /efi mounted", out)
        self.assertEqual(set(asks), {"start --no-block efi.mount"})

    def test_missing_partition_has_its_own_error(self):
        rc, out, _ = run(None, wait="1")
        self.assertEqual(rc, 1)
        self.assertIn("WCOS-EFI: ERROR /efi can't be mounted (not mounted after 1 s). The health check passed", out)
        self.assertNotIn("WCOS-BOOTCHECK", out)

    def test_broken_partition_gives_up_early(self):
        rc, out, asks = run(None, state="failed", wait="20")
        self.assertEqual(rc, 1)
        self.assertIn("mounting failed 5 times", out)
        self.assertEqual(len(asks), 5)


class Wiring(unittest.TestCase):
    def test_runs_before_the_boot_is_marked_good(self):
        conf = (IMG / "guest/10-wcos-efi-ready.bless-boot.conf").read_text()
        self.assertIn("\nExecStartPre=/usr/libexec/wcos/wcos-efi-ready\n", conf)
        limit = int(conf.split("TimeoutStartSec=")[1].split()[0])
        self.assertGreater(limit, 300 + 30, "systemd would stop the wait before it can log its error")
        build = (IMG / "build-image.sh").read_text()
        self.assertIn('"$S/wcos-efi-ready"', build)
        self.assertIn("systemd-bless-boot.service.d/10-wcos-efi-ready.conf", build)

    def test_health_check_does_not_depend_on_efi(self):
        self.assertNotIn("/efi", (IMG / "guest/wcos-boot-check").read_text())

    def test_guest_test_finds_the_root_partition(self):
        self.assertIn("264192 * 512", (IMG / "late-efi-test.sh").read_text())
        self.assertEqual(264192, 2048 + 128 * 2048)
        self.assertRegex((IMG / "build-image.sh").read_text(), r"ESP_MB:-128")


if __name__ == "__main__":
    unittest.main()
