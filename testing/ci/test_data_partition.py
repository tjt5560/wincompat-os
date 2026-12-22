#!/usr/bin/env python3
"""Host unit tests for DN-0006 layout checks, guest test scaffold, and guest mount/permission helpers. No QEMU."""
import contextlib
import io
import json
import os
import pathlib
import struct
import sys
import tempfile
import unittest
import uuid

SMOKE = pathlib.Path(__file__).resolve().parents[1] / "smoke"
sys.path[:0] = [str(SMOKE), str(SMOKE / "desktop")]
import data_partition_guest as dguest  # noqa: E402
import data_partition_layout as dlayout  # noqa: E402
import guest_data_partition as gdp  # noqa: E402

DATA_UUID = "0fc63daf-0000-4000-8000-00000000da7a"


def _make_ext4_sb(total_mib, free_mib, reserved_mib=0, magic=0xEF53, block_size=4096):
    sb = bytearray(1024)
    total_blocks = (total_mib * dlayout.MIB) // block_size
    free_blocks = (free_mib * dlayout.MIB) // block_size
    res_blocks = (reserved_mib * dlayout.MIB) // block_size
    log_bs = {1024: 0, 2048: 1, 4096: 2}[block_size]
    struct.pack_into("<III", sb, 0x04, total_blocks & 0xFFFFFFFF, res_blocks & 0xFFFFFFFF, free_blocks & 0xFFFFFFFF)
    struct.pack_into("<I", sb, 0x18, log_bs)
    struct.pack_into("<H", sb, 0x38, magic)
    struct.pack_into("<I", sb, 0x60, 0x80)  # 64-bit feature
    sb[0x68:0x78] = uuid.uuid4().bytes
    sb[0x78:0x88] = b"wcos-test\x00".ljust(16, b"\x00")
    struct.pack_into("<III", sb, 0x150, total_blocks >> 32, res_blocks >> 32, free_blocks >> 32)
    return bytes(sb)


def _write_sparse_gpt(path, total_mib=2946, parts=None, root_free_mib=360, root_magic=0xEF53, data_magic=0xEF53):
    """Write a sparse synthetic raw GPT disk image with ext4 superblocks at partition offsets."""
    if parts is None:
        parts = [
            (dlayout.ESP_TYPE, dlayout.ESP_UUID, 1, 128, "ESP"),
            (dlayout.ROOT_TYPE, dlayout.ROOT_UUID, 129, 1920, "root-x86-64"),
            (dlayout.LINUX_FS_TYPE, DATA_UUID, 2049, 896, "wcos-data"),
        ]
    total_bytes = total_mib * dlayout.MIB
    last_usable = (total_bytes // dlayout.SECTOR) - 34
    with open(path, "wb") as f:
        f.truncate(total_bytes)
        hdr = bytearray(92)
        hdr[0:8] = b"EFI PART"
        struct.pack_into(
            "<4sIIIQQQQ16sQIII", hdr, 8,
            b"\x00\x00\x01\x00", 92, 0, 0, 1, (total_bytes // dlayout.SECTOR) - 1,
            34, last_usable, uuid.uuid4().bytes_le, 2, 128, 128, 0,
        )
        f.seek(dlayout.SECTOR)
        f.write(hdr)
        entries = bytearray(128 * 128)
        for i, (tguid, pguid, start_mib, size_mib, name) in enumerate(parts):
            first = start_mib * dlayout.SECTORS_PER_MIB
            last = first + size_mib * dlayout.SECTORS_PER_MIB - 1
            off = i * 128
            entries[off:off + 16] = uuid.UUID(tguid).bytes_le
            entries[off + 16:off + 32] = uuid.UUID(pguid).bytes_le
            struct.pack_into("<QQQ", entries, off + 32, first, last, 0)
            enc = name.encode("utf-16le")[:72]
            entries[off + 56:off + 56 + len(enc)] = enc
        f.seek(2 * dlayout.SECTOR)
        f.write(entries)
        if len(parts) >= 2:
            f.seek(parts[1][2] * dlayout.MIB + 1024)
            f.write(_make_ext4_sb(parts[1][3], root_free_mib, reserved_mib=19, magic=root_magic))
        if len(parts) >= 3:
            f.seek(parts[2][2] * dlayout.MIB + 1024)
            f.write(_make_ext4_sb(parts[2][3], parts[2][3] - 32, reserved_mib=8, magic=data_magic))


class HostLayoutChecks(unittest.TestCase):
    def test_valid_dn0006_layout_passes(self):
        with tempfile.TemporaryDirectory() as td:
            img = pathlib.Path(td) / "wcos-data.img"
            _write_sparse_gpt(img)
            problems, info = dlayout.check_layout(img, data_uuid=DATA_UUID)
            self.assertEqual(problems, [], problems)
            self.assertEqual(info["image_mib"], 2946.0)
            self.assertGreaterEqual(info["root_ext4"]["usable_free_mib"], 200.0)

    def test_low_free_space_on_root_fails(self):
        with tempfile.TemporaryDirectory() as td:
            img = pathlib.Path(td) / "low.img"
            _write_sparse_gpt(img, root_free_mib=180)
            problems, _ = dlayout.check_layout(img)
            self.assertTrue(any("usable free" in p for p in problems), problems)

    def test_oversized_image_fails(self):
        with tempfile.TemporaryDirectory() as td:
            img = pathlib.Path(td) / "big.img"
            _write_sparse_gpt(img, total_mib=3073)
            problems, _ = dlayout.check_layout(img)
            self.assertTrue(any("3072 MiB" in p for p in problems), problems)

    def test_shifted_root_or_wrong_uuid_fails(self):
        with tempfile.TemporaryDirectory() as td:
            img = pathlib.Path(td) / "bad.img"
            bad_parts = [
                (dlayout.ESP_TYPE, dlayout.ESP_UUID, 1, 128, "ESP"),
                (dlayout.ROOT_TYPE, "4f68bce3-0000-4000-8000-0000000000ff", 130, 1920, "root-x86-64"),
                (dlayout.LINUX_FS_TYPE, DATA_UUID, 2050, 896, "wcos-data"),
            ]
            _write_sparse_gpt(img, parts=bad_parts)
            problems, _ = dlayout.check_layout(img)
            self.assertTrue(any("start moved" in p for p in problems), problems)
            self.assertTrue(any("PARTUUID" in p for p in problems), problems)

    def test_missing_third_partition_or_bad_ext4_fails(self):
        with tempfile.TemporaryDirectory() as td:
            img = pathlib.Path(td) / "two.img"
            two = [
                (dlayout.ESP_TYPE, dlayout.ESP_UUID, 1, 128, "ESP"),
                (dlayout.ROOT_TYPE, dlayout.ROOT_UUID, 129, 2816, "root-x86-64"),
            ]
            _write_sparse_gpt(img, parts=two)
            problems, _ = dlayout.check_layout(img)
            self.assertTrue(any("expected 3 GPT partitions" in p for p in problems), problems)

            img2 = pathlib.Path(td) / "badfs.img"
            _write_sparse_gpt(img2, data_magic=0x1234)
            problems2, _ = dlayout.check_layout(img2)
            self.assertTrue(any("not ext4" in p for p in problems2), problems2)

    def test_cli_skips_without_image(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = dlayout.main([])
        self.assertEqual(rc, 77)
        self.assertIn("SKIP:", buf.getvalue())


class GuestScaffoldAndHelpers(unittest.TestCase):
    GOOD_MOUNTINFO = "\n".join([
        "22 1 253:2 / / rw,relatime - ext4 /dev/vda2 rw,errors=remount-ro",
        "40 22 253:3 / /var/wcos-data rw,nosuid,nodev,relatime - ext4 /dev/vda3 rw",
        "41 22 253:3 /home /home rw,nosuid,nodev,relatime - ext4 /dev/vda3 rw",
        "42 22 253:3 /wcos-app /var/lib/wcos-app rw,nosuid,nodev,relatime - ext4 /dev/vda3 rw",
        "43 22 253:3 /tmp /var/tmp rw,nosuid,nodev,relatime - ext4 /dev/vda3 rw",
    ])

    def test_mountinfo_good_and_bad_cases(self):
        self.assertEqual(gdp.check_mounts(self.GOOD_MOUNTINFO), [])
        noexec = self.GOOD_MOUNTINFO.replace("nosuid,nodev,relatime", "nosuid,nodev,noexec,relatime", 1)
        self.assertTrue(any("noexec" in p for p in gdp.check_mounts(noexec)))
        on_root = self.GOOD_MOUNTINFO.replace("253:3 /home", "253:2 /home")
        self.assertTrue(any("system partition" in p for p in gdp.check_mounts(on_root)))
        missing_nosuid = self.GOOD_MOUNTINFO.replace("nosuid,", "", 1)
        self.assertTrue(any("nosuid" in p for p in gdp.check_mounts(missing_nosuid)))

    def test_empty_mountpoints_and_unwritable_root(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            (p / "home").mkdir()
            self.assertEqual(gdp.check_empty_mountpoints([p / "home"]), [])
            (p / "home/leak.txt").write_text("oops")
            self.assertTrue(gdp.check_empty_mountpoints([p / "home"]))
            os.chmod(p / "home", 0o777)
            bad = gdp.check_unwritable_paths(p, uid=1001, gid=1001)
            self.assertTrue(any("writable system dir" in b for b in bad), bad)

    def _good_log(self):
        lines = [f"DATA-GUEST: CHECK {c} PASS - ok" for c in dguest.REQUIRED_CASES]
        lines += ["WCOS-DATA: ERROR mount failed", "WCOS-SYSTEMD-OK"]
        return "\n".join(lines) + "\n"

    def _nonblank_ppm(self):
        return b"P6\n4 4\n255\n" + b"\x00\x00\x00" * 8 + b"\xff\xff\xff" * 8

    def _blank_ppm(self):
        return b"P6\n4 4\n255\n" + b"\x00\x00\x00" * 16

    def test_guest_verdict_pass_and_failure_modes(self):
        pics = {c: self._nonblank_ppm() for c in dguest.SCREENSHOT_CASES}
        facts = {"damaged_sha256_before": "aa" * 32, "damaged_sha256_after": "aa" * 32}
        self.assertEqual(dguest.judge(self._good_log(), pics, facts), [])

        # Blank screenshot must fail (Shell condition)
        bad_pics = {**pics, "missing-partition": self._blank_ppm()}
        self.assertTrue(any("blank" in p for p in dguest.judge(self._good_log(), bad_pics, facts)))

        # Damaged partition wiped/modified must fail (Testing #2 + Shell)
        bad_facts = {"damaged_sha256_before": "aa" * 32, "damaged_sha256_after": "bb" * 32}
        self.assertTrue(any("bytes changed" in p for p in dguest.judge(self._good_log(), pics, bad_facts)))

        # Missing required case must fail
        short_log = self._good_log().replace("DATA-GUEST: CHECK late-mount-130s PASS - ok\n", "")
        self.assertTrue(any("late-mount-130s" in p for p in dguest.judge(short_log, pics, facts)))

        # require_gate enforces Security's two gate cases
        gate_probs = dguest.judge(self._good_log(), pics, facts, require_gate=True)
        self.assertTrue(any("gate-three-paths" in p for p in gate_probs))


if __name__ == "__main__":
    unittest.main()
