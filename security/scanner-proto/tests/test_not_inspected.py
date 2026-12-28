#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""DN-0004: naming packed contents we recognise but can't open. Every sample is made here, in memory, from the
published layout of each format; none is a working installer. The status list is tested in test_desktop_status.py.
"""
import io
import json
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import archive_fixtures as fx  # noqa: E402
import archive_scan as ascan  # noqa: E402
import ipc  # noqa: E402
import wcos_broker as wb  # noqa: E402
import wcos_scan as ws  # noqa: E402


def pe(sections=(b".text",), overlay=b"") -> bytes:
    """A small 32-bit program header with one 512-byte block for each section, then the overlay."""
    head = bytearray(b"MZ" + bytes(0x3E))
    struct.pack_into("<I", head, 0x3C, 0x40)
    head += b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, len(sections), 0, 0, 0, 0xE0, 0x102) + bytes(0xE0)
    for i, name in enumerate(sections):
        head += name.ljust(8, b"\0") + struct.pack("<IIII", 512, 0x1000 * (i + 1), 512, 1024 + 512 * i) + bytes(16)
    return bytes(head).ljust(1024, b"\0") + b"\x90" * (512 * len(sections)) + overlay


def ole(clsid: bytes, shift=9) -> bytes:
    """An OLE compound file with only a header and a root entry."""
    size = 1 << shift
    head = bytearray(ascan.OLE_MAGIC + bytes(504))
    struct.pack_into("<HHHHH", head, 0x18, 0x3E, 3 if shift == 9 else 4, 0xFFFE, shift, 6)
    struct.pack_into("<I", head, 0x30, 1)                    # the directory starts in sector 1
    root = "Root Entry".encode("utf-16-le").ljust(64, b"\0") + struct.pack("<HBBIII", 22, 5, 1, *[0xFFFFFFFF] * 3) + clsid
    return bytes(head).ljust(2 * size, b"\0") + root.ljust(size, b"\0")


def tar() -> bytes:
    import tarfile
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as t:
        info = tarfile.TarInfo("a.txt")
        info.size = 5
        t.addfile(info, io.BytesIO(b"hello"))
    return out.getvalue()


def samples() -> dict:
    import gzip
    import lzma
    nsis = struct.pack("<I", 0) + ascan.NSIS_MARK + struct.pack("<II", 100, 200) + bytes(300)
    return {"nsis": pe(overlay=nsis), "inno": pe(overlay=bytes(77) + b"Inno Setup Setup Data (6.4.0)" + bytes(40)),
            "msi": ole(ascan.MSI_CLSIDS[0]), "upx": pe((b"UPX0", b"UPX1", b".rsrc")), "tar": tar(),
            "rar": b"Rar!\x1a\x07\x01\0" + bytes(40), "iso": bytes(0x8000) + b"\x01CD001\x01\0" + bytes(2040),
            "gzip": gzip.compress(b"hello"), "xz": lzma.compress(b"hello"), "zstd": b"\x28\xb5\x2f\xfd" + bytes(12)}


def scan(data: bytes) -> dict:
    res = {"path": "t", "verdict": "clean", "detections": [], "sha256": None}
    import hashlib
    hashes = {hashlib.sha256(fx.eicar()).hexdigest(): "EICAR-Test-File"}
    return ws.scan_data(res, data, 0.0, ws.compile_rules([ws.DEFAULT_RULES], explicit=False), hashes)


class Recognise(unittest.TestCase):
    def test_each_format_is_named_and_stays_clean(self):
        made = samples()
        self.assertEqual(set(made), set(ascan.NOT_INSPECTED))
        for name, data in made.items():
            with self.subTest(name):
                r = scan(data)
                if name in ("tar", "gzip", "xz"):
                    self.assertEqual(r["verdict"], "clean")
                    self.assertEqual(r["archive"]["format"], name)
                    self.assertNotIn("not_inspected", r)
                    continue
                self.assertEqual((r["verdict"], r.get("not_inspected")), ("clean", [name]))

    def test_named_inside_an_archive_in_list_order(self):
        made = samples()
        r = scan(fx.make_zip([("b.zst", made["zstd"]), ("a.exe", made["nsis"]), ("c.zst", made["zstd"])]))
        self.assertEqual((r["verdict"], r["not_inspected"]), ("clean", ["nsis", "zstd"]))
        inner = fx.make_zip([("s.msi", made["msi"])])
        self.assertEqual(scan(fx.make_zip([("in.zip", inner)]))["not_inspected"], ["msi"])
        self.assertEqual(scan(pe(overlay=inner))["not_inspected"], ["msi"])

    def test_marker_in_the_wrong_place(self):
        made = samples()
        wrong = {name: b"text" + made[name] for name in ("msi", "tar", "rar", "iso", "gzip", "xz", "zstd")}
        wrong["nsis off a 512-byte boundary"] = pe(overlay=b"x" + made["nsis"][1536:])
        wrong["nsis in a section"] = pe((b".text", b".data"))[:1024] + made["nsis"][1536:].ljust(1024, b"\0")
        wrong["nsis without a program"] = made["nsis"][1536:]
        wrong["inno without a program"] = b"Inno Setup Setup Data (6.4.0)"
        wrong["inno in a section"] = pe()[:1024] + b"Inno Setup Setup Data (6.4.0)".ljust(512, b"\0")
        wrong["upx in the text"] = pe(overlay=b"UPX0 UPX1 UPX!")
        wrong["one upx section"] = pe((b"UPX0", b".text"))
        for name, data in wrong.items():
            with self.subTest(name):
                r = scan(data)
                self.assertEqual(r["verdict"], "clean")
                self.assertNotIn("not_inspected", r)

    def test_ordinary_files_have_no_key(self):
        word = bytes.fromhex("0609020000000000c000000000000046")       # an ordinary document's class ID
        for data in (b"", b"MZ", b"hello", pe(), ole(word), ole(bytes(16)), ascan.OLE_MAGIC, fx.make_zip([("a", b"a")])):
            self.assertNotIn("not_inspected", scan(data))

    def test_msi_patch_transform_and_large_sectors(self):
        for clsid in ascan.MSI_CLSIDS:
            for shift in (9, 12):
                self.assertEqual(ascan.recognise_unopened(ole(clsid, shift)), {"msi"})

    def test_broken_headers_never_raise(self):
        for name, data in samples().items():
            for n in (*range(0, 64), 0x40, 0x58, 511, 512, 1100, 1535, len(data) - 1):
                ascan.recognise_unopened(data[:n])
        bad = bytearray(samples()["nsis"])
        for at, value in ((0x3C, 0xFFFFFFFF), (0x46, 0xFFFF), (0x54, 0xFFFF)):
            b = bytearray(bad)
            struct.pack_into("<I", b, at, value)
            ascan.recognise_unopened(bytes(b))
        b = bytearray(ole(ascan.MSI_CLSIDS[0]))
        struct.pack_into("<I", b, 0x30, 0xFFFFFFFF)
        self.assertEqual(ascan.recognise_unopened(bytes(b)), set())

    def test_other_verdicts_have_no_key(self):
        made = samples()
        r = scan(fx.make_zip([("a.gz", made["gzip"]), ("e.com", fx.eicar())]))
        self.assertEqual(r["verdict"], "malicious")
        self.assertNotIn("not_inspected", r)
        r = scan(fx.make_7z([("a.gz", made["gzip"])], "aes"))
        self.assertEqual((r["verdict"], r["reason_code"]), ("unscannable", "encrypted"))
        self.assertNotIn("not_inspected", r)
        cut = fx.make_zip([("a.gz", made["gzip"]), ("b", b"b" * 50)])
        r = scan(cut[:-30])
        self.assertEqual(r["verdict"], "unscannable")
        self.assertNotIn("not_inspected", r)


class BrokerCheck(unittest.TestCase):
    """The broker doesn't trust the engine's list."""

    def check(self, value, verdict="clean", **more):
        return wb.validate_result({"verdict": verdict, "detections": [], "sha256": None, "not_inspected": value, **more}, "t")

    def test_good_list_is_kept(self):
        self.assertEqual(self.check(["nsis", "gzip"])["not_inspected"], ["nsis", "gzip"])
        self.assertEqual(self.check(list(wb.NOT_INSPECTED))["not_inspected"], list(ascan.NOT_INSPECTED))
        self.assertNotIn("not_inspected", wb.validate_result({"verdict": "clean", "detections": [], "sha256": None}, "t"))

    def test_bad_lists_are_refused(self):
        for bad in (["lzh"], ["nsis", "nsis"], ["NSIS"], [], None, "nsis", {"nsis": 1}, [["nsis"]], [1], [None], ["nsis\n"]):
            with self.subTest(json.dumps(bad)), self.assertRaises(ipc.IpcError):
                self.check(bad)

    def test_refused_with_any_other_verdict(self):
        hit = [{"engine": "yara", "name": "x"}]
        for verdict, more in (("malicious", {"detections": hit}), ("unscannable", {"reason_code": "corrupt"}),
                              ("skipped", {}), ("error", {})):
            with self.subTest(verdict), self.assertRaises(ipc.IpcError):
                self.check(["nsis"], verdict, **more)


if __name__ == "__main__":
    unittest.main()
