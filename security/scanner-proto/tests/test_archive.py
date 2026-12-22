#!/usr/bin/env python3
"""Tests for bounded archive scanning (zip, 7z, cab). All archives are generated here, in memory."""
import io
import os
import struct
import sys
import time
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import archive_fixtures as fx  # noqa: E402
import yara  # noqa: E402
from archive_scan import Limits, scan_archive, detect_format  # noqa: E402

EICAR = fx.eicar()
RULES = yara.compile(os.path.join(os.path.dirname(HERE), "rules", "wcos-test.yar"))


def blob_scan(blob: bytes):
    return [{"engine": "test", "name": "EICAR-Test"}] if EICAR in blob else []


def run(data, **limits):
    return scan_archive(data, blob_scan, Limits(**limits) if limits else None)


def rule_scan(blob: bytes):
    return [{"engine": "yara", "name": m.rule} for m in RULES.match(data=blob)]


def codes(res):
    return [p["code"] for p in res["problems"]]


SMALL = dict(ratio_floor=64 * 1024, max_ratio=50)
FILES = [("docs/readme.txt", b"hello archive\n" * 50), ("bin/tool.exe", b"MZ" + bytes(300)),
         ("empty.txt", b""), ("sub/dir/eicar.com", EICAR)]
CLEAN = [f for f in FILES if f[1] != EICAR]


class Common:
    """Behaviour every format must have. Subclasses define build(files, **kw)."""

    def test_clean_archive_is_clean(self):
        res = run(self.build(CLEAN))
        self.assertEqual(res["detections"], [])
        self.assertEqual(res["problems"], [])
        self.assertGreaterEqual(res["members"], 2)

    def test_detects_member_and_names_it(self):
        res = run(self.build(FILES))
        self.assertEqual([d["member"] for d in res["detections"]], ["sub/dir/eicar.com"])
        self.assertEqual(res["problems"], [])

    def test_bomb_hits_ratio_limit(self):
        res = run(self.build([("zeros.bin", bytes(8 * 1024 * 1024))]), **SMALL)
        self.assertIn("limit_ratio", codes(res))

    def test_total_expanded_limit_counts_real_bytes(self):
        data = self.build([("a.bin", os.urandom(300_000)), ("b.bin", os.urandom(300_000))])
        res = run(data, max_total_expanded=400_000)
        self.assertIn("limit_expanded", codes(res))

    def test_member_size_limit(self):
        res = run(self.build([("big.bin", os.urandom(300_000))]), max_member_size=100_000)
        self.assertTrue({"limit_member", "limit_expanded"} & set(codes(res)), codes(res))

    def test_member_count_limit(self):
        files = [(f"f{i}.txt", b"x%d" % i) for i in range(40)]
        res = run(self.build(files), max_members=10)
        self.assertIn("limit_members", codes(res))

    def test_truncated_is_never_clean(self):
        data = self.build(FILES)
        for cut in (len(data) // 2, len(data) - 5, 40):
            res = run(data[:cut])
            self.assertTrue(res["problems"] or res["detections"], f"cut={cut}")

    def test_deadline(self):
        res = run(self.build(CLEAN), max_seconds=-1)
        self.assertIn("limit_time", codes(res))

    def test_nested_inside_same_format(self):
        inner = self.build(FILES)
        res = run(self.build([("inner.pkg", inner)]))
        self.assertEqual([d["member"][:10] for d in res["detections"]], ["inner.pkg!"])
        self.assertEqual(res["max_depth"], 1)


class ZipTests(Common, unittest.TestCase):
    def build(self, files, **kw):
        return fx.make_zip(files)

    def test_stored_and_deflate(self):
        for m in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            res = run(fx.make_zip(FILES, m))
            self.assertEqual(len(res["detections"]), 1, m)

    def test_encrypted_member_flagged_not_clean(self):
        data = bytearray(fx.make_zip([("secret.bin", b"s" * 100)]))
        for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            i = data.find(sig)
            data[i + off] |= 1
        res = run(bytes(data))
        self.assertEqual(codes(res), ["encrypted"])

    def test_problem_does_not_hide_detection(self):
        data = bytearray(fx.make_zip([("a.bin", b"s" * 100), ("eicar.com", EICAR)]))
        i = data.find(b"PK\x03\x04")
        data[i + 6] |= 1
        j = data.find(b"PK\x01\x02")
        data[j + 8] |= 1
        res = run(bytes(data))
        self.assertEqual(codes(res), ["encrypted"])
        self.assertEqual(len(res["detections"]), 1)

    def test_traversal_names_are_labels_only(self):
        res = run(fx.make_zip([("../../etc/evil\n.exe", EICAR)]))
        self.assertEqual(len(res["detections"]), 1)
        self.assertNotIn("\n", res["detections"][0]["member"])

    def test_declared_size_lie_is_corrupt(self):
        data = bytearray(fx.make_zip([("a.bin", bytes(200_000))]))
        j = data.find(b"PK\x01\x02")
        struct.pack_into("<I", data, j + 24, 10)          # central directory uncompressed size
        res = run(bytes(data))
        self.assertIn("corrupt", codes(res))

    def test_overlapping_entries(self):
        bio = fx.io.BytesIO(fx.make_zip([("a.bin", b"a" * 5000), ("b.bin", b"b" * 5000)]))
        with zipfile.ZipFile(bio, "a") as z:
            z.infolist()[1].header_offset = z.infolist()[0].header_offset
            z._didModify = True
        res = run(bio.getvalue())
        self.assertIn("corrupt", codes(res))

    def test_default_limits_reject_huge_member_without_reading_it(self):
        t0 = time.monotonic()
        res = run(fx.make_zip([("zeros.bin", bytes(100 * 1024 * 1024))]))
        self.assertIn("limit_member", codes(res))
        self.assertLess(time.monotonic() - t0, 5)

    def test_entry_count_checked_from_eocd(self):
        res = run(fx.make_zip([(f"{i}", b"") for i in range(300)]), max_members=100)
        self.assertEqual(codes(res), ["limit_members"])

    def test_depth_limit(self):
        data = fx.make_zip([("e.com", EICAR)])
        for _ in range(4):
            data = fx.make_zip([("n.zip", data)])
        res = run(data)                                    # default max_depth=3, here depth 4
        self.assertIn("limit_depth", codes(res))
        self.assertEqual(res["detections"], [])
        data = fx.make_zip([("e.com", EICAR)])
        for _ in range(3):
            data = fx.make_zip([("n.zip", data)])
        res = run(data)
        self.assertEqual(codes(res), [])
        self.assertEqual(res["detections"][0]["member"], "n.zip!n.zip!n.zip!e.com")

    def test_garbage_after_magic(self):
        res = run(b"PK\x03\x04" + os.urandom(500))
        self.assertIn("corrupt", codes(res))

    def test_bomb_in_nested_archive(self):
        inner = fx.make_zip([("zeros.bin", bytes(4 * 1024 * 1024))])
        res = run(fx.make_zip([("inner.zip", inner)]), **SMALL)
        self.assertIn("limit_ratio", codes(res))


class SevenZipTests(Common, unittest.TestCase):
    def build(self, files, **kw):
        return fx.make_7z(files, **kw)

    def test_methods_and_layouts(self):
        for method in ("copy", "lzma", "lzma2", "bcj+lzma"):
            for solid in (True, False):
                for enc in (False, True):
                    res = run(fx.make_7z(FILES, method, solid=solid, encode_header=enc))
                    self.assertEqual(res["problems"], [], (method, solid, enc))
                    self.assertEqual([d["member"] for d in res["detections"]], ["sub/dir/eicar.com"],
                                     (method, solid, enc))

    def test_member_checksum_mismatch(self):
        res = run(fx.make_7z(FILES, "copy", corrupt_data=True))
        self.assertIn("corrupt", codes(res))

    def test_corrupt_compressed_data(self):
        res = run(fx.make_7z(FILES, "lzma", corrupt_data=True))
        self.assertTrue(res["problems"])

    def test_header_checksum(self):
        data = bytearray(fx.make_7z(FILES, "lzma"))
        data[-3] ^= 0xFF
        self.assertIn("corrupt", codes(run(bytes(data))))

    def test_lying_unpack_size_rejected_before_decoding(self):
        t0 = time.monotonic()
        res = run(fx.make_7z([("a.bin", b"a" * 1000)], "lzma", lie_unpack_size=50 * 1024 ** 3))
        self.assertTrue({"limit_expanded", "limit_member"} & set(codes(res)), codes(res))
        self.assertLess(time.monotonic() - t0, 3)

    def test_encrypted_and_unsupported(self):
        self.assertEqual(codes(run(fx.make_7z(FILES, "aes"))), ["encrypted"])
        self.assertEqual(codes(run(fx.make_7z(FILES, "ppmd"))), ["unsupported"])

    def test_huge_dictionary_refused(self):
        data = bytearray(fx.make_7z(FILES, "lzma"))
        # patch dictionary size in the (unencoded) header props, fix up the header CRC
        i = data.find(bytes([fx.LZMA1_PROPS[0]]) + (1 << 20).to_bytes(4, "little"))
        data[i + 1:i + 5] = (1 << 31).to_bytes(4, "little")
        import zlib
        nh_off, nh_size = struct.unpack_from("<QQ", data, 12)
        struct.pack_into("<I", data, 28, zlib.crc32(bytes(data[32 + nh_off:32 + nh_off + nh_size])))
        struct.pack_into("<I", data, 8, zlib.crc32(bytes(data[12:32])))
        self.assertIn("limit_memory", codes(run(bytes(data))))

    def test_empty_archive(self):
        res = run(fx.make_7z([]))
        self.assertEqual((res["detections"], res["problems"]), ([], []))

    def test_only_empty_files(self):
        res = run(fx.make_7z([("a", b""), ("b", b"")]))
        self.assertEqual(res["problems"], [])
        self.assertEqual(res["members"], 2)


class CabTests(Common, unittest.TestCase):
    def build(self, files, **kw):
        return fx.make_cab(files, **kw)

    def test_stored_and_mszip_multiblock(self):
        big = os.urandom(100_000) + EICAR + os.urandom(50_000)   # spans several 32 KiB blocks
        for method in ("none", "mszip"):
            res = run(fx.make_cab([("pad.bin", os.urandom(40_000)), ("big/e.bin", big)], method))
            self.assertEqual(res["problems"], [], method)
            self.assertEqual([d["member"] for d in res["detections"]], ["big/e.bin"], method)

    def test_lzx_is_unsupported_not_clean(self):
        res = run(fx.make_cab(FILES, ctype=3 | (15 << 8)))
        self.assertEqual(codes(res), ["unsupported"])

    def test_multi_cabinet_unsupported(self):
        self.assertEqual(codes(run(fx.make_cab(FILES, flags=1))), ["unsupported"])

    def test_block_size_mismatch_is_corrupt(self):
        self.assertIn("corrupt", codes(run(fx.make_cab(FILES, bad_block=True))))


class HiddenMemberTests(unittest.TestCase):
    """Archives another tool could read differently from us. They used to come out clean."""
    BAD = fx.make_zip([("e.com", EICAR)])
    OK = fx.make_zip([("ok.txt", b"hello")])

    def assertRefused(self, data):
        res = run(data)
        self.assertEqual((codes(res), res["detections"]), (["corrupt"], []))

    def test_zip_split_markers_are_still_a_zip(self):
        for mark in (b"PK\x07\x08", b"PK00"):
            self.assertEqual([d["member"] for d in run(mark + self.BAD)["detections"]], ["e.com"])
            self.assertEqual(run(mark + self.OK)["problems"], [])
        self.assertIsNone(detect_format(b"PK00 is how this text file starts"))

    def test_zip_directory_entry_with_data_is_scanned(self):
        self.assertEqual(len(run(fx.make_zip([("e.com/", EICAR)]))["detections"]), 1)
        self.assertEqual(run(fx.make_zip([("d/", b""), ("d/ok.txt", b"hi")]))["problems"], [])

    def test_zip_entry_left_out_of_the_directory(self):
        for drop in (0, 1, 2):
            files = [("a.txt", b"a"), ("b.txt", b"b"), ("c.txt", b"c")]
            files[drop] = ("e.com", EICAR)
            buf = io.BytesIO(fx.make_zip(files))
            with zipfile.ZipFile(buf, "a") as z:
                del z.filelist[drop]
                z._didModify = True
            self.assertRefused(buf.getvalue())

    def test_zip_headers_that_disagree_on_the_method(self):
        data = bytearray(fx.make_zip([("e.com", EICAR)], zipfile.ZIP_STORED))
        struct.pack_into("<H", data, 8, 8)
        self.assertEqual(codes(run(bytes(data))), ["corrupt"])

    def test_second_archive_outside_the_members(self):
        bad = {"zip": self.BAD, "7z": fx.make_7z([("e.com", EICAR)]), "cab": fx.make_cab([("e.com", EICAR)])}
        good = {"7z": fx.make_7z([("ok", b"hi")]), "cab": fx.make_cab([("ok", b"hi")])}
        for g, front in good.items():
            for b, back in bad.items():
                with self.subTest(front=g, back=b):
                    self.assertRefused(front + back)
        self.assertRefused(self.BAD + self.OK)               # zip readers use the last directory

    def test_cab_that_claims_the_appended_archive_as_its_own(self):
        data = bytearray(fx.make_cab([("ok", b"hi")]) + self.BAD)
        struct.pack_into("<I", data, 8, len(data))
        self.assertRefused(bytes(data))

    def test_harmless_trailing_bytes_stay_clean(self):
        for data in (fx.make_7z([("ok", b"hi")]), fx.make_cab([("ok", b"hi")])):
            self.assertEqual(run(data + b"signature or padding" + bytes(64))["problems"], [])

    def test_archive_behind_other_data_is_a_known_limit(self):
        # Self-extractors: not unpacked yet (README, Limits). Change this test when they are.
        for data in (self.BAD, fx.make_7z([("e.com", EICAR)]), fx.make_cab([("e.com", EICAR)])):
            self.assertIsNone(detect_format(b"MZ" + bytes(500) + data))


class SyntheticSampleTests(unittest.TestCase):
    """The project's own marker, with the real rules, in every format and compression we support."""

    def members(self, data):
        res = scan_archive(data, rule_scan)
        self.assertEqual(res["problems"], [])
        return [(d["member"].split("\\")[-1], d["name"]) for d in res["detections"]]

    HIT = [("m.bin", "WCOS_Synthetic_Test_Marker")]

    def test_every_supported_method(self):
        files = [("m.bin", fx.marker()), ("readme.txt", b"hello\n" * 20)]
        built = {f"zip-{m}": fx.make_zip(files, m) for m in
                 (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA)}
        built.update({f"7z-{m}": fx.make_7z(files, m) for m in ("copy", "lzma", "lzma2")})
        built.update({f"cab-{m}": fx.make_cab(files, m) for m in ("store", "mszip")})
        for name, data in built.items():
            with self.subTest(name):
                self.assertEqual(self.members(data), self.HIT)

    def test_archives_written_by_other_tools(self):
        for name in fx.REAL_TOOLS:
            with self.subTest(name):
                data = fx.real_tool(name)
                self.assertNotIn(fx.marker(), data)          # so a hit proves it was unpacked
                self.assertEqual(self.members(data), self.HIT)


class CrossFormatTests(unittest.TestCase):
    def test_zip_7z_cab_chain(self):
        cab = fx.make_cab([("deep/eicar.com", EICAR)])
        sz = fx.make_7z([("c.cab", cab)], "lzma")
        data = fx.make_zip([("s.7z", sz)])
        res = run(data)
        self.assertEqual(res["detections"][0]["member"], "s.7z!c.cab!deep/eicar.com")
        self.assertEqual(res["max_depth"], 2)

    def test_format_detection(self):
        self.assertEqual(detect_format(fx.make_zip(FILES)), "zip")
        self.assertEqual(detect_format(fx.make_7z(FILES)), "7z")
        self.assertEqual(detect_format(fx.make_cab(FILES)), "cab")
        self.assertIsNone(detect_format(b"MZ\x90\x00"))

    def test_fuzz_mutations_never_crash(self):
        """Random byte flips: the scan must always return a result (detections or problems or a
        fully scanned archive), never raise and never hang."""
        import random
        rnd = random.Random(7)
        seeds = [fx.make_zip(FILES), fx.make_7z(FILES, "lzma"), fx.make_7z(FILES, "lzma2", encode_header=True),
                 fx.make_cab(FILES)]
        for seed in seeds:
            for _ in range(200):
                d = bytearray(seed)
                for _k in range(rnd.randint(1, 6)):
                    d[rnd.randrange(len(d))] = rnd.randrange(256)
                res = run(bytes(d), max_seconds=5)
                self.assertIsInstance(res["problems"], list)
                for p in res["problems"]:
                    self.assertRegex(p["code"], r"^(limit_[a-z]+|encrypted|unsupported|corrupt|engine_error)$")


class CliTests(unittest.TestCase):
    """End to end through wcos_scan.py with the default rules (YARA + SHA-256 list)."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.mkdtemp(prefix="wcos-arch-")
        self.addCleanup(__import__("shutil").rmtree, self.tmp, True)

    def scan(self, name, data, *extra):
        import json
        import subprocess
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(data)
        cp = subprocess.run([sys.executable, os.path.join(os.path.dirname(HERE), "wcos_scan.py"), "scan", p,
                             "--json", "--store", os.path.join(self.tmp, "q"), *extra],
                            capture_output=True, text=True, timeout=120)
        return cp.returncode, (json.loads(cp.stdout) if cp.stdout.strip() else None), cp.stderr

    def test_each_format_detects_and_exits_1(self):
        for name, data in (("a.zip", fx.make_zip(FILES)), ("a.7z", fx.make_7z(FILES, "lzma2", encode_header=True)),
                           ("a.cab", fx.make_cab(FILES))):
            rc, doc, err = self.scan(name, data)
            self.assertEqual(rc, 1, (name, err))
            r = doc["results"][0]
            self.assertEqual(r["verdict"], "malicious")
            self.assertEqual(r["detections"][0]["member"], "sub/dir/eicar.com")
            self.assertIn("archive", r)
            self.assertEqual(doc["schema_version"], 1)

    def test_clean_archives_exit_0(self):
        for name, data in (("c.zip", fx.make_zip(CLEAN)), ("c.7z", fx.make_7z(CLEAN)), ("c.cab", fx.make_cab(CLEAN))):
            rc, doc, err = self.scan(name, data)
            self.assertEqual(rc, 0, (name, err))
            self.assertEqual(doc["results"][0]["verdict"], "clean")

    def test_unscannable_is_exit_3_with_reason_code(self):
        rc, doc, _ = self.scan("bomb.zip", fx.make_zip([("z.bin", bytes(20 * 1024 * 1024))]),
                               "--max-archive-ratio", "20")
        r = doc["results"][0]
        self.assertEqual((rc, r["verdict"], r["reason_code"]), (3, "unscannable", "limit_ratio"))
        self.assertEqual(doc["summary"]["unscannable"], 1)
        rc, doc, _ = self.scan("lzx.cab", fx.make_cab(FILES, ctype=3 | (15 << 8)))
        self.assertEqual((rc, doc["results"][0]["reason_code"]), (3, "unsupported"))

    def test_detection_survives_a_later_limit(self):
        data = fx.make_zip([("e.com", EICAR), ("z.bin", bytes(20 * 1024 * 1024))])
        rc, doc, _ = self.scan("m.zip", data, "--max-archive-ratio", "20")
        r = doc["results"][0]
        self.assertEqual((rc, r["verdict"]), (1, "malicious"))
        self.assertEqual(r["archive"]["problems"][0]["code"], "limit_ratio")

    def test_malicious_archive_is_quarantined_whole(self):
        rc, doc, _ = self.scan("q.zip", fx.make_zip(FILES), "--quarantine")
        self.assertEqual(rc, 1)
        self.assertIn("quarantined_as", doc["results"][0])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "q.zip")))

    def test_unscannable_archive_is_not_quarantined_or_deleted(self):
        rc, doc, _ = self.scan("keep.7z", fx.make_7z(FILES, "ppmd"), "--quarantine")
        self.assertEqual(rc, 3)
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "keep.7z")))


if __name__ == "__main__":
    unittest.main(verbosity=1)
