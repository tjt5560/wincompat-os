#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Tests for signed definition updates (S6). Keys are generated here, per run; nothing is committed."""
import base64
import contextlib
import errno
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SP = os.path.dirname(HERE)
sys.path.insert(0, SP)
sys.path.insert(0, HERE)
import definitions as d  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import wcos_scan as ws  # noqa: E402

HAVE_CRYPTO = d._backend_name() == "cryptography"
EICAR = b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*"))
NOW = fx.T0


def rd(p, mode="rb"):
    with open(p, mode) as f:
        return f.read()


def wr(p, data):
    with open(p, "wb" if isinstance(data, bytes) else "w") as f:
        f.write(data)


class Crash(BaseException):
    """Simulated power loss / kill at a step."""


class Env(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.mkdtemp(prefix="wcos-defs-")
        self.addCleanup(shutil.rmtree, self._t, True)
        self.keys_dir = os.path.join(self._t, "keys")
        self.key = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        self.keys = d.load_keys(self.keys_dir)
        self.root = os.path.join(self._t, "store")
        self.clock = [NOW]
        self.n = 0

    def store(self, **kw):
        return d.DefinitionStore(self.root, self.keys, now=lambda: self.clock[0], **kw)

    def src(self, **kw):
        self.n += 1
        p = os.path.join(self._t, f"src{self.n}")
        kw.setdefault("sequence", self.n)
        fx.make_set(p, self.key, **kw)
        return p

    def code(self, fn, *a, **k):
        with self.assertRaises(d.DefinitionsError) as cm:
            fn(*a, **k)
        return cm.exception.code


class ManifestParser(Env):
    def good(self, **kw):
        p = self.src(**kw)
        with open(os.path.join(p, "manifest.json"), "rb") as f:
            return json.loads(f.read()), p

    def parse(self, doc):
        return d.parse_manifest(json.dumps(doc).encode())

    def test_valid_manifest(self):
        doc, _ = self.good()
        m = self.parse(doc)
        self.assertEqual((m["sequence"], len(m["files"])), (1, 2))

    def test_strict_rejections(self):
        doc, _ = self.good()
        f0 = doc["files"][0]

        def variant(fn):
            c = json.loads(json.dumps(doc))
            fn(c)
            return c
        cases = {
            "unknown top key": lambda c: c.update(extra=1),
            "missing key": lambda c: c.pop("expires"),
            "unknown file key": lambda c: c["files"][0].update(mode=1),
            "format 2": lambda c: c.update(format=2),
            "type": lambda c: c.update(type="other"),
            "sequence 0": lambda c: c.update(sequence=0),
            "sequence bool": lambda c: c.update(sequence=True),
            "sequence str": lambda c: c.update(sequence="1"),
            "sequence huge": lambda c: c.update(sequence=2 ** 60),
            "version odd": lambda c: c.update(version="../x"),
            "bad time": lambda c: c.update(created="2026-12-14 12:00:00"),
            "expires before created": lambda c: c.update(expires=c["created"]),
            "validity too long": lambda c: c.update(expires="2030-01-01T00:00:00Z"),
            "key id": lambda c: c.update(key_id="XYZ"),
            "no files": lambda c: c.update(files=[]),
            "files not list": lambda c: c.update(files={}),
            "path traversal": lambda c: c["files"][0].update(path="rules/../../etc/x.yar"),
            "absolute path": lambda c: c["files"][0].update(path="/etc/x.yar"),
            "wrong dir": lambda c: c["files"][0].update(path="bin/x.yar"),
            "wrong ext": lambda c: c["files"][0].update(path="rules/x.sh"),
            "nested dir": lambda c: c["files"][0].update(path="rules/a/b.yar"),
            "dotfile": lambda c: c["files"][0].update(path="rules/.x.yar"),
            "nul": lambda c: c["files"][0].update(path="rules/a\x00.yar"),
            "dup path": lambda c: c["files"].append(dict(c["files"][0])),
            "size negative": lambda c: c["files"][0].update(size=-1),
            "size float": lambda c: c["files"][0].update(size=1.5),
            "size huge": lambda c: c["files"][0].update(size=2 ** 40),
            "sha short": lambda c: c["files"][0].update(sha256="ab"),
            "sha upper": lambda c: c["files"][0].update(sha256="A" * 64),
            "license odd": lambda c: c["files"][0].update(license="GPL 2; rm"),
            "source control char": lambda c: c["files"][0].update(source="x\ny"),
            "no hashes.json": lambda c: c["files"].pop(),
            "files not objects": lambda c: c.update(files=[1, 2]),
        }
        for label, fn in cases.items():
            with self.subTest(label):
                self.assertEqual(self.code(self.parse, variant(fn)), "bad_manifest")
        self.assertIn("rules/wcos-test.yar", [f["path"] for f in doc["files"]])
        del f0

    def test_raw_json_attacks(self):
        doc, _ = self.good()
        text = json.dumps(doc)
        raws = {"duplicate key": text[:-1] + ', "sequence": 99}', "NaN": text.replace('"sequence": 1', '"sequence": NaN'),
                "float": text.replace('"sequence": 1', '"sequence": 1.0'), "array": "[1]", "string": '"x"',
                "empty": "", "bad utf8": "\xff", "deep": "[" * 100000 + "]" * 100000, "big": " " * (d.MAX_MANIFEST + 1),
                "trailing junk": text + "x", "null": "null"}
        for label, raw in raws.items():
            with self.subTest(label):
                b = raw.encode("latin-1") if label == "bad utf8" else raw.encode()
                self.assertEqual(self.code(d.parse_manifest, b), "bad_manifest")

    def test_too_many_files(self):
        doc, _ = self.good()
        doc["files"] = [{"path": f"rules/r{i}.yar", "size": 1, "sha256": "0" * 64, "license": "MIT", "source": "s"}
                        for i in range(d.MAX_FILES + 1)]
        self.assertEqual(self.code(self.parse, doc), "bad_manifest")


class Signatures(Env):
    backends = ["openssl"] + (["cryptography"] if HAVE_CRYPTO else []) + (["libcrypto"] if d._load_libcrypto() is not None else [])

    def test_valid_and_tampered_on_every_backend(self):
        p = self.src()
        mb = rd(os.path.join(p, "manifest.json"))
        sb = rd(os.path.join(p, "manifest.sig"))
        for be in self.backends:
            with self.subTest(be):
                self.assertEqual(d.verify_and_parse(mb, sb, self.keys, be)["sequence"], 1)
                for i in (0, len(mb) // 2, len(mb) - 1):
                    bad = bytearray(mb)
                    bad[i] ^= 1
                    self.assertIn(self.code(d.verify_and_parse, bytes(bad), sb, self.keys, be), ("bad_signature",))
                kid, sig = d.parse_sig_file(sb)
                flipped = bytearray(sig)
                flipped[5] ^= 1
                sbad = f"{d.SIG_MAGIC} {kid} {base64.b64encode(bytes(flipped)).decode()}\n".encode()
                self.assertEqual(self.code(d.verify_and_parse, mb, sbad, self.keys, be), "bad_signature")

    def test_wrong_key_unknown_key_and_revoked_key(self):
        p = self.src()
        mb = rd(os.path.join(p, "manifest.json"))
        sb = rd(os.path.join(p, "manifest.sig"))
        other = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(other.cleanup)
        self.assertEqual(self.code(d.verify_and_parse, mb, sb, {other.key_id: other.pub}), "unknown_key")
        forged = f"{d.SIG_MAGIC} {self.key.key_id} {base64.b64encode(other.sign(d.DOMAIN + mb)).decode()}\n".encode()
        self.assertEqual(self.code(d.verify_and_parse, mb, forged, self.keys), "bad_signature")
        open(os.path.join(self.keys_dir, self.key.key_id + ".revoked"), "w").close()
        self.assertEqual(self.code(d.load_keys, self.keys_dir), "unknown_key")

    def test_domain_separation(self):
        p = self.src()
        mb = rd(os.path.join(p, "manifest.json"))
        raw_sig = self.key.sign(mb)                        # signed without the domain prefix
        sb = f"{d.SIG_MAGIC} {self.key.key_id} {base64.b64encode(raw_sig).decode()}\n".encode()
        self.assertEqual(self.code(d.verify_and_parse, mb, sb, self.keys), "bad_signature")

    def test_manifest_key_id_must_match_signer(self):
        other = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(other.cleanup)
        p = os.path.join(self._t, "mismatch")
        fx.make_set(p, self.key, mutate=lambda m: m.update(key_id=other.key_id))
        mb = rd(os.path.join(p, "manifest.json"))
        sb = rd(os.path.join(p, "manifest.sig"))
        self.assertEqual(self.code(d.verify_and_parse, mb, sb, self.keys), "bad_manifest")

    def test_signature_file_parser(self):
        kid = self.key.key_id
        good = base64.b64encode(bytes(64)).decode()
        bads = [b"", b"\n", f"{d.SIG_MAGIC} {kid} {good}".encode(), f"{d.SIG_MAGIC} {kid} {good}\n\n".encode(),
                f"wrong {kid} {good}\n".encode(), f"{d.SIG_MAGIC} {kid[:-1]} {good}\n".encode(),
                f"{d.SIG_MAGIC} {kid} {good[:-4]}\n".encode(), f"{d.SIG_MAGIC} {kid} !!!\n".encode(),
                b"\xff\xfe", b"x" * 1000, f"{d.SIG_MAGIC}  {kid} {good}\n".encode()]
        for b in bads:
            self.assertEqual(self.code(d.parse_sig_file, b), "bad_signature_file", b[:30])

    def test_key_store_consistency(self):
        with open(os.path.join(self.keys_dir, "0123456789abcdef.pub"), "w") as f:
            f.write("ed25519 " + base64.b64encode(bytes(32)).decode() + "\n")
        self.assertEqual(self.code(d.load_keys, self.keys_dir), "corrupt")      # id does not match the key
        self.assertEqual(self.code(d.parse_key_file, b"rsa AAAA"), "corrupt")
        self.assertEqual(self.code(d.load_keys, os.path.join(self._t, "missing")), "io")

    def test_min_engine(self):
        p = self.src(mutate=lambda m: m.update(min_engine=99))
        self.assertEqual(self.code(self.store().apply, p), "unsupported_engine")

    def test_ed25519_libcrypto_bad_input_sizes_and_empty_msg(self):
        if d._load_libcrypto() is None:
            self.skipTest("libcrypto.so.3 not available")
        valid_sig = self.key.sign(b"")
        self.assertTrue(d.ed25519_verify(self.key.pub, valid_sig, b"", backend="libcrypto"))
        for bad_pub in (b"", bytes(31), bytes(33)):
            self.assertFalse(d.ed25519_verify(bad_pub, valid_sig, b"", backend="libcrypto"))
        for bad_sig in (b"", bytes(63), bytes(65), bytes(64)):
            self.assertFalse(d.ed25519_verify(self.key.pub, bad_sig, b"", backend="libcrypto"))
        flipped_pub = bytearray(self.key.pub)
        flipped_pub[0] ^= 1
        self.assertFalse(d.ed25519_verify(bytes(flipped_pub), valid_sig, b"", backend="libcrypto"))

    def test_key_store_rejects_symlink_and_bad_name(self):
        other = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(other.cleanup)
        target = os.path.join(self._t, "ext.pub")
        wr(target, f"ed25519 {base64.b64encode(other.pub).decode()}\n")
        sym = os.path.join(self.keys_dir, other.key_id + ".pub")
        os.symlink(target, sym)
        self.assertEqual(self.code(d.load_keys, self.keys_dir), "corrupt")
        os.remove(sym)
        bad_name = os.path.join(self.keys_dir, "not-a-hex-keyid.pub")
        wr(bad_name, f"ed25519 {base64.b64encode(other.pub).decode()}\n")
        self.assertEqual(self.code(d.load_keys, self.keys_dir), "corrupt")


class ApplyAndRollbackProtection(Env):
    def test_first_apply_then_second_goes_to_other_slot(self):
        s = self.store()
        r1 = s.apply(self.src())
        self.assertEqual((r1["slot"], r1["previous_slot"]), ("A", None))
        r2 = s.apply(self.src())
        self.assertEqual((r2["slot"], r2["previous_slot"]), ("B", "A"))
        r3 = s.apply(self.src())
        self.assertEqual((r3["slot"], r3["previous_slot"]), ("A", "B"))
        st = s.status()
        self.assertEqual((st["active_valid"], st["previous_valid"], st["highest_sequence"]), (True, True, 3))

    def test_replay_and_downgrade_rejected(self):
        s = self.store()
        s.apply(self.src(sequence=5))
        self.assertEqual(self.code(s.apply, self.src(sequence=5)), "rollback")
        self.assertEqual(self.code(s.apply, self.src(sequence=4)), "rollback")
        self.assertEqual(s.apply(self.src(sequence=6))["sequence"], 6)

    def test_expired_future_and_clock_rollback(self):
        s = self.store()
        self.assertEqual(self.code(s.apply, self.src(expires=NOW - 10)), "expired")
        self.assertEqual(self.code(s.apply, self.src(created=NOW + 5 * fx.DAY, expires=NOW + 40 * fx.DAY)), "not_yet_valid")
        s.apply(self.src())
        self.clock[0] = NOW - 3 * fx.DAY                        # clock set back to resurrect an expired manifest
        self.assertEqual(self.code(s.apply, self.src()), "clock")

    def test_rejected_apply_changes_nothing(self):
        s = self.store()
        s.apply(self.src())
        before = rd(os.path.join(self.root, "state.json"), "r")
        for kw in ({"sequence": 1}, {"expires": NOW - 5}, {"sign": False}):
            with self.assertRaises(d.DefinitionsError):
                s.apply(self.src(**kw))
        self.assertEqual(rd(os.path.join(self.root, "state.json"), "r"), before)
        self.assertEqual(sorted(os.listdir(os.path.join(self.root, "slots"))), ["A"])

    def test_file_attacks_in_source(self):
        s = self.store()

        def tamper(path_):
            def f(dest):
                with open(os.path.join(dest, path_), "ab") as fh:
                    fh.write(b"# added after signing\n")
            return f
        self.assertEqual(self.code(s.apply, self.src(tamper_after=tamper("rules/wcos-test.yar"))), "file_mismatch")
        self.assertEqual(self.code(s.apply, self.src(tamper_after=lambda dd: os.remove(os.path.join(dd, "hashes.json")))), "file_mismatch")

        def same_size_other_content(dest):
            p = os.path.join(dest, "hashes.json")
            data = bytearray(rd(p))
            data[-3] ^= 1
            wr(p, bytes(data))
        self.assertEqual(self.code(s.apply, self.src(tamper_after=same_size_other_content)), "file_mismatch")

        def symlinked(dest):
            os.remove(os.path.join(dest, "hashes.json"))
            os.symlink("/etc/hostname", os.path.join(dest, "hashes.json"))
        self.assertEqual(self.code(s.apply, self.src(tamper_after=symlinked)), "file_mismatch")

        def symlinked_dir(dest):
            shutil.move(os.path.join(dest, "rules"), os.path.join(dest, "rules.real"))
            os.symlink("rules.real", os.path.join(dest, "rules"))
        self.assertEqual(self.code(s.apply, self.src(tamper_after=symlinked_dir)), "file_mismatch")
        self.assertFalse(os.path.exists(os.path.join(self.root, "state.json")) and s.load_state()["active"])

    def test_extra_files_in_source_are_not_installed(self):
        s = self.store()
        p = self.src()
        wr(os.path.join(p, "evil.sh"), "rm -rf /")
        s.apply(p)
        self.assertFalse(os.path.exists(os.path.join(self.root, "slots", "A", "evil.sh")))

    def test_installed_files_are_what_was_signed_and_not_writable_by_others(self):
        s = self.store()
        s.apply(self.src())
        act = s.active()
        self.assertEqual(d.verify_set(act["dir"], self.keys)["sequence"], 1)
        for p in act["rules"] + [act["hashes"]]:
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode) & 0o022, 0)

    def test_rollback_keeps_replay_protection(self):
        s = self.store()
        s.apply(self.src(sequence=1))
        s.apply(self.src(sequence=2))
        out = s.rollback("test")
        self.assertEqual(s.active()["manifest"]["sequence"], 1)
        self.assertEqual(out["slot"], "A")
        self.assertEqual(self.code(s.apply, self.src(sequence=2)), "rollback")      # the rolled-back set cannot return
        self.assertEqual(self.code(s.rollback), "no_definitions")                    # nothing earlier left
        self.assertEqual(s.apply(self.src(sequence=3))["sequence"], 3)

    def test_busy_lock(self):
        s1, s2 = self.store(), self.store()
        fd = s1._lock()
        try:
            self.assertEqual(self.code(s2.apply, self.src()), "busy")
        finally:
            os.close(fd)

    def test_clock_skew_and_validity_exact_boundaries(self):
        s = self.store()
        # expires_ts == now is expired; now + 1 is accepted
        self.assertEqual(self.code(s.apply, self.src(sequence=1, created=NOW - 10, expires=NOW)), "expired")
        # created_ts == now + CLOCK_SKEW + 1 is not_yet_valid; == now + CLOCK_SKEW is accepted
        self.assertEqual(
            self.code(s.apply, self.src(sequence=1, created=NOW + d.CLOCK_SKEW + 1, expires=NOW + d.CLOCK_SKEW + 100)),
            "not_yet_valid",
        )
        # validity > MAX_VALIDITY is bad_manifest; == MAX_VALIDITY is accepted
        self.assertEqual(
            self.code(s.apply, self.src(sequence=1, created=NOW, expires=NOW + d.MAX_VALIDITY + 1)),
            "bad_manifest",
        )
        self.assertEqual(
            s.apply(self.src(sequence=1, created=NOW, expires=NOW + d.MAX_VALIDITY))["sequence"],
            1,
        )
        # exact CLOCK_SKEW back is allowed and keeps last_time monotonic; CLOCK_SKEW + 1 back is rejected
        self.clock[0] = NOW - d.CLOCK_SKEW - 1
        self.assertEqual(
            self.code(s.apply, self.src(sequence=2, created=self.clock[0], expires=self.clock[0] + 60)),
            "clock",
        )
        self.clock[0] = NOW - d.CLOCK_SKEW
        self.assertEqual(
            s.apply(self.src(sequence=2, created=self.clock[0] + d.CLOCK_SKEW, expires=self.clock[0] + d.CLOCK_SKEW + 60))["sequence"],
            2,
        )
        self.assertEqual(s.load_state()["last_time"], NOW)

    def test_builtin_fallback_rollback_and_replay_protection(self):
        # First signed set fails health_check with builtin_fallback=True: rolls back to None, preserves highest_sequence
        s_bad = self.store(
            builtin_fallback=True,
            health_check=lambda _p: (_ for _ in ()).throw(d.DefinitionsError("health_check_failed", "bad first set")),
        )
        self.assertEqual(self.code(s_bad.apply, self.src(sequence=1)), "health_check_failed")
        st = s_bad.load_state()
        self.assertEqual((st["active"], st["previous"], st["highest_sequence"], st["slots"]), (None, None, 1, {}))
        self.assertFalse(os.path.lexists(os.path.join(self.root, "current")))
        self.assertEqual(self.code(s_bad.active), "no_definitions")
        # Replaying sequence 1 is still rejected; sequence 2 succeeds with healthy store
        s_ok = self.store(builtin_fallback=True)
        self.assertEqual(self.code(s_ok.apply, self.src(sequence=1)), "rollback")
        self.assertEqual(s_ok.apply(self.src(sequence=2))["sequence"], 2)
        # Manual rollback from the single active slot returns slot=None and preserves highest_sequence=2
        rb = s_ok.rollback("manual-builtin")
        self.assertEqual((rb["rolled_back"], rb["slot"], rb["from"]), (True, None, "A"))
        self.assertEqual(s_ok.load_state()["highest_sequence"], 2)
        self.assertFalse(os.path.lexists(os.path.join(self.root, "current")))
        self.assertEqual(self.code(s_ok.apply, self.src(sequence=2)), "rollback")


class TamperingAtRest(Env):
    def two(self):
        s = self.store()
        s.apply(self.src(sequence=1))
        s.apply(self.src(sequence=2))
        return s

    def test_modified_active_file_falls_back_to_previous_and_persists(self):
        s = self.two()
        with open(os.path.join(self.root, "slots", "B", "rules", "wcos-test.yar"), "ab") as f:
            f.write(b"// evil\n")
        act = s.active()
        self.assertEqual((act["manifest"]["sequence"], act["fell_back"]), (1, True))
        self.assertEqual(s.load_state()["active"], "A")
        self.assertFalse(s.active()["fell_back"])

    def test_missing_active_slot_falls_back(self):
        s = self.two()
        shutil.rmtree(os.path.join(self.root, "slots", "B"))
        self.assertEqual(s.active()["manifest"]["sequence"], 1)

    def test_forged_manifest_in_slot_is_caught(self):
        s = self.two()
        p = os.path.join(self.root, "slots", "B", "manifest.json")
        m = json.loads(rd(p))
        m["sequence"] = 99
        wr(p, json.dumps(m))
        self.assertEqual(s.active()["manifest"]["sequence"], 1)

    def test_both_bad_means_no_definitions(self):
        s = self.two()
        for n in ("A", "B"):
            with open(os.path.join(self.root, "slots", n, "hashes.json"), "ab") as f:
                f.write(b" ")
        self.assertEqual(self.code(s.active), "no_definitions")

    def test_corrupt_state_blocks_apply(self):
        s = self.two()
        for junk in ("{", "[]", json.dumps({"v": 1}), "x" * 100000,
                     json.dumps({"v": 1, "active": "C", "previous": None, "highest_sequence": 0, "last_time": 0, "slots": {}}),
                     json.dumps({"v": 1, "active": "A", "previous": "A", "highest_sequence": 0, "last_time": 0, "slots": {}}),
                     json.dumps({"v": 1, "active": "A", "previous": None, "highest_sequence": -1, "last_time": 0, "slots": {}})):
            with open(os.path.join(self.root, "state.json"), "w") as f:
                f.write(junk)
            self.assertEqual(self.code(s.apply, self.src(sequence=50)), "corrupt")
            self.assertEqual(self.code(s.active), "corrupt")

    def test_revoked_signing_key_invalidates_installed_set(self):
        s = self.two()
        open(os.path.join(self.keys_dir, self.key.key_id + ".revoked"), "w").close()
        fresh = d.DefinitionStore(self.root, {"0" * 16: bytes(32)}, now=lambda: NOW)    # key store without our key
        self.assertEqual(self.code(fresh.active), "no_definitions")
        del s

    def test_rollback_with_tampered_previous_slot(self):
        s = self.two()
        with open(os.path.join(self.root, "slots", "A", "hashes.json"), "ab") as f:
            f.write(b" ")
        before = rd(os.path.join(self.root, "state.json"), "r")
        self.assertEqual(self.code(s.rollback, "manual"), "no_definitions")
        self.assertEqual(rd(os.path.join(self.root, "state.json"), "r"), before)

        s_fb = self.store(builtin_fallback=True)
        rb = s_fb.rollback("fallback-after-tampered-prev")
        self.assertEqual((rb["rolled_back"], rb["slot"], rb["from"]), (True, None, "B"))
        self.assertEqual(s_fb.load_state()["highest_sequence"], 2)
        self.assertFalse(os.path.lexists(os.path.join(self.root, "current")))

    def test_key_rotation_revoking_newer_key_falls_back_to_previous_slot(self):
        k2 = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(k2.cleanup)
        k2.write_pub(self.keys_dir)
        both_keys = d.load_keys(self.keys_dir)
        s = d.DefinitionStore(self.root, both_keys, now=lambda: self.clock[0])
        s.apply(self.src(sequence=1))
        src2 = os.path.join(self._t, "src_k2")
        fx.make_set(src2, k2, sequence=2)
        s.apply(src2)
        self.assertEqual(s.active()["manifest"]["sequence"], 2)

        # Revoke k2: active() must fall back to slot A (signed by still-trusted k1) and keep highest_sequence=2
        with open(os.path.join(self.keys_dir, k2.key_id + ".revoked"), "w", encoding="utf-8") as fh:
            fh.write("revoked\n")
        after_keys = d.load_keys(self.keys_dir)
        s_after = d.DefinitionStore(self.root, after_keys, now=lambda: self.clock[0])
        act = s_after.active()
        self.assertEqual((act["slot"], act["manifest"]["sequence"], act["fell_back"]), ("A", 1, True))
        self.assertEqual(s_after.load_state()["active"], "A")
        self.assertEqual(s_after.load_state()["highest_sequence"], 2)
        self.assertEqual(self.code(s_after.apply, self.src(sequence=2)), "rollback")

    def test_loadable_is_readonly_and_handles_tampered_or_corrupt_state(self):
        s = self.two()
        self.assertEqual(s.loadable()["slot"], "B")
        # Tamper active slot B: loadable() falls back to A without mutating state.json
        with open(os.path.join(self.root, "slots", "B", "hashes.json"), "ab") as f:
            f.write(b" ")
        state_before = rd(os.path.join(self.root, "state.json"), "r")
        self.assertEqual(s.loadable()["slot"], "A")
        self.assertEqual(rd(os.path.join(self.root, "state.json"), "r"), state_before)
        # Tamper previous slot A too: loadable() returns None
        with open(os.path.join(self.root, "slots", "A", "hashes.json"), "ab") as f:
            f.write(b" ")
        self.assertIsNone(s.loadable())
        # Corrupt state.json (symlink, duplicate keys, float, bool): loadable() and active() raise corrupt
        state_path = os.path.join(self.root, "state.json")
        for bad_raw in (
            '{"v":1,"v":1,"active":"A","previous":null,"highest_sequence":1,"last_time":0,"slots":{}}',
            '{"v":1,"active":"A","previous":null,"highest_sequence":1.5,"last_time":0,"slots":{}}',
            '{"v":1,"active":"A","previous":null,"highest_sequence":true,"last_time":0,"slots":{}}',
        ):
            wr(state_path, bad_raw)
            self.assertEqual(self.code(s.loadable), "corrupt")
            self.assertEqual(self.code(s.active), "corrupt")
        real_copy = os.path.join(self._t, "state_copy.json")
        wr(real_copy, state_before)
        os.remove(state_path)
        os.symlink(real_copy, state_path)
        self.assertEqual(self.code(s.loadable), "corrupt")
        self.assertEqual(self.code(s.active), "corrupt")


class AtomicityAndFaults(Env):
    STEPS = ["staging_created", "files_staged", "validated", "old_slot_moved", "slot_installed", "committed"]

    def check_invariant(self, expect_seq, retry_src=None):
        s2 = self.store()
        act = s2.active()                              # a fresh process after the "crash"
        self.assertEqual(act["manifest"]["sequence"], expect_seq)
        self.assertEqual(d.verify_set(act["dir"], self.keys)["sequence"], expect_seq)
        return s2

    def test_crash_at_every_step_leaves_a_valid_set(self):
        for step in self.STEPS:
            with self.subTest(step):
                shutil.rmtree(self.root, ignore_errors=True)
                s = self.store()
                s.apply(self.src(sequence=1))
                s.apply(self.src(sequence=2))
                new = self.src(sequence=3)

                def boom(name, want=step):
                    if name == want:
                        raise Crash(name)
                s._step = boom
                with self.assertRaises(Crash):
                    s.apply(new)
                committed = self.STEPS.index(step) >= self.STEPS.index("committed")
                s2 = self.check_invariant(3 if committed else 2)
                if committed:
                    self.assertEqual(s2.status()["highest_sequence"], 3)
                    self.assertEqual(self.code(s2.apply, new), "rollback")
                else:
                    self.assertEqual(s2.apply(new)["sequence"], 3)         # retry after the crash works
                    self.assertEqual(s2.active()["manifest"]["sequence"], 3)
                leftovers = [n for n in os.listdir(os.path.join(self.root, "slots")) if n not in ("A", "B")]
                self.assertEqual(leftovers, [] if not committed else leftovers)

    def test_io_failures_never_change_the_active_set(self):
        s = self.store()
        s.apply(self.src(sequence=1))
        new = self.src(sequence=2)
        real_write, real_replace, real_rename, real_fsync_dir = d._write_file, os.replace, os.rename, d._fsync_dir
        faults = {
            "ENOSPC writing a file": mock.patch.object(d, "_write_file", side_effect=OSError(errno.ENOSPC, "no space")),
            "EIO renaming the slot into place": mock.patch("os.rename", side_effect=OSError(errno.EIO, "io")),
            "EIO saving state": mock.patch("os.replace", side_effect=OSError(errno.EIO, "io")),
        }
        for name, patch in faults.items():
            with self.subTest(name):
                with patch:
                    code = self.code(s.apply, new)
                self.assertEqual(code, "io")
                self.assertEqual(self.check_invariant(1).status()["highest_sequence"], 1)
        self.assertEqual(s.apply(new)["sequence"], 2)
        del real_write, real_replace, real_rename, real_fsync_dir

    def test_validator_rejects_unloadable_rules_before_install(self):
        s = self.store()
        s.apply(self.src(sequence=1))
        bad = self.src(sequence=2, rules="rule broken { condition: nonsense_identifier }\n")
        self.assertEqual(self.code(s.apply, bad), "validation_failed")
        self.assertEqual(self.check_invariant(1).status()["highest_sequence"], 1)

    def test_signed_rule_file_with_include_is_rejected_before_install(self):
        s = self.store()
        s.apply(self.src(sequence=1))
        with tempfile.NamedTemporaryFile("w", suffix=".yar") as other:
            other.write("rule Other { condition: true }\n")
            other.flush()
            bad = self.src(sequence=2, rules=f'include "{other.name}"\nrule Mine {{ condition: false }}\n')
            self.assertEqual(self.code(s.apply, bad), "validation_failed")
        self.assertEqual(self.check_invariant(1).status()["highest_sequence"], 1)

    def test_oversized_hash_list_is_rejected_before_install(self):
        import wcos_scan as ws
        s = self.store()
        s.apply(self.src(sequence=1))
        body = '{"sha256": {}}'
        big = self.src(sequence=2, hashes=body + " " * (ws.MAX_HASH_LIST_BYTES + 1 - len(body)))
        self.assertEqual(self.code(s.apply, big), "validation_failed")
        self.assertEqual(self.check_invariant(1).status()["highest_sequence"], 1)

    def test_failed_health_check_rolls_back_automatically(self):
        s = self.store(health_check=lambda path: (_ for _ in ()).throw(d.DefinitionsError("health_check_failed", "boom")))
        s0 = self.store()
        s0.apply(self.src(sequence=1))
        self.assertEqual(self.code(s.apply, self.src(sequence=2)), "health_check_failed")
        act = self.store().active()
        self.assertEqual(act["manifest"]["sequence"], 1)
        self.assertEqual(self.store().status()["highest_sequence"], 2)          # and sequence 2 can never come back
        self.assertEqual(self.code(self.store().apply, self.src(sequence=2)), "rollback")
        s2 = self.store(health_check=lambda path: 1 / 0)                          # a crashing check also rolls back
        self.assertEqual(self.code(s2.apply, self.src(sequence=3)), "health_check_failed")
        self.assertEqual(self.store().active()["manifest"]["sequence"], 1)

    def test_real_engine_health_check(self):
        good = self.store(health_check=d.engine_health_check)
        self.assertEqual(good.apply(self.src(sequence=1))["sequence"], 1)
        # compiles fine, loads fine, detects nothing: the engine must be judged unhealthy and rolled back
        silent = self.src(sequence=2, hashes='{"sha256": {}}',
                          rules='rule never_matches { strings: $a = "no-such-string-xyz" condition: $a }\n')
        self.assertEqual(self.code(good.apply, silent), "health_check_failed")
        self.assertEqual(self.store().active()["manifest"]["sequence"], 1)


class ScannerAndCli(Env):
    def cli(self, script, *args):
        return subprocess.run([sys.executable, os.path.join(SP, script), *args], capture_output=True, text=True, timeout=120)

    def test_scanner_uses_the_verified_active_set(self):
        s = self.store()
        s.apply(self.src())
        target = os.path.join(self._t, "e.com")
        wr(target, EICAR)
        cp = self.cli("wcos_scan.py", "scan", target, "--definitions", self.root, "--keys", self.keys_dir)
        self.assertEqual(cp.returncode, 1, cp.stderr)
        self.assertIn("DETECTED", cp.stdout)

    def test_scanner_fails_closed_without_valid_definitions(self):
        target = os.path.join(self._t, "c.txt")
        wr(target, "clean")
        cp = self.cli("wcos_scan.py", "scan", target, "--definitions", self.root, "--keys", self.keys_dir)
        self.assertEqual(cp.returncode, 2)
        self.assertIn("no_definitions", cp.stderr)
        self.assertNotIn("Traceback", cp.stderr)
        cp = self.cli("wcos_scan.py", "scan", target, "--definitions", self.root, "--keys", self.keys_dir, "--rules", SP)
        self.assertEqual(cp.returncode, 2)

    def test_scanner_warns_on_stale_definitions(self):
        real = int(time.time())
        self.clock[0] = real - 5 * fx.DAY
        s = self.store()
        s.apply(self.src(created=real - 6 * fx.DAY, expires=real - fx.DAY))
        target = os.path.join(self._t, "c.txt")
        wr(target, "clean")
        cp = self.cli("wcos_scan.py", "scan", target, "--definitions", self.root, "--keys", self.keys_dir)
        self.assertEqual(cp.returncode, 0, cp.stderr)      # stale definitions still scan, with a warning
        self.assertIn("expired", cp.stderr)

    def test_cli_apply_status_rollback_verify_and_errors(self):
        real = int(time.time())
        a = ["--store", self.root, "--keys", self.keys_dir]
        s1 = self.src(sequence=1, created=real - fx.DAY, expires=real + 30 * fx.DAY)
        s2 = self.src(sequence=2, created=real - fx.DAY, expires=real + 30 * fx.DAY)
        cp = self.cli("wcos_defs.py", "verify", "--source", s1, "--keys", self.keys_dir, "--json")
        self.assertEqual((cp.returncode, json.loads(cp.stdout)["valid"]), (0, True), cp.stderr)
        for src, slot in ((s1, "A"), (s2, "B")):
            cp = self.cli("wcos_defs.py", "apply", "--source", src, *a, "--json")
            self.assertEqual(cp.returncode, 0, cp.stderr)
            self.assertEqual(json.loads(cp.stdout)["slot"], slot)
        cp = self.cli("wcos_defs.py", "apply", "--source", s2, *a)
        self.assertEqual(cp.returncode, 2)                                    # replay: every error exits 2
        self.assertRegex(cp.stderr, r"^wcos-defs: rollback: ")
        cp = self.cli("wcos_defs.py", "status", *a, "--json")
        self.assertEqual(json.loads(cp.stdout)["highest_sequence"], 2)
        cp = self.cli("wcos_defs.py", "rollback", *a, "--json")
        self.assertEqual((cp.returncode, json.loads(cp.stdout)["slot"]), (0, "A"))
        cp = self.cli("wcos_defs.py", "rollback", *a)
        self.assertEqual(cp.returncode, 2)
        cp = self.cli("wcos_defs.py", "apply", "--source", os.path.join(self._t, "nope"), *a)
        self.assertEqual(cp.returncode, 2)
        self.assertNotIn("Traceback", cp.stderr)
        cp = self.cli("wcos_defs.py", "apply", "--source", s1, "--store", self.root, "--keys", os.path.join(self._t, "nokeys"))
        self.assertEqual(cp.returncode, 2)
        self.assertRegex(cp.stderr, r"^wcos-defs: \w+: ")


class TightenedFormat(Env):
    """Regression tests for the tightened manifest format (Dec 15, 2026): fullmatch instead of '$',
    ASCII-only digits, canonical base64, no lone surrogates or non-UTF-8 input, rule names of at most
    100 characters, and the /usr default key folder. Keys are throwaway, generated per run."""

    def manifest_with(self, change, extra_rules=None):
        p = self.src(extra_rules=extra_rules)
        doc = json.loads(rd(os.path.join(p, "manifest.json")))
        change(doc)
        return doc

    def resign(self, p, mb):
        """Rewrite manifest.json with bytes mb and sign them with the throwaway key."""
        wr(os.path.join(p, "manifest.json"), mb)
        sig = self.key.sign(d.DOMAIN + mb)
        wr(os.path.join(p, "manifest.sig"),
           f"{d.SIG_MAGIC} {self.key.key_id} {base64.b64encode(sig).decode()}\n")

    def test_trailing_newline_rejected_in_every_regex_field(self):
        fields = {
            "version": lambda c: c.update(version=c["version"] + "\n"),
            "key_id": lambda c: c.update(key_id=c["key_id"] + "\n"),
            "created": lambda c: c.update(created=c["created"] + "\n"),
            "expires": lambda c: c.update(expires=c["expires"] + "\n"),
            "path": lambda c: c["files"][0].update(path=c["files"][0]["path"] + "\n"),
            "sha256": lambda c: c["files"][0].update(sha256=c["files"][0]["sha256"] + "\n"),
            "license": lambda c: c["files"][0].update(license=c["files"][0]["license"] + "\n"),
            "source": lambda c: c["files"][0].update(source=c["files"][0]["source"] + "\n"),
        }
        for label, fn in fields.items():
            with self.subTest(label):
                doc = self.manifest_with(fn)
                self.assertEqual(self.code(d.parse_manifest, json.dumps(doc).encode()), "bad_manifest")
        kid = self.key.key_id
        good = base64.b64encode(bytes(64)).decode()
        self.assertEqual(self.code(d.parse_sig_file, f"{d.SIG_MAGIC} {kid}\n {good}\n".encode()),
                         "bad_signature_file")

    def test_timestamps_and_digit_fields_are_ascii_only(self):
        fullwidth = "\uff12\uff10\uff12\uff16"
        arabic = "\u0662\u0660\u0662\u0666"
        for digits in (fullwidth, arabic):
            for field in ("created", "expires"):
                with self.subTest(field=field, digits=ascii(digits)):
                    doc = self.manifest_with(lambda c: c.update({field: digits + c[field][4:]}))
                    self.assertEqual(self.code(d.parse_manifest, json.dumps(doc).encode()), "bad_manifest")
        doc = self.manifest_with(lambda c: None)
        raw = json.dumps(doc).replace(f'"sequence": {doc["sequence"]}', '"sequence": \uff11', 1)
        self.assertIn('"sequence": \uff11', raw)
        self.assertEqual(self.code(d.parse_manifest, raw.encode()), "bad_manifest")
        self.assertEqual(d.parse_ts("2026-12-14T12:00:00Z"), fx.T0)

    def test_non_canonical_base64_rejected(self):
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

        def noncanonical(b64):
            # change only the unused trailing bits of the last data character before the padding
            i = len(b64.rstrip("=")) - 1
            for ch in alphabet:
                t = b64[:i] + ch + b64[i + 1:]
                if t != b64 and base64.b64decode(t, validate=True) == base64.b64decode(b64, validate=True):
                    return t
            raise AssertionError("no non-canonical variant")

        p = self.src()
        mb = rd(os.path.join(p, "manifest.json"))
        kid, sig = d.parse_sig_file(rd(os.path.join(p, "manifest.sig")))
        canon = base64.b64encode(sig).decode()
        ok = f"{d.SIG_MAGIC} {kid} {canon}\n".encode()
        self.assertEqual(d.verify_and_parse(mb, ok, self.keys)["sequence"], 1)
        bad = f"{d.SIG_MAGIC} {kid} {noncanonical(canon)}\n".encode()
        self.assertEqual(self.code(d.parse_sig_file, bad), "bad_signature_file")
        self.assertEqual(self.code(d.verify_and_parse, mb, bad, self.keys), "bad_signature_file")
        pub = base64.b64encode(self.key.pub).decode()
        self.assertEqual(d.parse_key_file(f"ed25519 {pub}\n".encode()), self.key.pub)
        self.assertEqual(self.code(d.parse_key_file, f"ed25519 {noncanonical(pub)}\n".encode()), "corrupt")

    def test_lone_surrogates_and_non_utf8_rejected(self):
        doc = self.manifest_with(lambda c: None)
        text = json.dumps(doc)
        cases = {
            "surrogate in source": text.replace(doc["files"][0]["source"], "\\ud800", 1),
            "surrogate in version": text.replace(f'"version": "{doc["version"]}"', '"version": "\\udfff"', 1),
            "surrogate key": text[:-1] + ', "\\ud800": 1}',
            "surrogate pair half": text.replace(doc["files"][0]["source"], "x\\ud83d", 1),
        }
        for label, raw in cases.items():
            with self.subTest(label):
                self.assertNotEqual(raw, text)
                self.assertEqual(self.code(d.parse_manifest, raw.encode()), "bad_manifest")
        # a valid surrogate pair (an astral character) is decoded, then rejected by the field rules, not by decoding
        pair = text.replace(doc["files"][0]["source"], "\\ud83d\\ude00", 1)
        self.assertEqual(self.code(d.parse_manifest, pair.encode()), "bad_manifest")
        for label, raw in {"latin-1": text.encode("latin-1") + b"\xff",
                           "utf-16": text.encode("utf-16"),
                           "overlong": b'{"format": \xc0\xaf}'}.items():
            with self.subTest(label):
                self.assertEqual(self.code(d.parse_manifest, raw), "bad_manifest")
        # the surrogate check also runs before the signature-independent schema checks in verify_and_parse
        p = self.src()
        mb = rd(os.path.join(p, "manifest.json"))
        doc2 = json.loads(mb)
        bad = mb.replace(json.dumps(doc2["files"][0]["source"]).encode(), b'"\\ud800"', 1)
        self.assertNotEqual(bad, mb)
        sb = f"{d.SIG_MAGIC} {self.key.key_id} {base64.b64encode(self.key.sign(d.DOMAIN + bad)).decode()}\n".encode()
        self.assertEqual(self.code(d.verify_and_parse, bad, sb, self.keys), "bad_manifest")

    def test_rule_file_name_limit_is_100_characters(self):
        for n, ok in ((99, True), (100, True), (101, False)):
            for ext in (".yar", ".yara"):
                name = "r" * n
                with self.subTest(n=n, ext=ext):
                    p = self.src(extra_rules={name + ext: "rule r { condition: false }\n"})
                    path = "rules/" + name + ext
                    self.assertIn(path, [f["path"] for f in json.loads(rd(os.path.join(p, "manifest.json")))["files"]])
                    if ok:
                        self.assertEqual(d.verify_set(p, self.keys)["sequence"], self.n)
                    else:
                        self.assertEqual(self.code(d.verify_set, p, self.keys), "bad_manifest")

    def cli(self, script, *args):
        return subprocess.run([sys.executable, os.path.join(SP, script), *args], capture_output=True,
                              text=True, timeout=120)

    def test_default_key_folder_is_usr_lib(self):
        import wcos_defs
        self.assertEqual(wcos_defs.DEFAULT_KEYS, "/usr/lib/wcos/security/keys")
        # argparse does not print defaults in --help, so read the scanner's --keys default from its source
        self.assertIn('default="/usr/lib/wcos/security/keys"', rd(os.path.join(SP, "wcos_scan.py"), "r"))
        for script in ("wcos_defs.py", "wcos_scan.py"):
            self.assertNotIn("/etc/wcos/security/keys", rd(os.path.join(SP, script), "r"))
        # the --keys override still works
        p = self.src()
        cp = self.cli("wcos_defs.py", "verify", "--source", p, "--keys", self.keys_dir)
        self.assertEqual(cp.returncode, 0, cp.stderr)


    def test_load_keys_refuses_symlink_dir_symlink_pub_and_fifo_pub(self):
        # 1. Symlinked keys directory
        link_kd = os.path.join(self._t, "link_keys")
        os.symlink(self.keys_dir, link_kd)
        self.assertEqual(self.code(d.load_keys, link_kd), "io")

        # 2. Symlinked <kid>.pub inside keys dir
        kd_sym = os.path.join(self._t, "kd_sym")
        os.mkdir(kd_sym)
        pub_name = f"{self.key.key_id}.pub"
        os.symlink(os.path.join(self.keys_dir, pub_name), os.path.join(kd_sym, pub_name))
        self.assertEqual(self.code(d.load_keys, kd_sym), "corrupt")

        # 3. FIFO <kid>.pub inside keys dir fails closed without blocking (O_NONBLOCK)
        kd_fifo = os.path.join(self._t, "kd_fifo")
        os.mkdir(kd_fifo)
        os.mkfifo(os.path.join(kd_fifo, pub_name))
        self.assertEqual(self.code(d.load_keys, kd_fifo), "corrupt")

    def test_verify_set_and_open_under_refuse_symlink_root_and_fifo_manifest(self):
        src = self.src()
        link_src = os.path.join(self._t, "link_src")
        os.symlink(src, link_src)
        self.assertEqual(self.code(d.verify_set, link_src, self.keys), "io")

        fifo_src = os.path.join(self._t, "fifo_src")
        os.mkdir(fifo_src)
        os.mkfifo(os.path.join(fifo_src, "manifest.json"))
        self.assertEqual(self.code(d.read_exact, fifo_src, "manifest.json"), "file_mismatch")

    def test_store_refuses_symlink_root_slots_lock_and_state(self):
        src = self.src()

        # 1. Symlinked store root
        real_root = os.path.join(self._t, "real_root")
        os.mkdir(real_root)
        link_root = os.path.join(self._t, "link_root")
        os.symlink(real_root, link_root)
        st_link = d.DefinitionStore(link_root, self.keys, now=lambda: T0)
        self.assertEqual(self.code(st_link.apply, src), "io")

        # 2. Symlinked .lock file
        lock_root = os.path.join(self._t, "lock_root")
        os.mkdir(lock_root)
        os.symlink(os.path.join(self._t, "victim.lock"), os.path.join(lock_root, ".lock"))
        st_lock = d.DefinitionStore(lock_root, self.keys, now=lambda: T0)
        self.assertEqual(self.code(st_lock.apply, src), "io")

        # 3. Symlinked slots/ directory
        slots_root = os.path.join(self._t, "slots_root")
        os.mkdir(slots_root)
        os.symlink(os.path.join(self._t, "outside_slots"), os.path.join(slots_root, "slots"))
        st_slots = d.DefinitionStore(slots_root, self.keys, now=lambda: T0)
        self.assertEqual(self.code(st_slots.apply, src), "io")

        # 4. Symlinked state.json refused on _save_state
        state_root = os.path.join(self._t, "state_root")
        os.mkdir(state_root)
        os.symlink(os.path.join(self._t, "victim_state.json"), os.path.join(state_root, "state.json"))
        st_state = d.DefinitionStore(state_root, self.keys, now=lambda: T0)
        self.assertEqual(self.code(st_state._save_state, {"v": 1}), "corrupt")

    def test_wcos_defs_cli_refuses_symlinked_source_keys_and_store(self):
        src = self.src()
        link_src = os.path.join(self._t, "cli_link_src")
        os.symlink(src, link_src)
        cp = self.cli("wcos_defs.py", "verify", "--source", link_src, "--keys", self.keys_dir)
        self.assertEqual(cp.returncode, 2)
        self.assertIn("wcos-defs:", cp.stderr)

        link_kd = os.path.join(self._t, "cli_link_keys")
        os.symlink(self.keys_dir, link_kd)
        cp2 = self.cli("wcos_defs.py", "verify", "--source", src, "--keys", link_kd)
        self.assertEqual(cp2.returncode, 2)
        self.assertIn("wcos-defs:", cp2.stderr)

        link_st = os.path.join(self._t, "cli_link_store")
        os.symlink(self.root, link_st)
        cp3 = self.cli("wcos_defs.py", "apply", "--source", src, "--store", link_st, "--keys", self.keys_dir)
        self.assertEqual(cp3.returncode, 2)
        self.assertIn("wcos-defs:", cp3.stderr)

if __name__ == "__main__":
    unittest.main(verbosity=1)
