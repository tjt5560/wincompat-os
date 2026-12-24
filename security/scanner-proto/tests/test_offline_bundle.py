#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Unit & security tests for offline signed definition bundle packager/verifier/importer."""
import io
import json
import os
import shutil
import socket
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

TESTS = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(TESTS)
sys.path.insert(0, PROTO)
sys.path.insert(0, TESTS)

import definitions as defs
import defs_fixtures as fx
import offline_bundle as ob

HAVE_CRYPTO = defs._backend_name() == "cryptography"


def _write_raw_tar(path: str, entries: list[tuple[tarfile.TarInfo, bytes | None]]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for info, payload in entries:
            if payload is None:
                tf.addfile(info)
            else:
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))


class TestOfflineBundle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-offline-bundle-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

        self.keys_dir = os.path.join(self.tmp, "keys")
        self.key = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        self.keys = defs.load_keys(self.keys_dir)
        self.store_dir = os.path.join(self.tmp, "store")

        self.set1_dir = os.path.join(self.tmp, "set1")
        self.set2_dir = os.path.join(self.tmp, "set2")
        fx.make_set(self.set1_dir, self.key, sequence=1, created=fx.T0 - 3600, expires=fx.T0 + 86400)
        fx.make_set(self.set2_dir, self.key, sequence=2, created=fx.T0 - 1800, expires=fx.T0 + 86400 * 2)

    def test_deterministic_pack_verify_and_ab_import_zero_network(self):
        b1_a = os.path.join(self.tmp, "set1_a.wcosdefs.tar.gz")
        b1_b = os.path.join(self.tmp, "set1_b.wcosdefs.tar.gz")
        b2 = os.path.join(self.tmp, "set2.wcosdefs.tar.gz")

        def _forbid_net(*args, **kwargs):
            raise AssertionError("network I/O forbidden in offline bundle flow")

        with mock.patch.object(socket, "socket", side_effect=_forbid_net):
            r1a = ob.pack_bundle(self.set1_dir, b1_a, keys_dir=self.keys_dir)
            r1b = ob.pack_bundle(self.set1_dir, b1_b, keys_dir=self.keys_dir)
            self.assertEqual(r1a["sha256"], r1b["sha256"])

            v1 = ob.verify_bundle(b1_a, self.keys_dir)
            self.assertTrue(v1["valid"])
            self.assertEqual(v1["sequence"], 1)

            a1 = ob.import_bundle(b1_a, self.store_dir, self.keys_dir, now_fn=lambda: fx.T0)
            self.assertEqual(a1["slot"], "A")
            self.assertEqual(a1["sequence"], 1)

            ob.pack_bundle(self.set2_dir, b2, keys_dir=self.keys_dir)
            a2 = ob.import_bundle(b2, self.store_dir, self.keys_dir, now_fn=lambda: fx.T0)
            self.assertEqual(a2["slot"], "B")
            self.assertEqual(a2["sequence"], 2)

            store = defs.DefinitionStore(self.store_dir, self.keys, now=lambda: fx.T0)
            st = store.load_state()
            self.assertEqual(st["active"], "B")
            self.assertEqual(st["previous"], "A")
            self.assertEqual(st["highest_sequence"], 2)

    def test_anti_rollback_and_tampered_bundle_rejected(self):
        b1 = os.path.join(self.tmp, "set1.tar.gz")
        b2 = os.path.join(self.tmp, "set2.tar.gz")
        ob.pack_bundle(self.set1_dir, b1, keys_dir=self.keys_dir)
        ob.pack_bundle(self.set2_dir, b2, keys_dir=self.keys_dir)

        ob.import_bundle(b2, self.store_dir, self.keys_dir, now_fn=lambda: fx.T0)

        # Anti-rollback: importing seq 1 after seq 2 must fail closed
        with self.assertRaises(defs.DefinitionsError):
            ob.import_bundle(b1, self.store_dir, self.keys_dir, now_fn=lambda: fx.T0)

        # Tampered manifest.sig inside bundle must fail verification
        bad_src = os.path.join(self.tmp, "bad_src")
        shutil.copytree(self.set2_dir, bad_src)
        with open(os.path.join(bad_src, "manifest.sig"), "wb") as fh:
            fh.write(b"forged-signature\n")
        bad_bundle = os.path.join(self.tmp, "bad_sig.tar.gz")
        ob.pack_bundle(bad_src, bad_bundle)  # pack without --keys
        with self.assertRaises(defs.DefinitionsError):
            ob.verify_bundle(bad_bundle, self.keys_dir)

        # Store still intact on seq 2
        st = defs.DefinitionStore(self.store_dir, self.keys, now=lambda: fx.T0).load_state()
        self.assertEqual(st["highest_sequence"], 2)

    def test_hostile_tar_archives_rejected_fail_closed(self):
        def _ti(name, typ=tarfile.REGTYPE, linkname=""):
            info = tarfile.TarInfo(name=name)
            info.type = typ
            if linkname:
                info.linkname = linkname
            return info

        cases = [
            ("traversal", [(_ti("../escape.txt"), b"x")]),
            ("abs_path", [(_ti("/etc/passwd"), b"x")]),
            ("symlink_member", [(_ti("rules/s.yar", tarfile.SYMTYPE, "/etc/passwd"), None)]),
            ("hardlink_member", [(_ti("rules/h.yar", tarfile.LNKTYPE, "manifest.json"), None)]),
            ("extra_file", [(_ti("manifest.json"), b"{}"), (_ti("manifest.sig"), b"x"), (_ti("evil.sh"), b"x")]),
            ("duplicate_member", [(_ti("manifest.json"), b"{}"), (_ti("manifest.json"), b"{}"), (_ti("manifest.sig"), b"x")]),
            ("missing_required", [(_ti("manifest.json"), b"{}")]),
        ]
        for label, entries in cases:
            with self.subTest(case=label):
                p = os.path.join(self.tmp, f"{label}.tar.gz")
                _write_raw_tar(p, entries)
                with self.assertRaises(ob.BundleError):
                    ob.verify_bundle(p, self.keys_dir)

        # Oversized member cap
        big_p = os.path.join(self.tmp, "big.tar.gz")
        _write_raw_tar(big_p, [
            (_ti("manifest.json"), b"{" + b" " * 2048 + b"}"),
            (_ti("manifest.sig"), b"sig"),
        ])
        with self.assertRaises(ob.BundleError) as ctx:
            ob.verify_bundle(big_p, self.keys_dir, max_member_bytes=512)
        self.assertEqual(ctx.exception.code, "too_large")

        # Symlinked bundle input refused (O_NOFOLLOW)
        b1 = os.path.join(self.tmp, "real.tar.gz")
        ob.pack_bundle(self.set1_dir, b1, keys_dir=self.keys_dir)
        link_b = os.path.join(self.tmp, "link.tar.gz")
        os.symlink(b1, link_b)
        with self.assertRaises(ob.BundleError) as ctx2:
            ob.verify_bundle(link_b, self.keys_dir)
        self.assertEqual(ctx2.exception.code, "io")

    def test_cli_pack_verify_import_and_missing_rust_verifier_fails_closed(self):
        bundle = os.path.join(self.tmp, "cli.wcosdefs.tar.gz")
        out = io.StringIO()
        with mock.patch.object(sys, "stdout", out):
            rc = ob.main(["pack", "--source", self.set1_dir, "--output", bundle, "--keys", self.keys_dir, "--json"])
        self.assertEqual(rc, 0)
        self.assertIn("sha256", json.loads(out.getvalue()))

        out = io.StringIO()
        with mock.patch.object(sys, "stdout", out):
            rc = ob.main(["verify", "--bundle", bundle, "--keys", self.keys_dir, "--json"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out.getvalue())["valid"])

        # Nonexistent --rust-verifier must fail closed with exit 2
        err = io.StringIO()
        with mock.patch.object(sys, "stderr", err):
            rc_bad_rv = ob.main([
                "verify", "--bundle", bundle, "--keys", self.keys_dir,
                "--rust-verifier", "/nonexistent/wcos-verify",
            ])
        self.assertEqual(rc_bad_rv, 2)
        self.assertIn("offline-bundle:", err.getvalue())


    def test_symlinked_staging_dest_rules_output_and_store_refused(self):
        b1 = os.path.join(self.tmp, "good.wcosdefs.tar.gz")
        ob.pack_bundle(self.set1_dir, b1, keys_dir=self.keys_dir)

        # 1. Symlinked dest_dir for extract_bundle_safe
        real_dest = os.path.join(self.tmp, "real_dest")
        os.mkdir(real_dest)
        link_dest = os.path.join(self.tmp, "link_dest")
        os.symlink(real_dest, link_dest)
        with self.assertRaises(ob.BundleError):
            ob.extract_bundle_safe(b1, link_dest)

        # 2. Pre-planted symlinked rules/ subdir inside dest_dir
        dest_with_link = os.path.join(self.tmp, "dest_with_link")
        os.mkdir(dest_with_link)
        outside = os.path.join(self.tmp, "outside_rules")
        os.mkdir(outside)
        os.symlink(outside, os.path.join(dest_with_link, "rules"))
        with self.assertRaises(ob.BundleError):
            ob.extract_bundle_safe(b1, dest_with_link)
        self.assertEqual(os.listdir(outside), [])

        # 3. Symlinked output_path and symlinked output_dir for pack_bundle
        link_out = os.path.join(self.tmp, "link_out.tar.gz")
        os.symlink(os.path.join(self.tmp, "victim.tar.gz"), link_out)
        with self.assertRaises(ob.BundleError):
            ob.pack_bundle(self.set1_dir, link_out)

        real_odir = os.path.join(self.tmp, "real_odir")
        os.mkdir(real_odir)
        link_odir = os.path.join(self.tmp, "link_odir")
        os.symlink(real_odir, link_odir)
        with self.assertRaises(ob.BundleError):
            ob.pack_bundle(self.set1_dir, os.path.join(link_odir, "out.tar.gz"))

        # 4. Symlinked store_dir for import_bundle
        link_store = os.path.join(self.tmp, "link_store")
        os.symlink(self.store_dir, link_store)
        with self.assertRaises(ob.BundleError):
            ob.import_bundle(b1, link_store, self.keys_dir)

    def test_fifo_truncated_and_corrupt_bundles_fail_closed_without_blocking(self):
        # FIFO must fail closed immediately via O_NONBLOCK (no hang)
        fifo = os.path.join(self.tmp, "pipe.tar.gz")
        os.mkfifo(fifo)
        with self.assertRaises(ob.BundleError) as ctx:
            ob.verify_bundle(fifo, self.keys_dir)
        self.assertEqual(ctx.exception.code, "bad_bundle")

        # Empty, truncated gzip, and random garbage bundles
        for name, payload in (
            ("empty.tar.gz", b""),
            ("trunc_gz.tar.gz", b"\x1f\x8b\x08\x00\x00\x00"),
            ("junk.tar.gz", b"not-a-tar-archive-at-all"),
        ):
            p = os.path.join(self.tmp, name)
            with open(p, "wb") as fh:
                fh.write(payload)
            with self.assertRaises(ob.BundleError):
                ob.verify_bundle(p, self.keys_dir)

        # Backslash, NUL, and dot-segment member paths rejected
        for bad_name in ("rules\\evil.yar", "rules/bad\x00.yar", "./manifest.json", "rules/../manifest.json"):
            with self.assertRaises(ob.BundleError):
                ob._validate_member_path(bad_name, is_dir=False)

    def test_pack_bundle_atomic_write_cleans_temp_on_replace_error(self):
        out_dir = os.path.join(self.tmp, "atomic_out")
        os.mkdir(out_dir)
        target = os.path.join(out_dir, "bundle.tar.gz")
        with open(target, "wb") as fh:
            fh.write(b"previous-good-bundle")

        with mock.patch("offline_bundle.os.replace", side_effect=OSError("simulated replace failure")):
            with self.assertRaises(OSError):
                ob.pack_bundle(self.set1_dir, target)

        self.assertEqual(os.listdir(out_dir), ["bundle.tar.gz"])
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), b"previous-good-bundle")

    def test_pack_bundle_refuses_symlinked_source_and_symlinked_rule(self):
        link_src = os.path.join(self.tmp, "link_src")
        os.symlink(self.set1_dir, link_src)
        with self.assertRaises(ob.BundleError) as ctx:
            ob.pack_bundle(link_src, os.path.join(self.tmp, "x.tar.gz"))
        self.assertEqual(ctx.exception.code, "bad_source")

        bad_src = os.path.join(self.tmp, "bad_src_sym")
        shutil.copytree(self.set1_dir, bad_src)
        os.symlink("/etc/hosts", os.path.join(bad_src, "rules", "sneaky.yar"))
        with self.assertRaises(ob.BundleError) as ctx2:
            ob.pack_bundle(bad_src, os.path.join(self.tmp, "y.tar.gz"))
        self.assertEqual(ctx2.exception.code, "bad_source")

if __name__ == "__main__":
    unittest.main()
