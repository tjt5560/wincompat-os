#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit tests for Phase 5 installer image verification and ADR-0005 gate."""

from __future__ import annotations

import ast
import base64
import hashlib
import io
import json
import os
import pathlib
import shutil
import sys
import tempfile
import unittest
from unittest import mock

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROTO_DIR = os.path.dirname(TESTS_DIR)
for p in (PROTO_DIR, TESTS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import defs_fixtures as fx
import definitions as defs
import installer_image_verify as iv


class InstallerImageVerifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-inst-verify-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.keys_dir = os.path.join(self.tmp, "keys")
        os.makedirs(self.keys_dir)
        self.sk = fx.TestKey(use_openssl=True)
        self.addCleanup(self.sk.cleanup)
        self.sk.write_pub(self.keys_dir)
        self.keys = defs.load_keys(self.keys_dir)

        self.bundle_dir = os.path.join(self.tmp, "bundle")
        os.makedirs(self.bundle_dir)
        self.img_name = "wcos-systemd-desktop.img"
        self.img_bytes = b"WCOS-SYNTHETIC-INSTALLER-IMAGE\x00" * 4096
        pathlib.Path(self.bundle_dir, self.img_name).write_bytes(self.img_bytes)

    def _build(self, **kwargs):
        return iv.build_signed_image_manifest(
            self.bundle_dir,
            self.img_name,
            image_version=kwargs.pop("image_version", "0.1.0-preview"),
            key_id=kwargs.pop("key_id", self.sk.key_id),
            sign_fn=kwargs.pop("sign_fn", self.sk.sign),
            **kwargs,
        )

    def _resign_raw(self, raw_manifest: bytes, *, sk=None, domain: bytes = iv.IMAGE_MANIFEST_DOMAIN, sig_kid: str | None = None):
        signer = sk or self.sk
        kid = sig_kid or signer.key_id
        sig = signer.sign(domain + raw_manifest)
        pathlib.Path(self.bundle_dir, "manifest.json").write_bytes(raw_manifest)
        line = f"{iv.IMAGE_SIG_MAGIC} {kid} {base64.b64encode(sig).decode('ascii')}\n".encode("ascii")
        pathlib.Path(self.bundle_dir, "manifest.sig").write_bytes(line)

    def test_valid_signed_bundle_verify_open_fd_and_cli_without_fd_leak(self):
        before = set(os.listdir("/proc/self/fd"))
        bm_sha = hashlib.sha256(b"synthetic-build-manifest").hexdigest()
        built = self._build(build_manifest_sha256=bm_sha)

        doc = iv.verify_image_for_install(
            self.bundle_dir, self.keys, expected_build_manifest_sha256=bm_sha
        )
        self.assertEqual(doc, built)
        self.assertEqual(doc["image_sha256"], hashlib.sha256(self.img_bytes).hexdigest())
        self.assertEqual(doc["image_size_bytes"], len(self.img_bytes))
        self.assertEqual(doc["privacy_defaults"]["installer_network_egress"], "none")

        # TOCTOU-safe FD handoff: rewound to 0 and matches exact verified image bytes.
        fd, doc2 = iv.verify_and_open_verified_image(
            self.bundle_dir, self.keys, expected_build_manifest_sha256=bm_sha
        )
        try:
            self.assertEqual(doc2["image_version"], "0.1.0-preview")
            with os.fdopen(fd, "rb") as fh:
                self.assertEqual(fh.read(), self.img_bytes)
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise

        # CLI verify --json and check-privacy both return 0.
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            rc = iv.main([
                "verify", "--bundle", self.bundle_dir, "--keys", self.keys_dir,
                "--build-manifest-sha256", bm_sha, "--json",
            ])
        self.assertEqual(rc, 0, err.getvalue())
        self.assertEqual(json.loads(out.getvalue())["image_sha256"], doc["image_sha256"])

        pfile = os.path.join(self.tmp, "privacy.json")
        pathlib.Path(pfile).write_text(json.dumps(iv.default_privacy_defaults(anonymous_update_checks_default=False)), encoding="utf-8")
        out2, err2 = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", out2), mock.patch.object(sys, "stderr", err2):
            rc2 = iv.main(["check-privacy", "--file", pfile])
        self.assertEqual(rc2, 0, err2.getvalue())

        after = set(os.listdir("/proc/self/fd"))
        self.assertEqual(after, before)

    def test_tampered_image_bytes_and_size_rejected_fail_closed(self):
        self._build()
        img_path = pathlib.Path(self.bundle_dir, self.img_name)

        # Bit-flip inside image -> corrupt SHA-256
        mutated = bytearray(self.img_bytes)
        mutated[1024] ^= 0x5A
        img_path.write_bytes(bytes(mutated))
        with self.assertRaises(iv.InstallerTrustError) as ctx:
            iv.verify_image_for_install(self.bundle_dir, self.keys)
        self.assertEqual(ctx.exception.code, "corrupt")

        # Truncated image -> corrupt size
        img_path.write_bytes(self.img_bytes[:-17])
        with self.assertRaises(iv.InstallerTrustError) as ctx2:
            iv.verify_image_for_install(self.bundle_dir, self.keys)
        self.assertEqual(ctx2.exception.code, "corrupt")

        # CLI returns exit code 2
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            rc = iv.main(["verify", "--bundle", self.bundle_dir, "--keys", self.keys_dir])
        self.assertEqual(rc, 2)
        self.assertIn("FAIL", err.getvalue())

    def test_domain_separation_unknown_key_and_key_id_mismatch_rejected(self):
        self._build()
        raw = pathlib.Path(self.bundle_dir, "manifest.json").read_bytes()

        # Wrong Ed25519 domain (definitions / precompiled-rules domain must fail)
        for bad_domain in (b"WCOS-DEFS-v1\x00", b"WCOS-COMPILED-RULES-v1\x00", b""):
            with self.subTest(bad_domain=bad_domain):
                self._resign_raw(raw, domain=bad_domain)
                with self.assertRaises(iv.InstallerTrustError) as ctx:
                    iv.verify_image_for_install(self.bundle_dir, self.keys)
                self.assertEqual(ctx.exception.code, "bad_sig")

        # Unknown / untrusted key
        sk_untrusted = fx.TestKey(use_openssl=True)
        self.addCleanup(sk_untrusted.cleanup)
        self._resign_raw(raw, sk=sk_untrusted)
        with self.assertRaises(iv.InstallerTrustError) as ctx_u:
            iv.verify_image_for_install(self.bundle_dir, self.keys)
        self.assertEqual(ctx_u.exception.code, "unknown_key")

        # Trusted second key signing manifest whose signing_key_id names self.sk -> key_id mismatch
        sk2 = fx.TestKey(use_openssl=True)
        self.addCleanup(sk2.cleanup)
        sk2.write_pub(self.keys_dir)
        both_keys = defs.load_keys(self.keys_dir)
        self._resign_raw(raw, sk=sk2)
        with self.assertRaises(iv.InstallerTrustError) as ctx_m:
            iv.verify_image_for_install(self.bundle_dir, both_keys)
        self.assertEqual(ctx_m.exception.code, "bad_sig")

        # Empty trusted keys dict -> rejected
        self._resign_raw(raw)
        with self.assertRaises(iv.InstallerTrustError) as ctx_e:
            iv.verify_image_for_install(self.bundle_dir, {})
        self.assertEqual(ctx_e.exception.code, "unknown_key")

    def test_adr0005_privacy_and_zero_egress_defaults_enforced_fail_closed(self):
        base = self._build()
        bad_overrides = [
            ("telemetry_enabled", True),
            ("telemetry_enabled", 0),
            ("diagnostics_local_only", False),
            ("ads_and_promotions", True),
            ("bundled_third_party_apps", True),
            ("online_account_required", True),
            ("default_search_engine", "example-search"),
            ("default_search_engine", ""),
            ("security_cloud_lookups", True),
            ("security_sample_upload", True),
            ("installer_network_egress", "allow"),
            ("installer_network_egress", "optional"),
            ("anonymous_update_checks_default", "yes"),
        ]
        for field, bad_val in bad_overrides:
            with self.subTest(field=field, bad_val=bad_val):
                doc = json.loads(json.dumps(base))
                doc["privacy_defaults"][field] = bad_val
                raw = (json.dumps(doc, sort_keys=True) + "\n").encode("utf-8")
                self._resign_raw(raw)
                with self.assertRaises(iv.InstallerTrustError) as ctx:
                    iv.verify_image_for_install(self.bundle_dir, self.keys)
                self.assertEqual(ctx.exception.code, "privacy_policy")

        # Missing or extra privacy key -> rejected
        for mutate_name, mutate in [
            ("missing_key", lambda p: p.pop("telemetry_enabled")),
            ("extra_key", lambda p: p.__setitem__("ad_id", "none")),
        ]:
            with self.subTest(mutate_name=mutate_name):
                doc = json.loads(json.dumps(base))
                mutate(doc["privacy_defaults"])
                raw = (json.dumps(doc, sort_keys=True) + "\n").encode("utf-8")
                self._resign_raw(raw)
                with self.assertRaises(iv.InstallerTrustError) as ctx:
                    iv.verify_image_for_install(self.bundle_dir, self.keys)
                self.assertEqual(ctx.exception.code, "privacy_policy")

    def test_symlinks_fifo_path_traversal_duplicate_json_and_build_manifest_mismatch(self):
        before = set(os.listdir("/proc/self/fd"))
        bm_sha = hashlib.sha256(b"bm-one").hexdigest()
        base = self._build(build_manifest_sha256=bm_sha)

        # Build manifest SHA-256 mismatch
        with self.assertRaises(iv.InstallerTrustError) as ctx_bm:
            iv.verify_image_for_install(
                self.bundle_dir, self.keys, expected_build_manifest_sha256=hashlib.sha256(b"bm-two").hexdigest()
            )
        self.assertEqual(ctx_bm.exception.code, "mismatch")

        # Path traversal in image_file (even when validly signed)
        for bad_name in ("../outside.img", "/etc/passwd", "sub/a.img", ".."):
            with self.subTest(bad_name=bad_name):
                doc = json.loads(json.dumps(base))
                doc["image_file"] = bad_name
                self._resign_raw((json.dumps(doc, sort_keys=True) + "\n").encode("utf-8"))
                with self.assertRaises(iv.InstallerTrustError) as ctx:
                    iv.verify_image_for_install(self.bundle_dir, self.keys)
                self.assertEqual(ctx.exception.code, "bad_manifest")

        # Duplicate JSON keys in signed manifest
        raw_dup = (
            '{"format":1,"format":1,"type":"wcos-installer-image","image_version":"0.1.0",'
            f'"image_file":"{self.img_name}","image_sha256":"{base["image_sha256"]}",'
            f'"image_size_bytes":{len(self.img_bytes)},"signing_key_id":"{self.sk.key_id}",'
            f'"privacy_defaults":{json.dumps(iv.default_privacy_defaults())}}}'
        ).encode("utf-8")
        self._resign_raw(raw_dup)
        with self.assertRaises(iv.InstallerTrustError) as ctx_dup:
            iv.verify_image_for_install(self.bundle_dir, self.keys)
        self.assertEqual(ctx_dup.exception.code, "bad_manifest")

        # Symlinked bundle directory rejected
        self._build()
        sym_bundle = os.path.join(self.tmp, "bundle-link")
        os.symlink(self.bundle_dir, sym_bundle)
        with self.assertRaises(iv.InstallerTrustError) as ctx_sb:
            iv.verify_image_for_install(sym_bundle, self.keys)
        self.assertEqual(ctx_sb.exception.code, "io")

        # Symlinked image file rejected
        real_img = os.path.join(self.tmp, "real.img")
        shutil.move(os.path.join(self.bundle_dir, self.img_name), real_img)
        os.symlink(real_img, os.path.join(self.bundle_dir, self.img_name))
        with self.assertRaises(iv.InstallerTrustError) as ctx_si:
            iv.verify_image_for_install(self.bundle_dir, self.keys)
        self.assertEqual(ctx_si.exception.code, "io")

        # FIFO image file rejected without blocking
        os.unlink(os.path.join(self.bundle_dir, self.img_name))
        os.mkfifo(os.path.join(self.bundle_dir, self.img_name))
        with self.assertRaises(iv.InstallerTrustError) as ctx_fifo:
            iv.verify_image_for_install(self.bundle_dir, self.keys)
        self.assertEqual(ctx_fifo.exception.code, "io")

        after = set(os.listdir("/proc/self/fd"))
        self.assertEqual(after, before)

    def test_static_zero_network_imports(self):
        src = pathlib.Path(PROTO_DIR, "installer_image_verify.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        forbidden = {"socket", "http", "urllib", "ssl", "ftplib", "smtplib", "xmlrpc", "requests"}
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & forbidden, set())


if __name__ == "__main__":
    unittest.main(verbosity=1)
