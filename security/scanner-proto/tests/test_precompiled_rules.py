#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit & fail-closed parity tests for precompiled_rules.py."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import pathlib
import shutil
import statistics
import sys
import time
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SP = os.path.dirname(HERE)
if SP not in sys.path:
    sys.path.insert(0, SP)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import definitions as defs  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import precompiled_rules as pr  # noqa: E402


T0 = 1_800_000_000


def _write_signed_defs(
    base_dir: str,
    key: fx.TestKey,
    *,
    seq: int = 1,
    main_rules: str | None = None,
    extra_rules: dict[str, str] | None = None,
) -> str:
    src = os.path.join(base_dir, f"defs-seq-{seq}")
    r_main = (
        main_rules
        if main_rules is not None
        else (
            'rule synth_alpha { strings: $a = "WCOS_SYNTH_ALPHA_01" condition: $a }\n'
            'rule synth_beta  { strings: $b = "WCOS_SYNTH_BETA_02" condition: $b }\n'
        )
    )
    r_extra = (
        extra_rules
        if extra_rules is not None
        else {
            "gamma.yar": 'rule synth_gamma { strings: $g = { 57 43 4F 53 00 47 41 4D 4D 41 } condition: $g }\n',
        }
    )
    fx.make_set(src, key, sequence=seq, rules=r_main, extra_rules=r_extra)
    return src


def _match_names(rules, blob: bytes) -> list[str]:
    return sorted(m.rule for m in rules.match(data=blob))


@unittest.skipUnless(pr.yara is not None, "yara-python not installed on this host")
class PrecompiledRulesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-precomp-")
        self.sk = fx.TestKey(use_openssl=True)
        self.keys_dir = os.path.join(self.tmp, "keys")
        self.sk.write_pub(self.keys_dir)
        self.keys = defs.load_keys(self.keys_dir)
        self.defs_dir = _write_signed_defs(self.tmp, self.sk, seq=1)
        self.pack_dir = os.path.join(self.tmp, "pack")

    def tearDown(self):
        self.sk.cleanup()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_build_verify_load_and_source_parity(self):
        meta = pr.build_pack(self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        self.assertEqual(meta["format"], pr.PACK_FORMAT)
        self.assertEqual(meta["type"], pr.PACK_TYPE)
        self.assertEqual(meta["rule_count"], 3)
        self.assertEqual(meta["key_id"], self.sk.key_id)

        rules_pre, info_pre = pr.load_rules_with_fallback(
            self.defs_dir, self.keys, pack_dir=self.pack_dir
        )
        self.assertEqual(info_pre["source"], "precompiled")
        self.assertEqual(info_pre["rule_count"], 3)

        rules_src, info_src = pr.load_rules_with_fallback(
            self.defs_dir, self.keys, pack_dir=None
        )
        self.assertEqual(info_src["source"], "source_fallback")
        self.assertEqual(info_src["fallback_reason"], "pack_missing")
        self.assertEqual(info_src["rule_count"], 3)

        samples = [
            b"",
            b"completely benign synthetic payload",
            b"prefix WCOS_SYNTH_ALPHA_01 suffix",
            b"both WCOS_SYNTH_ALPHA_01 and WCOS_SYNTH_BETA_02 here",
            b"\x00\x01WCOS\x00GAMMA\xff",
            b"WCOS_SYNTH_BETA_02 + WCOS\x00GAMMA",
        ]
        for sample in samples:
            self.assertEqual(_match_names(rules_pre, sample), _match_names(rules_src, sample))
        self.assertEqual(_match_names(rules_pre, samples[3]), ["synth_alpha", "synth_beta"])
        self.assertEqual(_match_names(rules_pre, samples[4]), ["synth_gamma"])

    def test_cut_short_and_bit_flipped_rules_bin_never_reach_yara_load(self):
        pr.build_pack(self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        rb_path = os.path.join(self.pack_dir, "rules.bin")
        with open(rb_path, "rb") as fh:
            orig = fh.read()

        # 1. Cut short
        with open(rb_path, "wb") as fh:
            fh.write(orig[:-7])
        spy = mock.Mock(side_effect=AssertionError("yara.load must not be called on truncated pack"))
        rules, info = pr.load_rules_with_fallback(
            self.defs_dir, self.keys, pack_dir=self.pack_dir, loader_fn=spy
        )
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(info["source"], "source_fallback")
        self.assertEqual(info["fallback_reason"], "corrupt")
        self.assertEqual(_match_names(rules, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])

        # 2. Single bit flipped
        flipped = bytearray(orig)
        flipped[len(flipped) // 2] ^= 0x01
        with open(rb_path, "wb") as fh:
            fh.write(flipped)
        spy2 = mock.Mock(side_effect=AssertionError("yara.load must not be called on bit-flipped pack"))
        rules2, info2 = pr.load_rules_with_fallback(
            self.defs_dir, self.keys, pack_dir=self.pack_dir, loader_fn=spy2
        )
        self.assertEqual(spy2.call_count, 0)
        self.assertEqual(info2["source"], "source_fallback")
        self.assertEqual(info2["fallback_reason"], "corrupt")
        self.assertEqual(_match_names(rules2, b"WCOS_SYNTH_BETA_02"), ["synth_beta"])

    def test_wrong_definitions_sha256_and_wrong_yara_build_fall_back(self):
        pr.build_pack(self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)

        # Pack built for seq 1 used against seq 2 definitions -> mismatch
        defs_seq2 = _write_signed_defs(
            self.tmp,
            self.sk,
            seq=2,
            main_rules='rule synth_delta { strings: $d = "WCOS_SYNTH_DELTA_04" condition: $d }\n',
            extra_rules={},
        )
        rules, info = pr.load_rules_with_fallback(defs_seq2, self.keys, pack_dir=self.pack_dir)
        self.assertEqual(info["source"], "source_fallback")
        self.assertEqual(info["fallback_reason"], "mismatch")
        self.assertEqual(_match_names(rules, b"WCOS_SYNTH_DELTA_04"), ["synth_delta"])

        # Pack built for a different libyara build -> build_mismatch
        other_build = "x86_64:" + ("a" * 64)
        rules_b, info_b = pr.load_rules_with_fallback(
            self.defs_dir, self.keys, pack_dir=self.pack_dir, yara_build=other_build
        )
        self.assertEqual(info_b["source"], "source_fallback")
        self.assertEqual(info_b["fallback_reason"], "build_mismatch")
        self.assertEqual(_match_names(rules_b, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])

    def test_domain_separation_and_revoked_key_rejected(self):
        pr.build_pack(self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)

        # 1. Re-sign pack.json using definitions.DOMAIN instead of PACK_DOMAIN -> bad_sig
        with open(os.path.join(self.pack_dir, "pack.json"), "rb") as fh:
            pj = fh.read()
        wrong_domain_sig = self.sk.sign(defs.DOMAIN + pj)
        with open(os.path.join(self.pack_dir, "pack.sig"), "wb") as fh:
            fh.write(
                f"{pr.PACK_SIG_MAGIC} {self.sk.key_id} {base64.b64encode(wrong_domain_sig).decode()}\n".encode()
            )
        _, info = pr.load_rules_with_fallback(self.defs_dir, self.keys, pack_dir=self.pack_dir)
        self.assertEqual(info["source"], "source_fallback")
        self.assertEqual(info["fallback_reason"], "bad_sig")

        # 2. Valid pack signed by a key that is later revoked -> unknown_key
        pack2 = os.path.join(self.tmp, "pack_revoked")
        sk2 = fx.TestKey(use_openssl=True)
        self.addCleanup(sk2.cleanup)
        sk2.write_pub(self.keys_dir)
        both_keys = defs.load_keys(self.keys_dir)
        pr.build_pack(self.defs_dir, pack2, key_id=sk2.key_id, sign_fn=sk2.sign, keys=both_keys)
        # Revoke sk2 while keeping self.sk trusted for definitions
        with open(os.path.join(self.keys_dir, f"{sk2.key_id}.revoked"), "w", encoding="utf-8") as fh:
            fh.write("revoked\n")
        post_revoke_keys = defs.load_keys(self.keys_dir)
        _, info2 = pr.load_rules_with_fallback(self.defs_dir, post_revoke_keys, pack_dir=pack2)
        self.assertEqual(info2["source"], "source_fallback")
        self.assertEqual(info2["fallback_reason"], "unknown_key")

    def test_rules_bin_swapped_on_disk_after_sealed_memfd_copy(self):
        meta = pr.build_pack(self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        mfd = pr.copy_rules_to_sealed_memfd(self.pack_dir, meta)
        try:
            # Swap rules.bin on disk with garbage after copying into sealed memfd
            with open(os.path.join(self.pack_dir, "rules.bin"), "wb") as fh:
                fh.write(b"SWAPPED_ON_DISK_GARBAGE")
            # Kernel F_SEAL_WRITE must also reject writes to the sealed memfd itself
            with self.assertRaises(PermissionError):
                os.write(mfd, b"x")
            rules = pr.load_rules_from_memfd(mfd, meta["rule_count"])
            self.assertEqual(_match_names(rules, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])
            self.assertEqual(_match_names(rules, b"WCOS\x00GAMMA"), ["synth_gamma"])
        finally:
            os.close(mfd)

    def test_symlinks_fifos_duplicate_json_keys_and_include_rejected(self):
        pr.build_pack(self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        manifest_bytes = defs.read_exact(self.defs_dir, "manifest.json")
        defs_sha = hashlib.sha256(manifest_bytes).hexdigest()

        # 1. Symlinked pack_dir
        link_pack = os.path.join(self.tmp, "link_pack")
        os.symlink(self.pack_dir, link_pack)
        with self.assertRaises(pr.PrecompiledRulesError) as cm:
            pr.verify_pack_metadata(link_pack, self.keys, defs_sha)
        self.assertEqual(cm.exception.code, "io")

        # 2. FIFO pack.json fails closed without blocking (O_NONBLOCK)
        fifo_pack = os.path.join(self.tmp, "fifo_pack")
        os.mkdir(fifo_pack)
        os.mkfifo(os.path.join(fifo_pack, "pack.json"))
        with self.assertRaises(pr.PrecompiledRulesError) as cm2:
            pr.verify_pack_metadata(fifo_pack, self.keys, defs_sha)
        self.assertEqual(cm2.exception.code, "corrupt")

        # 3. Duplicate JSON keys in pack.json
        dup_raw = (
            '{"format":1,"format":1,"type":"wcos-compiled-rules",'
            f'"definitions_sha256":"{defs_sha}","yara_build":"{pr.current_yara_build()}",'
            '"size":10,"sha256":"' + ("0" * 64) + '","rule_count":1,"key_id":"' + self.sk.key_id + '"}'
        ).encode("utf-8")
        with self.assertRaises(pr.PrecompiledRulesError) as cm3:
            pr._parse_pack_json(dup_raw)
        self.assertEqual(cm3.exception.code, "bad_pack")

        # 4. Symlinked rules.bin refused
        sym_rules_pack = os.path.join(self.tmp, "sym_rules_pack")
        shutil.copytree(self.pack_dir, sym_rules_pack)
        real_rb = os.path.join(self.tmp, "outside.bin")
        shutil.move(os.path.join(sym_rules_pack, "rules.bin"), real_rb)
        os.symlink(real_rb, os.path.join(sym_rules_pack, "rules.bin"))
        meta = pr.verify_pack_metadata(sym_rules_pack, self.keys, defs_sha)
        with self.assertRaises(pr.PrecompiledRulesError) as cm4:
            pr.copy_rules_to_sealed_memfd(sym_rules_pack, meta)
        self.assertEqual(cm4.exception.code, "io")

        # 5. YARA include statement rejected at build time (includes=False)
        inc_defs = _write_signed_defs(
            self.tmp,
            self.sk,
            seq=9,
            main_rules='include "/etc/passwd"\nrule r { condition: false }\n',
            extra_rules={},
        )
        with self.assertRaises(pr.PrecompiledRulesError) as cm5:
            pr.build_pack(inc_defs, os.path.join(self.tmp, "inc_pack"), key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        self.assertEqual(cm5.exception.code, "yara_error")

    def test_rule_count_mismatch_falls_back_to_source(self):
        meta = pr.build_pack(self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        tampered = dict(meta, rule_count=meta["rule_count"] + 1)
        pj = (json.dumps(tampered, indent=1, sort_keys=True) + "\n").encode("utf-8")
        sig = self.sk.sign(pr.PACK_DOMAIN + pj)
        with open(os.path.join(self.pack_dir, "pack.json"), "wb") as fh:
            fh.write(pj)
        with open(os.path.join(self.pack_dir, "pack.sig"), "wb") as fh:
            fh.write(f"{pr.PACK_SIG_MAGIC} {self.sk.key_id} {base64.b64encode(sig).decode()}\n".encode())

        rules, info = pr.load_rules_with_fallback(self.defs_dir, self.keys, pack_dir=self.pack_dir)
        self.assertEqual(info["source"], "source_fallback")
        self.assertEqual(info["fallback_reason"], "rule_count_mismatch")
        self.assertEqual(info["rule_count"], 3)
        self.assertEqual(_match_names(rules, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])

    def test_bad_pack_skip_record_survives_restart_and_resets_on_change(self):
        pr.build_pack(self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        skip_path = os.path.join(self.tmp, "bad_pack.json")

        # 1. Simulate crash/failure during load -> skip record stays on disk, falls back to source
        def crashing_loader(mfd, count):
            self.assertTrue(os.path.isfile(skip_path), "skip record must be written BEFORE loading pack")
            raise RuntimeError("simulated worker crash while loading pack")

        rules1, info1 = pr.load_rules_with_fallback(
            self.defs_dir,
            self.keys,
            pack_dir=self.pack_dir,
            skip_record_path=skip_path,
            loader_fn=crashing_loader,
        )
        self.assertEqual(info1["source"], "source_fallback")
        self.assertEqual(info1["fallback_reason"], "loader_exception")
        self.assertTrue(os.path.isfile(skip_path))
        self.assertEqual(_match_names(rules1, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])

        # 2. Next restart: matching skip record prevents trying the pack again
        spy = mock.Mock(side_effect=AssertionError("skipped bad pack must not be retried"))
        _, info2 = pr.load_rules_with_fallback(
            self.defs_dir,
            self.keys,
            pack_dir=self.pack_dir,
            skip_record_path=skip_path,
            loader_fn=spy,
        )
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(info2["source"], "source_fallback")
        self.assertEqual(info2["fallback_reason"], "skip_record")

        # 3. Corrupt skip record also fails closed (skips pack)
        with open(skip_path, "w", encoding="utf-8") as fh:
            fh.write("{corrupt json")
        _, info3 = pr.load_rules_with_fallback(
            self.defs_dir,
            self.keys,
            pack_dir=self.pack_dir,
            skip_record_path=skip_path,
            loader_fn=spy,
        )
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(info3["fallback_reason"], "skip_record")

        # 4. Once cleared (or when definitions/pack change), valid load succeeds and removes skip record
        os.unlink(skip_path)
        rules4, info4 = pr.load_rules_with_fallback(
            self.defs_dir,
            self.keys,
            pack_dir=self.pack_dir,
            skip_record_path=skip_path,
        )
        self.assertEqual(info4["source"], "precompiled")
        self.assertFalse(os.path.lexists(skip_path))
        self.assertEqual(_match_names(rules4, b"WCOS_SYNTH_BETA_02"), ["synth_beta"])

    def test_cli_build_and_verify_roundtrip(self):
        pem_path = self.sk._pem

        out_buf = io.StringIO()
        with mock.patch.object(sys, "stdout", out_buf):
            rc = pr.main([
                "build",
                "--source", self.defs_dir,
                "--out", self.pack_dir,
                "--keys", self.keys_dir,
                "--signing-key", pem_path,
            ])
        self.assertEqual(rc, 0)
        built = json.loads(out_buf.getvalue())
        self.assertEqual(built["rule_count"], 3)

        ver_buf = io.StringIO()
        with mock.patch.object(sys, "stdout", ver_buf):
            rc2 = pr.main([
                "verify",
                "--source", self.defs_dir,
                "--pack", self.pack_dir,
                "--keys", self.keys_dir,
            ])
        self.assertEqual(rc2, 0)

        # Corrupt rules.bin -> CLI verify exits 2
        with open(os.path.join(self.pack_dir, "rules.bin"), "ab") as fh:
            fh.write(b"\x00")
        err_buf = io.StringIO()
        with mock.patch.object(sys, "stderr", err_buf):
            rc3 = pr.main([
                "verify",
                "--source", self.defs_dir,
                "--pack", self.pack_dir,
                "--keys", self.keys_dir,
            ])
        self.assertEqual(rc3, 2)
        self.assertIn("precompiled-rules:", err_buf.getvalue())


    def test_reproducible_build_cross_process_and_tamper_rejection(self):
        pr.build_pack(self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        res = pr.verify_reproducible_build(
            self.defs_dir, self.pack_dir, self.keys, keys_dir=self.keys_dir
        )
        self.assertTrue(res["reproducible"])
        self.assertEqual(res["rule_count"], 3)

        # CLI check-repro passes on intact pack
        out_buf = io.StringIO()
        with mock.patch.object(sys, "stdout", out_buf):
            rc = pr.main([
                "check-repro",
                "--source", self.defs_dir,
                "--pack", self.pack_dir,
                "--keys", self.keys_dir,
            ])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out_buf.getvalue())["reproducible"])

        # Build a valid pack from DIFFERENT rules, re-sign with self.defs_dir's manifest hash -> repro_mismatch
        alt_defs = _write_signed_defs(
            self.tmp,
            self.sk,
            seq=3,
            main_rules='rule synth_alt { strings: $z = "WCOS_SYNTH_ALT_99" condition: $z }\n',
            extra_rules={},
        )
        alt_pack = os.path.join(self.tmp, "alt_pack")
        alt_meta = pr.build_pack(alt_defs, alt_pack, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        orig_mb = defs.read_exact(self.defs_dir, "manifest.json", limit=defs.MAX_MANIFEST)
        forged_meta = dict(alt_meta, definitions_sha256=hashlib.sha256(orig_mb).hexdigest())
        pj = (json.dumps(forged_meta, indent=1, sort_keys=True) + "\n").encode("utf-8")
        sig = self.sk.sign(pr.PACK_DOMAIN + pj)
        with open(os.path.join(alt_pack, "pack.json"), "wb") as fh:
            fh.write(pj)
        with open(os.path.join(alt_pack, "pack.sig"), "wb") as fh:
            fh.write(f"{pr.PACK_SIG_MAGIC} {self.sk.key_id} {base64.b64encode(sig).decode()}\n".encode())

        with self.assertRaises(pr.PrecompiledRulesError) as cm:
            pr.verify_reproducible_build(self.defs_dir, alt_pack, self.keys, keys_dir=self.keys_dir)
        self.assertEqual(cm.exception.code, "repro_mismatch")

    def test_subprocess_sigabrt_crash_leaves_skip_record_and_restart_falls_back(self):
        import subprocess

        meta = pr.build_pack(
            self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
        )
        skip_path = os.path.join(self.tmp, "crash_skip.json")

        # 1. Verify isolated subprocess memfd loader succeeds on intact pack
        mfd = pr.copy_rules_to_sealed_memfd(self.pack_dir, meta)
        try:
            self.assertEqual(pr.verify_memfd_load_in_subprocess(mfd, meta["rule_count"]), 3)
        finally:
            os.close(mfd)

        # 2. Spawn a child process that calls load_rules_with_fallback with a loader that calls os.abort()
        crash_script = (
            "import os, sys; "
            "sys.path.insert(0, sys.argv[1]); "
            "import definitions as d, precompiled_rules as p; "
            "ks = d.load_keys(sys.argv[3]); "
            "p.load_rules_with_fallback(sys.argv[2], ks, pack_dir=sys.argv[4], "
            "skip_record_path=sys.argv[5], loader_fn=lambda mfd, cnt: os.abort())"
        )
        cp = subprocess.run(
            [sys.executable, "-I", "-B", "-c", crash_script, SP, self.defs_dir, self.keys_dir, self.pack_dir, skip_path],
            capture_output=True,
            timeout=30,
        )
        self.assertNotEqual(cp.returncode, 0)
        self.assertTrue(os.path.isfile(skip_path), "skip record must survive SIGABRT mid-load")

        # 3. Fresh process via CLI load-check sees skip record, skips pack, falls back to source rules
        out_buf = io.StringIO()
        with mock.patch.object(sys, "stdout", out_buf):
            rc = pr.main([
                "load-check",
                "--source", self.defs_dir,
                "--pack", self.pack_dir,
                "--keys", self.keys_dir,
                "--skip-record", skip_path,
            ])
        self.assertEqual(rc, 0)
        info = json.loads(out_buf.getvalue())
        self.assertEqual(info["source"], "source_fallback")
        self.assertEqual(info["fallback_reason"], "skip_record")
        self.assertEqual(info["rule_count"], 3)

    def test_malformed_pack_json_and_pack_sig_edge_cases_fail_closed(self):
        meta = pr.build_pack(
            self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
        )

        # Extra key, missing key, bool for int, size=0, size > limit, lone surrogate
        bad_docs = [
            dict(meta, extra="nope"),
            {k: v for k, v in meta.items() if k != "rule_count"},
            dict(meta, format=True),
            dict(meta, size=False),
            dict(meta, size=0),
            dict(meta, size=pr.MAX_PACK_RULES_BYTES + 1),
            dict(meta, rule_count=True),
            dict(meta, yara_build="bad-build-no-colon"),
        ]
        for doc in bad_docs:
            with self.assertRaises(pr.PrecompiledRulesError):
                pr._parse_pack_json(json.dumps(doc).encode("utf-8"))

        # Lone surrogate in pack.json
        surrogate_raw = json.dumps(meta).replace(pr.PACK_TYPE, r"\ud800").encode("utf-8")
        with self.assertRaises(pr.PrecompiledRulesError):
            pr._parse_pack_json(surrogate_raw)

        # Malformed pack.sig cases
        for bad_sig in (
            b"wrong-magic " + self.sk.key_id.encode() + b" " + base64.b64encode(b"x" * 64) + b"\n",
            f"{pr.PACK_SIG_MAGIC} {self.sk.key_id} not!base64!\n".encode(),
            f"{pr.PACK_SIG_MAGIC} {self.sk.key_id} {base64.b64encode(b'short').decode()}\n".encode(),
            b"\xff\xfe\xfd",
        ):
            with self.assertRaises(pr.PrecompiledRulesError) as cm:
                pr._parse_pack_sig(bad_sig)
            self.assertEqual(cm.exception.code, "bad_sig")

    def test_build_pack_refuses_symlinked_out_dir_and_target_files(self):
        real_out = os.path.join(self.tmp, "real_out")
        os.mkdir(real_out)
        link_out = os.path.join(self.tmp, "link_out")
        os.symlink(real_out, link_out)
        with self.assertRaises(pr.PrecompiledRulesError) as cm:
            pr.build_pack(
                self.defs_dir, link_out, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
            )
        self.assertEqual(cm.exception.code, "io")

        # Symlinked rules.bin inside out_dir refused
        out2 = os.path.join(self.tmp, "out2")
        os.mkdir(out2)
        os.symlink(os.path.join(self.tmp, "victim.bin"), os.path.join(out2, "rules.bin"))
        with self.assertRaises(pr.PrecompiledRulesError) as cm2:
            pr.build_pack(
                self.defs_dir, out2, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
            )
        self.assertEqual(cm2.exception.code, "io")

    def test_200_synthetic_rules_cross_file_parity_and_reproducibility(self):
        extra = {}
        for shard in range(4):
            lines = [
                f'rule synth_s{shard}_r{i} {{ strings: $m = "WCOS_SCALE_S{shard}_R{i:03d}" condition: $m }}'
                for i in range(50)
            ]
            extra[f"shard_{shard}.yar"] = "\n".join(lines) + "\n"
        scale_defs = _write_signed_defs(
            self.tmp,
            self.sk,
            seq=10,
            main_rules='rule synth_base { strings: $b = "WCOS_SCALE_BASE" condition: $b }\n',
            extra_rules=extra,
        )
        scale_pack = os.path.join(self.tmp, "scale_pack")
        meta = pr.build_pack(
            scale_defs, scale_pack, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
        )
        self.assertEqual(meta["rule_count"], 201)

        repro = pr.verify_reproducible_build(scale_defs, scale_pack, self.keys, keys_dir=self.keys_dir)
        self.assertTrue(repro["reproducible"])

        r_pre, i_pre = pr.load_rules_with_fallback(scale_defs, self.keys, pack_dir=scale_pack)
        r_src, i_src = pr.load_rules_with_fallback(scale_defs, self.keys, pack_dir=None)
        self.assertEqual(i_pre["source"], "precompiled")
        self.assertEqual(i_src["source"], "source_fallback")
        self.assertEqual(i_pre["rule_count"], 201)

        for blob in (
            b"harmless",
            b"WCOS_SCALE_BASE",
            b"WCOS_SCALE_S0_R000 and WCOS_SCALE_S3_R049",
            b"WCOS_SCALE_S2_R025",
        ):
            self.assertEqual(_match_names(r_pre, blob), _match_names(r_src, blob))

    def test_oversized_rules_bin_rejected_before_memfd_and_no_fd_leak(self):
        pack = os.path.join(self.tmp, "pack-oversize")
        meta = pr.build_pack(
            self.defs_dir, pack, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
        )
        before = set(os.listdir("/proc/self/fd"))
        with mock.patch.object(pr, "MAX_PACK_RULES_BYTES", 16):
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.copy_rules_to_sealed_memfd(pack, meta)
        after = set(os.listdir("/proc/self/fd"))
        self.assertEqual(after, before)

    def test_empty_keys_and_corrupt_memfd_fail_closed_without_fd_leak(self):
        pack = os.path.join(self.tmp, "pack-empty-keys")
        meta = pr.build_pack(
            self.defs_dir, pack, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
        )

        # 1. Empty trusted key set must fail closed
        with self.assertRaises(pr.PrecompiledRulesError):
            pr.verify_pack_metadata(pack, {}, meta["definitions_sha256"])

        # 2. Corrupt binary blob in a sealed memfd fails closed with zero fd leaks
        before = set(os.listdir("/proc/self/fd"))
        fd = os.memfd_create("wcos-corrupt-test", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            os.write(fd, b"NOT_A_VALID_YARA_COMPILED_BLOB\x00\xff")
            os.lseek(fd, 0, os.SEEK_SET)
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.load_rules_from_memfd(fd, expected_rule_count=3)
        finally:
            os.close(fd)
        after = set(os.listdir("/proc/self/fd"))
        self.assertEqual(after, before)

    def test_mismatched_format_version_and_type_fail_closed_fallback(self):
        pr.build_pack(self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        pj_path = os.path.join(self.pack_dir, "pack.json")
        sig_path = os.path.join(self.pack_dir, "pack.sig")
        with open(pj_path, "r", encoding="utf-8") as fh:
            orig_meta = json.load(fh)

        for label, mutated in (
            ("format_v2", dict(orig_meta, format=pr.PACK_FORMAT + 1)),
            ("wrong_type", dict(orig_meta, type="wcos-definitions")),
        ):
            with self.subTest(label):
                raw = (json.dumps(mutated, indent=1, sort_keys=True) + "\n").encode("utf-8")
                sig = self.sk.sign(pr.PACK_DOMAIN + raw)
                with open(pj_path, "wb") as fh:
                    fh.write(raw)
                with open(sig_path, "wb") as fh:
                    fh.write(f"{pr.PACK_SIG_MAGIC} {self.sk.key_id} {base64.b64encode(sig).decode('ascii')}\n".encode())
                spy = mock.Mock(side_effect=AssertionError("yara.load must not be called on bad pack version/type"))
                rules, info = pr.load_rules_with_fallback(
                    self.defs_dir, self.keys, pack_dir=self.pack_dir, loader_fn=spy
                )
                self.assertEqual(spy.call_count, 0)
                self.assertEqual(info["source"], "source_fallback")
                self.assertEqual(info["fallback_reason"], "bad_pack")
                self.assertEqual(_match_names(rules, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])

    def test_corrupt_partial_pack_and_key_id_mismatch_fallback_without_fd_leak(self):
        before = set(os.listdir("/proc/self/fd"))
        sk2 = fx.TestKey(use_openssl=True)
        self.addCleanup(sk2.cleanup)
        sk2.write_pub(self.keys_dir)
        both_keys = defs.load_keys(self.keys_dir)

        cases = [
            ("missing_sig", lambda d: os.unlink(os.path.join(d, "pack.sig")), "io"),
            ("missing_rules_bin", lambda d: os.unlink(os.path.join(d, "rules.bin")), "io"),
            ("truncated_pack_json", lambda d: pathlib.Path(d, "pack.json").write_bytes(b'{"format": 1'), "bad_pack"),
        ]
        for idx, (label, corrupt_fn, want_reason) in enumerate(cases):
            with self.subTest(label):
                pdir = os.path.join(self.tmp, f"pack-partial-{idx}")
                pr.build_pack(self.defs_dir, pdir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=both_keys)
                corrupt_fn(pdir)
                spy = mock.Mock(side_effect=AssertionError("yara.load must not run on corrupt/partial pack"))
                rules, info = pr.load_rules_with_fallback(
                    self.defs_dir, both_keys, pack_dir=pdir, loader_fn=spy
                )
                self.assertEqual(spy.call_count, 0)
                self.assertEqual(info["source"], "source_fallback")
                self.assertEqual(info["fallback_reason"], want_reason)
                self.assertEqual(_match_names(rules, b"WCOS_SYNTH_BETA_02"), ["synth_beta"])

        # Mismatched key_id between pack.json (self.sk) and pack.sig (sk2, also trusted)
        pdir_kid = os.path.join(self.tmp, "pack-kid-mismatch")
        pr.build_pack(self.defs_dir, pdir_kid, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=both_keys)
        with open(os.path.join(pdir_kid, "pack.json"), "rb") as fh:
            raw = fh.read()
        sig2 = sk2.sign(pr.PACK_DOMAIN + raw)
        with open(os.path.join(pdir_kid, "pack.sig"), "wb") as fh:
            fh.write(f"{pr.PACK_SIG_MAGIC} {sk2.key_id} {base64.b64encode(sig2).decode('ascii')}\n".encode())
        spy_kid = mock.Mock(side_effect=AssertionError("yara.load must not run on key_id mismatch"))
        rules_kid, info_kid = pr.load_rules_with_fallback(
            self.defs_dir, both_keys, pack_dir=pdir_kid, loader_fn=spy_kid
        )
        self.assertEqual(spy_kid.call_count, 0)
        self.assertEqual(info_kid["source"], "source_fallback")
        self.assertEqual(info_kid["fallback_reason"], "bad_sig")
        self.assertEqual(_match_names(rules_kid, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])

        after = set(os.listdir("/proc/self/fd"))
        self.assertEqual(after, before)

    def test_load_time_parity_precompiled_faster_than_source_on_500_synthetic_rules(self):
        extra = {}
        for shard in range(5):
            lines = [
                f'rule synth_lt_s{shard}_r{i} {{ strings: $m = "WCOS_LT_S{shard}_R{i:03d}" condition: $m }}'
                for i in range(100)
            ]
            extra[f"lt_shard_{shard}.yar"] = "\n".join(lines) + "\n"
        lt_defs = _write_signed_defs(
            self.tmp,
            self.sk,
            seq=20,
            main_rules='rule synth_lt_base { strings: $b = "WCOS_LT_BASE" condition: $b }\n',
            extra_rules=extra,
        )
        lt_pack = os.path.join(self.tmp, "lt_pack")
        meta = pr.build_pack(lt_defs, lt_pack, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        self.assertEqual(meta["rule_count"], 501)

        before = set(os.listdir("/proc/self/fd"))
        pre_times = []
        src_times = []
        r_pre = r_src = None
        for _ in range(3):
            t0 = time.perf_counter()
            r_pre, i_pre = pr.load_rules_with_fallback(lt_defs, self.keys, pack_dir=lt_pack)
            pre_times.append(time.perf_counter() - t0)
            self.assertEqual(i_pre["source"], "precompiled")
            self.assertEqual(i_pre["rule_count"], 501)

            t1 = time.perf_counter()
            r_src, i_src = pr.load_rules_with_fallback(lt_defs, self.keys, pack_dir=None)
            src_times.append(time.perf_counter() - t1)
            self.assertEqual(i_src["source"], "source_fallback")
            self.assertEqual(i_src["rule_count"], 501)

        self.assertLess(
            statistics.median(pre_times),
            statistics.median(src_times),
            f"expected precompiled median ({statistics.median(pre_times):.4f}s) < source ({statistics.median(src_times):.4f}s)",
        )
        for sample in (
            b"clean payload",
            b"WCOS_LT_BASE",
            b"WCOS_LT_S0_R000 and WCOS_LT_S4_R099",
            b"WCOS_LT_S2_R050",
        ):
            self.assertEqual(_match_names(r_pre, sample), _match_names(r_src, sample))
        self.assertEqual(_match_names(r_pre, b"WCOS_LT_S0_R000 and WCOS_LT_S4_R099"), ["synth_lt_s0_r0", "synth_lt_s4_r99"])
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_cli_verify_and_load_check_fail_closed_on_corrupt_or_mismatched_pack(self):
        pr.build_pack(self.defs_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)

        # 1. Valid pack verifies cleanly (rc == 0)
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", buf_out), mock.patch.object(sys, "stderr", buf_err):
            rc_ok = pr.main(["verify", "--source", self.defs_dir, "--pack", self.pack_dir, "--keys", self.keys_dir])
        self.assertEqual(rc_ok, 0, buf_err.getvalue())

        # 2. Mismatched definitions sequence -> verify fails closed (rc == 2), load-check falls back to source (rc == 0)
        defs_seq2 = _write_signed_defs(
            self.tmp,
            self.sk,
            seq=21,
            main_rules='rule synth_seq21 { strings: $z = "WCOS_SYNTH_21" condition: $z }\n',
            extra_rules={},
        )
        buf_out2, buf_err2 = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", buf_out2), mock.patch.object(sys, "stderr", buf_err2):
            rc_mis = pr.main(["verify", "--source", defs_seq2, "--pack", self.pack_dir, "--keys", self.keys_dir])
        self.assertEqual(rc_mis, 2)
        self.assertIn("mismatch", buf_err2.getvalue())

        buf_out3, buf_err3 = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", buf_out3), mock.patch.object(sys, "stderr", buf_err3):
            rc_lc = pr.main(["load-check", "--source", defs_seq2, "--pack", self.pack_dir, "--keys", self.keys_dir])
        self.assertEqual(rc_lc, 0, buf_err3.getvalue())
        lc_info = json.loads(buf_out3.getvalue())
        self.assertEqual(lc_info["source"], "source_fallback")
        self.assertEqual(lc_info["fallback_reason"], "mismatch")

        # 3. Bit-flipped rules.bin -> verify fails closed (rc == 2)
        rb_path = os.path.join(self.pack_dir, "rules.bin")
        with open(rb_path, "rb") as fh:
            raw = bytearray(fh.read())
        raw[0] ^= 0xFF
        with open(rb_path, "wb") as fh:
            fh.write(raw)
        buf_out4, buf_err4 = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", buf_out4), mock.patch.object(sys, "stderr", buf_err4):
            rc_corrupt = pr.main(["verify", "--source", self.defs_dir, "--pack", self.pack_dir, "--keys", self.keys_dir])
        self.assertEqual(rc_corrupt, 2)
        self.assertIn("corrupt", buf_err4.getvalue())

    def test_definition_store_build_load_upgrade_fallback_and_cli(self):
        store_dir = os.path.join(self.tmp, "defs-store")
        store = defs.DefinitionStore(store_dir, self.keys)
        store.apply(self.defs_dir)

        # 1. Build signed pack for active store slot and load via store helper
        built = pr.build_pack_for_store(
            store_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
        )
        self.assertEqual(built["slot"], "A")
        self.assertFalse(built["fell_back"])

        rules, info = pr.load_store_rules_with_fallback(store_dir, self.keys, pack_dir=self.pack_dir)
        self.assertEqual(info["source"], "precompiled")
        self.assertEqual(info["slot"], "A")
        self.assertEqual(_match_names(rules, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])

        # 2. CLI store-load-check reports precompiled cleanly
        buf_out, buf_err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, "stdout", buf_out), mock.patch.object(sys, "stderr", buf_err):
            rc = pr.main(["store-load-check", "--store", store_dir, "--pack", self.pack_dir, "--keys", self.keys_dir])
        self.assertEqual(rc, 0, buf_err.getvalue())
        cli_info = json.loads(buf_out.getvalue())
        self.assertEqual(cli_info["source"], "precompiled")
        self.assertEqual(cli_info["slot"], "A")

        # 3. Upgrade store to seq 22 while pack is still for seq 1 -> automatic fail-closed fallback to slot b source
        defs_seq22 = _write_signed_defs(
            self.tmp,
            self.sk,
            seq=22,
            main_rules='rule synth_seq22 { strings: $n = "WCOS_SYNTH_22" condition: $n }\n',
            extra_rules={},
        )
        store.apply(defs_seq22)
        spy = mock.Mock(side_effect=AssertionError("stale pack must never reach yara.load after store upgrade"))
        rules2, info2 = pr.load_store_rules_with_fallback(
            store_dir, self.keys, pack_dir=self.pack_dir, loader_fn=spy
        )
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(info2["slot"], "B")
        self.assertEqual(info2["source"], "source_fallback")
        self.assertEqual(info2["fallback_reason"], "mismatch")
        self.assertEqual(_match_names(rules2, b"WCOS_SYNTH_22"), ["synth_seq22"])

        # 4. Rebuild pack for upgraded slot b -> precompiled resumes cleanly
        pack_b = os.path.join(self.tmp, "pack-slot-b")
        built_b = pr.build_pack_for_store(
            store_dir, pack_b, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
        )
        self.assertEqual(built_b["slot"], "B")
        rules3, info3 = pr.load_store_rules_with_fallback(store_dir, self.keys, pack_dir=pack_b)
        self.assertEqual(info3["slot"], "B")
        self.assertEqual(info3["source"], "precompiled")
        self.assertEqual(_match_names(rules3, b"WCOS_SYNTH_22"), ["synth_seq22"])

    def test_definition_store_rollback_with_stale_pack_falls_back_cleanly(self):
        store_dir = os.path.join(self.tmp, "defs-store-rb")
        store = defs.DefinitionStore(store_dir, self.keys)
        store.apply(self.defs_dir)

        defs_seq23 = _write_signed_defs(
            self.tmp,
            self.sk,
            seq=23,
            main_rules='rule synth_seq23 { strings: $n = "WCOS_SYNTH_23" condition: $n }\n',
            extra_rules={},
        )
        store.apply(defs_seq23)
        pr.build_pack_for_store(
            store_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
        )

        # Corrupt active slot b manifest so DefinitionStore rolls back to slot a; slot-b pack must fall back cleanly
        pathlib.Path(store.slot_path("B"), "manifest.json").write_bytes(b"{corrupt")
        spy = mock.Mock(side_effect=AssertionError("rolled-back slot must reject mismatched pack before yara.load"))
        rules, info = pr.load_store_rules_with_fallback(
            store_dir, self.keys, pack_dir=self.pack_dir, loader_fn=spy
        )
        self.assertEqual(spy.call_count, 0)
        self.assertTrue(info["store_fell_back"])
        self.assertEqual(info["slot"], "A")
        self.assertEqual(info["source"], "source_fallback")
        self.assertEqual(info["fallback_reason"], "mismatch")
        self.assertEqual(_match_names(rules, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])

    def test_wcos_scan_load_compiled_fd_and_fail_closed_fallback(self):
        import wcos_scan as ws

        store_dir = os.path.join(self.tmp, "defs-store-ws")
        store = defs.DefinitionStore(store_dir, self.keys)
        store.apply(self.defs_dir)
        act = store.active()
        meta = pr.build_pack_for_store(
            store_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
        )["meta"]

        before = set(os.listdir("/proc/self/fd"))
        mfd = pr.copy_rules_to_sealed_memfd(self.pack_dir, meta)
        try:
            rules, source, reason = ws.load_rules(
                act["rules"], explicit=True, compiled_fd=mfd, expected_rule_count=meta["rule_count"]
            )
            self.assertEqual(source, "compiled")
            self.assertIsNone(reason)
            res_hit = ws.scan_data({"path": "hit", "verdict": "clean", "detections": [], "sha256": None},
                                   b"WCOS_SYNTH_ALPHA_01", 0.0, rules, {})
            self.assertEqual(res_hit["verdict"], "malicious")
            self.assertEqual([d["name"] for d in res_hit["detections"]], ["synth_alpha"])
            res_clean = ws.scan_data({"path": "ok", "verdict": "clean", "detections": [], "sha256": None},
                                     b"harmless bytes", 0.0, rules, {})
            self.assertEqual(res_clean["verdict"], "clean")

            # Rule-count mismatch must fail closed and fall back to verified source compile
            rules_rc, source_rc, reason_rc = ws.load_rules(
                act["rules"], explicit=True, compiled_fd=mfd, expected_rule_count=meta["rule_count"] + 1
            )
            self.assertEqual(source_rc, "source")
            self.assertIn("rule count mismatch", reason_rc)
            self.assertEqual(_match_names(rules_rc, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])
        finally:
            os.close(mfd)

        # Corrupt / ABI-mismatched memfd falls back cleanly
        bad_mfd = os.memfd_create("wcos-bad-pack", os.MFD_CLOEXEC)
        try:
            os.write(bad_mfd, b"YARA\x99\xffCORRUPT_ABI_MISMATCH")
            rules_bad, source_bad, reason_bad = ws.load_rules(
                act["rules"], explicit=True, compiled_fd=bad_mfd, expected_rule_count=meta["rule_count"]
            )
            self.assertEqual(source_bad, "source")
            self.assertIsNotNone(reason_bad)
            self.assertEqual(_match_names(rules_bad, b"WCOS_SYNTH_BETA_02"), ["synth_beta"])
        finally:
            os.close(bad_mfd)

        # Non-regular fd (pipe) and invalid fd (-1) both fall back fail-closed
        rfd, wfd = os.pipe()
        try:
            rules_pipe, source_pipe, reason_pipe = ws.load_rules(act["rules"], explicit=True, compiled_fd=rfd)
            self.assertEqual(source_pipe, "source")
            self.assertIn("not a regular file", reason_pipe)
            self.assertEqual(_match_names(rules_pipe, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])
        finally:
            os.close(rfd)
            os.close(wfd)

        rules_inv, source_inv, reason_inv = ws.load_rules(act["rules"], explicit=True, compiled_fd=-1)
        self.assertEqual(source_inv, "source")
        self.assertIn("invalid compiled rules", reason_inv)
        self.assertEqual(_match_names(rules_inv, b"WCOS_SYNTH_ALPHA_01"), ["synth_alpha"])

        after = set(os.listdir("/proc/self/fd"))
        self.assertEqual(after, before)

    def test_engine_worker_loads_sealed_compiled_pack_inside_sandbox_and_falls_back(self):
        import socket
        import subprocess
        import ipc

        store_dir = os.path.join(self.tmp, "defs-store-ew")
        store = defs.DefinitionStore(store_dir, self.keys)
        store.apply(self.defs_dir)
        act = store.active()
        meta = pr.build_pack_for_store(
            store_dir, self.pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys
        )["meta"]
        worker_py = os.path.join(SP, "engine_worker.py")

        def run_worker(compiled_fd=None, expected_count=None):
            parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                os.set_inheritable(child_sock.fileno(), True)
                cmd = [sys.executable, worker_py, "--fd", str(child_sock.fileno()), "--hashes", act["hashes"]]
                pass_fds = [child_sock.fileno()]
                if compiled_fd is not None:
                    os.set_inheritable(compiled_fd, True)
                    cmd += ["--compiled-fd", str(compiled_fd)]
                    if expected_count is not None:
                        cmd += ["--expected-rule-count", str(expected_count)]
                    pass_fds.append(compiled_fd)
                else:
                    for rp in act["rules"]:
                        cmd += ["--rules", rp]
                proc = subprocess.Popen(cmd, pass_fds=tuple(pass_fds),
                                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                child_sock.close()
                parent_sock.settimeout(15.0)
                hello, _ = ipc.recv_msg(parent_sock, expect_fds=(0,))
                return proc, parent_sock, hello
            except Exception:
                parent_sock.close()
                child_sock.close()
                raise

        def scan_sample(parent_sock, rid, data, name):
            sample = os.path.join(self.tmp, name)
            pathlib.Path(sample).write_bytes(data)
            fd = os.open(sample, os.O_RDONLY)
            try:
                ipc.send_msg(parent_sock, {"v": ipc.PROTO, "id": rid, "op": "scan", "name": name}, [fd])
            finally:
                os.close(fd)
            rep, _ = ipc.recv_msg(parent_sock, expect_fds=(0,))
            return rep

        # 1. Valid sealed memfd loads inside the sandbox and matches identically
        mfd = pr.copy_rules_to_sealed_memfd(self.pack_dir, meta)
        try:
            proc, psock, hello = run_worker(compiled_fd=mfd, expected_count=meta["rule_count"])
        finally:
            os.close(mfd)
        try:
            self.assertTrue(hello["ok"], hello)
            self.assertEqual(hello["rules_source"], "compiled")
            self.assertIn("yara", hello["engines"])
            self.assertTrue(hello["sandbox"].get("seccomp"), hello["sandbox"])

            rep_hit = scan_sample(psock, 1, b"WCOS_SYNTH_ALPHA_01", "ew_hit.bin")
            self.assertTrue(rep_hit["ok"])
            self.assertEqual(rep_hit["result"]["verdict"], "malicious")
            self.assertEqual([d["name"] for d in rep_hit["result"]["detections"]], ["synth_alpha"])

            rep_ok = scan_sample(psock, 2, b"clean payload", "ew_clean.bin")
            self.assertTrue(rep_ok["ok"])
            self.assertEqual(rep_ok["result"]["verdict"], "clean")

            ipc.send_msg(psock, {"v": ipc.PROTO, "id": 3, "op": "quit"})
            qrep, _ = ipc.recv_msg(psock, expect_fds=(0,))
            self.assertTrue(qrep["ok"])
            self.assertEqual(proc.wait(timeout=10), 0)
        finally:
            psock.close()
            if proc.stderr is not None:
                proc.stderr.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

        # 2. Corrupt/ABI-mismatched memfd fails closed inside worker (hello ok=False, exit 2)
        bad_mfd = os.memfd_create("wcos-bad-worker-pack", os.MFD_CLOEXEC)
        os.write(bad_mfd, b"YARA\x00CORRUPT_WORKER_PACK")
        os.lseek(bad_mfd, 0, os.SEEK_SET)
        try:
            proc_b, psock_b, hello_b = run_worker(compiled_fd=bad_mfd, expected_count=meta["rule_count"])
        finally:
            os.close(bad_mfd)
        try:
            self.assertFalse(hello_b["ok"])
            self.assertTrue(hello_b.get("compiled_pack_failed"))
            self.assertEqual(proc_b.wait(timeout=10), 2)
        finally:
            psock_b.close()
            if proc_b.stderr is not None:
                proc_b.stderr.close()

        # 3. Rule-count mismatch fails closed inside worker (hello ok=False, exit 2)
        mfd_rc = pr.copy_rules_to_sealed_memfd(self.pack_dir, meta)
        try:
            proc_r, psock_r, hello_r = run_worker(compiled_fd=mfd_rc, expected_count=meta["rule_count"] + 5)
        finally:
            os.close(mfd_rc)
        try:
            self.assertFalse(hello_r["ok"])
            self.assertTrue(hello_r.get("compiled_pack_failed"))
            self.assertEqual(proc_r.wait(timeout=10), 2)
        finally:
            psock_r.close()
            if proc_r.stderr is not None:
                proc_r.stderr.close()

        # 4. Fallback restart without --compiled-fd compiles verified source rules cleanly
        proc_s, psock_s, hello_s = run_worker(compiled_fd=None)
        try:
            self.assertTrue(hello_s["ok"], hello_s)
            self.assertEqual(hello_s["rules_source"], "source")
            rep_fb = scan_sample(psock_s, 1, b"WCOS_SYNTH_BETA_02", "ew_fb_hit.bin")
            self.assertTrue(rep_fb["ok"])
            self.assertEqual(rep_fb["result"]["verdict"], "malicious")
            self.assertEqual([d["name"] for d in rep_fb["result"]["detections"]], ["synth_beta"])
            ipc.send_msg(psock_s, {"v": ipc.PROTO, "id": 2, "op": "quit"})
            ipc.recv_msg(psock_s, expect_fds=(0,))
            self.assertEqual(proc_s.wait(timeout=10), 0)
        finally:
            psock_s.close()
            if proc_s.stderr is not None:
                proc_s.stderr.close()

    @staticmethod
    def _engine_scan_path(engine, path):
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            return engine.scan_fd(fd, os.path.basename(path))
        finally:
            os.close(fd)

    def _make_store_and_service(self, pack_dir, status_dir):
        import wcos_broker as wb
        import wcos_dbus as wd

        store_dir = os.path.join(self.tmp, f"store-{os.path.basename(status_dir)}")
        quarantine_dir = os.path.join(self.tmp, f"quar-{os.path.basename(status_dir)}")
        os.makedirs(status_dir, exist_ok=True)
        os.makedirs(quarantine_dir, exist_ok=True)
        store = defs.DefinitionStore(store_dir, self.keys)
        store.apply(self.defs_dir)
        cfg = wd.Config()
        cfg.defs_store_dir = store_dir
        cfg.defs_keys_dir = self.keys_dir
        cfg.compiled_pack_dir = pack_dir
        cfg.status_dir = status_dir
        cfg.quarantine_dir = quarantine_dir
        cfg.no_sandbox = False
        cg = wd.build_crash_guard(cfg)
        engine = wb.Engine(rules=[], strict=True, no_sandbox=False, startup_timeout=20.0)
        svc = wd.SecurityService(cfg, engine, crash_guard=cg)
        return store, cfg, svc

    def test_broker_dbus_startup_valid_compiled_pack(self):
        before = set(os.listdir("/proc/self/fd"))
        status_dir = os.path.join(self.tmp, "st-valid")
        pack_dir = os.path.join(self.tmp, "pack-dbus-valid")
        store, cfg, svc = self._make_store_and_service(pack_dir, status_dir)
        pr.build_pack_for_store(store.root, pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        self.assertTrue(svc._select_definitions())
        self.assertIsNotNone(svc.engine.compiled_pack_provider)
        try:
            svc.engine.start()
            self.assertEqual(svc.engine.status["rules_source"], "compiled")
            self.assertTrue(svc.engine.status["sandbox"].get("seccomp"))
            # Skip record must be cleared after a clean compiled start.
            self.assertFalse(os.path.exists(os.path.join(status_dir, "compiled-pack-skip.json")))
            hit = os.path.join(self.tmp, "dbus_hit.bin")
            clean = os.path.join(self.tmp, "dbus_clean.bin")
            pathlib.Path(hit).write_bytes(b"prefix WCOS_SYNTH_ALPHA_01 suffix")
            pathlib.Path(clean).write_bytes(b"ordinary harmless content")
            res_hit = self._engine_scan_path(svc.engine, hit)
            self.assertEqual(res_hit["verdict"], "malicious")
            self.assertEqual([d["name"] for d in res_hit["detections"]], ["synth_alpha"])
            res_clean = self._engine_scan_path(svc.engine, clean)
            self.assertEqual(res_clean["verdict"], "clean")
        finally:
            svc.engine.close()
        after = set(os.listdir("/proc/self/fd"))
        self.assertEqual(after, before)

    def test_broker_dbus_startup_missing_and_corrupt_pack_fallback(self):
        hit = os.path.join(self.tmp, "dbus_fb_hit.bin")
        pathlib.Path(hit).write_bytes(b"WCOS_SYNTH_BETA_02")

        # 1. Missing pack dir -> fail-closed fallback to verified source rules
        st_missing = os.path.join(self.tmp, "st-missing")
        missing_pack = os.path.join(self.tmp, "pack-does-not-exist")
        _, _, svc_m = self._make_store_and_service(missing_pack, st_missing)
        self.assertTrue(svc_m._select_definitions())
        try:
            svc_m.engine.start()
            self.assertEqual(svc_m.engine.status["rules_source"], "source")
            res = self._engine_scan_path(svc_m.engine, hit)
            self.assertEqual(res["verdict"], "malicious")
            self.assertEqual([d["name"] for d in res["detections"]], ["synth_beta"])
        finally:
            svc_m.engine.close()

        # 2. Corrupt rules.bin -> rejected before yara.load, falls back to source rules
        st_corrupt = os.path.join(self.tmp, "st-corrupt")
        corrupt_pack = os.path.join(self.tmp, "pack-dbus-corrupt")
        store_c, _, svc_c = self._make_store_and_service(corrupt_pack, st_corrupt)
        pr.build_pack_for_store(store_c.root, corrupt_pack, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        rb = pathlib.Path(corrupt_pack, "rules.bin")
        data = bytearray(rb.read_bytes())
        data[0] ^= 0xFF
        rb.write_bytes(bytes(data))
        self.assertTrue(svc_c._select_definitions())
        try:
            svc_c.engine.start()
            self.assertEqual(svc_c.engine.status["rules_source"], "source")
            res = self._engine_scan_path(svc_c.engine, hit)
            self.assertEqual(res["verdict"], "malicious")
            self.assertEqual([d["name"] for d in res["detections"]], ["synth_beta"])
        finally:
            svc_c.engine.close()

    def test_broker_engine_worker_failure_fallback_and_persistent_skip_record(self):
        status_dir = os.path.join(self.tmp, "st-skip")
        pack_dir = os.path.join(self.tmp, "pack-dbus-skip")
        store, _, svc = self._make_store_and_service(pack_dir, status_dir)
        pr.build_pack_for_store(store.root, pack_dir, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        self.assertTrue(svc._select_definitions())
        real_provider = svc.engine.compiled_pack_provider
        calls = {"n": 0}

        def bad_count_provider():
            calls["n"] += 1
            pack = real_provider()
            if pack is None:
                return None
            mfd, count, on_result = pack
            # Force worker-side rejection (expected_rule_count mismatch) after skip record is written
            return mfd, count + 7, on_result

        svc.engine.compiled_pack_provider = bad_count_provider
        hit = os.path.join(self.tmp, "dbus_skip_hit.bin")
        pathlib.Path(hit).write_bytes(b"WCOS_SYNTH_ALPHA_01")
        skip_path = os.path.join(status_dir, "compiled-pack-skip.json")
        try:
            svc.engine.start()
            self.assertEqual(calls["n"], 1)
            self.assertEqual(svc.engine.status["rules_source"], "source")
            self.assertTrue(os.path.exists(skip_path))
            res = self._engine_scan_path(svc.engine, hit)
            self.assertEqual(res["verdict"], "malicious")
            self.assertEqual([d["name"] for d in res["detections"]], ["synth_alpha"])
        finally:
            svc.engine.close()

        # On a subsequent start with the real provider, the persistent skip record skips the bad pack immediately
        svc.engine.compiled_pack_provider = real_provider
        try:
            svc.engine.start()
            self.assertEqual(svc.engine.status["rules_source"], "source")
            self.assertTrue(os.path.exists(skip_path))
        finally:
            svc.engine.close()


class PrecompiledRulesHardeningAndLoadTimeTests(unittest.TestCase):
    """Host-only fail-closed corruption-rejection, sealed-memfd, BadPackGuard, and load-time tests.

    Runs on every host without requiring yara-python, using real Ed25519 keys, real signed
    definition sets, real kernel memfd sealing, and real disk-backed BadPackGuard records.
    """

    YARA_BUILD = "x86_64:" + ("a" * 64)

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wcos-precomp-hard-")
        self.sk = fx.TestKey(use_openssl=True)
        self.keys_dir = os.path.join(self.tmp, "keys")
        self.sk.write_pub(self.keys_dir)
        self.keys = defs.load_keys(self.keys_dir)
        self.defs_dir = _write_signed_defs(self.tmp, self.sk, seq=1)
        self.pack_dir = os.path.join(self.tmp, "pack")
        os.mkdir(self.pack_dir)
        self.manifest_bytes = defs.read_exact(self.defs_dir, "manifest.json", limit=defs.MAX_MANIFEST)
        self.defs_sha256 = hashlib.sha256(self.manifest_bytes).hexdigest()

    def tearDown(self):
        self.sk.cleanup()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write_signed_pack(
        self,
        pack_dir: str,
        rules_bytes: bytes,
        *,
        rule_count: int = 3,
        key: fx.TestKey | None = None,
        defs_sha256: str | None = None,
        yara_build: str | None = None,
        domain: bytes = pr.PACK_DOMAIN,
    ) -> dict:
        os.makedirs(pack_dir, exist_ok=True)
        signer = key or self.sk
        meta = {
            "format": pr.PACK_FORMAT,
            "type": pr.PACK_TYPE,
            "definitions_sha256": defs_sha256 if defs_sha256 is not None else self.defs_sha256,
            "yara_build": yara_build if yara_build is not None else self.YARA_BUILD,
            "size": len(rules_bytes),
            "sha256": hashlib.sha256(rules_bytes).hexdigest(),
            "rule_count": rule_count,
            "key_id": signer.key_id,
        }
        pack_json = (json.dumps(meta, indent=1, sort_keys=True) + "\n").encode("utf-8")
        sig = signer.sign(domain + pack_json)
        pack_sig = f"{pr.PACK_SIG_MAGIC} {signer.key_id} {base64.b64encode(sig).decode('ascii')}\n".encode("ascii")
        pathlib.Path(pack_dir, "rules.bin").write_bytes(rules_bytes)
        pathlib.Path(pack_dir, "pack.json").write_bytes(pack_json)
        pathlib.Path(pack_dir, "pack.sig").write_bytes(pack_sig)
        return meta

    def _fake_source_compiler(self, defs_dir: str, keys: dict):
        defs.verify_set(defs_dir, keys)
        mb = defs.read_exact(defs_dir, "manifest.json", limit=defs.MAX_MANIFEST)
        return ("source-rules-obj", mb, 3)

    def test_pack_json_rejects_zero_rule_count_and_strict_sig_whitespace(self):
        meta = self._write_signed_pack(self.pack_dir, b"YARA\x14synthetic-bytecode-payload", rule_count=3)
        for bad_rc in (0, -1, True, False, "3"):
            bad = dict(meta, rule_count=bad_rc)
            with self.assertRaises(pr.PrecompiledRulesError) as cm:
                pr._parse_pack_json(json.dumps(bad).encode("utf-8"))
            self.assertEqual(cm.exception.code, "bad_pack")

        good_b64 = base64.b64encode(b"x" * 64).decode("ascii")
        for bad_sig in (
            f"{pr.PACK_SIG_MAGIC}\t{self.sk.key_id} {good_b64}\n".encode("ascii"),
            f"{pr.PACK_SIG_MAGIC}  {self.sk.key_id} {good_b64}\n".encode("ascii"),
            f"{pr.PACK_SIG_MAGIC} {self.sk.key_id} {good_b64}\nextra\n".encode("ascii"),
            f"{pr.PACK_SIG_MAGIC} {self.sk.key_id}\r{good_b64}\n".encode("ascii"),
        ):
            with self.assertRaises(pr.PrecompiledRulesError) as cm:
                pr._parse_pack_sig(bad_sig)
            self.assertEqual(cm.exception.code, "bad_sig")

    def test_verify_pack_metadata_rejects_invalid_expected_inputs_domain_and_revoked_key(self):
        self._write_signed_pack(self.pack_dir, b"YARA\x14valid-payload")

        # Invalid expected_defs_sha256 and expected_yara_build fail closed.
        with self.assertRaises(pr.PrecompiledRulesError) as cm1:
            pr.verify_pack_metadata(self.pack_dir, self.keys, "not-a-hex-sha", expected_yara_build=self.YARA_BUILD)
        self.assertEqual(cm1.exception.code, "mismatch")

        with self.assertRaises(pr.PrecompiledRulesError) as cm2:
            pr.verify_pack_metadata(self.pack_dir, self.keys, self.defs_sha256, expected_yara_build="bad-build")
        self.assertEqual(cm2.exception.code, "build_mismatch")

        # Revoked/empty key store fails closed.
        with self.assertRaises(pr.PrecompiledRulesError) as cm3:
            pr.verify_pack_metadata(self.pack_dir, {}, self.defs_sha256, expected_yara_build=self.YARA_BUILD)
        self.assertEqual(cm3.exception.code, "unknown_key")

        # Signature made with definitions domain prefix cannot verify as a compiled pack.
        bad_dom = os.path.join(self.tmp, "pack-wrong-domain")
        self._write_signed_pack(bad_dom, b"YARA\x14valid-payload", domain=defs.DOMAIN)
        with self.assertRaises(pr.PrecompiledRulesError) as cm4:
            pr.verify_pack_metadata(bad_dom, self.keys, self.defs_sha256, expected_yara_build=self.YARA_BUILD)
        self.assertEqual(cm4.exception.code, "bad_sig")

    def test_cut_short_bit_flipped_and_oversized_rules_bin_rejected_before_loader_no_fd_leak(self):
        payload = b"YARA\x14" + bytes(range(256)) * 16
        self._write_signed_pack(self.pack_dir, payload)
        rb_path = pathlib.Path(self.pack_dir, "rules.bin")
        before_fds = set(os.listdir("/proc/self/fd"))
        spy_loader = mock.Mock(side_effect=AssertionError("corrupt pack must never reach loader"))

        # 1. Cut short across boundary lengths (empty, 1 byte, half, -1 byte).
        for cut in (0, 1, len(payload) // 2, len(payload) - 1):
            rb_path.write_bytes(payload[:cut])
            rules, info = pr.load_rules_with_fallback(
                self.defs_dir,
                self.keys,
                pack_dir=self.pack_dir,
                yara_build=self.YARA_BUILD,
                loader_fn=spy_loader,
                source_compiler_fn=self._fake_source_compiler,
            )
            self.assertEqual(rules, "source-rules-obj")
            self.assertEqual(info["source"], "source_fallback")
            self.assertEqual(info["fallback_reason"], "corrupt")
            self.assertEqual(spy_loader.call_count, 0)

        # 2. Single-bit flips at start, middle, and end.
        for pos in (0, len(payload) // 2, len(payload) - 1):
            flipped = bytearray(payload)
            flipped[pos] ^= 0x01
            rb_path.write_bytes(bytes(flipped))
            _, info = pr.load_rules_with_fallback(
                self.defs_dir,
                self.keys,
                pack_dir=self.pack_dir,
                yara_build=self.YARA_BUILD,
                loader_fn=spy_loader,
                source_compiler_fn=self._fake_source_compiler,
            )
            self.assertEqual(info["source"], "source_fallback")
            self.assertEqual(info["fallback_reason"], "corrupt")
            self.assertEqual(spy_loader.call_count, 0)

        # 3. Extra trailing byte (larger than declared size).
        rb_path.write_bytes(payload + b"\x00")
        _, info_over = pr.load_rules_with_fallback(
            self.defs_dir,
            self.keys,
            pack_dir=self.pack_dir,
            yara_build=self.YARA_BUILD,
            loader_fn=spy_loader,
            source_compiler_fn=self._fake_source_compiler,
        )
        self.assertEqual(info_over["source"], "source_fallback")
        self.assertEqual(info_over["fallback_reason"], "corrupt")
        self.assertEqual(spy_loader.call_count, 0)

        # 4. Sparse file exceeding MAX_PACK_RULES_BYTES rejected before memfd allocation.
        with open(rb_path, "wb") as fh:
            fh.truncate(pr.MAX_PACK_RULES_BYTES + 4096)
        meta = pr.verify_pack_metadata(self.pack_dir, self.keys, self.defs_sha256, expected_yara_build=self.YARA_BUILD)
        with self.assertRaises(pr.PrecompiledRulesError) as cm_big:
            pr.copy_rules_to_sealed_memfd(self.pack_dir, meta)
        self.assertEqual(cm_big.exception.code, "size_limit")

        self.assertEqual(set(os.listdir("/proc/self/fd")), before_fds)

    def test_sealed_memfd_immutability_and_unsealed_fd_rejection(self):
        payload = b"YARA\x14sealed-bytes-" + (b"Z" * 1024)
        meta = self._write_signed_pack(self.pack_dir, payload)
        mfd = pr.copy_rules_to_sealed_memfd(self.pack_dir, meta)
        try:
            seals = pr.verify_memfd_seals(mfd)
            self.assertEqual(seals & pr.REQUIRED_MEMFD_SEALS, pr.REQUIRED_MEMFD_SEALS)
            # Attempting to write to the sealed memfd must fail with PermissionError (EPERM).
            with self.assertRaises(PermissionError):
                os.write(mfd, b"X")
            # Swapping rules.bin on disk after copy does not alter the sealed memfd contents.
            pathlib.Path(self.pack_dir, "rules.bin").write_bytes(b"TAMPERED_ON_DISK")
            os.lseek(mfd, 0, os.SEEK_SET)
            self.assertEqual(os.read(mfd, len(payload) + 16), payload)
        finally:
            os.close(mfd)

        # Unsealed memfd must be rejected by verify_memfd_seals and load_rules_from_memfd.
        unsealed = os.memfd_create("wcos-unsealed-test", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            os.write(unsealed, payload)
            with self.assertRaises(pr.PrecompiledRulesError) as cm:
                pr.verify_memfd_seals(unsealed)
            self.assertEqual(cm.exception.code, "memfd_seal")
            with self.assertRaises(pr.PrecompiledRulesError) as cm2:
                pr.load_rules_from_memfd(unsealed, 3)
            self.assertEqual(cm2.exception.code, "memfd_seal")
        finally:
            os.close(unsealed)

        # Regular file fd is also rejected by verify_memfd_seals.
        reg_path = os.path.join(self.tmp, "regular.bin")
        pathlib.Path(reg_path).write_bytes(payload)
        rfd = os.open(reg_path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            with self.assertRaises(pr.PrecompiledRulesError) as cm3:
                pr.verify_memfd_seals(rfd)
            self.assertEqual(cm3.exception.code, "memfd_seal")
        finally:
            os.close(rfd)

    def test_symlinks_and_fifo_rejected_and_build_pack_fails_fast_on_target_symlinks(self):
        payload = b"YARA\x14fifo-symlink-test"
        meta = self._write_signed_pack(self.pack_dir, payload)

        # Symlinked rules.bin refused.
        victim = os.path.join(self.tmp, "victim.bin")
        pathlib.Path(victim).write_bytes(payload)
        os.unlink(os.path.join(self.pack_dir, "rules.bin"))
        os.symlink(victim, os.path.join(self.pack_dir, "rules.bin"))
        with self.assertRaises(pr.PrecompiledRulesError) as cm_sym:
            pr.copy_rules_to_sealed_memfd(self.pack_dir, meta)
        self.assertEqual(cm_sym.exception.code, "io")

        # FIFO rules.bin refused without blocking.
        os.unlink(os.path.join(self.pack_dir, "rules.bin"))
        os.mkfifo(os.path.join(self.pack_dir, "rules.bin"))
        with self.assertRaises(pr.PrecompiledRulesError) as cm_fifo:
            pr.copy_rules_to_sealed_memfd(self.pack_dir, meta)
        self.assertIn(cm_fifo.exception.code, ("corrupt", "io"))

        # build_pack refuses symlinked out_dir and symlinked target files before compile_source_rules.
        link_out = os.path.join(self.tmp, "link_out")
        os.symlink(self.pack_dir, link_out)
        with self.assertRaises(pr.PrecompiledRulesError) as cm_out:
            pr.build_pack(self.defs_dir, link_out, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        self.assertEqual(cm_out.exception.code, "io")

        out2 = os.path.join(self.tmp, "out2")
        os.mkdir(out2)
        os.symlink(victim, os.path.join(out2, "rules.bin"))
        with self.assertRaises(pr.PrecompiledRulesError) as cm_target:
            pr.build_pack(self.defs_dir, out2, key_id=self.sk.key_id, sign_fn=self.sk.sign, keys=self.keys)
        self.assertEqual(cm_target.exception.code, "io")

    def test_bad_pack_guard_fails_closed_on_corrupt_schema_types_and_writable_permissions(self):
        rec = os.path.join(self.tmp, "skip.json")
        guard = pr.BadPackGuard(rec)
        p_sha = "1" * 64
        d_sha = "2" * 64
        yb = self.YARA_BUILD

        self.assertFalse(guard.is_skipped(p_sha, d_sha, yb))
        guard.mark_trying(p_sha, d_sha, yb)
        self.assertTrue(guard.is_skipped(p_sha, d_sha, yb))
        self.assertFalse(guard.is_skipped("3" * 64, d_sha, yb))
        guard.clear()
        self.assertFalse(guard.is_skipped(p_sha, d_sha, yb))

        # Corrupt / wrong-typed / unsupported-version skip records must fail closed (True).
        bad_records = [
            {"format": True, "pack_sha256": p_sha, "definitions_sha256": d_sha, "yara_build": yb},
            {"format": 2, "pack_sha256": p_sha, "definitions_sha256": d_sha, "yara_build": yb},
            {"format": 1, "pack_sha256": "not-hex", "definitions_sha256": d_sha, "yara_build": yb},
            {"format": 1, "pack_sha256": p_sha, "definitions_sha256": "short", "yara_build": yb},
            {"format": 1, "pack_sha256": p_sha, "definitions_sha256": d_sha, "yara_build": "bad"},
        ]
        for bad in bad_records:
            pathlib.Path(rec).write_text(json.dumps(bad), encoding="utf-8")
            os.chmod(rec, 0o600)
            self.assertTrue(guard.is_skipped(p_sha, d_sha, yb), f"expected fail-closed True for {bad}")

        # Group/world-writable skip record must fail closed (True).
        guard.mark_trying("9" * 64, d_sha, yb)
        os.chmod(rec, 0o666)
        self.assertTrue(guard.is_skipped(p_sha, d_sha, yb))

    def test_load_rules_with_fallback_crash_skip_and_load_time_budget_telemetry(self):
        # 4 MiB synthetic pack verifies fast copy+SHA-256+memfd-seal load-time well under 10 s budget.
        large_payload = b"YARA\x14" + (b"\xab\xcd\xef\x01" * (1 << 20))
        self._write_signed_pack(self.pack_dir, large_payload, rule_count=5000)
        skip_path = os.path.join(self.tmp, "compiled-pack-skip.json")

        def ok_loader(mfd: int, expected_count: int):
            pr.verify_memfd_seals(mfd)
            self.assertEqual(expected_count, 5000)
            return ("precompiled-rules-obj", expected_count)

        rules, info = pr.load_rules_with_fallback(
            self.defs_dir,
            self.keys,
            pack_dir=self.pack_dir,
            skip_record_path=skip_path,
            yara_build=self.YARA_BUILD,
            loader_fn=ok_loader,
            source_compiler_fn=self._fake_source_compiler,
        )
        self.assertEqual(rules, ("precompiled-rules-obj", 5000))
        self.assertEqual(info["source"], "precompiled")
        self.assertEqual(info["rule_count"], 5000)
        self.assertEqual(info["budget_ms"], pr.ENGINE_LOAD_BUDGET_MS)
        self.assertTrue(info["within_budget"])
        for k in ("verify_ms", "memfd_copy_ms", "load_ms", "total_ms"):
            self.assertIsInstance(info[k], float)
            self.assertGreaterEqual(info[k], 0.0)
        self.assertLess(info["total_ms"], 5000.0)
        self.assertFalse(os.path.exists(skip_path))

        # Tight budget (0.001 ms) flags within_budget=False while still succeeding cleanly.
        _, info_tight = pr.load_rules_with_fallback(
            self.defs_dir,
            self.keys,
            pack_dir=self.pack_dir,
            skip_record_path=skip_path,
            yara_build=self.YARA_BUILD,
            loader_fn=ok_loader,
            source_compiler_fn=self._fake_source_compiler,
            budget_ms=0.0001,
        )
        self.assertFalse(info_tight["within_budget"])

        # Loader crash leaves persistent skip record; second start skips pack without calling loader.
        crash_loader = mock.Mock(side_effect=RuntimeError("simulated yara crash"))
        _, info_crash = pr.load_rules_with_fallback(
            self.defs_dir,
            self.keys,
            pack_dir=self.pack_dir,
            skip_record_path=skip_path,
            yara_build=self.YARA_BUILD,
            loader_fn=crash_loader,
            source_compiler_fn=self._fake_source_compiler,
        )
        self.assertEqual(info_crash["source"], "source_fallback")
        self.assertEqual(info_crash["fallback_reason"], "loader_exception")
        self.assertTrue(os.path.exists(skip_path))
        self.assertEqual(crash_loader.call_count, 1)

        spy_second = mock.Mock(side_effect=AssertionError("skipped pack must not invoke loader"))
        _, info_skip = pr.load_rules_with_fallback(
            self.defs_dir,
            self.keys,
            pack_dir=self.pack_dir,
            skip_record_path=skip_path,
            yara_build=self.YARA_BUILD,
            loader_fn=spy_second,
            source_compiler_fn=self._fake_source_compiler,
        )
        self.assertEqual(info_skip["source"], "source_fallback")
        self.assertEqual(info_skip["fallback_reason"], "skip_record")
        self.assertEqual(spy_second.call_count, 0)
        self.assertTrue(info_skip["within_budget"])

        # Unverified definitions fail closed and never invoke loader or source compiler.
        pathlib.Path(self.defs_dir, "manifest.sig").write_bytes(b"corrupt\n")
        spy_src = mock.Mock(side_effect=AssertionError("unverified defs must not reach compiler"))
        with self.assertRaises(pr.PrecompiledRulesError) as cm_defs:
            pr.load_rules_with_fallback(
                self.defs_dir,
                self.keys,
                pack_dir=self.pack_dir,
                yara_build=self.YARA_BUILD,
                loader_fn=spy_second,
                source_compiler_fn=spy_src,
            )
        self.assertEqual(cm_defs.exception.code, "io")
        self.assertEqual(spy_src.call_count, 0)

if __name__ == "__main__":
    unittest.main(verbosity=1)
