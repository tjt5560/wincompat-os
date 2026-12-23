#!/usr/bin/env python3
"""Host-only unit & fail-closed parity tests for precompiled_rules.py."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import shutil
import sys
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

if __name__ == "__main__":
    unittest.main(verbosity=1)
