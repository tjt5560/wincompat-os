#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Optional Rust verifier backend on the definitions-update path (definitions.RustVerifier).

Python stays the default and the reference (coordinator ruling Q4); with a Rust verifier configured an
update is installed only if both accept it and agree. Every failure of the Rust side rejects the update
and leaves the store unchanged (fail closed). Fake verifiers are small shell scripts written to a temp
dir; the real binary is built offline from security/rust-verifier/ when cargo is available (or taken
from WCOS_VERIFY_BIN), otherwise those tests skip. WCOS_VERIFY_NO_BUILD=1 skips the build (smoke.sh uses it
to stay inside its time limit; the smoke entry security.rust-verifier.parity runs the real binary). Keys are generated per run; nothing is committed.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
SP = os.path.dirname(HERE)
CRATE = os.path.join(os.path.dirname(SP), "rust-verifier")
sys.path.insert(0, SP)
sys.path.insert(0, HERE)
import definitions as d  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import wcos_defs  # noqa: E402

HAVE_CRYPTO = d._backend_name() == "cryptography"
NOW = fx.T0
_REAL = {"bin": None, "why": None, "tmp": None}


def rd(p):
    with open(p) as f:
        return f.read()


def real_binary():
    """Path of a real wcos-verify, or None (reason in _REAL['why']). Built once per run, offline."""
    if _REAL["bin"] or _REAL["why"]:
        return _REAL["bin"]
    env_bin = os.environ.get("WCOS_VERIFY_BIN")
    if env_bin:
        _REAL["bin"] = os.path.abspath(env_bin)
        return _REAL["bin"]
    if os.environ.get("WCOS_VERIFY_NO_BUILD") == "1":
        _REAL["why"] = "WCOS_VERIFY_NO_BUILD=1 (smoke.sh: parity.py covers the real binary)"
        return None
    if not shutil.which("cargo") or not os.path.isfile(os.path.join(CRATE, "Cargo.toml")):
        _REAL["why"] = "cargo or the crate is missing"
        return None
    tmp = tempfile.mkdtemp(prefix="wcos-rv-build-")
    _REAL["tmp"] = tmp
    env = {k: v for k, v in os.environ.items() if k not in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")}
    env["CARGO_TARGET_DIR"] = os.path.join(tmp, "target")
    p = subprocess.run(["cargo", "build", "--offline", "--locked", "--release", "--bin", "wcos-verify",
                        "--manifest-path", os.path.join(CRATE, "Cargo.toml")],
                       cwd=CRATE, env=env, capture_output=True, text=True)
    b = os.path.join(tmp, "target", "release", "wcos-verify")
    if p.returncode != 0 or not os.path.isfile(b):
        _REAL["why"] = "offline cargo build failed: " + (p.stderr.strip().splitlines() or ["?"])[-1][:200]
        return None
    _REAL["bin"] = b
    return b


def tearDownModule():
    if _REAL["tmp"]:
        shutil.rmtree(_REAL["tmp"], ignore_errors=True)


class Base(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.mkdtemp(prefix="wcos-rvb-")
        self.addCleanup(shutil.rmtree, self._t, True)
        self.keys_dir = os.path.join(self._t, "keys")
        self.key = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(self.key.cleanup)
        self.key.write_pub(self.keys_dir)
        self.keys = d.load_keys(self.keys_dir)
        self.root = os.path.join(self._t, "store")
        self.n = 0

    def src(self, **kw):
        self.n += 1
        p = os.path.join(self._t, f"src{self.n}")
        m = fx.make_set(p, self.key, **kw)
        return p, m

    def store(self, verifier=None):
        return d.DefinitionStore(self.root, self.keys, now=lambda: NOW, rust_verifier=verifier)

    def fake(self, body, name="wcos-verify", mode=0o755):
        """A fake verifier: /bin/sh script. ARGS gets its argv (one per line)."""
        p = os.path.join(self._t, name)
        args = os.path.join(self._t, name + ".args")
        with open(p, "w") as f:
            f.write("#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '" + args + "'\n" + body + "\n")
        os.chmod(p, mode)
        return p, args

    def ok_line(self, m, **over):
        v = {"sequence": m["sequence"], "version": m["version"], "key_id": m["key_id"], "files": len(m["files"])}
        v.update(over)
        return f"echo 'wcos-verify: ok sequence={v['sequence']} version={v['version']} key_id={v['key_id']} files={v['files']}'"

    def assert_rejected_unchanged(self, store, src, code, before=None):
        before = store.status() if before is None else before
        with self.assertRaises(d.DefinitionsError) as cm:
            store.apply(src)
        self.assertEqual(cm.exception.code, code, str(cm.exception))
        self.assertEqual(store.status(), before)
        leftovers = [n for n in os.listdir(os.path.join(self.root, "slots")) if n.startswith("staging-")]
        self.assertEqual(leftovers, [])
        return cm.exception


class FakeVerifier(Base):
    def test_agreeing_verifier_applies_and_gets_policy_inputs(self):
        s1, m1 = self.src(sequence=3)
        b, args = self.fake(self.ok_line(m1))
        st = self.store(d.RustVerifier(b, self.keys_dir))
        out = st.apply(s1)
        self.assertTrue(out["applied"])
        argv = rd(args).splitlines()
        self.assertEqual(argv[0], "defs")
        self.assertEqual(argv[argv.index("--keys") + 1], self.keys_dir)
        self.assertEqual(argv[argv.index("--highest-sequence") + 1], "0")
        self.assertEqual(argv[argv.index("--last-time") + 1], "0")
        self.assertEqual(argv[argv.index("--now") + 1], str(int(NOW)))
        # Rust checks the staged copy (what gets installed), not the source directory.
        self.assertIn(os.path.join(self.root, "slots", "staging-"), argv[argv.index("--source") + 1])
        s2, m2 = self.src(sequence=4)
        b, args = self.fake(self.ok_line(m2))
        self.assertTrue(st.apply(s2)["applied"])
        argv = rd(args).splitlines()
        self.assertEqual(argv[argv.index("--highest-sequence") + 1], "3")
        self.assertEqual(argv[argv.index("--last-time") + 1], str(int(NOW)))

    def test_rust_rejects_python_accepts_is_disagreement(self):
        s1, _ = self.src()
        b, _ = self.fake("echo 'wcos-verify: bad_signature: forged' >&2; exit 1")
        e = self.assert_rejected_unchanged(self.store(d.RustVerifier(b, self.keys_dir)), s1, "verifier_disagree")
        self.assertIn("bad_signature", str(e))

    def test_metadata_disagreement_rejects(self):
        s1, m1 = self.src(sequence=5)
        for over in ({"sequence": 6}, {"version": "other"}, {"key_id": "0" * 16}, {"files": 9}):
            b, _ = self.fake(self.ok_line(m1, **over))
            self.assert_rejected_unchanged(self.store(d.RustVerifier(b, self.keys_dir)), s1, "verifier_disagree")

    def test_unusable_verifier_fails_closed(self):
        s1, m1 = self.src()
        cases = {
            "exit 2": "echo 'wcos-verify: io: boom' >&2; exit 2",
            "exit 3": "exit 3",
            "signal": "kill -SEGV $$",
            "empty ok": "exit 0",
            "garbage ok": "echo 'all good'",
            "extra line": self.ok_line(m1) + "; echo more",
            "control chars": "printf 'wcos-verify: ok sequence=1\\033[2J\\n'",
        }
        for label, body in cases.items():
            with self.subTest(label):
                b, _ = self.fake(body, name="v-" + label.replace(" ", "-"))
                self.assert_rejected_unchanged(self.store(d.RustVerifier(b, self.keys_dir)), s1, "verifier_unavailable")

    def test_missing_relative_or_non_executable_binary_fails_closed(self):
        s1, m1 = self.src()
        b, _ = self.fake(self.ok_line(m1), name="noexec", mode=0o644)
        for path in (os.path.join(self._t, "no-such-wcos-verify"), "wcos-verify", "./bin/wcos-verify", b, self._t):
            with self.subTest(path):
                self.assert_rejected_unchanged(self.store(d.RustVerifier(path, self.keys_dir)), s1, "verifier_unavailable")

    def test_hung_verifier_times_out_and_is_killed(self):
        s1, _ = self.src()
        # The child of the script keeps the pipes open; the whole process group must be killed.
        b, _ = self.fake("sleep 30 & sleep 30")
        t = time.monotonic()
        self.assert_rejected_unchanged(self.store(d.RustVerifier(b, self.keys_dir, timeout=0.5)), s1,
                                       "verifier_unavailable")
        self.assertLess(time.monotonic() - t, 10)

    def test_python_rejection_wins_without_calling_rust(self):
        s1, m1 = self.src(sign=False)                     # bad signature: Python rejects first
        b, args = self.fake(self.ok_line(m1))
        self.assert_rejected_unchanged(self.store(d.RustVerifier(b, self.keys_dir)), s1, "bad_signature")
        self.assertFalse(os.path.exists(args))

    def test_rejection_after_a_good_set_keeps_the_good_set_active(self):
        s1, m1 = self.src(sequence=1)
        b, _ = self.fake(self.ok_line(m1))
        st = self.store(d.RustVerifier(b, self.keys_dir))
        st.apply(s1)
        before = st.status()
        s2, _ = self.src(sequence=2)
        b, _ = self.fake("exit 1", name="v-reject")
        self.assert_rejected_unchanged(self.store(d.RustVerifier(b, self.keys_dir)), s2, "verifier_disagree", before)
        self.assertEqual(st.active()["manifest"]["sequence"], 1)

    def test_default_is_python_only(self):
        s1, _ = self.src()
        real_popen = d.subprocess.Popen
        def guard_popen(args, *a, **kw):
            # Hosts without python3-cryptography legitimately fall back to openssl CLI for Ed25519;
            # the default store must never spawn a Rust verifier subprocess.
            if not (isinstance(args, (list, tuple)) and args and os.path.basename(str(args[0])) == "openssl"):
                raise AssertionError(f"unexpected verifier subprocess: {args!r}")
            return real_popen(args, *a, **kw)
        with mock.patch.object(d.subprocess, "Popen", side_effect=guard_popen):
            self.assertTrue(self.store().apply(s1)["applied"])

    def test_cli_flag(self):
        s1, m1 = self.src()
        err = os.path.join(self._t, "err")
        with mock.patch.object(d.time, "time", return_value=NOW), open(err, "w") as ef, \
                mock.patch.object(sys, "stderr", ef):
            rc = wcos_defs.main(["apply", "--source", s1, "--store", self.root, "--keys", self.keys_dir,
                                 "--rust-verifier", os.path.join(self._t, "missing-bin")])
        self.assertEqual(rc, 2)
        self.assertIn("wcos-defs: verifier_unavailable:", rd(err))
        b, _ = self.fake(self.ok_line(m1))
        with mock.patch.object(d.time, "time", return_value=NOW), open(os.devnull, "w") as dn, \
                mock.patch.object(sys, "stdout", dn):
            rc = wcos_defs.main(["apply", "--source", s1, "--store", self.root, "--keys", self.keys_dir,
                                 "--rust-verifier", b])
        self.assertEqual(rc, 0)


class RealVerifier(Base):
    def setUp(self):
        super().setUp()
        self.bin = real_binary()
        if not self.bin:
            self.skipTest("real wcos-verify unavailable: " + str(_REAL["why"]))

    def test_real_binary_agrees_on_two_updates(self):
        st = self.store(d.RustVerifier(self.bin, self.keys_dir))
        for seq in (1, 2):
            s, _ = self.src(sequence=seq)
            self.assertTrue(st.apply(s)["applied"])
        self.assertEqual(st.active()["manifest"]["sequence"], 2)

    def test_real_binary_with_a_different_trust_store_is_disagreement(self):
        # Python trusts the signing key; Rust is pointed at an empty key folder, so it rejects.
        other = os.path.join(self._t, "other-keys")
        os.mkdir(other)
        fx.TestKey(use_openssl=not HAVE_CRYPTO).write_pub(other)
        s1, _ = self.src()
        self.assert_rejected_unchanged(self.store(d.RustVerifier(self.bin, other)), s1, "verifier_disagree")

    def _rust_rejects(self, src_dir, expected_code, *, keys_dir=None, highest_sequence=0, last_time=0, now=NOW):
        argv = [self.bin, "defs", "--source", src_dir, "--keys", keys_dir or self.keys_dir,
                "--highest-sequence", str(int(highest_sequence)), "--last-time", str(int(last_time)),
                "--now", str(int(now))]
        p = subprocess.run(argv, capture_output=True, text=True, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        self.assertEqual(p.returncode, 1, f"expected Rust exit 1 ({expected_code}), got {p.returncode}: {p.stderr!r}")
        self.assertIn(f"wcos-verify: {expected_code}:", p.stderr, f"unexpected Rust stderr: {p.stderr!r}")

    def _src_with_key(self, key, **kw):
        self.n += 1
        p = os.path.join(self._t, f"src{self.n}")
        m = fx.make_set(p, key, **kw)
        return p, m

    def _store_with(self, *, keys=None, now=None, health_check=None):
        return d.DefinitionStore(
            self.root,
            self.keys if keys is None else keys,
            now=(lambda: NOW) if now is None else now,
            health_check=health_check,
            rust_verifier=d.RustVerifier(self.bin, self.keys_dir),
        )

    def test_real_binary_policy_matches_python_at_the_expiry_edge(self):
        # Valid until NOW + 1 s: Python accepts at NOW, so Rust must accept with the same --now.
        s1, _ = self.src(created=NOW - 10, expires=NOW + 1)
        self.assertTrue(self.store(d.RustVerifier(self.bin, self.keys_dir)).apply(s1)["applied"])

    def test_real_binary_key_rotation_and_revocation(self):
        # 1. Install seq 1 signed by Key A.
        s1, _ = self.src(sequence=1)
        st = self._store_with()
        self.assertTrue(st.apply(s1)["applied"])
        self.assertEqual(st.active()["manifest"]["key_id"], self.key.key_id)

        # 2. Add Key B to the trust store and rotate to seq 2 signed by Key B.
        key_b = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(key_b.cleanup)
        key_b.write_pub(self.keys_dir)
        st = self._store_with(keys=d.load_keys(self.keys_dir))
        s2, _ = self._src_with_key(key_b, sequence=2)
        self.assertTrue(st.apply(s2)["applied"])
        self.assertEqual(st.active()["manifest"]["sequence"], 2)
        self.assertEqual(st.active()["manifest"]["key_id"], key_b.key_id)

        # 3. Revoke Key A: seq 2 (signed by Key B) stays active; seq 3 signed by revoked Key A is
        #    rejected by BOTH Python and direct Rust wcos-verify; seq 3 signed by Key B succeeds.
        open(os.path.join(self.keys_dir, self.key.key_id + ".revoked"), "w").close()
        st = self._store_with(keys=d.load_keys(self.keys_dir))
        self.assertEqual(st.active()["manifest"]["sequence"], 2)
        s3_old, _ = self._src_with_key(self.key, sequence=3)
        self.assert_rejected_unchanged(st, s3_old, "unknown_key")
        self._rust_rejects(s3_old, "unknown_key", highest_sequence=2, last_time=NOW, now=NOW)
        s3_new, _ = self._src_with_key(key_b, sequence=3)
        self.assertTrue(st.apply(s3_new)["applied"])
        self.assertEqual(st.active()["manifest"]["sequence"], 3)

        # 4. Revoking Key B too leaves 0 usable keys (load_keys fails closed).
        open(os.path.join(self.keys_dir, key_b.key_id + ".revoked"), "w").close()
        with self.assertRaises(d.DefinitionsError) as cm:
            d.load_keys(self.keys_dir)
        self.assertEqual(cm.exception.code, "unknown_key")

        # 5. Adding Key C while Keys A and B are revoked: existing slots are invalid (no_definitions),
        #    and seq 4 signed by Key C recovers cleanly across both Python and Rust.
        key_c = fx.TestKey(use_openssl=not HAVE_CRYPTO)
        self.addCleanup(key_c.cleanup)
        key_c.write_pub(self.keys_dir)
        st = self._store_with(keys=d.load_keys(self.keys_dir))
        with self.assertRaises(d.DefinitionsError) as cm:
            st.active()
        self.assertEqual(cm.exception.code, "no_definitions")
        s4, _ = self._src_with_key(key_c, sequence=4)
        self.assertTrue(st.apply(s4)["applied"])
        self.assertEqual(st.active()["manifest"]["sequence"], 4)
        self.assertEqual(st.active()["manifest"]["key_id"], key_c.key_id)

    def test_real_binary_rollback_keeps_replay_and_downgrade_protection(self):
        st = self._store_with()
        s1, _ = self.src(sequence=1)
        s2, _ = self.src(sequence=2)
        self.assertTrue(st.apply(s1)["applied"])
        self.assertTrue(st.apply(s2)["applied"])
        st.rollback()
        self.assertEqual(st.active()["manifest"]["sequence"], 1)
        self.assertEqual(st.load_state()["highest_sequence"], 2)

        # Replay of seq 2 and downgrade to seq 1 are rejected by BOTH Python and direct Rust.
        for bad in (s2, s1):
            self.assert_rejected_unchanged(st, bad, "rollback")
            self._rust_rejects(bad, "rollback", highest_sequence=2, last_time=NOW, now=NOW)
        self.assertEqual(st.active()["manifest"]["sequence"], 1)

        # seq 3 advances cleanly across both verifiers.
        s3, _ = self.src(sequence=3)
        self.assertTrue(st.apply(s3)["applied"])
        self.assertEqual(st.active()["manifest"]["sequence"], 3)

    def test_real_binary_failed_health_check_rolls_back_and_blocks_replay(self):
        st_ok = self._store_with(health_check=lambda _slot: None)
        s1, _ = self.src(sequence=1)
        self.assertTrue(st_ok.apply(s1)["applied"])

        def fail_hc(_slot):
            raise RuntimeError("simulated engine health failure")

        st_fail = self._store_with(health_check=fail_hc)
        s2, _ = self.src(sequence=2)
        with self.assertRaises(d.DefinitionsError) as cm:
            st_fail.apply(s2)
        self.assertEqual(cm.exception.code, "health_check_failed")
        self.assertEqual(st_ok.active()["manifest"]["sequence"], 1)
        self.assertEqual(st_ok.load_state()["highest_sequence"], 2)

        # Replaying seq 2 after auto-rollback is rejected by both Python and direct Rust.
        self.assert_rejected_unchanged(st_ok, s2, "rollback")
        self._rust_rejects(s2, "rollback", highest_sequence=2, last_time=NOW, now=NOW)

        # seq 3 with a passing health check succeeds.
        s3, _ = self.src(sequence=3)
        self.assertTrue(st_ok.apply(s3)["applied"])
        self.assertEqual(st_ok.active()["manifest"]["sequence"], 3)

    def test_real_binary_expiry_future_and_clock_rollback_parity(self):
        clock = [NOW]
        st = self._store_with(now=lambda: clock[0])

        # Exact expiry boundary: expires == NOW rejected by both; expires == NOW + 1 accepted by both.
        s_exp, _ = self.src(sequence=1, created=NOW - 10, expires=NOW)
        self.assert_rejected_unchanged(st, s_exp, "expired")
        self._rust_rejects(s_exp, "expired", highest_sequence=0, last_time=0, now=NOW)

        # Exact future-dated boundary: created == NOW + CLOCK_SKEW + 1 rejected by both.
        s_fut, _ = self.src(sequence=1, created=NOW + d.CLOCK_SKEW + 1, expires=NOW + 10 * 86400)
        self.assert_rejected_unchanged(st, s_fut, "not_yet_valid")
        self._rust_rejects(s_fut, "not_yet_valid", highest_sequence=0, last_time=0, now=NOW)

        # created == NOW + CLOCK_SKEW accepted by both (installs seq 1 at last_time = NOW).
        s1, _ = self.src(sequence=1, created=NOW + d.CLOCK_SKEW, expires=NOW + 10 * 86400)
        self.assertTrue(st.apply(s1)["applied"])

        # Clock rollback: now == NOW - CLOCK_SKEW - 1 rejected by both Python and direct Rust.
        s2, _ = self.src(sequence=2, created=NOW - 10 * 86400, expires=NOW + 10 * 86400)
        clock[0] = NOW - d.CLOCK_SKEW - 1
        self.assert_rejected_unchanged(st, s2, "clock")
        self._rust_rejects(s2, "clock", highest_sequence=1, last_time=NOW, now=clock[0])

        # Exact skew edge: now == NOW - CLOCK_SKEW accepted by both.
        clock[0] = NOW - d.CLOCK_SKEW
        self.assertTrue(st.apply(s2)["applied"])
        self.assertEqual(st.active()["manifest"]["sequence"], 2)


if __name__ == "__main__":
    unittest.main()
