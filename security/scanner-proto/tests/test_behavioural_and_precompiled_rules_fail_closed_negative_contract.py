#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract test for
security/scanner-proto/behavioural_rules.py,
security/scanner-proto/behavioural_cli.py, and
security/scanner-proto/precompiled_rules.py.

Verifies fail-closed rejection of malformed/duplicate-key/NaN/tampered inputs,
symlink/traversal/system-root/read-only targets, tampered/oversized precompiled
rule packs, PII/path redaction, zero network imports, and byte-for-byte
json.rs parity under HOME=/nonexistent without PYTHONPATH.
"""

from __future__ import annotations

import ast
import json
import math
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCANNER_DIR = REPO_ROOT / "security" / "scanner-proto"
TESTS_DIR = SCANNER_DIR / "tests"
for p in (str(SCANNER_DIR), str(TESTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import behavioural_cli as bcli  # noqa: E402
import behavioural_rules as br  # noqa: E402
import definitions as defs  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import precompiled_rules as pr  # noqa: E402

RULES_SCRIPT = SCANNER_DIR / "behavioural_rules.py"
CLI_SCRIPT = SCANNER_DIR / "behavioural_cli.py"
PRECOMP_SCRIPT = SCANNER_DIR / "precompiled_rules.py"
SEC_JSON_RS = REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs"
SHELL_JSON_RS = REPO_ROOT / "shell" / "native" / "src" / "json.rs"

FORBIDDEN_NET_ROOTS = frozenset(
    {
        "urllib",
        "urllib3",
        "http",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
    }
)


def _offline_env() -> dict[str, str]:
    env = dict(os.environ)
    env["HOME"] = "/nonexistent"
    env.pop("PYTHONPATH", None)
    return env


def _run_cli(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=_offline_env(),
        check=False,
    )


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            roots.add(node.module.split(".")[0])
    return roots


class BehaviouralAndPrecompiledRulesFailClosedNegativeContractTest(unittest.TestCase):
    def test_zero_network_imports_spdx_and_json_rs_parity(self) -> None:
        for path in (RULES_SCRIPT, CLI_SCRIPT, PRECOMP_SCRIPT, Path(__file__)):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
        for mod_path in (RULES_SCRIPT, CLI_SCRIPT, PRECOMP_SCRIPT):
            roots = _imported_roots(mod_path)
            overlap = sorted(roots & FORBIDDEN_NET_ROOTS)
            self.assertEqual(overlap, [], f"unexpected network imports in {mod_path.name}: {overlap}")
        self.assertEqual(
            SEC_JSON_RS.read_bytes(),
            SHELL_JSON_RS.read_bytes(),
            "security/rust-verifier/src/json.rs must remain byte-identical to shell/native/src/json.rs",
        )

    def test_behavioural_rules_validation_bounds_and_redaction_contract(self) -> None:
        # ProcessEvent rejects non-finite timestamps, invalid kinds, bad pids/counters, non-string fields.
        for bad_kwargs in (
            {"ts": float("nan"), "kind": "write", "pid": 10},
            {"ts": float("inf"), "kind": "write", "pid": 10},
            {"ts": True, "kind": "write", "pid": 10},
            {"ts": 1.0, "kind": "ptrace", "pid": 10},
            {"ts": 1.0, "kind": "write", "pid": 0},
            {"ts": 1.0, "kind": "write", "pid": -5},
            {"ts": 1.0, "kind": "write", "pid": True},
            {"ts": 1.0, "kind": "write", "pid": 10, "ppid": -1},
            {"ts": 1.0, "kind": "write", "pid": 10, "uid": True},
            {"ts": 1.0, "kind": "write", "pid": 10, "bytes_written": -10},
            {"ts": 1.0, "kind": "write", "pid": 10, "path": 123},
        ):
            with self.assertRaises(ValueError, msg=f"ProcessEvent must reject {bad_kwargs!r}"):
                br.ProcessEvent(**bad_kwargs)  # type: ignore[arg-type]

        # RuleConfig rejects NaN, non-positive, out-of-range, and control-char values.
        for bad_cfg in (
            {"doc_window_s": float("nan")},
            {"doc_window_s": 0.0},
            {"doc_window_s": 99999.0},
            {"doc_threshold": 1},
            {"doc_threshold": 9000},
            {"alert_cooldown_s": -1.0},
            {"alert_cooldown_s": float("inf")},
            {"max_tracked_pids": 0},
            {"max_events_per_pid": 0},
            {"max_alert_history": 0},
            {"trusted_app_ids": "not-a-collection"},
            {"trusted_app_ids": frozenset({"bad\x00app"})},
        ):
            with self.assertRaises(ValueError, msg=f"RuleConfig must reject {bad_cfg!r}"):
                br.RuleConfig(**bad_cfg)  # type: ignore[arg-type]

        # Alert fires on persistence write and to_redacted_dict scrubs user paths.
        syn_user_dir = "/home/" + "testuser"
        ev = br.BehaviouralEvaluator(br.RuleConfig(max_tracked_pids=2))
        alerts = ev.process(
            br.ProcessEvent(
                ts=100.0,
                kind="write",
                pid=42,
                uid=1000,
                app_id="org.wcos.untrusted",
                exe=f"{syn_user_dir}/bin/dropper",
                path=f"{syn_user_dir}/.config/autostart/evil.desktop",
            )
        )
        self.assertEqual(len(alerts), 1)
        red = alerts[0].to_redacted_dict()
        self.assertNotIn(syn_user_dir, json.dumps(red))
        self.assertIn("/<user-dir>", red["exe"])

        # Bounded PID tracking evicts oldest PIDs when max_tracked_pids is exceeded.
        for pid in (101, 102, 103, 104):
            ev.process(br.ProcessEvent(ts=200.0 + pid, kind="write", pid=pid, path="/tmp/scratch.o"))
        self.assertLessEqual(ev.tracked_pid_count, 2)
        self.assertGreaterEqual(ev.stats["pids_evicted"], 1)

    def test_behavioural_cli_fail_closed_negative_and_path_safety_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-beh-cli-neg-") as tmp:
            root = Path(tmp)
            syn_user_dir = "/home/" + "testuser"
            events_path = root / "events.jsonl"
            alerts_path = root / "alerts.jsonl"

            valid_event = {
                "ts": 1000.0,
                "kind": "write",
                "pid": 77,
                "uid": 1000,
                "app_id": "org.wcos.sample",
                "exe": f"{syn_user_dir}/app.bin",
                "path": f"{syn_user_dir}/.config/autostart/persist.desktop",
            }
            events_path.write_text(json.dumps(valid_event) + "\n", encoding="utf-8")

            # 1. Baseline replay emits 1 alert (rc=1), mode 0600, and alerts CLI reads it cleanly (rc=0).
            rep = _run_cli(CLI_SCRIPT, ["replay", str(events_path), "--out", str(alerts_path), "--json"])
            self.assertEqual(rep.returncode, 1, rep.stderr)
            summary = json.loads(rep.stdout)
            self.assertEqual(summary["valid_events"], 1)
            self.assertEqual(summary["malformed_lines"], 0)
            self.assertEqual(summary["alerts_emitted"], 1)
            self.assertEqual(stat.S_IMODE(alerts_path.stat().st_mode), 0o600)

            al_res = _run_cli(CLI_SCRIPT, ["alerts", str(alerts_path), "--json"])
            self.assertEqual(al_res.returncode, 0, al_res.stderr)
            al_doc = json.loads(al_res.stdout)
            self.assertEqual(al_doc["total_valid"], 1)
            self.assertEqual(al_doc["malformed_lines"], 0)

            # 2. Malformed/duplicate-key/NaN/unknown-key/oversized event lines fail closed under --strict.
            bad_events = root / "bad-events.jsonl"
            bad_lines = [
                json.dumps(valid_event).encode("utf-8"),
                b'{"ts": 1.0, "kind":',
                b"\xff\xfe\xfd",
                b'{"ts": 1.0, "ts": 2.0, "kind": "write", "pid": 1}',
                b'{"ts": NaN, "kind": "write", "pid": 1}',
                b'{"ts": 1.0, "kind": "write", "pid": 1, "inject": true}',
                b'{"ts": 1.0, "kind": "evil_kind", "pid": 1}',
                b'{"ts": 1.0, "kind": "write", "pid": 1, "path": "' + (b"a" * 300) + b'"}',
            ]
            bad_events.write_bytes(b"\n".join(bad_lines) + b"\n")
            strict_res = _run_cli(
                CLI_SCRIPT,
                ["replay", str(bad_events), "--strict", "--json", "--max-line-bytes", "256"],
            )
            self.assertEqual(strict_res.returncode, 2)
            strict_sum = json.loads(strict_res.stdout)
            self.assertEqual(strict_sum["valid_events"], 1)
            self.assertEqual(strict_sum["malformed_lines"], 7)

            # 3. Malformed/duplicate-key/NaN/bad-severity alert lines are dropped by alerts reader.
            valid_alert_line = alerts_path.read_bytes().strip()
            mixed_alerts = root / "mixed-alerts.jsonl"
            mixed_alerts.write_bytes(
                b"\n".join(
                    [
                        valid_alert_line,
                        b'{"verdict":"suspicious',
                        b"\xff\xfe",
                        valid_alert_line.replace(b'"severity":"', b'"severity":"low","severity":"', 1),
                        valid_alert_line.replace(b'"ts":1000.0', b'"ts":NaN', 1),
                        json.dumps({"verdict": "suspicious", "rule_id": "WCOS-BEH-001"}).encode("utf-8"),
                        valid_alert_line.replace(b'"severity":"high"', b'"severity":"critical"', 1),
                    ]
                )
                + b"\n"
            )
            mix_res = _run_cli(CLI_SCRIPT, ["alerts", str(mixed_alerts), "--json"])
            self.assertEqual(mix_res.returncode, 0, mix_res.stderr)
            mix_doc = json.loads(mix_res.stdout)
            self.assertEqual(mix_doc["total_valid"], 1)
            self.assertEqual(mix_doc["malformed_lines"], 6)

            # 4. Symlink, traversal, system-root, control-char, unreadable, and read-only targets refuse (rc=2).
            sentinel = root / "sentinel.jsonl"
            sentinel.write_text("DO_NOT_TOUCH\n", encoding="utf-8")
            sym_in = root / "sym-in.jsonl"
            sym_in.symlink_to(events_path)
            sym_out = root / "sym-out.jsonl"
            sym_out.symlink_to(sentinel)

            self.assertEqual(_run_cli(CLI_SCRIPT, ["replay", str(sym_in), "--json"]).returncode, 2)
            self.assertEqual(_run_cli(CLI_SCRIPT, ["alerts", str(sym_in), "--json"]).returncode, 2)
            self.assertEqual(
                _run_cli(CLI_SCRIPT, ["replay", str(events_path), "--out", str(sym_out), "--json"]).returncode,
                2,
            )
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")

            real_dir = root / "real-dir"
            real_dir.mkdir()
            sym_dir = root / "sym-dir"
            sym_dir.symlink_to(real_dir)
            self.assertEqual(
                _run_cli(
                    CLI_SCRIPT,
                    ["replay", str(events_path), "--out", str(sym_dir / "out.jsonl"), "--json"],
                ).returncode,
                2,
            )
            self.assertFalse((real_dir / "out.jsonl").exists())

            for bad_path in (
                f"{root}/sub/../escape.jsonl",
                "/proc/self/cmdline",
                "/dev/null",
                "/sys/kernel/osrelease",
                f"{root}/bad\nname.jsonl",
            ):
                self.assertEqual(_run_cli(CLI_SCRIPT, ["replay", bad_path, "--json"]).returncode, 2)
                self.assertEqual(
                    _run_cli(CLI_SCRIPT, ["replay", str(events_path), "--out", bad_path, "--json"]).returncode,
                    2,
                )

            unreadable = root / "unreadable.jsonl"
            unreadable.write_bytes(events_path.read_bytes())
            unreadable.chmod(0o000)
            try:
                self.assertEqual(_run_cli(CLI_SCRIPT, ["replay", str(unreadable), "--json"]).returncode, 2)
            finally:
                unreadable.chmod(0o600)

            ro_dir = root / "ro-dir"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                self.assertEqual(
                    _run_cli(
                        CLI_SCRIPT,
                        ["replay", str(events_path), "--out", str(ro_dir / "out.jsonl"), "--json"],
                    ).returncode,
                    2,
                )
            finally:
                ro_dir.chmod(0o755)

            for bad_argv in (
                ["replay", str(events_path), "--doc-window", "nan"],
                ["replay", str(events_path), "--doc-threshold", "1"],
                ["alerts", str(alerts_path), "--limit", "0"],
            ):
                self.assertEqual(_run_cli(CLI_SCRIPT, bad_argv).returncode, 2, f"expected rc=2 for {bad_argv}")

    @unittest.skipUnless(pr.yara is not None, "yara-python not installed on this host")
    def test_precompiled_rules_fail_closed_negative_and_cli_contract(self) -> None:
        tmp = tempfile.mkdtemp(prefix="wcos-precomp-neg-")
        sk = fx.TestKey(use_openssl=True)
        other_sk = fx.TestKey(use_openssl=True)
        try:
            root = Path(tmp)
            keys_dir = root / "keys"
            sk.write_pub(str(keys_dir))
            keys = defs.load_keys(str(keys_dir))

            defs_dir = root / "defs"
            fx.make_set(
                str(defs_dir),
                sk,
                sequence=1,
                rules='rule synth_neg { strings: $a = "WCOS_SYNTH_NEG_01" condition: $a }\n',
            )
            manifest_bytes = defs.read_exact(str(defs_dir), "manifest.json", limit=defs.MAX_MANIFEST)
            defs_sha = __import__("hashlib").sha256(manifest_bytes).hexdigest()

            pack_dir = root / "pack"
            meta = pr.build_pack(
                str(defs_dir),
                str(pack_dir),
                key_id=sk.key_id,
                sign_fn=sk.sign,
                keys=keys,
            )
            self.assertEqual(meta["rule_count"], 1)

            # 1. Baseline CLI verify & load-check succeed using precompiled pack.
            v_ok = _run_cli(
                PRECOMP_SCRIPT,
                ["verify", "--source", str(defs_dir), "--pack", str(pack_dir), "--keys", str(keys_dir)],
            )
            self.assertEqual(v_ok.returncode, 0, v_ok.stderr)

            lc_ok = _run_cli(
                PRECOMP_SCRIPT,
                ["load-check", "--source", str(defs_dir), "--pack", str(pack_dir), "--keys", str(keys_dir)],
            )
            self.assertEqual(lc_ok.returncode, 0, lc_ok.stderr)
            self.assertEqual(json.loads(lc_ok.stdout)["source"], "precompiled")

            def clone_pack(name: str) -> Path:
                dst = root / name
                shutil.copytree(pack_dir, dst)
                return dst

            # 2. Malformed, duplicate-key, NaN, extra-key, oversized, and tampered packs fail closed.
            orig_meta = (pack_dir / "pack.json").read_bytes()
            orig_sig = (pack_dir / "pack.sig").read_bytes()
            orig_bin = (pack_dir / "rules.bin").read_bytes()

            # Truncated pack.json
            p_trunc = clone_pack("pack-trunc")
            (p_trunc / "pack.json").write_bytes(b'{"format": 1')
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(str(p_trunc), keys, defs_sha)

            # Duplicate JSON key in pack.json (even if re-signed)
            p_dup = clone_pack("pack-dup")
            dup_bytes = orig_meta.replace(b'"format": 1,', b'"format": 1, "format": 1,', 1)
            self.assertIn(b'"format": 1, "format": 1,', dup_bytes)
            (p_dup / "pack.json").write_bytes(dup_bytes)
            sig_dup = __import__("base64").b64encode(sk.sign(pr.PACK_DOMAIN + dup_bytes)).decode("ascii")
            (p_dup / "pack.sig").write_bytes(f"{pr.PACK_SIG_MAGIC} {sk.key_id} {sig_dup}\n".encode("ascii"))
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(str(p_dup), keys, defs_sha)

            # NaN in pack.json (even if re-signed)
            p_nan = clone_pack("pack-nan")
            nan_bytes = orig_meta.replace(b'"rule_count": 1', b'"rule_count": NaN', 1)
            self.assertIn(b"NaN", nan_bytes)
            (p_nan / "pack.json").write_bytes(nan_bytes)
            sig_nan = __import__("base64").b64encode(sk.sign(pr.PACK_DOMAIN + nan_bytes)).decode("ascii")
            (p_nan / "pack.sig").write_bytes(f"{pr.PACK_SIG_MAGIC} {sk.key_id} {sig_nan}\n".encode("ascii"))
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(str(p_nan), keys, defs_sha)

            # Extra key in pack.json (even if re-signed)
            p_extra = clone_pack("pack-extra")
            extra_doc = json.loads(orig_meta.decode("utf-8"))
            extra_doc["unexpected"] = True
            extra_bytes = (json.dumps(extra_doc, sort_keys=True) + "\n").encode("utf-8")
            (p_extra / "pack.json").write_bytes(extra_bytes)
            sig_extra = __import__("base64").b64encode(sk.sign(pr.PACK_DOMAIN + extra_bytes)).decode("ascii")
            (p_extra / "pack.sig").write_bytes(f"{pr.PACK_SIG_MAGIC} {sk.key_id} {sig_extra}\n".encode("ascii"))
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(str(p_extra), keys, defs_sha)

            # Tampered signature & untrusted signer
            p_badsig = clone_pack("pack-badsig")
            bad_sig_raw = bytearray(sk.sign(pr.PACK_DOMAIN + orig_meta))
            bad_sig_raw[0] ^= 0xFF
            (p_badsig / "pack.sig").write_bytes(
                f"{pr.PACK_SIG_MAGIC} {sk.key_id} {__import__('base64').b64encode(bytes(bad_sig_raw)).decode('ascii')}\n".encode("ascii")
            )
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(str(p_badsig), keys, defs_sha)

            p_untrusted = clone_pack("pack-untrusted")
            untrusted_sig = __import__("base64").b64encode(other_sk.sign(pr.PACK_DOMAIN + orig_meta)).decode("ascii")
            (p_untrusted / "pack.sig").write_bytes(
                f"{pr.PACK_SIG_MAGIC} {other_sk.key_id} {untrusted_sig}\n".encode("ascii")
            )
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(str(p_untrusted), keys, defs_sha)

            # Mismatched definitions_sha256 & yara_build
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(str(pack_dir), keys, "0" * 64)
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(str(pack_dir), keys, defs_sha, expected_yara_build="x86_64:" + "0" * 64)

            # Oversized pack.json and pack.sig
            p_bigmeta = clone_pack("pack-bigmeta")
            (p_bigmeta / "pack.json").write_bytes(b" " * (pr.MAX_PACK_META_BYTES + 16))
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(str(p_bigmeta), keys, defs_sha)

            p_bigsig = clone_pack("pack-bigsig")
            (p_bigsig / "pack.sig").write_bytes(b"A" * (pr.MAX_PACK_SIG_BYTES + 16))
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(str(p_bigsig), keys, defs_sha)

            # Tampered 1-byte rules.bin and truncated rules.bin fail closed on memfd copy & CLI verify,
            # and load_rules_with_fallback falls back safely to verified source rules.
            p_tamper = clone_pack("pack-tamper-bin")
            tampered_bin = bytearray(orig_bin)
            tampered_bin[len(tampered_bin) // 2] ^= 0x01
            (p_tamper / "rules.bin").write_bytes(bytes(tampered_bin))
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.copy_rules_to_sealed_memfd(str(p_tamper), meta)
            self.assertEqual(
                _run_cli(
                    PRECOMP_SCRIPT,
                    ["verify", "--source", str(defs_dir), "--pack", str(p_tamper), "--keys", str(keys_dir)],
                ).returncode,
                2,
            )
            _, fb_info = pr.load_rules_with_fallback(str(defs_dir), keys, pack_dir=str(p_tamper))
            self.assertEqual(fb_info["source"], "source_fallback")

            p_trunc_bin = clone_pack("pack-trunc-bin")
            (p_trunc_bin / "rules.bin").write_bytes(orig_bin[:-8])
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.copy_rules_to_sealed_memfd(str(p_trunc_bin), meta)

            # 3. Symlinked pack files, symlinked pack_dir, traversal, system roots, read-only out_dir, and symlinked skip record.
            for fname in ("pack.json", "pack.sig", "rules.bin"):
                p_sym = clone_pack(f"pack-sym-{fname}")
                target_copy = root / f"ext-{fname}"
                target_copy.write_bytes((p_sym / fname).read_bytes())
                (p_sym / fname).unlink()
                (p_sym / fname).symlink_to(target_copy)
                self.assertEqual(
                    _run_cli(
                        PRECOMP_SCRIPT,
                        ["verify", "--source", str(defs_dir), "--pack", str(p_sym), "--keys", str(keys_dir)],
                    ).returncode,
                    2,
                    f"symlinked {fname} must be refused",
                )

            sym_pack_dir = root / "sym-pack-dir"
            sym_pack_dir.symlink_to(pack_dir)
            with self.assertRaises(pr.PrecompiledRulesError):
                pr.verify_pack_metadata(str(sym_pack_dir), keys, defs_sha)

            for bad_dir in (f"{root}/sub/../pack", "/proc/self", "/dev", "/sys/kernel"):
                with self.assertRaises(pr.PrecompiledRulesError):
                    pr.verify_pack_metadata(bad_dir, keys, defs_sha)
                with self.assertRaises(pr.PrecompiledRulesError):
                    pr.build_pack(str(defs_dir), bad_dir, key_id=sk.key_id, sign_fn=sk.sign, keys=keys)

            ro_out = root / "ro-out"
            ro_out.mkdir()
            ro_out.chmod(0o555)
            try:
                with self.assertRaises(pr.PrecompiledRulesError):
                    pr.build_pack(str(defs_dir), str(ro_out), key_id=sk.key_id, sign_fn=sk.sign, keys=keys)
            finally:
                ro_out.chmod(0o755)

            sentinel = root / "skip-sentinel.json"
            sentinel.write_text("DO_NOT_TOUCH\n", encoding="utf-8")
            sym_skip = root / "sym-skip.json"
            sym_skip.symlink_to(sentinel)
            guard = pr.BadPackGuard(str(sym_skip))
            with self.assertRaises(pr.PrecompiledRulesError):
                guard.mark_trying(meta["sha256"], defs_sha, meta["yara_build"])
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")
        finally:
            sk.cleanup()
            other_sk.cleanup()
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
