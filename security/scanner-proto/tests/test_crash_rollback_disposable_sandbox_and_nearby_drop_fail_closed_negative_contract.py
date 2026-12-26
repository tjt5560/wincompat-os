#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative & edge-case contract test for:
- security/scanner-proto/crash_rollback.py
- security/scanner-proto/disposable_sandbox.py
- security/scanner-proto/nearby_drop.py

Runs cleanly with HOME=/nonexistent and PYTHONPATH unset, using only temporary
directories, zero network I/O, and zero host-state mutation.
"""
from __future__ import annotations

import ast
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SCANNER_DIR = TESTS_DIR.parent
REPO_ROOT = SCANNER_DIR.parent.parent

for _d in (str(SCANNER_DIR), str(TESTS_DIR)):
    if _d not in sys.path:
        sys.path.insert(0, _d)

import crash_rollback as cr  # noqa: E402
import defs_fixtures as fx  # noqa: E402
import definitions as defs  # noqa: E402
import disposable_sandbox as ds  # noqa: E402
import nearby_drop as nd  # noqa: E402

CRASH_ROLLBACK_PY = SCANNER_DIR / "crash_rollback.py"
DISPOSABLE_SANDBOX_PY = SCANNER_DIR / "disposable_sandbox.py"
NEARBY_DROP_PY = SCANNER_DIR / "nearby_drop.py"

FORBIDDEN_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "requests",
        "httpx",
        "aiohttp",
        "xmlrpc",
        "paramiko",
        "websocket",
        "websockets",
    }
)


def _clean_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["HOME"] = "/nonexistent"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _run_cli(script: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        env=_clean_env(),
        timeout=30,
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


class TestCrashRollbackDisposableSandboxAndNearbyDropFailClosedNegativeContract(unittest.TestCase):
    def test_spdx_zero_network_imports_and_json_rs_parity(self) -> None:
        targets = [
            CRASH_ROLLBACK_PY,
            DISPOSABLE_SANDBOX_PY,
            NEARBY_DROP_PY,
            Path(__file__).resolve(),
        ]
        for p in targets:
            head = "\n".join(p.read_text(encoding="utf-8").splitlines()[:4])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {p.name}")

        for mod_path in (CRASH_ROLLBACK_PY, DISPOSABLE_SANDBOX_PY, NEARBY_DROP_PY):
            found = _imported_roots(mod_path) & FORBIDDEN_NET_MODULES
            self.assertEqual(found, set(), f"unexpected network imports in {mod_path.name}: {found}")

        # Byte-for-byte parity between security/ and shell/ json.rs must hold.
        sec_json = (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes()
        sh_json = (REPO_ROOT / "shell" / "native" / "src" / "json.rs").read_bytes()
        self.assertEqual(sec_json, sh_json, "security and shell json.rs diverged")

        # Standalone Phase 7 modules must remain outside broker/engine runtime imports.
        for runtime_name in ("wcos_dbus.py", "engine_worker.py"):
            rt_imports = _imported_roots(SCANNER_DIR / runtime_name)
            self.assertNotIn("disposable_sandbox", rt_imports)
            self.assertNotIn("nearby_drop", rt_imports)

    def test_crash_rollback_fail_closed_negative_and_redaction_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-cr-neg-") as td:
            root = Path(td)
            keys_dir = root / "keys"
            keys_dir.mkdir(mode=0o700)
            store_dir = root / "store"
            store_dir.mkdir(mode=0o700)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("DO_NOT_TOUCH\n", encoding="utf-8")

            # Empty --keys-dir must fail closed (rc=2).
            empty_keys_proc = _run_cli(
                CRASH_ROLLBACK_PY,
                ["status", "--store", str(store_dir), "--keys-dir", str(keys_dir)],
            )
            self.assertEqual(empty_keys_proc.returncode, 2)

            # Populate a trusted offline Ed25519 key; clean empty-store status succeeds.
            fx.TestKey(use_openssl=True).write_pub(str(keys_dir))
            ok_proc = _run_cli(
                CRASH_ROLLBACK_PY,
                ["status", "--store", str(store_dir), "--keys-dir", str(keys_dir)],
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
            ok_doc = json.loads(ok_proc.stdout)
            self.assertEqual(ok_doc["schema"], cr.SCHEMA_VERSION)
            self.assertFalse(ok_doc["telemetry_enabled"])
            self.assertFalse(ok_doc["network_io"])

            # Bad paths on --store and --keys-dir must fail closed (rc=2) with zero mutation.
            sym_store = root / "sym_store"
            sym_store.symlink_to(store_dir)
            sym_keys = root / "sym_keys"
            sym_keys.symlink_to(keys_dir)
            bad_paths = [
                str(sym_store),
                str(root / ".." / "escape_store"),
                "/proc/self",
                "/dev/null",
                "/sys/kernel",
                "   ",
                str(root / "bad\x01store"),
            ]
            for bp in bad_paths:
                p1 = _run_cli(CRASH_ROLLBACK_PY, ["status", "--store", bp, "--keys-dir", str(keys_dir)])
                self.assertEqual(p1.returncode, 2, f"expected rc=2 for --store={bp!r}, got {p1.returncode}")
                p2 = _run_cli(CRASH_ROLLBACK_PY, ["status", "--store", str(store_dir), "--keys-dir", bp])
                self.assertEqual(p2.returncode, 2, f"expected rc=2 for --keys-dir={bp!r}, got {p2.returncode}")
            p_sym_keys = _run_cli(
                CRASH_ROLLBACK_PY,
                ["status", "--store", str(store_dir), "--keys-dir", str(sym_keys)],
            )
            self.assertEqual(p_sym_keys.returncode, 2)

            # Invalid CLI bounds fail closed.
            for extra in (
                ["--probation-seconds", "0"],
                ["--probation-seconds", "-5"],
                ["--probation-seconds", "nan"],
                ["--probation-seconds", "inf"],
                ["--crash-threshold", "0"],
                ["--crash-threshold", "-1"],
            ):
                p_bad = _run_cli(
                    CRASH_ROLLBACK_PY,
                    ["status", "--store", str(store_dir), "--keys-dir", str(keys_dir), *extra],
                )
                self.assertEqual(p_bad.returncode, 2, f"expected rc=2 for {extra}")

            # Corrupt/truncated/duplicate-key/NaN DefinitionStore state.json fails closed (rc=2).
            state_json = store_dir / "state.json"
            corrupt_payloads = [
                b'{"active": "A"',  # truncated
                b'{"active": "A", "active": "B"}',  # duplicate key
                b'{"active": NaN}',  # non-finite NaN
                b"\xff\xfe\xfd",  # invalid UTF-8
            ]
            for payload in corrupt_payloads:
                state_json.write_bytes(payload)
                p_corrupt = _run_cli(
                    CRASH_ROLLBACK_PY,
                    ["status", "--store", str(store_dir), "--keys-dir", str(keys_dir)],
                )
                self.assertEqual(p_corrupt.returncode, 2, f"expected rc=2 for corrupt state.json {payload!r}")
                self.assertEqual(state_json.read_bytes(), payload, "corrupt state.json must not be mutated")
            state_json.unlink()

            # Corrupt/truncated/duplicate-key/NaN/oversized/mode-0000/symlink crash_guard.json
            # must never crash _read_json_nofollow and must fall back cleanly to default state.
            guard_file = store_dir / cr.STATE_FILENAME
            store = defs.DefinitionStore(str(store_dir), {})
            guard = cr.CrashLoopGuard(store)
            for bad_guard in (
                b'{"schema":',
                b'{"schema": "wcos.crash_rollback.state.v1", "schema": "dup"}',
                b'{"schema": "wcos.crash_rollback.state.v1", "crash_count": NaN}',
                b"x" * (cr.MAX_STATE_BYTES + 64),
            ):
                guard_file.write_bytes(bad_guard)
                st_doc = guard.status()
                self.assertEqual(st_doc["crash_count"], 0)
                self.assertIsNone(st_doc["last_rollback"])

            guard_file.write_text('{"schema":"wcos.crash_rollback.state.v1"}\n', encoding="utf-8")
            os.chmod(guard_file, 0o000)
            try:
                self.assertIsNone(cr._read_json_nofollow(str(guard_file)))
            finally:
                os.chmod(guard_file, 0o600)
            guard_file.unlink()

            # Symlinked crash_guard.json must be refused on write without touching sentinel.
            guard_file.symlink_to(sentinel)
            self.assertIsNone(cr._read_json_nofollow(str(guard_file)))
            with self.assertRaises(OSError):
                cr._write_json_atomic(str(guard_file), {"schema": cr.SCHEMA_VERSION})
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")
            guard_file.unlink()

            # Read-only store dir must fail closed on _write_json_atomic without creating temp files.
            ro_dir = root / "ro_store"
            ro_dir.mkdir(mode=0o500)
            try:
                with self.assertRaises(OSError):
                    cr._write_json_atomic(str(ro_dir / cr.STATE_FILENAME), {"schema": cr.SCHEMA_VERSION})
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # User-path redaction on CLI stderr (POSIX /home, /mnt, and synthetic Windows path).
            fake_user = "alice" + "demo"
            posix_home = "/home/" + fake_user + "/../store"
            posix_mnt = "/mnt/" + fake_user + "/../store"
            win_path = "C:\\" + "Users\\" + fake_user + "\\..\\store"
            for raw_p in (posix_home, posix_mnt, win_path):
                proc = _run_cli(
                    CRASH_ROLLBACK_PY,
                    ["status", "--store", raw_p, "--keys-dir", str(keys_dir)],
                )
                self.assertEqual(proc.returncode, 2)
                self.assertNotIn(fake_user, proc.stderr, f"unredacted user token leaked in stderr: {proc.stderr!r}")

    def test_disposable_sandbox_fail_closed_negative_and_redaction_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-ds-neg-") as td:
            root = Path(td)
            stage_root = root / "stage_root"
            stage_root.mkdir(mode=0o700)
            good_exe = root / "sample.exe"
            good_exe.write_bytes(b"MZ" + b"\x00" * 62)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP_ME\n", encoding="utf-8")

            # Pre-launch scanner verdict gate must fail closed on anything other than exact 'clean'.
            for verdict in ("infected", "suspicious", "error", "CLEAN", ""):
                p_scan = _run_cli(
                    DISPOSABLE_SANDBOX_PY,
                    ["stage", str(good_exe), "--stage-root", str(stage_root), "--scan-verdict", verdict],
                )
                self.assertEqual(p_scan.returncode, 2, f"verdict {verdict!r} must fail closed")
                self.assertEqual(list(stage_root.iterdir()), [], "blocked verdict must not mutate stage_root")

            # Invalid target files (missing, empty, dir, symlink, symlink parent, mode 0000, traversal, /dev, /proc, /sys, control char).
            empty_file = root / "empty.exe"
            empty_file.write_bytes(b"")
            sub_dir = root / "a_dir"
            sub_dir.mkdir(mode=0o700)
            sym_target = root / "sym_target.exe"
            sym_target.symlink_to(good_exe)
            sym_dir = root / "sym_dir"
            sym_dir.symlink_to(sub_dir)
            (sub_dir / "nested.exe").write_bytes(b"MZ1234")
            unreadable = root / "unreadable.exe"
            unreadable.write_bytes(b"MZ1234")
            os.chmod(unreadable, 0o000)

            try:
                bad_targets = [
                    str(root / "does_not_exist.exe"),
                    str(empty_file),
                    str(sub_dir),
                    str(sym_target),
                    str(sym_dir / "nested.exe"),
                    str(unreadable),
                    str(root / ".." / "escape.exe"),
                    "/dev/null",
                    "/proc/version",
                    "/sys/kernel",
                    "   ",
                    str(root / "bad\x07.exe"),
                ]
                for bt in bad_targets:
                    proc = _run_cli(
                        DISPOSABLE_SANDBOX_PY,
                        ["stage", bt, "--stage-root", str(stage_root)],
                    )
                    self.assertEqual(proc.returncode, 2, f"expected rc=2 for target={bt!r}")
                    self.assertEqual(list(stage_root.iterdir()), [], f"stage_root mutated on bad target {bt!r}")
            finally:
                os.chmod(unreadable, 0o600)

            # Invalid stage_root paths (symlink, read-only, file, traversal, /proc, /dev, /sys).
            sym_root = root / "sym_stage_root"
            sym_root.symlink_to(stage_root)
            ro_root = root / "ro_stage_root"
            ro_root.mkdir(mode=0o500)
            try:
                for bad_sr in (
                    str(sym_root),
                    str(ro_root),
                    str(sentinel),
                    str(root / ".." / "escape_root"),
                    "/proc/self",
                    "/dev/null",
                    "/sys/kernel",
                ):
                    proc = _run_cli(
                        DISPOSABLE_SANDBOX_PY,
                        ["stage", str(good_exe), "--stage-root", bad_sr],
                    )
                    self.assertEqual(proc.returncode, 2, f"expected rc=2 for stage_root={bad_sr!r}")
                self.assertEqual(list(ro_root.iterdir()), [])
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_ME\n")
            finally:
                os.chmod(ro_root, 0o700)

            # Invalid readonly_shares must trigger zero-residue rollback of the staged session dir.
            with self.assertRaises(ValueError):
                ds.stage_disposable_sandbox(
                    good_exe,
                    stage_root=stage_root,
                    readonly_shares=[sym_target],
                )
            self.assertEqual(list(stage_root.iterdir()), [], "failed share validation left staging residue")

            # Teardown containment & negative checks must never delete outside stage_root or via symlink.
            outside_dir = root / "outside_dir"
            outside_dir.mkdir(mode=0o700)
            (outside_dir / "keep.txt").write_text("SAFE\n", encoding="utf-8")
            sym_stage_dir = stage_root / "sym_escape"
            sym_stage_dir.symlink_to(outside_dir)
            for bad_td in (
                str(stage_root),
                str(outside_dir),
                str(sym_stage_dir),
                str(stage_root / ".." / "outside_dir"),
                "/proc/self",
                "/dev/null",
            ):
                p_td = _run_cli(
                    DISPOSABLE_SANDBOX_PY,
                    ["teardown", bad_td, "--stage-root", str(stage_root)],
                )
                self.assertEqual(p_td.returncode, 2, f"teardown must refuse {bad_td!r}")
            self.assertEqual((outside_dir / "keep.txt").read_text(encoding="utf-8"), "SAFE\n")
            sym_stage_dir.unlink()

            # Probe fail-closed checks: missing bwrap, symlinked bwrap, disabled userns sysctls.
            p_missing = _run_cli(DISPOSABLE_SANDBOX_PY, ["probe", "--bwrap-path", str(root / "no_bwrap")])
            self.assertEqual(p_missing.returncode, 2)
            doc_m = json.loads(p_missing.stdout)
            self.assertFalse(doc_m["available"])
            self.assertEqual(doc_m["reason"], "bwrap_missing")
            self.assertEqual(doc_m["fallback_mode"], "fail-closed-refuse-execution")

            fake_bwrap = root / "fake_bwrap"
            fake_bwrap.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_bwrap, 0o700)
            sym_bwrap = root / "sym_bwrap"
            sym_bwrap.symlink_to(fake_bwrap)
            p_sym_b = _run_cli(DISPOSABLE_SANDBOX_PY, ["probe", "--bwrap-path", str(sym_bwrap)])
            self.assertEqual(p_sym_b.returncode, 2)
            self.assertFalse(json.loads(p_sym_b.stdout)["bwrap_found"])

            for rel_sysctl, val, exp_reason in (
                (("kernel", "unprivileged_userns_clone"), "0\n", "unprivileged_userns_disabled"),
                (("user", "max_user_namespaces"), "0\n", "max_user_namespaces_zero"),
                (("kernel", "apparmor_restrict_unprivileged_userns"), "1\n", "apparmor_restricts_userns"),
            ):
                proc_sys = root / f"procsys_{exp_reason}"
                fp = proc_sys / rel_sysctl[0] / rel_sysctl[1]
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(val, encoding="utf-8")
                p_pr = _run_cli(
                    DISPOSABLE_SANDBOX_PY,
                    ["probe", "--bwrap-path", str(fake_bwrap), "--proc-sys-root", str(proc_sys)],
                )
                self.assertEqual(p_pr.returncode, 2)
                pr_doc = json.loads(p_pr.stdout)
                self.assertFalse(pr_doc["available"])
                self.assertEqual(pr_doc["reason"], exp_reason)
                self.assertEqual(pr_doc["fallback_mode"], "fail-closed-refuse-execution")

            # User-path redaction on CLI stderr (POSIX and synthetic Windows user path).
            fake_user = "bob" + "sandbox"
            for raw_p in (
                "/home/" + fake_user + "/../bad.exe",
                "C:\\" + "Users\\" + fake_user + "\\..\\bad.exe",
            ):
                p_red = _run_cli(
                    DISPOSABLE_SANDBOX_PY,
                    ["stage", raw_p, "--stage-root", str(stage_root)],
                )
                self.assertEqual(p_red.returncode, 2)
                self.assertNotIn(fake_user, p_red.stderr, f"unredacted user token in stderr: {p_red.stderr!r}")

            # Clean offline stage -> teardown roundtrip locks permissions, --unshare-net, and zero residue.
            p_ok = _run_cli(
                DISPOSABLE_SANDBOX_PY,
                ["stage", str(good_exe), "--stage-root", str(stage_root)],
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            plan = json.loads(p_ok.stdout)
            self.assertIn("--unshare-net", plan["bwrap_argv"])
            self.assertFalse(plan["telemetry_enabled"])
            plan_dir = Path(plan["stage_dir"])
            self.assertEqual(stat.S_IMODE((plan_dir / "plan.json").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((plan_dir / "in" / "sample.exe").stat().st_mode), 0o400)
            p_tear = _run_cli(
                DISPOSABLE_SANDBOX_PY,
                ["teardown", str(plan_dir), "--stage-root", str(stage_root)],
            )
            self.assertEqual(p_tear.returncode, 0, p_tear.stderr)
            self.assertTrue(json.loads(p_tear.stdout)["zero_residue"])
            self.assertEqual(list(stage_root.iterdir()), [])

    def test_nearby_drop_fail_closed_negative_and_integrity_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-nd-neg-") as td:
            root = Path(td)
            state_path = root / "nearby_state.json"
            sentinel = root / "sentinel.txt"
            sentinel.write_text("PROTECTED\n", encoding="utf-8")

            # Off by default under HOME=/nonexistent.
            p_def = _run_cli(NEARBY_DROP_PY, ["--state", str(state_path), "status"])
            self.assertEqual(p_def.returncode, 0, p_def.stderr)
            def_doc = json.loads(p_def.stdout)
            self.assertFalse(def_doc["enabled"])
            self.assertFalse(def_doc["active"])
            self.assertFalse(def_doc["telemetry_enabled"])

            # Corrupt/truncated/invalid-UTF-8/duplicate-key/NaN/wrong-schema/oversized/mode-0000 state files fail closed.
            bad_state_bytes = [
                b'{"schema": "wcos-nearby-drop-v1"',  # truncated
                b"\xff\xfe\xfd",  # invalid UTF-8
                b'{"schema": "wcos-nearby-drop-v1", "schema": "dup"}',  # duplicate key
                b'{"schema": "wcos-nearby-drop-v1", "expires_unix": NaN}',  # NaN
                b'{"schema": "wcos-nearby-drop-v1", "expires_unix": Infinity}',  # Infinity
                b'{"schema": "wrong-schema-v99"}',  # wrong schema
                b"[" + b"1," * 10 + b"1]",  # non-object
                b" " * (1024 * 1024 + 64),  # > 1 MiB cap
            ]
            for raw_b in bad_state_bytes:
                state_path.write_bytes(raw_b)
                p_bad = _run_cli(NEARBY_DROP_PY, ["--state", str(state_path), "status"])
                self.assertEqual(p_bad.returncode, 2, f"expected rc=2 for corrupt state {raw_b[:32]!r}")
                self.assertEqual(state_path.read_bytes(), raw_b, "corrupt state file must not be mutated")

            state_path.write_text(json.dumps(nd.default_state()), encoding="utf-8")
            os.chmod(state_path, 0o000)
            try:
                p_m0 = _run_cli(NEARBY_DROP_PY, ["--state", str(state_path), "status"])
                self.assertEqual(p_m0.returncode, 2)
            finally:
                os.chmod(state_path, 0o600)
            state_path.unlink()

            # Bad --state paths (symlink file, symlink parent, read-only parent, traversal, /proc, /dev, /sys, control char).
            sym_state = root / "sym_state.json"
            sym_state.symlink_to(sentinel)
            real_sub = root / "real_sub"
            real_sub.mkdir(mode=0o700)
            sym_parent = root / "sym_parent"
            sym_parent.symlink_to(real_sub)
            ro_parent = root / "ro_parent"
            ro_parent.mkdir(mode=0o500)
            try:
                for bad_sp in (
                    str(sym_state),
                    str(sym_parent / "state.json"),
                    str(ro_parent / "state.json"),
                    str(root / ".." / "escape_state.json"),
                    "/proc/self/environ",
                    "/dev/null",
                    "/sys/kernel",
                    "   ",
                    str(root / "bad\x02state.json"),
                ):
                    p_en = _run_cli(
                        NEARBY_DROP_PY,
                        ["--state", bad_sp, "enable", "--bind", "192.168.1.50"],
                    )
                    self.assertEqual(p_en.returncode, 2, f"enable must refuse --state={bad_sp!r}")
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "PROTECTED\n")
                self.assertEqual(list(ro_parent.iterdir()), [])
            finally:
                os.chmod(ro_parent, 0o700)

            # Non-LAN / wildcard / loopback / public / invalid bind addresses & bad timeouts fail closed.
            for bad_bind in (
                "0.0.0.0",
                "::",
                "127.0.0.1",
                "::1",
                "8.8.8.8",
                "224.0.0.1",
                "2001:4860:4860::8888",
                "not-an-ip",
            ):
                p_ip = _run_cli(
                    NEARBY_DROP_PY,
                    ["--state", str(state_path), "enable", "--bind", bad_bind],
                )
                self.assertEqual(p_ip.returncode, 2, f"enable must refuse bind={bad_bind!r}")
                self.assertFalse(state_path.exists())

            for bad_to in ("0", "29", "3601", "-60"):
                p_to = _run_cli(
                    NEARBY_DROP_PY,
                    ["--state", str(state_path), "enable", "--bind", "192.168.1.50", "--timeout-secs", bad_to],
                )
                self.assertEqual(p_to.returncode, 2, f"enable must refuse timeout={bad_to!r}")

            # User-path redaction on CLI stderr (POSIX /home, /mnt, and synthetic Windows path).
            fake_user = "carol" + "drop"
            for raw_p in (
                "/home/" + fake_user + "/../state.json",
                "/mnt/" + fake_user + "/../state.json",
                "C:\\" + "Users\\" + fake_user + "\\..\\state.json",
            ):
                p_red = _run_cli(NEARBY_DROP_PY, ["--state", raw_p, "status"])
                self.assertEqual(p_red.returncode, 2)
                self.assertNotIn(fake_user, p_red.stderr, f"unredacted user token leaked in stderr: {p_red.stderr!r}")

            # Functional staging & accept_staged_transfer fail-closed security gates.
            staging_root = root / "staging"
            dest_dir = root / "dest"
            dest_dir.mkdir(mode=0o700)
            now = 1_760_000_000
            st = nd.default_state(now_unix=now)

            # Disabled window refuses staging.
            with self.assertRaises(PermissionError):
                nd.stage_incoming_transfer(
                    st,
                    sender_label="Peer",
                    filename="doc.txt",
                    payload_bytes=b"hello",
                    staging_root=staging_root,
                    now_unix=now,
                )

            nd.enable_receive_window(st, bind_address="192.168.1.50", timeout_secs=600, now_unix=now)

            # Traversal filenames, empty payload, and oversized payload fail closed.
            for bad_fn in ("../evil.txt", "a/b.txt", "a\\b.txt", "...", "   "):
                with self.assertRaises(ValueError):
                    nd.stage_incoming_transfer(
                        st,
                        sender_label="Peer",
                        filename=bad_fn,
                        payload_bytes=b"hello",
                        staging_root=staging_root,
                        now_unix=now,
                    )
            with self.assertRaises(ValueError):
                nd.stage_incoming_transfer(
                    st,
                    sender_label="Peer",
                    filename="empty.txt",
                    payload_bytes=b"",
                    staging_root=staging_root,
                    now_unix=now,
                )
            st_small = dict(st, max_file_bytes=4)
            with self.assertRaises(ValueError):
                nd.stage_incoming_transfer(
                    st_small,
                    sender_label="Peer",
                    filename="big.txt",
                    payload_bytes=b"12345",
                    staging_root=staging_root,
                    now_unix=now,
                )

            # 1-byte tampered staged .part payload must fail closed, purge .part, and leave dest_dir untouched!
            rec_tamper = nd.stage_incoming_transfer(
                st,
                sender_label="Peer",
                filename="report.txt",
                payload_bytes=b"authentic payload",
                staging_root=staging_root,
                now_unix=now,
            )
            part_path = Path(rec_tamper["staged_path"])
            part_path.write_bytes(b"Xuthentic payload")
            with self.assertRaises(ValueError):
                nd.accept_staged_transfer(
                    st,
                    transfer_id=rec_tamper["transfer_id"],
                    confirmed_pin=rec_tamper["sas_pin"],
                    user_accepted=True,
                    scan_verdict="clean",
                    dest_dir=dest_dir,
                    now_unix=now + 1,
                )
            self.assertFalse(part_path.exists(), "tampered staged .part must be purged")
            self.assertNotIn(rec_tamper["transfer_id"], st["pending_transfers"])
            self.assertEqual(list(dest_dir.iterdir()), [], "tampered payload must never reach dest_dir")

            # Tampered staged_path pointing to a symlink must fail closed WITHOUT unlinking sentinel!
            rec_sym = nd.stage_incoming_transfer(
                st,
                sender_label="Peer",
                filename="note.txt",
                payload_bytes=b"hello",
                staging_root=staging_root,
                now_unix=now,
            )
            orig_part = Path(rec_sym["staged_path"])
            sym_part = staging_root / "evil_link.part"
            sym_part.symlink_to(sentinel)
            st["pending_transfers"][rec_sym["transfer_id"]]["staged_path"] = str(sym_part)
            with self.assertRaises(ValueError):
                nd.accept_staged_transfer(
                    st,
                    transfer_id=rec_sym["transfer_id"],
                    confirmed_pin=rec_sym["sas_pin"],
                    user_accepted=True,
                    scan_verdict="clean",
                    dest_dir=dest_dir,
                    now_unix=now + 1,
                )
            self.assertTrue(sym_part.is_symlink())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "PROTECTED\n")
            orig_part.unlink(missing_ok=True)
            sym_part.unlink()

            # Symlinked destination file must fail closed without touching sentinel.
            rec_dst = nd.stage_incoming_transfer(
                st,
                sender_label="Peer",
                filename="target.txt",
                payload_bytes=b"safe",
                staging_root=staging_root,
                now_unix=now,
            )
            (dest_dir / "target.txt").symlink_to(sentinel)
            with self.assertRaises(ValueError):
                nd.accept_staged_transfer(
                    st,
                    transfer_id=rec_dst["transfer_id"],
                    confirmed_pin=rec_dst["sas_pin"],
                    user_accepted=True,
                    scan_verdict="clean",
                    dest_dir=dest_dir,
                    now_unix=now + 1,
                )
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "PROTECTED\n")
            (dest_dir / "target.txt").unlink()

            # Clean roundtrip promotes with mode 0640 and matching SHA-256.
            rec_ok = nd.stage_incoming_transfer(
                st,
                sender_label="Peer",
                filename="clean.txt",
                payload_bytes=b"clean transfer data",
                staging_root=staging_root,
                now_unix=now,
            )
            res = nd.accept_staged_transfer(
                st,
                transfer_id=rec_ok["transfer_id"],
                confirmed_pin=rec_ok["sas_pin"],
                user_accepted=True,
                scan_verdict="clean",
                dest_dir=dest_dir,
                now_unix=now + 1,
            )
            self.assertEqual(res["status"], "accepted")
            promoted = Path(res["dest_path"])
            self.assertEqual(promoted.read_bytes(), b"clean transfer data")
            self.assertEqual(stat.S_IMODE(promoted.stat().st_mode), 0o640)
            self.assertEqual(res["receipt_event"]["outcome"], "clean")


if __name__ == "__main__":
    unittest.main()
