#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root functional negative/edge-case contract test for
security/scanner-proto/app_permissions.py and
security/scanner-proto/app_receipts.py.

Verifies fail-closed rejection of malformed/duplicate-key/NaN/tampered stores
and receipts, symlink/traversal/system-root/read-only targets, unknown or
escalated capabilities, PII/token redaction, zero network imports, and
byte-for-byte json.rs parity under HOME=/nonexistent without PYTHONPATH.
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

REPO_ROOT = Path(__file__).resolve().parents[3]
SCANNER_DIR = REPO_ROOT / "security" / "scanner-proto"
if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import app_permissions  # noqa: E402
import app_receipts  # noqa: E402

PERMS_SCRIPT = SCANNER_DIR / "app_permissions.py"
RECEIPTS_SCRIPT = SCANNER_DIR / "app_receipts.py"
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


class AppPermissionsAndReceiptsFailClosedNegativeContractTest(unittest.TestCase):
    def test_zero_network_imports_spdx_and_json_rs_parity(self) -> None:
        for path in (PERMS_SCRIPT, RECEIPTS_SCRIPT, Path(__file__)):
            head = "\n".join(path.read_text(encoding="utf-8").splitlines()[:5])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {path}")
        for mod_path in (PERMS_SCRIPT, RECEIPTS_SCRIPT):
            roots = _imported_roots(mod_path)
            overlap = sorted(roots & FORBIDDEN_NET_ROOTS)
            self.assertEqual(overlap, [], f"unexpected network imports in {mod_path.name}: {overlap}")
        self.assertEqual(
            SEC_JSON_RS.read_bytes(),
            SHELL_JSON_RS.read_bytes(),
            "security/rust-verifier/src/json.rs must remain byte-identical to shell/native/src/json.rs",
        )

    def test_app_permissions_fail_closed_negative_and_cli_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-perms-neg-") as tmp:
            root = Path(tmp)
            store = root / "app-permissions.json"

            # Synthetic PII/token strings assembled at runtime (never raw literals).
            syn_email = "alice" + "@" + "example.test"
            syn_home = "/home/" + "testuser/docs"
            syn_ip = "198.51." + "100.42"
            syn_tok = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWx"
            dirty_name = f"Notes {syn_email} {syn_home} {syn_ip} {syn_tok}"

            # 1. Baseline register (deny-by-default), set, check, render-hooks, validate, export.
            res = _run_cli(
                PERMS_SCRIPT,
                ["--store", str(store), "register", "org.wcos.notes", "--name", dirty_name, "--origin", "linux"],
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            rec = json.loads(res.stdout)
            for leak in (syn_email, syn_home, syn_ip, syn_tok):
                self.assertNotIn(leak, rec["display_name"])
            self.assertEqual(stat.S_IMODE(store.stat().st_mode), 0o640)
            for cap in app_permissions.CAPABILITIES:
                self.assertEqual(rec["capabilities"][cap], "deny")

            chk_denied = _run_cli(PERMS_SCRIPT, ["--store", str(store), "check", "org.wcos.notes", "network"])
            self.assertEqual(chk_denied.returncode, 3)
            self.assertFalse(json.loads(chk_denied.stdout)["allowed"])

            set_ok = _run_cli(PERMS_SCRIPT, ["--store", str(store), "set", "org.wcos.notes", "network", "allow"])
            self.assertEqual(set_ok.returncode, 0, set_ok.stderr)
            chk_ok = _run_cli(PERMS_SCRIPT, ["--store", str(store), "check", "org.wcos.notes", "network"])
            self.assertEqual(chk_ok.returncode, 0, chk_ok.stderr)
            self.assertTrue(json.loads(chk_ok.stdout)["allowed"])

            hooks = _run_cli(PERMS_SCRIPT, ["--store", str(store), "render-hooks", "org.wcos.notes"])
            self.assertEqual(hooks.returncode, 0, hooks.stderr)
            hooks_doc = json.loads(hooks.stdout)
            self.assertEqual(hooks_doc["nftables_egress"], "accept")
            self.assertEqual(len(hooks_doc["landlock_allowed_paths"]), 1)

            val_ok = _run_cli(PERMS_SCRIPT, ["--store", str(store), "validate"])
            self.assertEqual(val_ok.returncode, 0, val_ok.stderr)
            exp_ok = _run_cli(PERMS_SCRIPT, ["--store", str(store), "export"])
            self.assertEqual(exp_ok.returncode, 0, exp_ok.stderr)
            self.assertFalse(json.loads(exp_ok.stdout)["telemetry_enabled"])

            # 2. Unknown / escalated capabilities and invalid app IDs fail closed.
            doc = app_permissions.load_store(store)
            for bad_id in ("", "../escape", "foo/bar", "-leading", "a" * 97, "bad id"):
                with self.assertRaises(ValueError):
                    app_permissions.normalize_app_id(bad_id)
                verdict = app_permissions.check_capability(doc, bad_id, "network")
                self.assertFalse(verdict["allowed"])
                self.assertEqual(verdict["state"], "deny")

            for bad_cap in ("root_shell", "all", "sudo", ""):
                with self.assertRaises(ValueError):
                    app_permissions.set_capability(doc, "org.wcos.notes", bad_cap, "allow")
                verdict = app_permissions.check_capability(doc, "org.wcos.notes", bad_cap)
                self.assertFalse(verdict["allowed"])
                self.assertEqual(verdict["reason"], "unknown_capability")

            with self.assertRaises(ValueError):
                app_permissions.set_capability(doc, "org.wcos.notes", "network", "grant_all")
            with self.assertRaises(KeyError):
                app_permissions.set_capability(doc, "org.wcos.unregistered", "network", "allow")
            unreg = app_permissions.check_capability(doc, "org.wcos.unregistered", "network")
            self.assertFalse(unreg["allowed"])
            self.assertEqual(unreg["reason"], "unregistered_app")

            chk_bad_cap = _run_cli(PERMS_SCRIPT, ["--store", str(store), "check", "org.wcos.notes", "root_shell"])
            self.assertEqual(chk_bad_cap.returncode, 3)
            self.assertFalse(json.loads(chk_bad_cap.stdout)["allowed"])
            set_unreg = _run_cli(PERMS_SCRIPT, ["--store", str(store), "set", "org.wcos.unknown", "network", "allow"])
            self.assertEqual(set_unreg.returncode, 2)

            # 3. Malformed, duplicate-key, NaN, and tampered JSON store files fail closed.
            base_doc = app_permissions.load_store(store)
            dup_json = (
                '{"schema":"wcos-app-permissions-v1","schema_version":1,'
                '"telemetry_enabled":false,"default_policy":"allow","default_policy":"deny",'
                '"updated_unix":1,"apps":{}}'
            ).encode("utf-8")
            nan_json = (
                '{"schema":"wcos-app-permissions-v1","schema_version":1,'
                '"telemetry_enabled":false,"default_policy":"deny",'
                '"updated_unix":NaN,"apps":{}}'
            ).encode("utf-8")

            bad_docs: list[bytes] = [
                b'{"schema":',
                b"[]",
                b"\xff\xfe\xfd",
                dup_json,
                nan_json,
            ]
            for mutator in (
                lambda d: d.__setitem__("schema", "wcos-app-permissions-v99"),
                lambda d: d.__setitem__("schema_version", 99),
                lambda d: d.__setitem__("telemetry_enabled", True),
                lambda d: d.__setitem__("default_policy", "allow"),
                lambda d: d["apps"]["org.wcos.notes"]["capabilities"].__setitem__("root_shell", "allow"),
                lambda d: d["apps"]["org.wcos.notes"]["capabilities"].__setitem__("network", "grant_all"),
                lambda d: d["apps"]["org.wcos.notes"].__setitem__("origin", "root"),
                lambda d: d["apps"].__setitem__("../escape", d["apps"]["org.wcos.notes"]),
            ):
                mut = json.loads(json.dumps(base_doc))
                mutator(mut)
                bad_docs.append(json.dumps(mut).encode("utf-8"))

            for idx, payload in enumerate(bad_docs):
                bad_path = root / f"bad-{idx}.json"
                bad_path.write_bytes(payload)
                with self.assertRaises(ValueError, msg=f"bad_docs[{idx}] should fail load_store"):
                    app_permissions.load_store(bad_path)
                cli_res = _run_cli(PERMS_SCRIPT, ["--store", str(bad_path), "validate"])
                self.assertEqual(cli_res.returncode, 2, f"bad_docs[{idx}] CLI validate should fail closed")

            # Oversized store (> MAX_STORE_BYTES) fails closed.
            big_store = root / "oversized.json"
            big_store.write_bytes(b" " * (app_permissions.MAX_STORE_BYTES + 16))
            with self.assertRaises(ValueError):
                app_permissions.load_store(big_store)
            self.assertEqual(_run_cli(PERMS_SCRIPT, ["--store", str(big_store), "validate"]).returncode, 2)

            # Unreadable mode-000 store fails closed.
            unreadable = root / "unreadable.json"
            unreadable.write_bytes(store.read_bytes())
            unreadable.chmod(0o000)
            try:
                with self.assertRaises(PermissionError):
                    app_permissions.load_store(unreadable)
                self.assertEqual(_run_cli(PERMS_SCRIPT, ["--store", str(unreadable), "validate"]).returncode, 2)
            finally:
                unreadable.chmod(0o600)

            # 4. Symlink, traversal, system-root, control-char, directory, and read-only targets refuse with zero mutation.
            sentinel = root / "sentinel.json"
            sentinel.write_text("DO_NOT_TOUCH\n", encoding="utf-8")
            sym_file = root / "sym-store.json"
            sym_file.symlink_to(sentinel)
            with self.assertRaises(ValueError):
                app_permissions.load_store(sym_file)
            with self.assertRaises(ValueError):
                app_permissions.save_store_atomic(sym_file, base_doc)
            self.assertEqual(
                _run_cli(PERMS_SCRIPT, ["--store", str(sym_file), "register", "org.wcos.x", "--name", "X"]).returncode,
                2,
            )
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")

            real_dir = root / "real-dir"
            real_dir.mkdir()
            sym_dir = root / "sym-dir"
            sym_dir.symlink_to(real_dir)
            sym_nested = sym_dir / "perms.json"
            with self.assertRaises(ValueError):
                app_permissions.save_store_atomic(sym_nested, base_doc)
            self.assertEqual(
                _run_cli(PERMS_SCRIPT, ["--store", str(sym_nested), "register", "org.wcos.x", "--name", "X"]).returncode,
                2,
            )
            self.assertFalse((real_dir / "perms.json").exists())

            for bad_path_str in (
                f"{root}/sub/../escape.json",
                "/proc/self/cmdline",
                "/dev/null",
                "/sys/kernel/osrelease",
                f"{root}/bad\nname.json",
                str(real_dir),
            ):
                with self.assertRaises(ValueError, msg=f"path {bad_path_str!r} must be refused"):
                    app_permissions.save_store_atomic(Path(bad_path_str), base_doc)
                self.assertEqual(
                    _run_cli(PERMS_SCRIPT, ["--store", bad_path_str, "validate"]).returncode,
                    2,
                    f"CLI validate must refuse {bad_path_str!r}",
                )

            ro_dir = root / "ro-dir"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                with self.assertRaises(PermissionError):
                    app_permissions.save_store_atomic(ro_dir / "perms.json", base_doc)
                self.assertEqual(
                    _run_cli(
                        PERMS_SCRIPT,
                        ["--store", str(ro_dir / "perms.json"), "register", "org.wcos.x", "--name", "X"],
                    ).returncode,
                    2,
                )
            finally:
                ro_dir.chmod(0o755)

    def test_app_receipts_fail_closed_negative_and_cli_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-receipts-neg-") as tmp:
            root = Path(tmp)
            rpath = root / "receipts.jsonl"

            syn_email = "bob" + "@" + "example.test"
            syn_home = "/home/" + "testuser/private"
            syn_ip = "203.0." + "113.9"
            syn_tok = "AKIA" + "0123456789ABCDEF"

            # 1. Baseline record with PII/token redaction, query, file mode 0640.
            rec_res = _run_cli(
                RECEIPTS_SCRIPT,
                [
                    "--path",
                    str(rpath),
                    "record",
                    "--app-id",
                    "org.wcos.viewer",
                    "--app-name",
                    f"Viewer {syn_email}",
                    "--event-type",
                    "permission_denied",
                    "--resource",
                    f"camera {syn_home}",
                    "--outcome",
                    "denied",
                    "--summary",
                    f"Blocked {syn_ip} {syn_tok}",
                ],
            )
            self.assertEqual(rec_res.returncode, 0, rec_res.stderr)
            written_rec = json.loads(rec_res.stdout)
            serialized = json.dumps(written_rec)
            for leak in (syn_email, syn_home, syn_ip, syn_tok):
                self.assertNotIn(leak, serialized)
            self.assertEqual(stat.S_IMODE(rpath.stat().st_mode), 0o640)

            q_ok = _run_cli(RECEIPTS_SCRIPT, ["--path", str(rpath), "query", "--app-id", "org.wcos.viewer"])
            self.assertEqual(q_ok.returncode, 0, q_ok.stderr)
            self.assertEqual(json.loads(q_ok.stdout)["count"], 1)

            # 2. Validation rejects tampered, unknown-event, extra-field, and oversized receipts.
            for bad_rec in (
                "not-a-dict",
                {**written_rec, "schema": "wcos-app-receipt-v99"},
                {**written_rec, "schema_version": 2},
                {**written_rec, "telemetry_enabled": True},
                {**written_rec, "timestamp_unix": -5},
                {**written_rec, "timestamp_unix": True},
                {**written_rec, "app_id": "../escape"},
                {**written_rec, "event_type": "shell_exec"},
                {**written_rec, "outcome": "escalated"},
                {**written_rec, "summary": 12345},
                {**written_rec, "raw_keystrokes": "secret"},
                {**written_rec, "sig": "forged-sig"},
            ):
                self.assertTrue(app_receipts.validate_receipt(bad_rec), f"must reject {bad_rec!r}")
                with self.assertRaises(ValueError):
                    app_receipts.append_receipt(rpath, bad_rec)  # type: ignore[arg-type]

            with self.assertRaises(ValueError):
                app_receipts.append_receipt(rpath, written_rec, max_bytes=32)

            # 3. Corrupted/tampered JSONL lines are dropped on query and purged on prune.
            valid_line = rpath.read_bytes().strip()
            tampered_telem = json.dumps({**written_rec, "telemetry_enabled": True}).encode("utf-8")
            tampered_extra = json.dumps({**written_rec, "tampered": True}).encode("utf-8")
            dup_key_line = (
                '{"schema":"wcos-app-receipt-v1","schema_version":1,"telemetry_enabled":true,'
                '"telemetry_enabled":false,"timestamp_unix":1700000000,"app_id":"org.wcos.viewer",'
                '"app_name":"Viewer","event_type":"permission_denied","resource":"camera",'
                '"outcome":"denied","summary":"dup"}'
            ).encode("utf-8")
            nan_line = (
                '{"schema":"wcos-app-receipt-v1","schema_version":1,"telemetry_enabled":false,'
                '"timestamp_unix":NaN,"app_id":"org.wcos.viewer","app_name":"Viewer",'
                '"event_type":"permission_denied","resource":"camera","outcome":"denied","summary":"nan"}'
            ).encode("utf-8")
            mixed_lines = [
                valid_line,
                b'{"schema":"truncated',
                b"\xff\xfe\xfd",
                dup_key_line,
                nan_line,
                tampered_telem,
                tampered_extra,
            ]
            rpath.write_bytes(b"\n".join(mixed_lines) + b"\n")

            queried = app_receipts.query_receipts(rpath)
            self.assertEqual(len(queried), 1)
            self.assertEqual(queried[0]["app_id"], "org.wcos.viewer")
            self.assertFalse(queried[0]["telemetry_enabled"])

            removed = app_receipts.prune_receipts(rpath, retention_days=3650)
            self.assertEqual(removed, 6)
            self.assertEqual(len(app_receipts.query_receipts(rpath)), 1)
            self.assertEqual(stat.S_IMODE(rpath.stat().st_mode), 0o640)

            # Oversized receipts file (> max_bytes * 2) fails closed.
            big_rec = root / "oversized.jsonl"
            big_rec.write_bytes(b"x" * 2048)
            with self.assertRaises(ValueError):
                app_receipts.query_receipts(big_rec, max_bytes=512)
            self.assertEqual(
                _run_cli(RECEIPTS_SCRIPT, ["--path", str(big_rec), "--max-bytes", "512", "query"]).returncode,
                2,
            )

            # Unreadable mode-000 receipts file fails closed.
            unreadable = root / "unreadable.jsonl"
            unreadable.write_bytes(valid_line + b"\n")
            unreadable.chmod(0o000)
            try:
                with self.assertRaises(PermissionError):
                    app_receipts.query_receipts(unreadable)
                self.assertEqual(_run_cli(RECEIPTS_SCRIPT, ["--path", str(unreadable), "query"]).returncode, 2)
            finally:
                unreadable.chmod(0o600)

            # 4. Symlink, traversal, system-root, control-char, directory, and read-only targets refuse with zero mutation.
            sentinel = root / "sentinel.jsonl"
            sentinel.write_text("DO_NOT_TOUCH\n", encoding="utf-8")
            sym_file = root / "sym-receipts.jsonl"
            sym_file.symlink_to(sentinel)
            for fn in (
                lambda: app_receipts.query_receipts(sym_file),
                lambda: app_receipts.append_receipt(sym_file, written_rec),
                lambda: app_receipts.prune_receipts(sym_file),
                lambda: app_receipts.clear_receipts(sym_file),
            ):
                with self.assertRaises(ValueError):
                    fn()
            self.assertEqual(_run_cli(RECEIPTS_SCRIPT, ["--path", str(sym_file), "clear"]).returncode, 2)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH\n")

            real_dir = root / "real-dir"
            real_dir.mkdir()
            sym_dir = root / "sym-dir"
            sym_dir.symlink_to(real_dir)
            sym_nested = sym_dir / "receipts.jsonl"
            with self.assertRaises(ValueError):
                app_receipts.append_receipt(sym_nested, written_rec)
            self.assertEqual(_run_cli(RECEIPTS_SCRIPT, ["--path", str(sym_nested), "query"]).returncode, 2)
            self.assertFalse((real_dir / "receipts.jsonl").exists())

            for bad_path_str in (
                f"{root}/sub/../escape.jsonl",
                "/proc/self/cmdline",
                "/dev/null",
                "/sys/kernel/osrelease",
                f"{root}/bad\nname.jsonl",
                str(real_dir),
            ):
                with self.assertRaises(ValueError, msg=f"path {bad_path_str!r} must be refused"):
                    app_receipts.append_receipt(Path(bad_path_str), written_rec)
                self.assertEqual(
                    _run_cli(RECEIPTS_SCRIPT, ["--path", bad_path_str, "query"]).returncode,
                    2,
                    f"CLI query must refuse {bad_path_str!r}",
                )

            ro_dir = root / "ro-dir"
            ro_dir.mkdir()
            ro_dir.chmod(0o555)
            try:
                with self.assertRaises(PermissionError):
                    app_receipts.append_receipt(ro_dir / "receipts.jsonl", written_rec)
                self.assertEqual(
                    _run_cli(
                        RECEIPTS_SCRIPT,
                        [
                            "--path",
                            str(ro_dir / "receipts.jsonl"),
                            "record",
                            "--app-id",
                            "org.wcos.viewer",
                            "--app-name",
                            "Viewer",
                            "--event-type",
                            "scan_verdict",
                            "--resource",
                            "file",
                            "--outcome",
                            "clean",
                            "--summary",
                            "ok",
                        ],
                    ).returncode,
                    2,
                )
            finally:
                ro_dir.chmod(0o755)

            # 5. CLI bounds & invalid app_id enforcement.
            for bad_argv in (
                ["--path", str(rpath), "--max-bytes", "0", "query"],
                ["--path", str(rpath), "--max-bytes", str(129 * 1024 * 1024), "query"],
                ["--path", str(rpath), "query", "--limit", "0"],
                ["--path", str(rpath), "query", "--limit", "10001"],
                ["--path", str(rpath), "query", "--app-id", "../escape"],
                ["--path", str(rpath), "prune", "--retention-days", "-1"],
                ["--path", str(rpath), "prune", "--retention-days", "3651"],
            ):
                self.assertEqual(_run_cli(RECEIPTS_SCRIPT, bad_argv).returncode, 2, f"expected rc=2 for {bad_argv}")

            # 6. Clear works on valid file and empties it.
            clr = _run_cli(RECEIPTS_SCRIPT, ["--path", str(rpath), "clear"])
            self.assertEqual(clr.returncode, 0, clr.stderr)
            self.assertTrue(json.loads(clr.stdout)["cleared"])
            self.assertEqual(app_receipts.query_receipts(rpath), [])


if __name__ == "__main__":
    unittest.main()
