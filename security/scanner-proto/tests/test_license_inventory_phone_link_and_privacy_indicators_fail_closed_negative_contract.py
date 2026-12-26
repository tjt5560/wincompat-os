#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative & edge-case contract test for:
- security/scanner-proto/license_inventory.py
- security/scanner-proto/phone_link.py
- security/scanner-proto/privacy_indicators.py

Runs cleanly with HOME=/nonexistent and PYTHONPATH unset, using only temporary
directories, zero remote network I/O, and zero host-state mutation.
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

if str(SCANNER_DIR) not in sys.path:
    sys.path.insert(0, str(SCANNER_DIR))

import license_inventory as li  # noqa: E402
import phone_link as pl  # noqa: E402
import privacy_indicators as pi  # noqa: E402

LICENSE_INVENTORY_PY = SCANNER_DIR / "license_inventory.py"
PHONE_LINK_PY = SCANNER_DIR / "phone_link.py"
PRIVACY_INDICATORS_PY = SCANNER_DIR / "privacy_indicators.py"

FORBIDDEN_REMOTE_NET_MODULES = frozenset(
    {
        "urllib",
        "http",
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


class TestLicenseInventoryPhoneLinkAndPrivacyIndicatorsFailClosedNegativeContract(unittest.TestCase):
    def test_spdx_zero_network_imports_and_json_rs_parity(self) -> None:
        for p in (LICENSE_INVENTORY_PY, PHONE_LINK_PY, PRIVACY_INDICATORS_PY, Path(__file__).resolve()):
            head = "\n".join(p.read_text(encoding="utf-8").splitlines()[:4])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {p.name}")

        for p in (LICENSE_INVENTORY_PY, PHONE_LINK_PY):
            roots = _imported_roots(p)
            self.assertEqual(roots & (FORBIDDEN_REMOTE_NET_MODULES | {"socket"}), set(), f"net import in {p.name}")

        pi_roots = _imported_roots(PRIVACY_INDICATORS_PY)
        self.assertEqual(pi_roots & FORBIDDEN_REMOTE_NET_MODULES, set())
        pi_src = PRIVACY_INDICATORS_PY.read_text(encoding="utf-8")
        for forbidden_tok in ("AF_INET", "AF_INET6", "create_connection", "getaddrinfo"):
            self.assertNotIn(forbidden_tok, pi_src)

        sec_json = (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes()
        sh_json = (REPO_ROOT / "shell" / "native" / "src" / "json.rs").read_bytes()
        self.assertEqual(sec_json, sh_json, "security and shell json.rs diverged")

        for runtime_name in ("wcos_dbus.py", "engine_worker.py"):
            rt_imports = _imported_roots(SCANNER_DIR / runtime_name)
            for mod_name in ("license_inventory", "phone_link", "privacy_indicators"):
                self.assertNotIn(mod_name, rt_imports)

    def test_license_inventory_fail_closed_negative_and_redaction_contract(self) -> None:
        # SPDX expression validator fails closed on forbidden / unapproved / weak-copyleft-AND expressions.
        for bad_expr in (
            "",
            "   ",
            "GPL-3.0-only",
            "AGPL-3.0-or-later",
            "SSPL-1.0",
            "PROPRIETARY",
            "Unknown-License-1.0",
            "Apache-2.0 WITH Bad-Exception",
            "LGPL-2.1-only",
            "MIT AND LGPL-2.1-only",
        ):
            ok, _ = li.validate_spdx_expression(bad_expr)
            self.assertFalse(ok, f"expected SPDX rejection for {bad_expr!r}")

        with tempfile.TemporaryDirectory(prefix="wcos-li-neg-") as td:
            root = Path(td)
            fake_repo = root / "repo"
            sec_v = fake_repo / "security" / "rust-verifier" / "vendor"
            sh_v = fake_repo / "shell" / "native" / "vendor"
            sec_v.mkdir(parents=True)
            sh_v.mkdir(parents=True)

            # Crate with symlinked license-file (must fail closed).
            c_sym = sec_v / "symcrate-0.1.0"
            c_sym.mkdir()
            (c_sym / "REAL_LIC").write_text("MIT\n", encoding="utf-8")
            (c_sym / "LIC_LINK").symlink_to(c_sym / "REAL_LIC")
            (c_sym / "Cargo.toml").write_text(
                '[package]\nname = "symcrate"\nversion = "0.1.0"\nlicense-file = "LIC_LINK"\n',
                encoding="utf-8",
            )
            # Crate with malformed TOML.
            c_bad = sec_v / "badtoml-0.1.0"
            c_bad.mkdir()
            (c_bad / "Cargo.toml").write_bytes(b"[package\nname = \xff\xfe")
            # Crate with forbidden GPL license.
            c_gpl = sh_v / "gplcrate-0.1.0"
            c_gpl.mkdir()
            (c_gpl / "Cargo.toml").write_text(
                '[package]\nname = "gplcrate"\nversion = "0.1.0"\nlicense = "GPL-3.0-only"\n',
                encoding="utf-8",
            )
            # Symlinked crate dir.
            (sh_v / "symdir-0.1.0").symlink_to(c_gpl)

            p_fail = _run_cli(LICENSE_INVENTORY_PY, ["--repo-root", str(fake_repo), "--json"])
            self.assertEqual(p_fail.returncode, 1)
            doc_fail = json.loads(p_fail.stdout)
            self.assertFalse(doc_fail["passed"])
            v_findings = "\n".join(doc_fail["checks"]["vendored_crates"]["findings"])
            self.assertIn("symlink refused for license-file", v_findings)
            self.assertIn("invalid Cargo.toml", v_findings)
            self.assertIn("forbidden vendored crate license", v_findings)

            # Unsafe --repo-root and --out fail closed (rc=2, zero sentinel mutation).
            sentinel = root / "sentinel.json"
            sentinel.write_text("UNTOUCHED\n", encoding="utf-8")
            sym_out = root / "sym_out.json"
            sym_out.symlink_to(sentinel)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir(mode=0o500)
            try:
                for bad_rr in (
                    str(root / ".." / "escape"),
                    "/proc/self",
                    "/dev/null",
                    "/sys/kernel",
                    "   ",
                    str(root / "bad\x04root"),
                ):
                    self.assertEqual(_run_cli(LICENSE_INVENTORY_PY, ["--repo-root", bad_rr]).returncode, 2)

                for bad_out in (
                    str(sym_out),
                    str(fake_repo),
                    str(ro_dir / "inv.json"),
                    str(root / ".." / "escape.json"),
                    "/proc/self/fd/1",
                    "/dev/null",
                    "   ",
                    str(root / "bad\x02.json"),
                ):
                    p_bo = _run_cli(LICENSE_INVENTORY_PY, ["--repo-root", str(REPO_ROOT), "--out", bad_out])
                    self.assertEqual(p_bo.returncode, 2, f"expected rc=2 for --out={bad_out!r}")
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED\n")
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Stderr user-path scrubbing.
            fake_user = "fiona" + "lic"
            for raw_p in ("/home/" + fake_user + "/../repo", "C:\\" + "Users\\" + fake_user + "\\..\\repo"):
                pr = _run_cli(LICENSE_INVENTORY_PY, ["--repo-root", raw_p])
                self.assertEqual(pr.returncode, 2)
                self.assertNotIn(fake_user, pr.stderr)

            # Clean real-repo baseline with temp 0600 --out.
            out_ok = root / "inv_ok.json"
            p_ok = _run_cli(LICENSE_INVENTORY_PY, ["--repo-root", str(REPO_ROOT), "--out", str(out_ok)])
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertEqual(stat.S_IMODE(out_ok.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in root.glob(".wcos-licinv-*.tmp")], [])
            self.assertTrue(json.loads(out_ok.read_text(encoding="utf-8"))["passed"])

    def test_phone_link_fail_closed_negative_and_redaction_contract(self) -> None:
        # Fail-closed defaults & LAN-only bind validation.
        st0 = pl.default_state(now_unix=1_700_000_000)
        self.assertFalse(st0["enabled"])
        self.assertFalse(st0["telemetry_enabled"])
        self.assertFalse(st0["cloud_relay_enabled"])
        self.assertEqual(st0["tls_min_version"], "TLSv1.3")
        for bad_ip in ("0.0.0.0", "::", "127.0.0.1", "::1", "8.8.8.8", "224.0.0.1", "2001:4860:4860::8888", "not-an-ip"):
            self.assertFalse(pl.is_lan_only_address(bad_ip), f"must reject {bad_ip}")
        for good_ip in ("192.168.1.50", "10.0.0.5", "172.16.4.2", "fe80::1", "fd12:3456:789a::1"):
            self.assertTrue(pl.is_lan_only_address(good_ip), f"must accept {good_ip}")

        # Pairing aborts and clears pending_pairing on wrong PIN / expired / bad fingerprint.
        pl.enable_service(st0, bind_address="192.168.1.50", now_unix=1_700_000_000)
        sess = pl.start_pairing_session(st0, ttl_secs=60, now_unix=1_700_000_000)
        with self.assertRaises(PermissionError):
            pl.complete_pairing(
                st0,
                session_id=sess["session_id"],
                confirmed_pin="000000" if sess["sas_pin"] != "000000" else "999999",
                device_name="Phone",
                peer_pubkey_sha256="a" * 64,
                now_unix=1_700_000_010,
            )
        self.assertIsNone(st0["pending_pairing"])

        with tempfile.TemporaryDirectory(prefix="wcos-pl-neg-") as td:
            root = Path(td)
            state_f = root / "state.json"

            # Malformed, truncated, invalid UTF-8, duplicate-key, NaN, Infinity, wrong-schema, oversized, mode-0000 state files fail closed (rc=2).
            for raw_b in (
                b'{"schema":"wcos-phone-link-v1"',
                b"\xff\xfe\xfd",
                b'{"schema":"wcos-phone-link-v1","schema":"dup"}',
                b'{"schema":"wcos-phone-link-v1","updated_unix":NaN}',
                b'{"schema":"wcos-phone-link-v1","updated_unix":Infinity}',
                b"[]",
                b'{"schema":"wrong"}',
                b" " * (1024 * 1024 + 64),
            ):
                state_f.write_bytes(raw_b)
                p = _run_cli(PHONE_LINK_PY, ["--state", str(state_f), "status"])
                self.assertEqual(p.returncode, 2, f"expected rc=2 for {raw_b[:32]!r}")
                self.assertNotIn("Traceback", p.stderr)

            state_f.write_text(json.dumps(pl.default_state()), encoding="utf-8")
            os.chmod(state_f, 0o000)
            try:
                self.assertEqual(_run_cli(PHONE_LINK_PY, ["--state", str(state_f), "status"]).returncode, 2)
            finally:
                os.chmod(state_f, 0o600)

            # Unknown --device on set-cap and unpair fails closed cleanly (rc=2, zero KeyError traceback).
            for cmd_args in (
                ["set-cap", "--device", "phone-unknown", "--cap", "notifications", "--allow", "true"],
                ["unpair", "--device", "phone-unknown"],
                ["pair-start"],  # disabled by default
                ["enable", "--bind", "0.0.0.0"],
                ["enable", "--bind", "8.8.8.8"],
            ):
                p = _run_cli(PHONE_LINK_PY, ["--state", str(state_f), *cmd_args])
                self.assertEqual(p.returncode, 2, f"expected rc=2 for {cmd_args!r}, stderr={p.stderr!r}")
                self.assertNotIn("Traceback", p.stderr)

            # Unsafe --state paths fail closed (rc=2) with zero sentinel mutation.
            sentinel = root / "sentinel.json"
            sentinel.write_text("UNTOUCHED\n", encoding="utf-8")
            sym_st = root / "sym_state.json"
            sym_st.symlink_to(sentinel)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir(mode=0o500)
            try:
                for bad_sp in (
                    str(sym_st),
                    str(ro_dir / "state.json"),
                    str(root),
                    str(root / ".." / "escape.json"),
                    "/proc/self/fd/1",
                    "/dev/null",
                    "/sys/kernel",
                    "   ",
                    str(root / "bad\x01.json"),
                ):
                    p = _run_cli(PHONE_LINK_PY, ["--state", bad_sp, "enable", "--bind", "192.168.1.50"])
                    self.assertEqual(p.returncode, 2, f"expected rc=2 for --state={bad_sp!r}")
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED\n")
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Stderr user-path scrubbing.
            fake_user = "greg" + "plink"
            for raw_p in ("/home/" + fake_user + "/../s.json", "C:\\" + "Users\\" + fake_user + "\\..\\s.json"):
                pr = _run_cli(PHONE_LINK_PY, ["--state", raw_p, "status"])
                self.assertEqual(pr.returncode, 2)
                self.assertNotIn(fake_user, pr.stderr)

            # Clean CLI roundtrip: enable -> pair-start -> disable writes 0600 state with zero .tmp residue.
            clean_st = root / "clean_state.json"
            self.assertEqual(_run_cli(PHONE_LINK_PY, ["--state", str(clean_st), "enable", "--bind", "192.168.1.50"]).returncode, 0)
            self.assertEqual(_run_cli(PHONE_LINK_PY, ["--state", str(clean_st), "pair-start"]).returncode, 0)
            self.assertEqual(_run_cli(PHONE_LINK_PY, ["--state", str(clean_st), "disable"]).returncode, 0)
            self.assertEqual(stat.S_IMODE(clean_st.stat().st_mode), 0o600)
            self.assertEqual([p.name for p in root.glob(".wcos-plink-*.tmp")], [])

    def test_privacy_indicators_fail_closed_negative_and_redaction_contract(self) -> None:
        # Label redaction scrubs email, IPv4, POSIX/Windows user paths, synthetic tokens, and control chars.
        fake_user = "helen" + "priv"
        fake_tok = "ghp_" + "A1b2C3d4E5f6G7h8"
        lbl = pi.sanitize_app_label(
            f"app {fake_tok} alice@example.com 10.20.30.40 /home/{fake_user}/x C:\\" + f"Users\\{fake_user}\\y\x00\x07"
        )
        for leaked in (fake_user, fake_tok, "alice@example.com", "10.20.30.40", "\x00", "\x07"):
            self.assertNotIn(leaked, lbl)

        # parse_pipewire_dump fails closed to degraded on malformed/truncated/dup-key/NaN/Infinity/non-list/oversized.
        for bad_raw in (
            b"[",
            b"\xff\xfe",
            b'[{"a":1,"a":2}]',
            b'[{"a":NaN}]',
            b'[{"a":Infinity}]',
            b"{}",
            b" " * (pi.MAX_PW_DUMP_BYTES + 1),
        ):
            res = pi.parse_pipewire_dump(bad_raw)
            self.assertEqual(res.status, "degraded")

        # Bool pid: true must not become pid=True.
        pw_bool_pid = json.dumps(
            [
                {
                    "type": "PipeWire:Interface:Node",
                    "info": {
                        "state": "running",
                        "props": {
                            "media.class": "Stream/Input/Audio",
                            "application.name": "VoiceApp",
                            "application.process.binary": "/usr/bin/voice",
                            "application.process.id": True,
                        },
                    },
                }
            ]
        ).encode("utf-8")
        res_bp = pi.parse_pipewire_dump(pw_bool_pid)
        self.assertEqual(res_bp.status, "ok")
        self.assertEqual(len(res_bp.sessions), 1)
        self.assertIsNone(res_bp.sessions[0].pid)

        with tempfile.TemporaryDirectory(prefix="wcos-pi-neg-") as td:
            root = Path(td)
            portal_dir = root / "portal"
            portal_dir.mkdir(mode=0o700)
            # Malformed portal JSON + unknown channel + bool pid.
            (portal_dir / "01_bad.json").write_bytes(b'{"active":true,"active":false}')
            (portal_dir / "02_nan.json").write_bytes(b'{"active":true,"channel":"camera","pid":NaN}')
            (portal_dir / "03_chan.json").write_text('{"active":true,"channel":"gps"}', encoding="utf-8")
            (portal_dir / "04_ok.json").write_text(
                '{"active":true,"channel":"screen_capture","app_name":"Cast","binary":"cast","pid":true}',
                encoding="utf-8",
            )
            pr_p = pi.probe_portal_sessions(portal_dir)
            self.assertEqual(pr_p.status, "degraded")
            self.assertEqual(len(pr_p.sessions), 1)
            self.assertIsNone(pr_p.sessions[0].pid)

            # Unsafe --out and --socket fail closed with zero sentinel mutation.
            sentinel = root / "sentinel.json"
            sentinel.write_text("UNTOUCHED\n", encoding="utf-8")
            sym_out = root / "sym_out.json"
            sym_out.symlink_to(sentinel)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir(mode=0o500)
            pw_ok = root / "pw_ok.json"
            pw_ok.write_text("[]", encoding="utf-8")
            try:
                for bad_out in (
                    str(sym_out),
                    str(portal_dir),
                    str(ro_dir / "snap.json"),
                    str(root / ".." / "escape.json"),
                    "/proc/self/fd/1",
                    "/dev/null",
                    "   ",
                    str(root / "bad\x03.json"),
                ):
                    p = _run_cli(PRIVACY_INDICATORS_PY, ["snapshot", "--pw-dump", str(pw_ok), "--out", bad_out])
                    self.assertEqual(p.returncode, 2, f"expected rc=2 for --out={bad_out!r}")

                # serve_unix_snapshot refuses non-socket existing file, symlink, traversal, /dev.
                with self.assertRaises(ValueError):
                    pi.serve_unix_snapshot(sentinel, pi.build_snapshot(pi.ProbeResult(), pi.ProbeResult()))
                with self.assertRaises(ValueError):
                    pi.serve_unix_snapshot(sym_out, pi.build_snapshot(pi.ProbeResult(), pi.ProbeResult()))
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED\n")
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # validate CLI fails closed (rc=2) on corrupt/unsafe files and (rc=1) on semantic/bool-type violations.
            snap_f = root / "snap.json"
            for raw_b in (b"{", b"\xff\xfe", b'{"a":1,"a":2}', b'{"schema_version":NaN}'):
                snap_f.write_bytes(raw_b)
                self.assertEqual(_run_cli(PRIVACY_INDICATORS_PY, ["validate", str(snap_f)]).returncode, 2)

            base_snap = pi.build_snapshot(pi.ProbeResult(), pi.ProbeResult(), timestamp_unix=1_700_000_000)
            bad_snaps = [
                [],
                dict(base_snap, schema="wrong"),
                dict(base_snap, schema_version=True),
                dict(base_snap, telemetry_enabled=True),
                dict(base_snap, status="unknown"),
                {
                    **base_snap,
                    "indicators": {
                        **base_snap["indicators"],
                        "microphone": {"active": False, "count": False, "sessions": []},
                    },
                },
            ]
            for bs in bad_snaps:
                snap_f.write_text(json.dumps(bs), encoding="utf-8")
                pv = _run_cli(PRIVACY_INDICATORS_PY, ["validate", str(snap_f)])
                self.assertEqual(pv.returncode, 1, f"expected rc=1 for {bs!r}")
                self.assertNotIn("Traceback", pv.stderr)

            # Stderr user-path scrubbing (including case-insensitive /users/).
            for raw_p in ("/users/" + fake_user + "/../s.json", "c:\\" + "users\\" + fake_user + "\\..\\s.json"):
                pr = _run_cli(PRIVACY_INDICATORS_PY, ["validate", raw_p])
                self.assertEqual(pr.returncode, 2)
                self.assertNotIn(fake_user, pr.stderr)

            # Clean offline snapshot -> validate roundtrip.
            clean_portal = root / "clean_portal"
            clean_portal.mkdir(mode=0o700)
            out_snap = root / "clean_snap.json"
            p_s = _run_cli(
                PRIVACY_INDICATORS_PY,
                ["snapshot", "--pw-dump", str(pw_ok), "--portal-dir", str(clean_portal), "--out", str(out_snap)],
            )
            self.assertEqual(p_s.returncode, 0, p_s.stderr)
            self.assertEqual(stat.S_IMODE(out_snap.stat().st_mode), 0o640)
            self.assertEqual([p.name for p in root.glob(".wcos-priv-*.tmp")], [])
            p_v = _run_cli(PRIVACY_INDICATORS_PY, ["validate", str(out_snap)])
            self.assertEqual(p_v.returncode, 0, p_v.stderr)
            self.assertEqual(p_v.stdout.strip(), "OK")


if __name__ == "__main__":
    unittest.main()
