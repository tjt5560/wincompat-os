#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Host-only unit and contract tests for:
  - security/firewall/guest/phase1-units/etc/systemd/system/wcos-phase1-fw.service
  - security/rust-verifier/fuzz/fuzz_targets/fuzz_manifest.rs
  - security/scanner-proto/guest_desktop_status/guest_desktop_status.py
  - security/scanner-proto/guest_phase4_exits/guest_phase4_exits.py

Host-only, zero network, no QEMU.
"""
from __future__ import annotations

import ast
import configparser
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import types
import unittest
from typing import Any

REPO = pathlib.Path(__file__).resolve().parents[3]
FW_SERVICE = REPO / "security/firewall/guest/phase1-units/etc/systemd/system/wcos-phase1-fw.service"
FW_SCRIPT = REPO / "security/firewall/guest/phase1-units/usr/local/sbin/wcos-phase1-fw"
FUZZ_MANIFEST_RS = REPO / "security/rust-verifier/fuzz/fuzz_targets/fuzz_manifest.rs"
GUEST_DESKTOP_STATUS = REPO / "security/scanner-proto/guest_desktop_status/guest_desktop_status.py"
GUEST_PHASE4_EXITS = REPO / "security/scanner-proto/guest_phase4_exits/guest_phase4_exits.py"
SCANNER_PROTO = REPO / "security/scanner-proto"

FORBIDDEN_NET_MODULES = frozenset({
    "aiohttp",
    "ftplib",
    "http",
    "httpx",
    "requests",
    "smtplib",
    "socket",
    "urllib",
    "urllib3",
})


def _load_module(name: str, path: pathlib.Path) -> types.ModuleType:
    prev_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load {path}")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = prev_dont_write


class _FakeVariant:
    def __init__(self, signature: str, value: Any) -> None:
        self.signature = signature
        self.value = value


class Phase1FwUnitFuzzManifestAndGuestVerifiersContractTests(unittest.TestCase):
    def test_wcos_phase1_fw_service_and_script_contract(self) -> None:
        unit_text = FW_SERVICE.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", unit_text)

        cfg = configparser.ConfigParser(interpolation=None)
        cfg.optionxform = str  # preserve systemd key casing
        cfg.read_string(unit_text)

        self.assertTrue(cfg.has_section("Unit"))
        self.assertTrue(cfg.has_section("Service"))

        after_tokens = set(cfg.get("Unit", "After").split())
        for req in ("wcos-firewall.service", "boot-complete.target", "systemd-bless-boot.service"):
            self.assertIn(req, after_tokens)
        self.assertEqual(cfg.get("Unit", "Before"), "wcos-selftest.service")

        self.assertEqual(cfg.get("Service", "Type"), "oneshot")
        self.assertEqual(cfg.get("Service", "ExecStart"), "/usr/local/sbin/wcos-phase1-fw")
        self.assertEqual(cfg.get("Service", "StandardOutput"), "journal+console")
        self.assertEqual(cfg.get("Service", "StandardError"), "journal+console")
        self.assertEqual(int(cfg.get("Service", "TimeoutStartSec")), 300)

        self.assertTrue(FW_SCRIPT.is_file(), f"missing {FW_SCRIPT}")
        script_text = FW_SCRIPT.read_text(encoding="utf-8")
        cp = subprocess.run(
            ["sh", "-n", str(FW_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(cp.returncode, 0, f"sh -n failed: {cp.stderr}")

        for token in (
            "PHASE1-FW-GUEST:",
            "in:default-drop",
            "inbound dropped PASS",
            "inbound dropped FAIL",
            "outbound ok PASS",
            "outbound ok FAIL",
            "banner=ok",
            "10.0.2.2",
            "DONE",
        ):
            self.assertIn(token, script_text)

    def test_fuzz_manifest_rust_target_contract(self) -> None:
        src = FUZZ_MANIFEST_RS.read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MPL-2.0", src)
        self.assertIn("#![no_main]", src)
        self.assertIn("fuzz_target!(|data: &[u8]|", src)
        self.assertNotIn("unsafe {", src)
        self.assertNotIn("std::net", src)

        # Layer 1, Layer 2, Layer 3 invariants mirroring fuzz_manifest.py
        for token in (
            "parse_manifest(data)",
            "parse_sig_file(data)",
            "parse_key_file(data)",
            "json::parse(text)",
            "base64::decode_canonical(data)",
            "verify_and_parse(data, &fx.sig, &fx.keys)",
            'b"deadbeefdeadbeef"',
            "verify_and_parse(&m2, &s, &fx.keys)",
            "MAX_MANIFEST",
            "MAX_SEQUENCE",
            "MAX_VALIDITY",
            "MAX_FILES",
            "MAX_FILE_SIZE",
            "MAX_TOTAL",
            "is_allowed_path",
            '"hashes.json"',
            '"rules/"',
            "DOMAIN",
            "SIG_MAGIC",
            "SigningKey::from_bytes",
        ):
            self.assertIn(token, src)

    def test_guest_desktop_status_unit_and_fail_closed_contract(self) -> None:
        mod = _load_module("wcos_guest_desktop_status_under_test", GUEST_DESKTOP_STATUS)

        self.assertEqual(
            mod.REQUIRED_CHECKS,
            (
                "L16_state_dir_and_clean_record",
                "A8_real_accounts_wcos_user_and_wcos_app",
                "A7_refused_caller_does_not_activate_stopped_broker",
                "L7_app_scope_groups_eight_detections",
                "L11_restart_persists_detections_and_record_perms",
            ),
        )
        eicar = mod.make_eicar_bytes()
        self.assertEqual(len(eicar), 68)
        self.assertTrue(eicar.startswith(b"X5O!"))
        # Must construct EICAR at runtime, never commit raw string
        raw_src = GUEST_DESKTOP_STATUS.read_text(encoding="utf-8")
        self.assertNotIn(eicar.decode("ascii"), raw_src)
        self.assertIn("DESKTOP-STATUS: SUMMARY", raw_src)
        self.assertIn("AccessDenied", raw_src)

        # unwrap_variant handles nested Variant objects, dicts, lists, tuples
        nested = {
            "a": _FakeVariant("s", "ok"),
            "b": [_FakeVariant("u", 8), (_FakeVariant("b", False),)],
        }
        self.assertEqual(mod.unwrap_variant(nested), {"a": "ok", "b": [8, [False]]})

        # Pre-scan engine state validation
        self.assertTrue(mod.is_valid_pre_scan_engine_state("starting"))
        self.assertTrue(mod.is_valid_pre_scan_engine_state("ready"))
        self.assertFalse(mod.is_valid_pre_scan_engine_state("failed"))
        self.assertFalse(mod.is_valid_pre_scan_engine_state("stopped"))
        self.assertFalse(mod.is_valid_pre_scan_engine_state(None))

        # setpriv command construction
        cmd = mod.build_setpriv_cmd("root", "print(1)", "arg1")
        self.assertEqual(
            cmd,
            ["setpriv", "--reuid=0", "--regid=0", "--init-groups", "/usr/bin/python3", "-B", "-c", "print(1)", "arg1"],
        )

        # check_state_dir_stat and check_record_file_stat fail closed on wrong type/mode/owner/symlink
        uid = os.getuid()
        gid = os.getgid()
        with tempfile.TemporaryDirectory(prefix="wcos-gds-test-") as td:
            root = pathlib.Path(td)
            state_dir = root / "state"
            state_dir.mkdir(mode=0o700)
            os.chmod(state_dir, 0o700)
            ok, _ = mod.check_state_dir_stat(state_dir, expect_uid=uid, expect_gid=gid)
            self.assertTrue(ok)

            # Wrong mode -> fail
            os.chmod(state_dir, 0o755)
            ok, msg = mod.check_state_dir_stat(state_dir, expect_uid=uid, expect_gid=gid)
            self.assertFalse(ok)
            self.assertIn("mode=", msg)
            os.chmod(state_dir, 0o700)

            # Wrong owner -> fail
            ok, msg = mod.check_state_dir_stat(state_dir, expect_uid=uid + 1, expect_gid=gid)
            self.assertFalse(ok)
            self.assertIn("owner=", msg)

            # Symlink -> fail
            sym_dir = root / "state-link"
            sym_dir.symlink_to(state_dir)
            ok, msg = mod.check_state_dir_stat(sym_dir, expect_uid=uid, expect_gid=gid)
            self.assertFalse(ok)
            self.assertIn("symlink", msg)

            # Missing -> fail
            ok, _ = mod.check_state_dir_stat(root / "missing", expect_uid=uid, expect_gid=gid)
            self.assertFalse(ok)

            # Record file checks
            rec = state_dir / "detections.json"
            rec.write_text("{}", encoding="utf-8")
            os.chmod(rec, 0o600)
            ok, _ = mod.check_record_file_stat(rec, expect_uid=uid, expect_gid=gid)
            self.assertTrue(ok)

            os.chmod(rec, 0o644)
            ok, msg = mod.check_record_file_stat(rec, expect_uid=uid, expect_gid=gid)
            self.assertFalse(ok)
            self.assertIn("mode=", msg)
            os.chmod(rec, 0o600)

            sym_rec = root / "rec-link"
            sym_rec.symlink_to(rec)
            ok, msg = mod.check_record_file_stat(sym_rec, expect_uid=uid, expect_gid=gid)
            self.assertFalse(ok)
            self.assertIn("symlink", msg)

            ok, msg = mod.check_record_file_stat(state_dir, expect_uid=uid, expect_gid=gid)
            self.assertFalse(ok)
            self.assertIn("not a regular file", msg)

        # evaluate_l7_status & evaluate_l11_status
        good_status = {
            "detection_record": "ok",
            "detections_total": 8,
            "detections_dropped": False,
            "detections": [{"app_id": "l7test", "count": 8}],
        }
        self.assertTrue(mod.evaluate_l7_status(good_status)[0])
        self.assertFalse(mod.evaluate_l7_status({**good_status, "detection_record": "degraded"})[0])
        self.assertFalse(mod.evaluate_l7_status({**good_status, "detections_total": 7})[0])
        self.assertFalse(mod.evaluate_l7_status({**good_status, "detections_dropped": True})[0])
        self.assertFalse(mod.evaluate_l7_status({**good_status, "detections": []})[0])
        self.assertFalse(
            mod.evaluate_l7_status({**good_status, "detections": [{"app_id": "forged-client-id"}]})[0]
        )

        self.assertTrue(mod.evaluate_l11_status(good_status, dict(good_status))[0])
        self.assertFalse(
            mod.evaluate_l11_status(good_status, {**good_status, "detection_record": "unavailable"})[0]
        )
        self.assertFalse(
            mod.evaluate_l11_status(good_status, {**good_status, "detections_total": 0})[0]
        )

    def test_guest_phase4_exits_unit_and_fail_closed_contract(self) -> None:
        mod = _load_module("wcos_guest_phase4_exits_under_test", GUEST_PHASE4_EXITS)

        self.assertEqual(len(mod.REQUIRED_CHECKS), 7)
        for check_name in (
            "exit2_dbus_broker_and_status",
            "exit2_cli_clean_and_eicar",
            "exit2_scan_hook_clean_and_eicar",
            "exit4_worker_unprivileged_and_seccomp",
            "exit1_worker_crash_fail_closed",
            "exit1_bad_rules_fail_closed",
            "exit1_ipc_loss_fail_closed",
        ):
            self.assertIn(check_name, mod.REQUIRED_CHECKS)

        eicar = mod.make_eicar_bytes()
        self.assertEqual(len(eicar), 68)
        raw_src = GUEST_PHASE4_EXITS.read_text(encoding="utf-8")
        self.assertNotIn(eicar.decode("ascii"), raw_src)
        self.assertIn("PHASE4-EXITS: SUMMARY", raw_src)
        self.assertIn("sys.exit(126)", raw_src)
        self.assertIn('"mask", "--runtime", BROKER_UNIT', raw_src)

        # parse_proc_status: valid hardened worker vs every individual violation
        good_proc = (
            "Name:\tpython3\n"
            "Uid:\t998\t998\t998\t998\n"
            "Gid:\t998\t998\t998\t998\n"
            "NoNewPrivs:\t1\n"
            "Seccomp:\t2\n"
            "CapEff:\t0000000000000000\n"
        )
        res = mod.parse_proc_status(good_proc)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["reasons"], [])

        for bad_label, bad_proc in (
            ("root_uid", good_proc.replace("Uid:\t998\t998\t998\t998", "Uid:\t0\t0\t0\t0")),
            ("root_gid", good_proc.replace("Gid:\t998\t998\t998\t998", "Gid:\t0\t0\t0\t0")),
            ("no_new_privs_off", good_proc.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")),
            ("seccomp_off", good_proc.replace("Seccomp:\t2", "Seccomp:\t0")),
            ("nonzero_capeff", good_proc.replace("0000000000000000", "0000000000000001")),
        ):
            bad_res = mod.parse_proc_status(bad_proc)
            self.assertFalse(bad_res["ok"], f"{bad_label} should fail closed")
            self.assertTrue(bad_res["reasons"], f"{bad_label} should report a reason")

        # parse_status_reply
        self.assertEqual(
            mod.parse_status_reply({"engine": "ready", "defs_version": "2026.12.24"}),
            (True, "ready", "2026.12.24"),
        )
        self.assertFalse(mod.parse_status_reply({"engine": "starting", "defs_version": "2026.12.24"})[0])
        self.assertFalse(mod.parse_status_reply({"engine": "ready", "defs_version": "   "})[0])
        self.assertFalse(mod.parse_status_reply({})[0])

        # unwrap_variant & build_scan_cli_cmd
        self.assertEqual(
            mod.unwrap_variant({"verdict": _FakeVariant("s", "malicious")}),
            {"verdict": "malicious"},
        )
        cli_cmd = mod.build_scan_cli_cmd(
            pathlib.Path("/tmp/sample.bin"),
            scan_cli=SCANNER_PROTO / "wcos_scan.py",
            rules_dir=SCANNER_PROTO / "rules",
        )
        self.assertEqual(cli_cmd[:2], [sys.executable, "-B"])
        self.assertIn("scan", cli_cmd)
        self.assertIn("--json", cli_cmd)
        self.assertEqual(cli_cmd[-1], "/tmp/sample.bin")

        # check_bad_rules_fail_closed must fail closed against local scanner-proto
        prev_dont_write = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        try:
            ok_bad, detail_bad = mod.check_bad_rules_fail_closed(SCANNER_PROTO)
        finally:
            sys.dont_write_bytecode = prev_dont_write
        self.assertTrue(ok_bad, f"bad rules must fail closed: {detail_bad}")

    def test_zero_network_ast_and_spdx(self) -> None:
        py_files = [
            pathlib.Path(__file__).resolve(),
            GUEST_DESKTOP_STATUS,
            GUEST_PHASE4_EXITS,
        ]
        for py_file in py_files:
            src = py_file.read_text(encoding="utf-8")
            self.assertIn("SPDX-License-Identifier:", src, f"missing SPDX in {py_file}")
            tree = ast.parse(src, filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{py_file} imports {alias.name}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".", 1)[0]
                    self.assertNotIn(top, FORBIDDEN_NET_MODULES, f"{py_file} imports from {node.module}")


if __name__ == "__main__":
    unittest.main()
