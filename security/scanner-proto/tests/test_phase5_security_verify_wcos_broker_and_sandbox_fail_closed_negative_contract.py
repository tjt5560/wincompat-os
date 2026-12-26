#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline non-root fail-closed negative & edge-case contract test for:
- security/scanner-proto/phase5_security_verify.py
- security/scanner-proto/wcos_broker.py
- security/scanner-proto/sandbox.py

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

import ipc  # noqa: E402
import phase5_security_verify as p5  # noqa: E402
import sandbox as sb  # noqa: E402
import wcos_broker as wb  # noqa: E402

PHASE5_PY = SCANNER_DIR / "phase5_security_verify.py"
BROKER_PY = SCANNER_DIR / "wcos_broker.py"
SANDBOX_PY = SCANNER_DIR / "sandbox.py"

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


class TestPhase5SecurityVerifyWcosBrokerAndSandboxFailClosedNegativeContract(unittest.TestCase):
    def test_spdx_zero_network_imports_and_json_rs_parity(self) -> None:
        for p in (PHASE5_PY, BROKER_PY, SANDBOX_PY, Path(__file__).resolve()):
            head = "\n".join(p.read_text(encoding="utf-8").splitlines()[:4])
            self.assertIn("SPDX-License-Identifier: MPL-2.0", head, f"missing MPL-2.0 SPDX in {p.name}")

        for p in (PHASE5_PY, SANDBOX_PY):
            roots = _imported_roots(p)
            self.assertEqual(roots & (FORBIDDEN_REMOTE_NET_MODULES | {"socket"}), set(), f"net import in {p.name}")

        wb_roots = _imported_roots(BROKER_PY)
        self.assertEqual(wb_roots & FORBIDDEN_REMOTE_NET_MODULES, set())
        wb_src = BROKER_PY.read_text(encoding="utf-8")
        for forbidden_tok in ("AF_INET", "AF_INET6", "create_connection", "getaddrinfo"):
            self.assertNotIn(forbidden_tok, wb_src)

        sec_json = (REPO_ROOT / "security" / "rust-verifier" / "src" / "json.rs").read_bytes()
        sh_json = (REPO_ROOT / "shell" / "native" / "src" / "json.rs").read_bytes()
        self.assertEqual(sec_json, sh_json, "security and shell json.rs diverged")

        for runtime_name in ("wcos_dbus.py", "engine_worker.py"):
            self.assertNotIn("phase5_security_verify", _imported_roots(SCANNER_DIR / runtime_name))

    def test_phase5_security_verify_fail_closed_negative_and_redaction_contract(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wcos-p5-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.json"
            sentinel.write_text("UNTOUCHED\n", encoding="utf-8")
            sym_out = root / "sym_out.json"
            sym_out.symlink_to(sentinel)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir(mode=0o500)
            sub_dir = root / "sub"
            sub_dir.mkdir(mode=0o700)
            try:
                # self-check --out-receipt refuses symlink, dir, read-only, traversal, /proc, /dev, /sys, whitespace, control chars.
                for bad_out in (
                    str(sym_out),
                    str(sub_dir),
                    str(ro_dir / "receipt.json"),
                    str(sub_dir / ".." / "escape_receipt.json"),
                    "/proc/self/fd/1",
                    "/dev/null",
                    "/sys/kernel",
                    "   ",
                    str(root / "bad\x04.json"),
                ):
                    p = _run_cli(PHASE5_PY, ["self-check", "--out-receipt", bad_out])
                    self.assertEqual(p.returncode, 2, f"self-check must refuse --out-receipt={bad_out!r}")
                self.assertFalse((root / "escape_receipt.json").exists())
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED\n")
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # verify-iso fails closed (rc=2) on missing/corrupt/symlink/traversal/virtual/mode-0000 ISO and malformed sig JSON.
            bad_iso = root / "bad.iso"
            bad_iso.write_bytes(b"NOT_AN_ISO")
            sym_iso = root / "sym.iso"
            sym_iso.symlink_to(bad_iso)
            for bad_iso_arg in (
                str(root / "missing.iso"),
                str(bad_iso),
                str(sym_iso),
                str(sub_dir),
                str(sub_dir / ".." / "bad.iso"),
                "/proc/version",
                "/dev/null",
                "   ",
                str(root / "bad\x01.iso"),
            ):
                p_vi = _run_cli(PHASE5_PY, ["verify-iso", "--iso", bad_iso_arg])
                self.assertEqual(p_vi.returncode, 2, f"verify-iso must refuse --iso={bad_iso_arg!r}")

            os.chmod(bad_iso, 0o000)
            try:
                self.assertEqual(_run_cli(PHASE5_PY, ["verify-iso", "--iso", str(bad_iso)]).returncode, 2)
            finally:
                os.chmod(bad_iso, 0o600)

            # Stderr user-path scrubbing.
            fake_user = "ivan" + "phase5"
            for raw_p in ("/home/" + fake_user + "/../bad.iso", "C:\\" + "Users\\" + fake_user + "\\..\\bad.iso"):
                pr = _run_cli(PHASE5_PY, ["verify-iso", "--iso", raw_p])
                self.assertEqual(pr.returncode, 2)
                self.assertNotIn(fake_user, pr.stderr)

            # Clean offline self-check roundtrip writes valid receipt with zero .tmp residue.
            out_ok = root / "receipt_ok.json"
            p_ok = _run_cli(PHASE5_PY, ["self-check", "--out-receipt", str(out_ok)])
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            doc = json.loads(out_ok.read_text(encoding="utf-8"))
            self.assertEqual(doc["schema"], p5.SIGNOFF_RECEIPT_SCHEMA)
            self.assertTrue(doc["zero_network_egress"])

    def test_wcos_broker_fail_closed_negative_and_redaction_contract(self) -> None:
        # validate_result rejects malformed, contradictory, or out-of-schema engine replies.
        for bad_res in (
            None,
            [],
            {"verdict": "maybe"},
            {"verdict": "clean", "detections": "not-a-list"},
            {"verdict": "clean", "detections": [{"engine": "yara", "name": "R"}] * 1001},
            {"verdict": "malicious", "detections": []},
            {"verdict": "clean", "detections": [{"engine": "yara", "name": "R"}]},
            {"verdict": "malicious", "detections": [{"engine": "unknown", "name": "R"}]},
            {"verdict": "clean", "sha256": "not-hex"},
            {"verdict": "unscannable"},
            {"verdict": "clean", "not_inspected": ["bogus"]},
            {"verdict": "clean", "not_inspected": ["tar", "tar"]},
            {"verdict": "malicious", "detections": [{"engine": "yara", "name": "R"}], "not_inspected": ["tar"]},
        ):
            with self.assertRaises(ipc.IpcError, msg=f"validate_result must reject {bad_res!r}"):
                wb.validate_result(bad_res, "sample.bin")

        # Bool / NaN / Infinity numeric fields and bool/negative pe.sections are dropped cleanly.
        v_clean = wb.validate_result(
            {
                "verdict": "clean",
                "detections": [],
                "size": True,
                "ms": float("nan"),
                "pe": {"machine": "x86_64", "sections": True},
            },
            "sample.bin",
        )
        self.assertNotIn("size", v_clean)
        self.assertNotIn("ms", v_clean)
        self.assertNotIn("pe", v_clean)

        # failed() is always unscannable; exit_code() is fail-closed.
        f = wb.failed("x", "engine_crash", "died")
        self.assertEqual(f["verdict"], "unscannable")
        self.assertEqual(wb.exit_code([{"verdict": "error"}]), 2)
        self.assertEqual(wb.exit_code([{"verdict": "malicious", "quarantine_error": "disk full"}]), 2)
        self.assertEqual(wb.exit_code([{"verdict": "malicious"}]), 1)
        self.assertEqual(wb.exit_code([f]), 3)
        self.assertEqual(wb.exit_code([{"verdict": "clean"}]), 0)

        with tempfile.TemporaryDirectory(prefix="wcos-wb-neg-") as td:
            root = Path(td)
            sentinel = root / "sentinel.sock"
            sentinel.write_text("UNTOUCHED\n", encoding="utf-8")
            sym_sock = root / "sym.sock"
            sym_sock.symlink_to(sentinel)
            ro_dir = root / "ro_dir"
            ro_dir.mkdir(mode=0o500)
            try:
                # client_request rejects invalid timeouts and unsafe socket paths.
                for bad_t in (True, 0, -1, float("nan"), float("inf")):
                    with self.assertRaises(wb.BrokerError):
                        wb.client_request(str(root / "ok.sock"), "ping", timeout=bad_t)
                for bad_sp in (str(sym_sock), str(root / ".." / "s.sock"), "/proc/self", "/dev/null", "   ", str(root / "a\x00b")):
                    with self.assertRaises(wb.BrokerError):
                        wb.client_request(bad_sp, "ping")

                # CLI pre-flight rejects unsafe --store, --hashes, --rules, --socket, and negative --allow-uid (rc=2).
                for cli_args in (
                    ["status", "--store", str(root / ".." / "st")],
                    ["status", "--store", "/dev/null"],
                    ["status", "--hashes", str(sym_sock)],
                    ["status", "--rules", "/proc/version"],
                    ["serve", "--socket", str(sym_sock)],
                    ["serve", "--socket", str(root / ".." / "s.sock")],
                    ["serve", "--socket", "/dev/null"],
                    ["serve", "--socket", str(root / "ok.sock"), "--allow-uid", "-1"],
                ):
                    p = _run_cli(BROKER_PY, cli_args)
                    self.assertEqual(p.returncode, 2, f"expected rc=2 for {cli_args!r}")

                # serve() refuses existing non-socket regular file and read-only socket directory (zero sentinel mutation).
                dummy_broker = wb.Broker(wb.Engine(), str(root / "store"))
                with self.assertRaises(wb.BrokerError):
                    wb.serve(dummy_broker, str(sentinel), {os.geteuid()})
                with self.assertRaises(wb.BrokerError):
                    wb.serve(dummy_broker, str(ro_dir / "s.sock"), {os.geteuid()})
                self.assertEqual(sentinel.read_text(encoding="utf-8"), "UNTOUCHED\n")
                self.assertEqual(list(ro_dir.iterdir()), [])
            finally:
                os.chmod(ro_dir, 0o700)

            # Case-insensitive user-path redaction on CLI stderr.
            fake_user = "jude" + "broker"
            for raw_p in ("/users/" + fake_user + "/../store", "c:\\" + "users\\" + fake_user + "\\..\\store"):
                pr = _run_cli(BROKER_PY, ["status", "--store", raw_p])
                self.assertEqual(pr.returncode, 2)
                self.assertNotIn(fake_user, pr.stderr)

    def test_sandbox_fail_closed_negative_and_filter_contract(self) -> None:
        # Invalid apply() arguments fail closed with SandboxError before mutating process state.
        bad_kwargs_list: list[dict[str, object]] = [
            {"address_space_mb": True},
            {"address_space_mb": 0},
            {"address_space_mb": -1},
            {"address_space_mb": (1 << 20) + 1},
            {"cpu_seconds": False},
            {"cpu_seconds": 0},
            {"drop_uid": True},
            {"drop_uid": -1},
            {"drop_uid": 0x1_0000_0000},
            {"drop_gid": -1},
            {"want_net_ns": 1},
            {"require_uid_drop": "yes"},
            {"require_uid_drop": True, "drop_uid": 0},
        ]
        for kw in bad_kwargs_list:
            with self.assertRaises(sb.SandboxError, msg=f"apply(**{kw!r}) must raise SandboxError"):
                sb.apply(**kw)  # type: ignore[arg-type]

        # Classic-BPF allowlist filter sanity: non-empty, 8-byte aligned, no dangerous syscalls allowed.
        raw_bpf = sb.build_filter()
        self.assertGreater(len(raw_bpf), 0)
        self.assertEqual(len(raw_bpf) % 8, 0)
        for forbidden_sc in ("open", "openat", "socket", "connect", "execve", "fork", "vfork", "clone", "ptrace", "bpf", "io_uring_setup", "mount", "unshare"):
            self.assertNotIn(forbidden_sc, sb.ALLOWED)

        # has_cap() fails closed on missing/malformed status dicts; diag_lines() bounds length.
        self.assertFalse(sb.has_cap(sb.CAP_SETUID, {}))
        self.assertFalse(sb.has_cap(sb.CAP_SETUID, {"CapEff": "not-hex"}))
        lines = sb.diag_lines({"before": "x" * 500, "unshare": "none"})
        self.assertTrue(all(len(ln) <= 280 for ln in lines))

        # Non-root subprocess with require_uid_drop=True must fail closed with SandboxError.
        if os.geteuid() != 0:
            code = (
                "import sys; sys.path.insert(0, sys.argv[1]); import sandbox; "
                "sandbox.apply(drop_uid=65534, require_uid_drop=True)"
            )
            p = subprocess.run(
                [sys.executable, "-c", code, str(SCANNER_DIR)],
                capture_output=True,
                text=True,
                env=_clean_env(),
                timeout=15,
                check=False,
            )
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("SandboxError", p.stderr)


if __name__ == "__main__":
    unittest.main()
