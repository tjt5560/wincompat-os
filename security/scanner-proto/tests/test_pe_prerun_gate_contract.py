#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract: pre-run PE scan gate (pe_prerun_gate.py) for the clean-room loader.

Pinned 7za.exe must be allowed; a PE32+ built at test time with EICAR embedded in its code
section must be blocked; everything the gate cannot vouch for must fail closed with a small,
integer-only JSON verdict. EICAR is assembled in memory and written only to a temp dir.
"""
from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
PROTO = Path(__file__).resolve().parents[1]
ROOT = PROTO.parents[1]
GATE = PROTO / "pe_prerun_gate.py"
sys.path.insert(0, str(PROTO))
import pe_prerun_gate as gate  # noqa: E402

SEVENZA = ROOT / "kernel/boot/work/apps/7za.exe"
SEVENZA_SHA256 = "dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa"


def eicar() -> bytes:
    return b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-",
                     b"ANTIVIRUS-TEST-FILE!$H+H*"))


def make_pe(payload: bytes, overlay: bytes = b"") -> bytes:
    """Minimal valid PE32+ (x86-64) with one .text section holding ``payload``."""
    e_lfanew, opt_size, falign, salign = 0x80, 240, 0x200, 0x1000
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, opt_size, 0x0022)
    hdr = -(-(e_lfanew + 4 + 20 + opt_size + 40) // falign) * falign
    raw = -(-len(payload) // falign) * falign
    opt = bytearray(opt_size)
    struct.pack_into("<HBBIIIII", opt, 0, 0x20B, 14, 0, raw, 0, 0, 0x1000, 0x1000)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<IIHHHHHHIIIIHH", opt, 32, salign, falign, 6, 0, 0, 0, 6, 0, 0,
                     0x1000 + -(-len(payload) // salign) * salign, hdr, 0, 3, 0x8160)
    struct.pack_into("<QQQQII", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    sect = struct.pack("<8sIIIIIIHHI", b".text", len(payload), 0x1000, raw, hdr, 0, 0, 0, 0, 0x60000020)
    img = bytes(dos) + b"PE\0\0" + coff + bytes(opt) + sect
    img += b"\0" * (hdr - len(img))
    return img + payload + b"\0" * (raw - len(payload)) + overlay


def floats(value) -> list:
    if isinstance(value, bool):
        return []
    if isinstance(value, float):
        return [value]
    if isinstance(value, dict):
        return [f for v in value.values() for f in floats(v)]
    if isinstance(value, list):
        return [f for v in value for f in floats(v)]
    return []


class PePrerunGateContract(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="wcos-pe-gate-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.private_tmp = self.tmp / "tmpdir"
        self.private_tmp.mkdir()
        self.env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        self.env.update({"HOME": "/nonexistent", "TMPDIR": str(self.private_tmp),
                         "PYTHONDONTWRITEBYTECODE": "1"})

    def write(self, name: str, data: bytes) -> Path:
        p = self.tmp / name
        p.write_bytes(data)
        return p

    def cli(self, *args: str) -> tuple[int, dict]:
        res = subprocess.run([sys.executable, "-B", str(GATE), "check", *args], env=self.env,
                             capture_output=True, text=True, timeout=180)
        self.assertNotIn("Traceback", res.stderr)
        doc = json.loads(res.stdout)
        self.assertEqual(doc["schema"], "wcos-pe-prerun-gate-v1")
        self.assertIs(doc["network_io"], False)
        self.assertIs(doc["telemetry_enabled"], False)
        self.assertEqual(floats(doc), [], "verdict must be integer-only JSON")
        self.assertEqual(list(self.private_tmp.iterdir()), [], "gate left a snapshot behind")
        return res.returncode, doc

    def test_pinned_7za_is_allowed(self) -> None:
        if not SEVENZA.is_file() or hashlib.sha256(SEVENZA.read_bytes()).hexdigest() != SEVENZA_SHA256:
            self.skipTest("pinned 7za.exe is not staged on this host")
        rc, doc = self.cli(str(SEVENZA))
        self.assertEqual((rc, doc["decision"], doc["reason"]), (0, "allow", "clean"))
        self.assertEqual(doc["sha256"], SEVENZA_SHA256)
        self.assertEqual(doc["machine"], "x86-64")
        self.assertEqual(sorted(doc["engines"]), ["sha256", "yara"])

    def test_pe_with_embedded_eicar_is_blocked(self) -> None:
        exe = self.write("eicar-embedded.exe", make_pe(b"\xc3" + eicar()))
        before = exe.read_bytes()
        rc, doc = self.cli(str(exe))
        self.assertEqual((rc, doc["decision"], doc["reason"]), (1, "block", "malicious"))
        self.assertIn("WCOS_EICAR_Test_File", doc["detections"])
        self.assertEqual(doc["sha256"], hashlib.sha256(before).hexdigest())
        self.assertEqual(exe.read_bytes(), before, "gate must not modify or quarantine the input")

    def test_clean_synthetic_pe_is_allowed_and_hash_blocklist_blocks_it(self) -> None:
        data = make_pe(b"\xc3synthetic clean pe payload")
        exe = self.write("clean.exe", data)
        rc, doc = self.cli(str(exe))
        self.assertEqual((rc, doc["decision"]), (0, "allow"))
        hashes = self.write("hashes.json", json.dumps(
            {"sha256": {hashlib.sha256(data).hexdigest(): "Synthetic-Blocked"}}).encode())
        rc, doc = self.cli("--hashes", str(hashes), str(exe))
        self.assertEqual((rc, doc["reason"]), (1, "malicious"))
        self.assertIn("Synthetic-Blocked", doc["detections"])

    def test_unreadable_overlay_is_unscannable(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("x.txt", "hi")
        exe = self.write("overlay.exe", make_pe(b"\xc3", overlay=buf.getvalue()[:40]))
        rc, doc = self.cli(str(exe))
        self.assertEqual((rc, doc["decision"], doc["reason"]), (3, "block", "unscannable"))

    def test_non_pe_and_unsafe_inputs_fail_closed(self) -> None:
        text = self.write("notes.txt", b"not an executable\n")
        mz_only = self.write("mz.exe", b"MZ" + b"\0" * 100)
        link = self.tmp / "link.exe"
        link.symlink_to(self.write("real.exe", make_pe(b"\xc3")))
        cases = {str(text): "not_pe", str(mz_only): "not_pe", str(link): "symlink",
                 str(self.tmp): "not_regular_file", str(self.tmp / "missing.exe"): "unreadable"}
        for path, reason in cases.items():
            with self.subTest(reason=reason):
                rc, doc = self.cli(path)
                self.assertEqual((rc, doc["decision"], doc["reason"]), (2, "block", reason))

    def test_too_large_is_blocked(self) -> None:
        exe = self.write("big.exe", make_pe(b"\xc3" * 4096))
        with mock.patch.object(gate, "MAX_PE_BYTES", 1024):
            doc = gate.check_pe(exe)
        self.assertEqual((doc["decision"], doc["reason"]), ("block", "too_large"))

    def test_scanner_problems_fail_closed(self) -> None:
        exe = self.write("clean.exe", make_pe(b"\xc3"))
        digest = hashlib.sha256(exe.read_bytes()).hexdigest()

        def fake(stdout: str, rc: int = 0):
            def run(cmd, **kw):
                snap = cmd[-1]
                return subprocess.CompletedProcess(cmd, rc, stdout.replace("SNAP", snap), "")
            return run

        def doc(yara=True, engines=("yara", "sha256"), sha=digest, verdict="clean", extra=""):
            return json.dumps({"schema_version": 1, "summary": {
                "files_scanned": 1, "detected": 0, "unscannable": 0, "engines": list(engines),
                "yara_available": yara}, "results": [{"path": "SNAP", "verdict": verdict,
                "detections": [], "sha256": sha, "pe": {"machine": "x86-64", "sections": 1}}]})[:-3] + extra + "}]}"

        cases = [
            (fake(doc(yara=False)), "scanner_degraded"),
            (fake(doc(engines=("sha256",))), "scanner_degraded"),
            (fake(doc(sha="0" * 64)), "scanner_mismatch"),
            (fake(doc(verdict="malicious")), "scanner_error"),
            (fake(doc(extra=', "not_inspected": ["7z"]')), "unscannable"),
            (fake("not json"), "scanner_error"),
            (fake(doc(), rc=2), "scanner_error"),
        ]
        for runner, reason in cases:
            with self.subTest(reason=reason), mock.patch.object(gate.subprocess, "run", runner):
                got = gate.check_pe(exe)
                self.assertEqual((got["decision"], got["reason"]), ("block", reason))

        def timeout(cmd, **kw):
            raise subprocess.TimeoutExpired(cmd, 1)
        with mock.patch.object(gate.subprocess, "run", timeout):
            self.assertEqual(gate.check_pe(exe)["reason"], "scanner_timeout")
        with mock.patch.object(gate, "SCANNER", self.tmp / "missing_scanner.py"):
            self.assertEqual(gate.check_pe(exe)["reason"], "scanner_missing")

    def test_exit_codes_only_allow_clean(self) -> None:
        self.assertEqual(gate.exit_code({"decision": "allow", "reason": "clean"}), 0)
        self.assertEqual(gate.exit_code({"decision": "block", "reason": "malicious"}), 1)
        self.assertEqual(gate.exit_code({"decision": "block", "reason": "unscannable"}), 3)
        for reason in ("not_pe", "scanner_error", "clean", "allow", ""):
            self.assertEqual(gate.exit_code({"decision": "block", "reason": reason}), 2)

    def test_gate_is_offline_and_eicar_never_in_source(self) -> None:
        tree = ast.parse(GATE.read_text(encoding="utf-8"))
        mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
        self.assertFalse(mods & {"socket", "http", "urllib", "ssl", "requests", "ftplib", "smtplib"})
        self.assertNotIn(eicar(), Path(__file__).read_bytes())
        self.assertNotIn(eicar(), GATE.read_bytes())

    def test_interface_note_matches_gate(self) -> None:
        doc = (ROOT / "docs/security/PE_PRERUN_GATE.md").read_text(encoding="utf-8")
        self.assertTrue(doc.startswith("<!-- SPDX-License-Identifier: MPL-2.0 -->"))
        self.assertIn(gate.SCHEMA, doc)
        self.assertIn("pe_prerun_gate.py check", doc)
        self.assertIn("Exit codes: `0` allow; `1` malicious; `3` unscannable; `2` every other block.", doc)
        self.assertEqual(gate.EXIT, {"allow": 0, "malicious": 1, "error": 2, "unscannable": 3})
        self.assertIn("refuse to run if the hash differs from `sha256`", doc)
        self.assertIn("Not wired into the loader", doc)
        src = GATE.read_text(encoding="utf-8")
        for code in ("not_pe", "too_large", "symlink", "not_regular_file", "unreadable", "unsafe_path",
                     "scanner_missing", "scanner_timeout", "scanner_error", "scanner_mismatch",
                     "scanner_degraded"):
            self.assertIn(f"`{code}`", doc)
            self.assertIn(f'"{code}"', src)
        for field in ("schema", "decision", "reason", "sha256", "size", "machine", "detections",
                      "engines", "overlay_members_scanned", "network_io", "telemetry_enabled", "detail"):
            self.assertIn(f"`{field}`", doc)
            self.assertIn(f'"{field}"', src)


if __name__ == "__main__":
    unittest.main()
