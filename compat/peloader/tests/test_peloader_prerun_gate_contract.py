#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Contract: `wcos-peload --run` asks the security pre-run gate before mapping anything.

A build configured with WCOS_PE_GATE_PATH runs the gate as a separate process and runs the
program only on exit 0 + one JSON line with decision allow, reason clean and a sha256 equal to
the bytes the loader read. Everything else blocks with exit 126 and one plain line. Fake gates
cover the fail-closed cases; the real gate (security/scanner-proto) covers clean and EICAR PEs.
"""

import concurrent.futures
import hashlib
import json
import os
import struct
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SRC = ROOT / "compat" / "peloader" / "src"
SOURCES = [SRC / n for n in ("pe.c", "loader.c", "win32.c", "main.c")]
GATE = ROOT / "security" / "scanner-proto" / "pe_prerun_gate.py"
PYTHON = "/usr/bin/python3"
SEVEN_ZA = ROOT / "kernel" / "boot" / "work" / "apps" / "7za.exe"
SEVEN_ZA_SHA = "dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa"
# The EICAR test string, assembled at run time so this file is not itself a test signature.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS" + "-TEST-FILE!$H+H*").encode()

FAKE_GATE = r'''
import hashlib, json, os, sys, time
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, "argv.json"), "w") as f:
    json.dump({"argv": sys.argv, "env": sorted(os.environ), "flags_isolated": sys.flags.isolated}, f)
mode = open(os.path.join(here, "mode.txt")).read().strip()
exe = sys.argv[-1]
if mode == "swap":
    with open(exe, "r+b") as f:
        f.seek(0x200)
        f.write(b"\xb8\x63\x00\x00\x00\xc3")
sha = hashlib.sha256(open(exe, "rb").read()).hexdigest()
v = {"schema": "wcos-pe-prerun-gate-v1", "decision": "allow", "reason": "clean", "sha256": sha,
     "size": 1, "machine": "x86-64", "detections": [], "engines": ["yara", "sha256"],
     "overlay_members_scanned": 0, "dlls_scanned": 0, "dlls_blocked": 0, "dlls_not_found": 0,
     "network_io": False, "telemetry_enabled": False}
code = 0
if mode == "wrong_sha":
    v["sha256"] = "0" * 64
elif mode == "exit1":
    code = 1
elif mode == "malicious":
    v.update(decision="block", reason="malicious", detections=["X"]); code = 1
elif mode == "allow_unscannable":
    v["reason"] = "unscannable"
elif mode == "schema":
    v["schema"] = "wcos-pe-prerun-gate-v0"
elif mode == "no_sha":
    del v["sha256"]
elif mode == "odd_reason":
    v.update(decision="block", reason="Evil\n<b>"); code = 2
elif mode == "hang":
    time.sleep(60)
elif mode == "crash":
    raise SystemExit("boom")
elif mode == "stderr_noise":
    sys.stderr.write("noise\n" * 1000)
line = json.dumps(v, separators=(",", ":"))
if mode == "two_lines":
    line = line + "\n" + line
elif mode == "not_json":
    line = "allow clean " + sha
elif mode == "huge":
    line = line + " " * 200000
elif mode == "no_newline":
    sys.stdout.write(line); sys.stdout.flush(); sys.exit(code)
print(line)
sys.exit(code)
'''


def make_pe(ret, extra=b""):
    """Minimal PE32+ x64 image whose entry is `mov eax, ret; ret` (no imports)."""
    fa, sa = 0x200, 0x1000
    body = struct.pack("<BI", 0xB8, ret) + b"\xc3" + extra
    text = body.ljust(((len(body) + fa - 1) // fa) * fa, b"\0")
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x0022)
    opt = bytearray(240)
    struct.pack_into("<HBBIIIII", opt, 0, 0x20B, 14, 0, len(text), 0, 0, sa, sa)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<II", opt, 32, sa, fa)
    struct.pack_into("<HHHHHH", opt, 40, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<I", opt, 56, sa + ((len(text) + sa - 1) // sa) * sa)
    struct.pack_into("<I", opt, 60, fa)
    struct.pack_into("<HH", opt, 68, 3, 0x8160)
    struct.pack_into("<QQQQ", opt, 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<I", opt, 108, 16)
    sec = struct.pack("<8sIIIIIIHHI", b".text", len(text), sa, len(text), fa, 0, 0, 0, 0, 0x60000020)
    hdr = (bytes(dos) + b"PE\0\0" + coff + bytes(opt) + sec).ljust(fa, b"\0")
    return hdr + text


def build(out, defines):
    cmd = ["gcc", "-O1", "-std=c11", "-Wall", "-Wextra", "-Werror", f"-I{SRC}"]
    for k, v in defines.items():
        cmd.append(f'-D{k}={v}' if isinstance(v, int) else f'-D{k}="{v}"')
    cmd += ["-o", str(out), *map(str, SOURCES)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    return p.returncode, p.stdout + p.stderr


def real_gate_usable(tmp):
    if not GATE.is_file() or not os.access(PYTHON, os.X_OK):
        return False
    probe = Path(tmp) / "probe.exe"
    probe.write_bytes(make_pe(7))
    p = subprocess.run([PYTHON, "-I", str(GATE), "check", str(probe)], capture_output=True, text=True,
                       timeout=120)
    return p.returncode == 0 and '"reason":"clean"' in p.stdout.replace(" ", "")


class PrerunGateContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory(prefix="wcos-prerun-gate-contract-")
        cls.tmp = Path(cls._td.name)
        cls.fake_dir = cls.tmp / "fake"
        cls.fake_dir.mkdir()
        cls.fake = cls.fake_dir / "fake_gate.py"
        cls.fake.write_text(FAKE_GATE)
        cls.bins = {
            "plain": (cls.tmp / "plain", {}),
            "real": (cls.tmp / "real", {"WCOS_PE_GATE_PATH": str(GATE)}),
            "fake": (cls.tmp / "fake-bin", {"WCOS_PE_GATE_PATH": str(cls.fake), "WCOS_PE_GATE_TIMEOUT_S": 3}),
            "nogate": (cls.tmp / "nogate", {"WCOS_PE_GATE_PATH": str(cls.tmp / "missing" / "gate.py")}),
            "nopython": (cls.tmp / "nopython", {"WCOS_PE_GATE_PATH": str(cls.fake),
                                                "WCOS_PE_GATE_PYTHON": str(cls.tmp / "missing" / "python3")}),
        }
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            res = dict(zip(cls.bins, ex.map(lambda b: build(*b), cls.bins.values())))
        cls.build_errors = {k: v[1] for k, v in res.items() if v[0] != 0}

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def setUp(self):
        self.assertEqual(self.build_errors, {})

    def exe(self, name, ret=7, extra=b""):
        d = Path(tempfile.mkdtemp(dir=self.tmp))
        p = d / name
        p.write_bytes(make_pe(ret, extra))
        return p

    def run_bin(self, which, *args, timeout=60):
        return subprocess.run([str(self.bins[which][0]), *map(str, args)], capture_output=True, text=True,
                              timeout=timeout, cwd=self.tmp)

    def fake_run(self, mode, exe=None):
        (self.fake_dir / "mode.txt").write_text(mode)
        argv = self.fake_dir / "argv.json"
        if argv.exists():
            argv.unlink()
        return self.run_bin("fake", "--run", exe or self.exe("app.exe"))

    def assert_blocked(self, p, reason):
        self.assertEqual(p.returncode, 126, p.stdout + p.stderr)
        self.assertEqual(p.stdout, "")
        self.assertEqual(p.stderr, f"wcos-peload: blocked by security scan ({reason})\n")

    def test_source_runs_gate_before_mapping_without_bypass(self):
        src = (SRC / "main.c").read_text()
        gate_at = src.index("prerun_gate(path, buf, n, why, sizeof why)")
        self.assertLess(gate_at, src.index("pe_load(&img, &o, &l, err, sizeof err)"))
        self.assertGreater(gate_at, src.index("if (!do_run) { free(buf); return 0; }"))
        for needle in ('"--with-imports"', '"-I"', "WCOS_PE_GATE_BLOCKED 126", "win32_sha256(buf, n, d)",
                       '"PATH=/usr/bin:/bin"', "kill(pid, SIGKILL)"):
            self.assertIn(needle, src)
        block = src[src.index("#ifdef WCOS_PE_GATE_PATH"):src.index("int main(int argc")]
        self.assertNotIn("getenv", block)
        for bad in ("bypass", "skip-gate", "no-gate", "SKIP_GATE", "WCOS_PE_GATE_OFF"):
            self.assertNotIn(bad.lower(), src.lower())

    def test_ungated_build_is_unchanged(self):
        p = self.run_bin("plain", "--run", self.exe("app.exe"))
        self.assertEqual((p.returncode, p.stdout, p.stderr), (7, "", ""))

    def test_fake_gate_allow_runs_and_gets_exact_argv(self):
        exe = self.exe("-dash name.exe")
        p = self.fake_run("allow", exe)
        self.assertEqual((p.returncode, p.stderr), (7, ""))
        rec = json.loads((self.fake_dir / "argv.json").read_text())
        self.assertEqual(rec["argv"][1:], ["check", "--with-imports", "--", str(exe)])
        self.assertEqual(rec["flags_isolated"], 1)
        self.assertNotIn("HOME", rec["env"])
        self.assertNotIn("PYTHONPATH", rec["env"])
        self.assertNotIn("LD_PRELOAD", rec["env"])

    def test_fake_gate_stderr_is_not_shown(self):
        p = self.fake_run("stderr_noise")
        self.assertEqual((p.returncode, p.stderr), (7, ""))

    def test_fail_closed_cases(self):
        cases = {"wrong_sha": "hash_mismatch", "swap": "hash_mismatch", "exit1": "gate_error",
                 "malicious": "malicious", "allow_unscannable": "unscannable", "schema": "gate_error",
                 "no_sha": "gate_error", "odd_reason": "gate_error", "crash": "gate_error",
                 "two_lines": "gate_error", "not_json": "gate_error", "huge": "gate_error",
                 "no_newline": "gate_error"}
        for mode, reason in cases.items():
            with self.subTest(mode=mode):
                self.assert_blocked(self.fake_run(mode), reason)

    def test_hung_gate_times_out_and_blocks(self):
        t0 = time.monotonic()
        p = self.fake_run("hang")
        self.assert_blocked(p, "gate_timeout")
        self.assertLess(time.monotonic() - t0, 20)

    def test_missing_gate_or_interpreter_blocks(self):
        self.assert_blocked(self.run_bin("nogate", "--run", self.exe("app.exe")), "gate_error")
        self.assert_blocked(self.run_bin("nopython", "--run", self.exe("app.exe")), "gate_unavailable")

    def test_report_only_does_not_run_gate(self):
        (self.fake_dir / "mode.txt").write_text("allow")
        argv = self.fake_dir / "argv.json"
        if argv.exists():
            argv.unlink()
        p = self.run_bin("fake", "--report", self.exe("app.exe"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(argv.exists())

    def test_real_gate_clean_runs_and_eicar_blocks(self):
        if not real_gate_usable(self.tmp):
            self.skipTest("security gate or its YARA engine is not available here")
        p = self.run_bin("real", "--run", self.exe("clean.exe"))
        self.assertEqual((p.returncode, p.stderr), (7, ""))
        self.assert_blocked(self.run_bin("real", "--run", self.exe("bad.exe", extra=EICAR)), "malicious")

    def test_real_gate_allows_pinned_7za(self):
        if not SEVEN_ZA.is_file() or hashlib.sha256(SEVEN_ZA.read_bytes()).hexdigest() != SEVEN_ZA_SHA:
            self.skipTest("pinned 7za.exe not present")
        if not real_gate_usable(self.tmp):
            self.skipTest("security gate or its YARA engine is not available here")
        p = self.run_bin("real", "--run", SEVEN_ZA, "i")
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        self.assertIn("7-Zip", p.stdout)


if __name__ == "__main__":
    unittest.main()
