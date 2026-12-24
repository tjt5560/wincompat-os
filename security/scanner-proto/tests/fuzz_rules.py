#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Seeded fuzz test for the scanner's untrusted-input boundaries (stdlib only, reproducible).

Targets (all of them parse data that an attacker or a corrupt update can control):
  1. load_hashes    - the SHA-256 block list (JSON), via mutated copies of rules/hashes.json
  2. compile_rules  - the YARA rule parser (libyara), via mutated copies of rules/wcos-test.yar
  3. scan_file      - PE header probing and the rule engine on mutated PE fixtures, EICAR and noise
  4. CLI            - corrupt rule/hash files must give exit code 2 and no traceback

Contract checked on every input: loaders return a value or raise RuleError (never any other
exception, never a hang); scan_file never raises; the scanner process never dies from a signal.
Positive controls run first so a "pass" cannot come from a scanner that detects nothing.

  fuzz_rules.py [iterations=1500] [seed=1214]      (env WCOS_FUZZ_ITERS / WCOS_FUZZ_SEED also work)
Hypothesis/atheris are not installed on the reference box; if they become available, the same
targets can be wrapped, but this driver needs nothing beyond Python 3 and python3-yara.
"""
import json
import os
import random
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(PROTO))
sys.path.insert(0, PROTO)
import wcos_scan as ws  # noqa: E402

ITERS = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("WCOS_FUZZ_ITERS", "1500"))
SEED = int(sys.argv[2]) if len(sys.argv) > 2 else int(os.environ.get("WCOS_FUZZ_SEED", "1214"))
rng = random.Random(SEED)
EICAR = b"".join((b"X5O!P%@AP[4\\PZX54(P^)7CC)7}", b"$EICAR-STANDARD-", b"ANTIVIRUS-TEST-FILE!$H+H*"))
TOKENS_JSON = [b"{", b"}", b"[", b"]", b'"', b",", b":", b"null", b"true", b"-1", b"1e999", b'"sha256"', b"\\u0000", b"\xff\xfe"]
TOKENS_YARA = [b"rule", b"condition:", b"strings:", b"meta:", b"{", b"}", b"$a", b"=", b"/", b"\"", b"( ", b")", b"and", b"not",
               b"1 of them", b"import \"pe\"", b"include \"/etc/passwd\"", b"0x", b"[0-99999999]", b"{ ?? }", b"..", b"private", b"global"]
failures = []
counts = {}


def mutate(data: bytes, tokens, max_ops=6) -> bytes:
    b = bytearray(data)
    for _ in range(rng.randint(1, max_ops)):
        op = rng.randrange(6)
        i = rng.randrange(len(b) + 1)
        if op == 0 and b:
            b[min(i, len(b) - 1)] = rng.randrange(256)
        elif op == 1 and b:
            b[min(i, len(b) - 1)] ^= 1 << rng.randrange(8)
        elif op == 2 and b:
            j = min(len(b), i + rng.randint(1, 16))
            del b[i:j]
        elif op == 3 and tokens:
            b[i:i] = rng.choice(tokens)
        elif op == 4:
            b[i:i] = bytes(rng.randrange(256) for _ in range(rng.randint(1, 8)))
        elif op == 5 and len(b) > 8:
            b[:] = b[:rng.randrange(1, len(b))]  # truncate
    return bytes(b)


def check(name, fn, *args):
    """Run one fuzz input; record any contract violation."""
    t0 = time.monotonic()
    try:
        out = fn(*args)
        counts[name + ".ok"] = counts.get(name + ".ok", 0) + 1
        return out
    except ws.RuleError:
        counts[name + ".rejected"] = counts.get(name + ".rejected", 0) + 1
    except BaseException as e:  # noqa: BLE001 - any other exception is a bug
        failures.append(f"{name}: {type(e).__name__}: {e}"[:300])
    finally:
        if time.monotonic() - t0 > 10:
            failures.append(f"{name}: took {time.monotonic() - t0:.1f}s (hang?)")
    return None


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="wcos-fuzz-") as tmp:
        hash_seed = open(ws.DEFAULT_HASHES, "rb").read()
        rule_seed = open(ws.DEFAULT_RULES, "rb").read()
        pe_seeds = [open(os.path.join(REPO, "compat/peloader/fixtures/bin", n), "rb").read()
                    for n in sorted(os.listdir(os.path.join(REPO, "compat/peloader/fixtures/bin"))) if n.endswith(".exe")]

        # --- positive controls (a broken scanner must not pass this test) ---
        assert len(ws.load_hashes(ws.DEFAULT_HASHES)) == 1, "control: hash list should load"
        rules = ws.compile_rules([ws.DEFAULT_RULES])
        assert ws.yara is None or rules is not None, "control: rules should compile"
        ef = os.path.join(tmp, "control.bin")
        with open(ef, "wb") as f:
            f.write(EICAR)
        assert ws.scan_file(ef, rules, ws.load_hashes(ws.DEFAULT_HASHES))["verdict"] == "malicious", "control: EICAR must be detected"
        for bad in (b"", b"{", b"[]", b'{"sha256": []}', b'{"sha256": {"zz": "x"}}'):
            p = os.path.join(tmp, "bad.json")
            open(p, "wb").write(bad)
            try:
                ws.load_hashes(p, required=True)
                raise AssertionError(f"control: {bad!r} should be rejected")
            except ws.RuleError:
                pass

        hashes = ws.load_hashes(ws.DEFAULT_HASHES)
        hp, rp, sp = (os.path.join(tmp, n) for n in ("h.json", "r.yar", "s.bin"))
        for _ in range(ITERS):
            # 1. hash list
            data = mutate(hash_seed, TOKENS_JSON)
            open(hp, "wb").write(data)
            check("load_hashes", ws.load_hashes, hp, True)
            # 2. YARA rule parser
            data = mutate(rule_seed, TOKENS_YARA)
            open(rp, "wb").write(data)
            check("compile_rules", ws.compile_rules, [rp])
            # 3. scan_file on mutated PE / EICAR / noise
            kind = rng.randrange(3)
            if kind == 0:
                data = mutate(rng.choice(pe_seeds), [], max_ops=10)
            elif kind == 1:
                data = mutate(EICAR, [], max_ops=4)
            else:
                data = bytes(rng.randrange(256) for _ in range(rng.randint(0, 600)))
            open(sp, "wb").write(data)
            r = check("scan_file", ws.scan_file, sp, rules, hashes)
            if r is not None and r["verdict"] not in ("clean", "malicious", "error", "skipped"):
                failures.append(f"scan_file: unexpected verdict {r['verdict']}")

        # 4. CLI contract: corrupt inputs -> exit 2, a one-line error, no traceback
        cli_bad = [(".json", b'{"sha256": {"not-a-hash": "x"}}', "--hashes"), (".json", b"\x00\xff{", "--hashes"),
                   (".json", b"[" * 100000, "--hashes"), (".yar", b"rule {", "--rules"), (".yar", b"rule a { condition: foo }", "--rules")]
        victim = os.path.join(tmp, "victim.txt")
        open(victim, "w").write("clean text\n")
        for i, (ext, content, flag) in enumerate(cli_bad):
            p = os.path.join(tmp, f"cli{i}{ext}")
            open(p, "wb").write(content)
            pr = subprocess.run([sys.executable, ws.__file__, "scan", victim, flag, p, "--store", os.path.join(tmp, "q")],
                                capture_output=True, text=True, timeout=60)
            if flag == "--rules" and ws.yara is None:
                continue
            if pr.returncode != 2 or "Traceback" in pr.stderr or not pr.stderr.strip():
                failures.append(f"cli {flag} {content[:20]!r}: exit {pr.returncode} stderr={pr.stderr[-200:]!r}")
        pr = subprocess.run([sys.executable, ws.__file__, "scan", victim, "--hashes", os.path.join(tmp, "missing.json")],
                            capture_output=True, text=True, timeout=60)
        if pr.returncode != 2:
            failures.append(f"cli missing --hashes file: exit {pr.returncode}")

    total = sum(counts.values())
    print(f"fuzz_rules: seed {SEED}, {ITERS} iterations x 3 targets, {total} inputs "
          f"({', '.join(f'{k}={v}' for k, v in sorted(counts.items()))})")
    if failures:
        print(f"fuzz_rules FAILED: {len(failures)} finding(s); first 5:", *failures[:5], sep="\n  ")
        return 1
    print("fuzz_rules OK: no crashes, hangs or unexpected exceptions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
