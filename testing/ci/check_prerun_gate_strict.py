#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 tjt5560
"""CI-only: the three pre-run gate contracts must really run, with no skip and no degraded scanner.

Locally the gate contracts skip their live cases when the pinned 7za.exe is not staged, and the
gate blocks with reason "scanner_degraded" when YARA is missing. That is fine on a dev box, but
in CI a skip or a degraded scanner would hide a broken gate, so this check fails instead:

  1. python3 -m unittest -v on each contract; fail on a non-zero exit, any "skipped" line,
     "OK (skipped=...)", or no "OK" line.
  2. the gate CLI on the pinned 7za.exe; fail unless it is allow/clean with both engines
     (sha256 and yara) and the summary does not say yara_available false.

Offline and host-only: no network, no QEMU. ci.yml stages the pinned 7za.exe before this runs.
Exit 0 pass, 1 fail, 2 usage. --check-output FILE checks saved unittest output (for the tests).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CONTRACTS = (
    ("security.pe-prerun-gate-contract", "security/scanner-proto/tests/test_pe_prerun_gate_contract.py"),
    ("security.pe-prerun-gate-overlay-contract", "security/scanner-proto/tests/test_pe_prerun_gate_overlay_contract.py"),
    ("security.pe-prerun-gate-imports-contract", "security/scanner-proto/tests/test_pe_prerun_gate_imports_contract.py"),
)
GATE = ROOT / "security/scanner-proto/pe_prerun_gate.py"
SEVENZA = ROOT / "kernel/boot/work/apps/7za.exe"
SEVENZA_SHA256 = "dd3757f31c97e33776f2590317d4fb12f2da075db3dbb1e3f94d0f2a01d84ffa"
REQUIRED_ENGINES = {"sha256", "yara"}

_SKIP_LINE = re.compile(r"\.\.\. skipped\b|^OK \(.*skipped=\d+|\bskipped=\d+", re.M)
_OK_LINE = re.compile(r"^OK(\s|$|\s\()", re.M)


def check_unittest_output(name: str, rc: int, text: str) -> list[str]:
    """Return problems found in one contract's unittest -v output (empty list: clean)."""
    problems = []
    if rc != 0:
        problems.append(f"{name}: unittest exit {rc}")
    for m in _SKIP_LINE.finditer(text):
        line = text[text.rfind("\n", 0, m.start()) + 1:text.find("\n", m.start()) if "\n" in text[m.start():] else len(text)]
        problems.append(f"{name}: skipped in CI: {line.strip()}")
    if "scanner_degraded" in text and "Traceback" in text:
        problems.append(f"{name}: degraded scanner in a failing test")
    if not _OK_LINE.search(text):
        problems.append(f"{name}: no OK line")
    return problems


def check_gate_doc(doc: object) -> list[str]:
    """Return problems in the gate's JSON verdict on the pinned 7za.exe."""
    if not isinstance(doc, dict):
        return ["gate: verdict is not a JSON object"]
    problems = []
    if doc.get("reason") == "scanner_degraded":
        problems.append("gate: scanner_degraded (YARA missing or an engine did not run)")
    if (doc.get("decision"), doc.get("reason")) != ("allow", "clean"):
        problems.append(f"gate: expected allow/clean, got {doc.get('decision')}/{doc.get('reason')}")
    engines = doc.get("engines")
    if not isinstance(engines, list) or not REQUIRED_ENGINES <= set(engines):
        problems.append(f"gate: engines {engines!r} do not include sha256 and yara")
    summary = doc.get("summary")
    if isinstance(summary, dict) and summary.get("yara_available") is False:
        problems.append("gate: summary says yara_available false")
    return problems


def run_live() -> list[str]:
    problems = []
    for name, path in CONTRACTS:
        res = subprocess.run([sys.executable, "-W", "error::ResourceWarning", "-m", "unittest", "-v", path],
                             cwd=ROOT, capture_output=True, text=True, timeout=600, check=False)
        text = res.stdout + res.stderr
        found = check_unittest_output(name, res.returncode, text)
        print(f"{'FAIL' if found else 'PASS'}  {name}")
        problems += found
    if not SEVENZA.is_file() or hashlib.sha256(SEVENZA.read_bytes()).hexdigest() != SEVENZA_SHA256:
        problems.append("gate: pinned 7za.exe is not staged (ci.yml stages it before this check)")
    else:
        res = subprocess.run([sys.executable, "-B", str(GATE), "check", str(SEVENZA)],
                             cwd=ROOT, capture_output=True, text=True, timeout=300, check=False)
        try:
            doc = json.loads(res.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            doc = None
        found = check_gate_doc(doc)
        print(f"{'FAIL' if found else 'PASS'}  gate check on pinned 7za.exe")
        problems += found
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check-output", metavar="FILE", help="check saved unittest -v output instead of running")
    ap.add_argument("--rc", type=int, default=0, help="exit code that goes with --check-output")
    os.umask(0o077)
    args = ap.parse_args(argv)
    if args.check_output:
        text = Path(args.check_output).read_text(encoding="utf-8")
        problems = check_unittest_output(Path(args.check_output).name, args.rc, text)
    else:
        problems = run_live()
    for p in problems:
        print(p)
    print("prerun-gate-strict: " + ("FAIL" if problems else "OK"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
