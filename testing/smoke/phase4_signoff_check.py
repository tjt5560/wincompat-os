#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Machine-verifiable Phase 4 sign-off evaluator across Exits 1-7.

    python3 testing/smoke/phase4_signoff_check.py --run-dir DIR [--json]

Reads saved guest harness logs and smoke summary JSON from a sign-off run directory:
  - exits124.log (JSON summary line from phase4_exits_guest_test.py -> Exits 1, 2, 4)
  - exit3.log    (JSON summary line from phase4_exit3_guest_test.py -> Exit 3)
  - exit5.log    (optional A/B rollback results -> Exit 5)
  - exit6/serial.log or exit6.log (`UPDATE-PRIVACY: SUMMARY {...}` -> Exit 6)
  - smoke_summary.json (smoke.py summary.json with failed==0 -> Exit 7)

Prints `PHASE4-SIGNOFF: PASS` (exit 0) only when all 7 exits pass, else `FAIL` (exit 1).
"""
import argparse
import json
import pathlib
import re
import sys

EXIT6_SUMMARY_RE = re.compile(r"UPDATE-PRIVACY: SUMMARY (\{[^\r\n]*\})")


def _last_json_object(text):
    for line in reversed(text.replace("\r", "").splitlines()):
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                return json.loads(s)
            except json.JSONDecodeError:
                continue
    return None


def eval_exits_1_2_4(text):
    """Split phase4_exits_guest_test.py JSON output into Exit 1, Exit 2, and Exit 4 verdicts."""
    obj = _last_json_object(text or "")
    if not obj or not isinstance(obj.get("checks"), dict):
        missing = {"passed": False, "detail": "missing or unparseable exits124 JSON"}
        return missing, missing, missing
    checks = obj["checks"]

    def group(prefix, expected_keys):
        bad = []
        for k in expected_keys:
            c = checks.get(k)
            if not isinstance(c, dict):
                bad.append(f"{k}: missing")
            elif not c.get("passed"):
                bad.append(f"{k}: {c.get('detail', 'failed')}")
        passed_n = len(expected_keys) - len(bad)
        return {
            "passed": not bad,
            "count": f"{passed_n}/{len(expected_keys)}",
            "detail": "all checks passed" if not bad else "; ".join(bad),
        }

    e1 = group("exit1", (
        "exit1_bad_rules_fail_closed",
        "exit1_ipc_loss_fail_closed",
        "exit1_worker_crash_fail_closed",
    ))
    e2 = group("exit2", (
        "exit2_cli_clean_and_eicar",
        "exit2_dbus_broker_and_status",
        "exit2_scan_hook_clean_and_eicar",
    ))
    e4 = group("exit4", ("exit4_worker_unprivileged_and_seccomp",))
    return e1, e2, e4


def eval_exit3(text):
    """Evaluate phase4_exit3_guest_test.py JSON output."""
    obj = _last_json_object(text or "")
    if not obj or not isinstance(obj.get("checks"), dict):
        return {"passed": False, "detail": "missing or unparseable exit3 JSON"}
    checks = obj["checks"]
    keys = (
        "exit3_eicar_plain_and_archives",
        "exit3_synthetic_samples_100pct",
        "exit3_zero_fp_shipped_files",
    )
    bad = [
        f"{k}: {checks[k].get('detail', 'failed')}" if k in checks else f"{k}: missing"
        for k in keys
        if not (isinstance(checks.get(k), dict) and checks[k].get("passed"))
    ]
    return {
        "passed": not bad,
        "count": f"{len(keys) - len(bad)}/{len(keys)}",
        "detail": "all checks passed" if not bad else "; ".join(bad),
    }


def eval_exit5(text):
    """Evaluate A/B rollback log (requires both bootcheck and watchdog PASS markers)."""
    t = (text or "").replace("\r", "")
    has_boot = "PASS  kernel.ab-rollback.bootcheck" in t or "AB-ROLLBACK-BOOTCHECK: PASS" in t
    has_wdog = "PASS  kernel.ab-rollback.watchdog" in t or "AB-ROLLBACK-WATCHDOG: PASS" in t
    missing = [name for name, ok in (("bootcheck", has_boot), ("watchdog", has_wdog)) if not ok]
    return {
        "passed": not missing,
        "count": f"{2 - len(missing)}/2",
        "detail": "bootcheck + watchdog passed" if not missing else f"missing PASS: {', '.join(missing)}",
    }


def eval_exit6(text):
    """Evaluate update_privacy_test.py serial/stdout log."""
    m = EXIT6_SUMMARY_RE.findall((text or "").replace("\r", ""))
    if not m:
        return {"passed": False, "detail": "missing UPDATE-PRIVACY: SUMMARY line"}
    try:
        s = json.loads(m[-1])
    except json.JSONDecodeError:
        return {"passed": False, "detail": "invalid UPDATE-PRIVACY: SUMMARY JSON"}
    passed_n = int(s.get("passed", 0))
    failed_n = int(s.get("failed", 0))
    ok = bool(s.get("phase4_exit6")) and failed_n == 0 and passed_n >= 7
    return {
        "passed": ok,
        "count": f"{passed_n}/{passed_n + failed_n}",
        "detail": "all checks passed" if ok else f"passed={passed_n} failed={failed_n}",
    }


def eval_exit7(text):
    """Evaluate smoke.py summary.json (0 failed, 0 skipped, >= 1 passed)."""
    if not text:
        return {"passed": False, "detail": "missing smoke summary.json"}
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return {"passed": False, "detail": "invalid smoke summary.json"}
    counts = obj.get("counts") or obj
    passed_n = int(counts.get("pass", counts.get("passed", 0)))
    failed_n = int(counts.get("fail", counts.get("failed", 0)))
    skipped_n = int(counts.get("skip", counts.get("skipped", 0)))
    timeout_n = int(counts.get("timeout", 0))
    ok = passed_n > 0 and failed_n == 0 and skipped_n == 0 and timeout_n == 0
    return {
        "passed": ok,
        "count": f"{passed_n} passed, {failed_n} failed, {skipped_n} skipped, {timeout_n} timed out",
        "detail": "clean make smoke" if ok else f"passed={passed_n} failed={failed_n} skipped={skipped_n} timeout={timeout_n}",
    }


def evaluate_run_dir(run_dir):
    d = pathlib.Path(run_dir)

    def read_first(*relpaths):
        for rel in relpaths:
            p = d / rel
            if p.is_file():
                return p.read_text(encoding="utf-8", errors="replace")
        return ""

    e1, e2, e4 = eval_exits_1_2_4(read_first("exits124.log", "exits124/result.json"))
    e3 = eval_exit3(read_first("exit3.log", "exit3/result.json"))
    e5 = eval_exit5(read_first("exit5.log", "ab_rollback.log"))
    e6 = eval_exit6(read_first("exit6/serial.log", "exit6.log"))
    e7 = eval_exit7(read_first("smoke_summary.json", "smoke/summary.json"))

    exits = {
        "exit1": e1,
        "exit2": e2,
        "exit3": e3,
        "exit4": e4,
        "exit5": e5,
        "exit6": e6,
        "exit7": e7,
    }
    passed_exits = sum(1 for v in exits.values() if v["passed"])
    return {
        "passed": passed_exits == 7,
        "passed_exits": passed_exits,
        "total_exits": 7,
        "exits": exits,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Evaluate Phase 4 sign-off run directory (Exits 1-7).")
    ap.add_argument("--run-dir", type=pathlib.Path, required=True)
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args(argv)
    res = evaluate_run_dir(args.run_dir)
    if args.as_json:
        print(json.dumps(res, indent=2, sort_keys=True))
    else:
        for k, v in res["exits"].items():
            tag = "PASS" if v["passed"] else "FAIL"
            cnt = f" ({v['count']})" if "count" in v else ""
            print(f"  {k}: {tag}{cnt} - {v['detail']}")
        print(f"PHASE4-SIGNOFF: {'PASS' if res['passed'] else 'FAIL'} ({res['passed_exits']}/7 exits)")
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
