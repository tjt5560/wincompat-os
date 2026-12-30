#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Read-only, host-only combined preflight requiring all optional receipts to stay off."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
PREFLIGHTS = (
    ("archive", "archive_receipts_preflight.py"),
    ("broker", "broker_receipts_preflight.py"),
    ("scanner", "scanner_receipts_preflight.py"),
)
TIMEOUT = 120
EXITS = {"pass": 0, "fail": 1, "error": 2}


def strict_json(text):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError("duplicate key")
            out[key] = value
        return out

    def constant(_):
        raise ValueError("invalid constant")

    return json.loads(text, object_pairs_hook=pairs, parse_constant=constant)


def unavailable(message):
    return {
        "result": "error",
        "host_only": True,
        "receipts_enabled": None,
        "issues": [{"code": "preflight_unavailable", "path": "", "message": message}],
    }


def run_preflight(filename, root):
    script = HERE / filename
    if not script.is_file():
        return unavailable(f"{filename} is missing")
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            [sys.executable, "-B", str(script), "--", root],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            encoding="utf-8", env=env, timeout=TIMEOUT, check=False,
        )
    except subprocess.TimeoutExpired:
        return unavailable(f"{filename} timed out")
    except (OSError, UnicodeError):
        return unavailable(f"{filename} could not be run")
    try:
        report = strict_json(proc.stdout)
    except (ValueError, RecursionError):
        return unavailable(f"{filename} did not return a valid report")
    if not isinstance(report, dict):
        return unavailable(f"{filename} did not return a valid report")
    result = report.get("result")
    issues = report.get("issues")
    enabled = report.get("receipts_enabled")
    if (not isinstance(result, str) or result not in EXITS
            or proc.returncode != EXITS[result]
            or report.get("host_only") is not True
            or "receipts_enabled" not in report
            or not (enabled is None or isinstance(enabled, bool))
            or not isinstance(issues, list)
            or any(not isinstance(i, dict)
                   or not isinstance(i.get("code"), str)
                   or not isinstance(i.get("path"), str)
                   or not isinstance(i.get("message"), str)
                   for i in issues)):
        return unavailable(f"{filename} returned an inconsistent report")
    return report


def check(root):
    checks = {}
    issues = []
    notices = []

    for name, filename in PREFLIGHTS:
        original = run_preflight(filename, root)
        blocking = []
        advisory = []
        for issue in original["issues"]:
            item = dict(issue, preflight=name)
            # The default guest does not let the broker write receipts. This only
            # affects optional enabling and does not mean receipts are on.
            if (name == "broker" and original["result"] == "fail"
                    and original["receipts_enabled"] is False
                    and issue["code"] == "missing_write_permission"):
                advisory.append(item)
            else:
                blocking.append(item)

        enabled = original["receipts_enabled"]
        ok = (
            enabled is False
            and not blocking
            and (original["result"] == "pass"
                 or (original["result"] == "fail" and bool(advisory)))
        )
        if not ok and not blocking:
            if enabled is True:
                code, message = "receipts_enabled", "optional receipts are enabled"
            else:
                code, message = "preflight_unavailable", "could not verify that optional receipts are disabled"
            blocking.append({"code": code, "path": "", "message": message, "preflight": name})

        if ok:
            result = "pass"
        elif original["result"] == "error":
            result = "error"
        else:
            result = "fail"
        checks[name] = {
            "result": result,
            "receipts_enabled": enabled,
            "report": original,
        }
        issues.extend(blocking)
        notices.extend(advisory)

    states = [entry["receipts_enabled"] for entry in checks.values()]
    if any(state is True for state in states):
        enabled = True
    elif all(state is False for state in states) and not issues:
        enabled = False
    else:
        enabled = None

    if all(entry["result"] == "pass" for entry in checks.values()):
        result = "pass"
    elif all(entry["result"] == "error" for entry in checks.values()):
        result = "error"
    else:
        result = "fail"
    return {
        "result": result,
        "host_only": True,
        "receipts_enabled": enabled,
        "checks": checks,
        "issues": issues,
        "notices": notices,
    }


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", help="temporary staged root to inspect without changing it")
    args = parser.parse_args(argv)
    report = check(args.root)
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXITS[report["result"]]


if __name__ == "__main__":
    raise SystemExit(main())
