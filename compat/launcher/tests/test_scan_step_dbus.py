#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Missing-dbus-next behaviour of compat/launcher/tests/test_scan_step.py (Coordinator ruling, 2026-12-16).

Runs test_scan_step.py as a subprocess with dbus_next hidden by a stub module on PYTHONPATH that raises ImportError:
  - WCOS_REQUIRE_DBUS unset: the fake-broker cases and step-no-bus-blocks SKIP, exit 77 (smoke SKIP).
  - WCOS_REQUIRE_DBUS=1: those cases FAIL instead, exit 1 (not 77).
  - dbus_next available: exit 0 and "test_scan_step: OK", also with WCOS_REQUIRE_DBUS=1.
"""
import os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TEST = os.path.join(HERE, "test_scan_step.py")
failures = []


def check(name, ok, detail=""):
    print("DBUS-CASE %s: %s%s" % (name, "PASS" if ok else "FAIL", "" if ok else " (%s)" % detail))
    if not ok:
        failures.append(name)


def run(hide, require):
    env = dict(os.environ)
    env.pop("WCOS_REQUIRE_DBUS", None)
    if require:
        env["WCOS_REQUIRE_DBUS"] = "1"
    with tempfile.TemporaryDirectory(prefix="wcos-nodbus-") as d:
        if hide:
            with open(os.path.join(d, "dbus_next.py"), "w") as f:
                f.write('raise ImportError("dbus_next hidden by test_scan_step_dbus")\n')
            env["PYTHONPATH"] = d + os.pathsep + env.get("PYTHONPATH", "")
        p = subprocess.run([sys.executable, TEST], capture_output=True, text=True, timeout=110, env=env,
                           stdin=subprocess.DEVNULL)
    return p.returncode, p.stdout + p.stderr


try:
    import dbus_next  # noqa: F401
    have = True
except ImportError:
    have = False

rc, out = run(hide=True, require=False)
check("hidden-unset-skips-no-bus", "STEP-CASE step-no-bus-blocks: SKIP" in out, out[-400:])
check("hidden-unset-exit-77", rc == 77, "rc=%d" % rc)
check("hidden-unset-no-failures", " 0 failed" in out and "STEP-CASE step-no-bus-blocks: FAIL" not in out, out[-400:])

rc, out = run(hide=True, require=True)
check("hidden-require-fails-no-bus", "STEP-CASE step-no-bus-blocks: FAIL" in out, out[-400:])
check("hidden-require-exit-1", rc == 1, "rc=%d" % rc)

if have:
    for req in (False, True):
        rc, out = run(hide=False, require=req)
        check("present-require-%d-passes" % req, rc == 0 and "test_scan_step: OK" in out
              and "test_scan_step cases: 33 passed, 0 skipped, 0 failed" in out, "rc=%d %s" % (rc, out[-300:]))
else:
    print("DBUS-CASE present-runs: SKIP (dbus_next not installed here)")

print("test_scan_step_dbus: OK" if not failures else "test_scan_step_dbus: FAILED (%d)" % len(failures))
sys.exit(1 if failures else 0)
