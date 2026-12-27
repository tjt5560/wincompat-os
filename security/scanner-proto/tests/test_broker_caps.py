#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline tests for the Dec 15 slot-3 failure: the engine's setuid(65534) failed with EPERM because the
broker process had lost CAP_SETUID before it started. Observed in the guest (worker, started by the
bus-activated unit): CapEff=000001f3fdfeff7f against CapBnd=000001f3fdfeffff, i.e. only bit 7 missing.

Mechanism (systemd 257.13, the version in the image; src/core/exec-invoke.c):
  * User= set, even to root, makes the unit's uid valid (line ~4496, get_fixed_user).
  * needs_setuid is true for a normal service start (line ~4922).
  * The unit uses seccomp-based options (MemoryDenyWriteExecute, RestrictNamespaces, ...) and no
    SystemCallFilter, so context_has_seccomp() and seccomp_allows_drop_privileges() are both true:
    keep_seccomp_privileges = true (lines ~5292-5296).
  * After enforce_user(), "if (keep_seccomp_privileges) ... drop_capability(CAP_SETUID)" (lines ~5353-5354)
    clears CAP_SETUID from the inheritable, permitted AND effective sets (capability-util.c
    change_capability). It is not given back afterwards.
  * The bounding set still has it, but NoNewPrivileges=yes makes the kernel cap the exec's permitted set at the
    old permitted set (security/commoncap.c cap_bprm_creds_from_file, LSM_UNSAFE_NO_NEW_PRIVS), so the python3
    the unit execs does not regain it. CapPrm lacks bit 7 too: a permanent drop, not just a lowered CapEff.
  * systemd-run does not set User=, so the uid stays invalid, keep_seccomp_privileges stays false, and the
    bisection never saw the drop.
Fix: no User= in the unit (a system service is root anyway).

What this file proves offline:
  A  a model of that systemd decision: the shipped unit does not drop CAP_SETUID, the old unit (User=root added
     back) does, and AmbientCapabilities=CAP_SETUID would also prevent it;
  B  the kernel half, reproduced on this box in a user namespace (no root needed): drop bit 7 from the
     inheritable/permitted/effective sets like systemd does, set no_new_privs, exec: the bit stays gone while
     the bounding set keeps it (the guest's pattern); without no_new_privs the exec gets it back;
  C  a broker started that way fails closed: the engine does not start (worker exit status 4), no scan status
     is produced, and the broker's CAPS line and WARNING name the missing capability;
  D  the CAPS startup line and warning logic, and that both service entry points call it;
  E  the worker's diagnostics carry all five capability sets.
Real root is not needed, and not available on the build box: B and C use a user namespace (unshare -Ur) where the
process is root with the full set inside that namespace; they skip when user namespaces are unavailable.
"""
import configparser
import os
import shutil
import subprocess
import tempfile
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
PROTO = os.path.dirname(HERE)
sys.path.insert(0, PROTO)
import sandbox  # noqa: E402
import wcos_broker as wb  # noqa: E402

UNIT = os.path.join(PROTO, "systemd", "wcos-security-broker.service")
FULL = "000001ffffffffff"

SECCOMP_OPTIONS = ("LockPersonality", "MemoryDenyWriteExecute", "PrivateDevices", "ProtectClock", "ProtectHostname",
                   "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs", "RestrictRealtime",
                   "RestrictSUIDSGID")


def load_service(extra=""):
    with open(UNIT) as f:
        text = f.read()
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.optionxform = str
    cp.read_string(text.replace("[Install]", extra + "\n[Install]") if extra else text)
    return cp["Service"]


def systemd_drops_cap_setuid(s) -> bool:
    """Model of systemd 257's decision in exec_invoke() (see the module docstring): True if the service process
    ends up without CAP_SETUID although the bounding set has it."""
    uid_valid = "User" in s or s.get("DynamicUser", "no") == "yes"        # get_fixed_user() fills uid
    has_seccomp = (any(s.get(k, "no") not in ("no", "") for k in SECCOMP_OPTIONS)
                   or "RestrictAddressFamilies" in s or "RestrictNamespaces" in s
                   or "SystemCallArchitectures" in s or "SystemCallFilter" in s or "SystemCallLog" in s)
    names = set((s.get("SystemCallFilter", "")).replace("~", " ").replace("@", " @").split())
    if "SystemCallFilter" not in s:
        allows = True
    elif s["SystemCallFilter"].lstrip().startswith("~"):
        allows = not ({"capget", "capset", "prctl"} & names)                # deny-list
    else:
        allows = {"capget", "capset", "prctl"} <= names                     # allow-list
    ambient = s.get("AmbientCapabilities", "").split()
    keep_seccomp_privileges = uid_valid and has_seccomp and allows         # exec-invoke.c: needs_setuid && ...
    return keep_seccomp_privileges and "CAP_SETUID" not in ambient


class ModelOfSystemd(unittest.TestCase):
    def test_a_shipped_unit_keeps_cap_setuid(self):
        s = load_service()
        self.assertNotIn("User", s)
        self.assertFalse(systemd_drops_cap_setuid(s))

    def test_a_old_unit_with_user_root_loses_it(self):
        s = load_service("")
        s["User"] = "root"                       # what the unit had when slot 3 failed
        self.assertTrue(systemd_drops_cap_setuid(s), "model must reproduce the observed drop")

    def test_a_ambient_capability_would_also_keep_it(self):
        s = load_service()
        s["User"] = "root"
        s["AmbientCapabilities"] = "CAP_SETUID CAP_SETGID CAP_SYS_ADMIN"
        self.assertFalse(systemd_drops_cap_setuid(s))

    def test_a_no_other_user_or_credential_directive(self):
        s = load_service()
        for k in ("User", "Group", "DynamicUser", "SupplementaryGroups", "CapabilityBoundingSet",
                  "SecureBits", "PrivateUsers", "SystemCallFilter"):
            self.assertNotIn(k, s, k)
        self.assertEqual(s.get("NoNewPrivileges"), "yes")        # stays: hardening is not weakened


def _userns_ok():
    return bool(shutil.which("unshare")) and subprocess.run(["unshare", "-Ur", "true"], capture_output=True).returncode == 0


DROP_AND_EXEC = (
    "import ctypes, os, sys\n"
    "nnp = sys.argv[1] == 'nnp'\n"
    "libc = ctypes.CDLL(None, use_errno=True)\n"
    "class H(ctypes.Structure): _fields_ = [('v', ctypes.c_uint32), ('pid', ctypes.c_int)]\n"
    "class D(ctypes.Structure): _fields_ = [('e', ctypes.c_uint32), ('p', ctypes.c_uint32), ('i', ctypes.c_uint32)]\n"
    "h = H(0x20080522, 0); d = (D * 2)()\n"
    "assert libc.syscall(125, ctypes.byref(h), d) == 0\n"                     # capget
    "for f in ('e', 'p', 'i'): setattr(d[0], f, getattr(d[0], f) & ~(1 << 7))\n"   # systemd drop_capability(CAP_SETUID)
    "assert libc.syscall(126, ctypes.byref(h), d) == 0\n"                     # capset
    "if nnp: assert libc.prctl(38, 1, 0, 0, 0) == 0\n"                        # NoNewPrivileges=yes
    "os.execv(sys.executable, [sys.executable, '-B'] + sys.argv[2:])\n")


def caps_of(cmd_out: str) -> dict:
    return {k: v for k, v in (tok.split("=") for tok in cmd_out.split() if tok.startswith("Cap"))}


@unittest.skipUnless(_userns_ok(), "user namespaces unavailable")
class KernelHalf(unittest.TestCase):
    PRINT = ("import re;print(' '.join(a+'='+b for a,b in re.findall(r'(?m)^(Cap(?:Inh|Prm|Eff|Bnd|Amb)):\\s+(\\w+)', "
             "open('/proc/self/status').read())))")

    def run_dropped(self, mode):
        r = subprocess.run(["unshare", "-Ur", sys.executable, "-B", "-c", DROP_AND_EXEC, mode, "-c", self.PRINT],
                           capture_output=True, text=True, timeout=60, env={"PATH": "/usr/bin:/bin"})
        self.assertEqual(r.returncode, 0, r.stderr)
        return caps_of(r.stdout)

    def test_b_dropped_bit_is_permanent_under_no_new_privs(self):
        c = self.run_dropped("nnp")
        bit7 = 1 << 7
        self.assertFalse(int(c["CapPrm"], 16) & bit7, c)          # permanent: CapPrm lacks it, not just CapEff
        self.assertFalse(int(c["CapEff"], 16) & bit7, c)
        self.assertTrue(int(c["CapBnd"], 16) & bit7, c)           # bounding set still has it: the guest's pattern
        self.assertEqual(int(c["CapEff"], 16), int(c["CapBnd"], 16) & ~bit7)

    def test_b_control_without_no_new_privs_regains_it(self):
        with open("/proc/self/status", encoding="utf-8") as f:
            status = dict(line.split(":", 1) for line in f if ":" in line)
        inherited = status["NoNewPrivs"].strip()
        self.assertIn(inherited, ("0", "1"))
        c = self.run_dropped("plain")
        if inherited == "1":
            # An outer sandbox can already enforce no_new_privs; it cannot be cleared.
            # The dropped capability must then remain unavailable across exec.
            self.assertFalse(int(c["CapPrm"], 16) & (1 << 7), c)
            self.assertFalse(int(c["CapEff"], 16) & (1 << 7), c)
        else:
            self.assertTrue(int(c["CapPrm"], 16) & (1 << 7), c)

    def test_c_broker_without_cap_setuid_fails_closed(self):
        """A faithful stub of the systemd start: drop the bit, set no_new_privs, exec the real broker 'status'.
        Inside the user namespace the worker's id drop fails (setgroups is denied there) whatever the cause;
        what is asserted is the contract: engine does not start, no status JSON, exit 2, and the broker's own
        CAPS line and WARNING say that CAP_SETUID is missing and permanently so."""
        # The namespace maps this user to root, whose default home may be inaccessible.
        # Give the broker an isolated store so the test reaches the sandbox check.
        with tempfile.TemporaryDirectory(prefix="wcos-broker-caps-") as td:
            r = subprocess.run(["unshare", "-Ur", sys.executable, "-B", "-c", DROP_AND_EXEC, "nnp",
                                os.path.join(PROTO, "wcos_broker.py"), "status",
                                "--store", os.path.join(td, "quarantine")],
                               capture_output=True, text=True, timeout=120, env={"PATH": "/usr/bin:/bin"})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn('"sandbox"', r.stdout)
        self.assertIn("engine start failed", r.stderr)
        self.assertIn("worker exit status 4", r.stderr)
        self.assertIn("cannot drop privileges to 65534", r.stderr)
        caps = [line for line in r.stderr.splitlines() if line.startswith("wcos-broker: CAPS euid=0")]
        self.assertEqual(len(caps), 1, r.stderr)
        self.assertIn("CAP_SETUID=no", caps[0])
        self.assertIn("CAP_SETGID=yes", caps[0])
        self.assertIn("CapPrm=000001ffffffff7f", caps[0])
        self.assertIn("CAPS WARNING: root without CAP_SETUID", r.stderr)
        self.assertIn("sandbox: before=", r.stderr)                          # the worker's own diagnostics


class CapsLine(unittest.TestCase):
    def ps(self, prm=FULL, eff=FULL, bnd=FULL):
        return {"CapInh": "0" * 16, "CapPrm": prm, "CapEff": eff, "CapBnd": bnd, "CapAmb": "0" * 16}

    def run_log(self, ps, euid):
        out = []
        with mock.patch.object(wb, "log", out.append), mock.patch.object(sandbox, "proc_status", lambda: ps), \
                mock.patch.object(wb.os, "geteuid", return_value=euid), mock.patch.object(sandbox.os, "geteuid", return_value=euid):
            wb.log_startup_caps()
        return out

    def test_d_full_root_logs_one_line_no_warning(self):
        out = self.run_log(self.ps(), 0)
        self.assertEqual(len(out), 1)
        for k in ("CAPS euid=0", "CapInh=", "CapPrm=" + FULL, "CapEff=" + FULL, "CapBnd=" + FULL, "CapAmb=",
                  "CAP_SETUID=yes", "CAP_SETGID=yes", "CAP_SYS_ADMIN=yes"):
            self.assertIn(k, out[0])

    def test_d_permanent_drop_is_distinguishable_from_a_lowered_effective_set(self):
        permanent = self.run_log(self.ps(prm="000001ffffffff7f", eff="000001ffffffff7f"), 0)
        lowered = self.run_log(self.ps(prm=FULL, eff="000001ffffffff7f"), 0)
        self.assertIn("CAP_SETUID=no", permanent[0])
        self.assertIn("CapPrm=000001ffffffff7f", permanent[0])
        self.assertIn("CAP_SETUID=no", lowered[0])                  # not usable now either way
        self.assertIn("CapPrm=" + FULL, lowered[0])                 # but CapPrm still shows it could be raised
        self.assertTrue(any("WARNING" in line for line in permanent) and any("WARNING" in line for line in lowered))

    def test_d_no_warning_for_a_non_root_broker(self):
        out = self.run_log(self.ps(prm="0" * 16, eff="0" * 16), 1000)
        self.assertEqual(len(out), 1)
        self.assertNotIn("WARNING", out[0])

    def test_d_logging_never_stops_the_broker(self):
        out = []
        with mock.patch.object(wb, "log", out.append), mock.patch.object(sandbox, "proc_status", side_effect=OSError):
            wb.log_startup_caps()
        self.assertEqual(out, ["CAPS unavailable: OSError"])

    def test_d_both_service_entry_points_log_the_caps(self):
        with open(os.path.join(PROTO, "wcos_dbus.py")) as f:
            src = f.read()
        self.assertIn("wb.log_startup_caps()", src[src.index("async def _serve("):])
        with open(os.path.join(PROTO, "wcos_broker.py")) as f:
            src = f.read()
        self.assertIn("log_startup_caps()", src[src.index("def main("):])

    def test_e_worker_diag_has_all_five_sets(self):
        src = {"CapInh": "1", "CapPrm": "2", "CapEff": "3", "CapBnd": "4", "CapAmb": "5", "PPid": "9"}
        text = "".join(f"{k}:\t{v}\n" for k, v in src.items())
        with mock.patch.object(sandbox, "_read_file", lambda p, n=4096: text):
            got = sandbox.proc_status()
        self.assertEqual({k: got[k] for k in src}, src)


if __name__ == "__main__":
    unittest.main(verbosity=1)
