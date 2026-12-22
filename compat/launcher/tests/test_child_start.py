#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Checks how the guest check judges a run, then builds guest/child-start and checks the files. It doesn't run them:
that needs Wine. Exit 0 on pass, 1 on failure, 77 when only the mingw-w64 compiler is missing."""
import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "guest", "child-start")
CC = "x86_64-w64-mingw32-gcc"
OBJDUMP = "x86_64-w64-mingw32-objdump"


def guest():
    sys.dont_write_bytecode = True
    path = os.path.join(SRC, "guest-root", "usr", "local", "sbin", "wcos-child-start")
    spec = importlib.util.spec_from_loader("guest_child_start", importlib.machinery.SourceFileLoader("guest_child_start", path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def judge_cases(check):
    j = guest().judge
    out = "CHILDSTART OK\nWATCH parent.exe open=4 open_exec=%d\nWATCH child.exe open=2 open_exec=%d\nWATCH childstart.dll open=1 open_exec=0\n"
    app = "/wcos.slice/app-parent-exe-0123456789.scope"
    one = [("parent-exe-0123456789", "scope", "clean")]
    same = {"parent.exe": {app}, "child.exe": {app}}
    check("one scan, same scope: pass", j("run1", 0, out % (0, 0), one, same) == [])
    check("binfmt start: pass", j("binfmt", 0, out % (1, 0), one, same) == [])
    check("binfmt start without an execute open: fail", j("binfmt", 0, out % (0, 0), one, same) != [])
    check("child scanned too: fail", j("run1", 0, out % (0, 0), one * 2, same) != [])
    check("no scan: fail", j("run1", 0, out % (0, 0), [], same) != [])
    check("child executed by the kernel: fail", j("run1", 0, out % (0, 1), one, same) != [])
    check("child outside the scope: fail", j("run1", 0, out % (0, 0), one, dict(same, **{"child.exe": {"/system.slice"}})) != [])
    check("child never seen: fail", j("run1", 0, out % (0, 0), one, {"parent.exe": {app}}) != [])
    check("program failed: fail", j("run1", 3, out % (0, 0), one, same) != [])
    check("no WATCH lines: fail", j("run1", 0, "CHILDSTART OK", one, same) != [])


def main():
    bad = []

    def check(name, ok):
        print("%s %s" % ("ok  " if ok else "FAIL", name))
        if not ok:
            bad.append(name)

    judge_cases(check)
    if not shutil.which(CC) or not shutil.which(OBJDUMP):
        print("test_child_start: %s" % ("FAILED" if bad else "SKIP (mingw-w64 not installed)"))
        return 1 if bad else 77
    with tempfile.TemporaryDirectory() as out:
        r = subprocess.run(["make", "-C", SRC, "OUT=" + out], capture_output=True, text=True)
        if r.returncode:
            print(r.stdout + r.stderr)
        check("builds without warnings", r.returncode == 0)
        if r.returncode == 0:
            dump = {}
            for f in ("parent.exe", "child.exe", "childstart.dll"):
                path = os.path.join(out, f)
                with open(path, "rb") as fh:
                    check(f + " starts with MZ", fh.read(2) == b"MZ")
                dump[f] = subprocess.run([OBJDUMP, "-p", path], capture_output=True, text=True, check=True).stdout
            check("parent starts the child itself", "CreateProcessW" in dump["parent.exe"])
            check("parent loads the DLL at run time",
                  "LoadLibraryW" in dump["parent.exe"] and "DLL Name: childstart.dll" not in dump["parent.exe"])
            check("DLL exports childstart_value", "childstart_value" in dump["childstart.dll"])
            check("child starts nothing", "CreateProcess" not in dump["child.exe"])
    print("test_child_start: %s" % ("FAILED" if bad else "OK"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
