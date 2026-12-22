#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Builds guest/child-start and checks the files. It doesn't run them: that needs Wine, in the guest.
Exit 0 on pass, 1 on failure, 77 when the mingw-w64 compiler is missing."""
import os
import shutil
import subprocess
import sys
import tempfile

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "guest", "child-start")
CC = "x86_64-w64-mingw32-gcc"
OBJDUMP = "x86_64-w64-mingw32-objdump"


def main():
    if not shutil.which(CC) or not shutil.which(OBJDUMP):
        print("test_child_start: SKIP (mingw-w64 not installed)")
        return 77
    bad = []

    def check(name, ok):
        print("%s %s" % ("ok  " if ok else "FAIL", name))
        if not ok:
            bad.append(name)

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
