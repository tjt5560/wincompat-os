#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Offline unit tests for wiring /usr/share/wcos/wine-prefix-template into wcos-systemd-wine.img.
No QEMU, no root, no image needed. Prints 'test_wine_prefix_template_wiring: N passed, M failed'.
Optional: WCOS_WINE_IMAGE=<img> also checks the template inside a built image via debugfs (no sudo)."""
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
IMG = os.path.dirname(HERE)
ROOT = os.path.dirname(os.path.dirname(IMG))
P = F = 0


def ok(name, cond, detail=""):
    global P, F
    if cond:
        P += 1
        print(f"  ok   {name}")
    else:
        F += 1
        print(f"  FAIL {name}{' - ' + detail if detail else ''}")


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


bi = read(os.path.join(IMG, "build-image.sh"))
helper = read(os.path.join(ROOT, "compat", "launcher", "wcos-run-helper"))
tpl_path = os.path.join(ROOT, "kernel", "boot", "build-wine-prefix-template.sh")
tpl_script = read(tpl_path)

ok("build-wine-prefix-template.sh exists and is executable",
   os.path.isfile(tpl_path) and os.access(tpl_path, os.X_OK))
ok("build-image.sh defaults WCOS_WINE_TEMPLATE=1 and validates 0|1",
   'WCOS_WINE_TEMPLATE="${WCOS_WINE_TEMPLATE:-1}"' in bi
   and 'case "$WCOS_WINE_TEMPLATE" in 0|1)' in bi)
ok("build-image.sh checks WINE_TPL executable before sudo mmdebstrap",
   'WINE_TPL="$ROOT/kernel/boot/build-wine-prefix-template.sh"' in bi
   and '[ -x "$WINE_TPL" ]' in bi
   and bi.index('[ -x "$WINE_TPL" ]') < bi.index("sudo mmdebstrap --mode=root"))
ok("build-image.sh invokes WINE_TPL after PE debug strip and before mkfs.ext4",
   'FORCE_WINE_TEMPLATE="${FORCE_WINE_TEMPLATE:-$stripped_any}" "$WINE_TPL" "$DIR"' in bi
   and bi.index("--strip-debug") < bi.index('"$WINE_TPL" "$DIR"')
   and bi.index('"$WINE_TPL" "$DIR"') < bi.index("sudo mkfs.ext4"))
ok("build-image.sh does not populate per-user /var/lib/wcos-app/.wcos/prefix at build time",
   "/var/lib/wcos-app/.wcos/prefix" not in bi)

helper_tpl = re.search(r'^\s+"wine_prefix_template":\s*"([^"]+)"', helper, re.M)
ok("wcos-run-helper template path matches build-wine-prefix-template.sh",
   helper_tpl is not None
   and helper_tpl.group(1) == "/usr/share/wcos/wine-prefix-template"
   and 'TPL="$D/usr/share/wcos/wine-prefix-template"' in tpl_script)
ok("wcos-run-helper stamp name matches build-wine-prefix-template.sh",
   ".wcos-template-version" in helper
   and 'STAMP="$TPL/.wcos-template-version"' in tpl_script)

env = dict(os.environ, PATH="/usr/bin:/bin", WCOS_WINE="1", WCOS_WINE_TEMPLATE="yes")
r = subprocess.run(["bash", os.path.join(IMG, "build-image.sh")],
                   env=env, capture_output=True, text=True, timeout=30)
ok("WCOS_WINE_TEMPLATE=yes refused before sudo",
   r.returncode != 0 and "WCOS_WINE_TEMPLATE must be 0 or 1" in r.stdout,
   r.stdout[-200:])

im = os.environ.get("WCOS_WINE_IMAGE")
dbg = shutil.which("debugfs") or "/sbin/debugfs"
if im and os.path.isfile(im) and os.access(dbg, os.X_OK):
    off = (1 + 128) * 1024 * 1024
    for rel in (
        "/usr/share/wcos/wine-prefix-template/.wcos-template-version",
        "/usr/share/wcos/wine-prefix-template/system.reg",
        "/usr/share/wcos/wine-prefix-template/drive_c/windows/system32/kernel32.dll",
    ):
        st = subprocess.run([dbg, "-R", f"stat {rel}", f"{im}?offset={off}"],
                            capture_output=True, text=True).stdout
        ok(f"image: {rel} present", "Mode:" in st, st.strip()[:120])
else:
    print("  skip image check (set WCOS_WINE_IMAGE=<built wcos-systemd-wine.img>)")

print(f"test_wine_prefix_template_wiring: {P} passed, {F} failed")
sys.exit(1 if F else 0)
