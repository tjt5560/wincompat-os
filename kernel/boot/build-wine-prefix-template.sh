#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Pre-populate a read-only Wine prefix template inside a rootfs tree at
# /usr/share/wcos/wine-prefix-template (root-owned, mode a+rX,go-w), stamped with
# `wine --version` in .wcos-template-version. Byte-identical builtin DLLs under
# system32, syswow64, and winsxs are symlinked to /usr/lib/.../wine/*-windows so
# the template stays ~30 MB instead of ~1.4 GB and copies in ~1-2 s inside QEMU.
# At runtime, the guest copies this template into the app user's 0700 WINEPREFIX
# instead of running a ~56 s wineboot -i on every boot
# (see docs/security/SECURITY_SUITE_ARCHITECTURE.md §7.1).
#
# Usage: build-wine-prefix-template.sh ROOTFS_DIR
# Env:   FORCE_WINE_TEMPLATE=1  rebuild even if .wcos-template-version matches
set -euo pipefail
D="${1:?usage: build-wine-prefix-template.sh ROOTFS_DIR}"
[ -d "$D/etc" ] || { echo "build-wine-prefix-template: $D is not a rootfs tree"; exit 1; }

TPL="$D/usr/share/wcos/wine-prefix-template"
STAMP="$TPL/.wcos-template-version"
APP_ID=1001
APP_HOME=/var/lib/wcos-app

BUILD_REL="/tmp/wcos-prefix-build.$$"
BUILD_HOST="$D$BUILD_REL"
MOUNTED_PROC=0
MOUNTED_DEV=0
cleanup() {
  if [ "$MOUNTED_DEV" = 1 ]; then sudo umount -l "$D/dev" 2>/dev/null || true; fi
  if [ "$MOUNTED_PROC" = 1 ]; then sudo umount -l "$D/proc" 2>/dev/null || true; fi
  sudo rm -rf "$BUILD_HOST" 2>/dev/null || true
}
trap cleanup EXIT

# Mount minimal /proc before invoking wine (Wine reads /proc/self/exe to locate ntdll.so)
sudo mkdir -p "$D/proc" "$D/dev"
if ! mountpoint -q "$D/proc" 2>/dev/null; then
  sudo mount -t proc proc "$D/proc"
  MOUNTED_PROC=1
fi

WINE_VER="$(sudo chroot "$D" wine --version)"
if [ "${FORCE_WINE_TEMPLATE:-0}" != 1 ] \
  && [ -f "$STAMP" ] \
  && [ "$(cat "$STAMP")" = "$WINE_VER" ] \
  && [ -f "$TPL/system.reg" ] \
  && [ -f "$TPL/.update-timestamp" ]; then
  echo "wine-prefix-template: up to date ($WINE_VER, $(sudo du -sh "$TPL" | cut -f1))"
  exit 0
fi

sudo mkdir -p "$BUILD_HOST/prefix" "$BUILD_HOST/xdg"
sudo chown -R "$APP_ID:$APP_ID" "$BUILD_HOST"
sudo chmod 0700 "$BUILD_HOST/prefix" "$BUILD_HOST/xdg"

if ! mountpoint -q "$D/dev" 2>/dev/null; then
  sudo mount --bind /dev "$D/dev"
  MOUNTED_DEV=1
fi

start=$(date +%s)
# Run wineboot -i as wcos-app (uid/gid 1001) with HOME=/var/lib/wcos-app so user-profile
# symlinks target the real runtime home, while WINEPREFIX writes into $BUILD_REL/prefix.
sudo chroot --userspec="$APP_ID:$APP_ID" "$D" \
  env -i \
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    HOME="$APP_HOME" \
    USER="wcos-app" \
    WINEPREFIX="$BUILD_REL/prefix" \
    WINEDEBUG="-all" \
    WINEDLLOVERRIDES="mscoree,mshtml=" \
    LANG="C.UTF-8" \
    XDG_RUNTIME_DIR="$BUILD_REL/xdg" \
  sh -c 'wineboot -i && wineserver -w'

# Verify essential prefix artifacts before deduplicating and installing
for req in system.reg user.reg userdef.reg .update-timestamp \
           drive_c/windows/system32/kernel32.dll \
           drive_c/windows/syswow64/kernel32.dll; do
  if ! sudo test -s "$BUILD_HOST/prefix/$req"; then
    echo "build-wine-prefix-template: missing or empty $req" >&2
    exit 1
  fi
done

# Replace byte-identical Wine builtin DLLs/EXEs in system32, syswow64, and winsxs
# with symlinks into /usr/lib/.../wine/*-windows so the template stays small and
# copies fast at boot. Files that differ stay real copies inside the template.
sudo python3 - "$D" "$BUILD_HOST/prefix" <<'PYEOF'
import filecmp
import os
import sys

rootfs, prefix = sys.argv[1], sys.argv[2]
x64_rel = "/usr/lib/x86_64-linux-gnu/wine/x86_64-windows"
i386_rel = "/usr/lib/i386-linux-gnu/wine/i386-windows"

def dedupe_dir(target_dir, cand_rels, recursive=False):
    linked = 0
    saved = 0
    if not os.path.isdir(target_dir):
        return linked, saved
    walker = os.walk(target_dir) if recursive else [(target_dir, [], os.listdir(target_dir))]
    for root, _, files in walker:
        for fn in files:
            p = os.path.join(root, fn)
            if not os.path.isfile(p) or os.path.islink(p):
                continue
            sz = os.path.getsize(p)
            for rel in cand_rels:
                sp = rootfs + rel + "/" + fn
                if os.path.isfile(sp) and not os.path.islink(sp) and os.path.getsize(sp) == sz and filecmp.cmp(p, sp, shallow=False):
                    os.unlink(p)
                    os.symlink(rel + "/" + fn, p)
                    linked += 1
                    saved += sz
                    break
    return linked, saved

n1, s1 = dedupe_dir(os.path.join(prefix, "drive_c/windows/system32"), [x64_rel], recursive=False)
n2, s2 = dedupe_dir(os.path.join(prefix, "drive_c/windows/syswow64"), [i386_rel], recursive=False)
n3, s3 = dedupe_dir(os.path.join(prefix, "drive_c/windows/winsxs"), [x64_rel, i386_rel], recursive=True)
print(f"wine-prefix-template: symlink-deduped {n1+n2+n3} files ({(s1+s2+s3)/1048576:.1f} MB saved)")
PYEOF

# Ensure no symlink in the template leaks the temporary build directory
if sudo find "$BUILD_HOST/prefix" -type l -lname "*$BUILD_REL*" | grep -q .; then
  echo "build-wine-prefix-template: symlink leaks $BUILD_REL" >&2
  exit 1
fi

sudo rm -rf "$TPL"
sudo install -d -o 0 -g 0 -m 0755 "$D/usr/share/wcos"
sudo mv "$BUILD_HOST/prefix" "$TPL"
printf '%s\n' "$WINE_VER" | sudo tee "$STAMP" >/dev/null
# Ship read-only in /usr (root:root, a+rX,go-w); symlinks are unaffected by chmod -R
sudo chown -Rh 0:0 "$TPL"
sudo chmod -R a+rX,go-w "$TPL"
elapsed=$(($(date +%s) - start))
echo "wine-prefix-template: built $WINE_VER in ${elapsed}s ($(sudo du -sh "$TPL" | cut -f1))"
