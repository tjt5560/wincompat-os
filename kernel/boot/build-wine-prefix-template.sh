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
IFS=$'\n\t'
umask 077

_scrub_path() {
  local s="${1:-}"
  local sed_bin="" tr_bin=""
  local dec="" dec_out="" pct_matched=0
  sed_bin="$(command -v sed 2>/dev/null || true)"
  if [ -z "$sed_bin" ] && [ -x /usr/bin/sed ]; then sed_bin=/usr/bin/sed; fi
  if [ -z "$sed_bin" ] && [ -x /bin/sed ]; then sed_bin=/bin/sed; fi
  tr_bin="$(command -v tr 2>/dev/null || true)"
  if [ -z "$tr_bin" ] && [ -x /usr/bin/tr ]; then tr_bin=/usr/bin/tr; fi
  if [ -z "$tr_bin" ] && [ -x /bin/tr ]; then tr_bin=/bin/tr; fi
  if [ -n "$sed_bin" ]; then
    pct_matched=0
    case "$s" in
      *%*|*\&*)
        dec="$(printf '%s' "$s" | "$sed_bin" -E \
          -e 's#%25#%#gI' -e 's#%25#%#gI' -e 's#%25#%#gI' \
          -e 's#%u002[fF]#/#gI' -e 's#%u005[cC]#\\#gI' \
          -e 's@&#92;|&#x0*5[cC];|&bsol;@\\@gI' -e 's@&#47;|&#x0*2[fF];|&sol;@/@gI' \
          -e 's#%2[fF]#/#g' -e 's#%5[cC]#\\#g' -e 's#%72#r#g' -e 's#%52#R#g' -e 's#%3[aA]#:#g')"
        if [ "$dec" != "$s" ]; then
          dec_out="$(printf '%s' "$dec" | "$sed_bin" -E \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
          if [ "$dec_out" != "$dec" ]; then
            s="$dec_out"
            pct_matched=1
          fi
        fi
        ;;
    esac
    if [ "$pct_matched" -eq 0 ]; then
      s="$(printf '%s' "$s" | "$sed_bin" -E \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
    fi
  fi
  if [ -n "$tr_bin" ]; then
    s="$(printf '%s' "$s" | "$tr_bin" '\000-\037\177' ' ')"
  fi
  printf '%s' "$s"
}

_reject_readonly_dir() {
  local label="$1" p="$2"
  local cur="$p"
  while [ ! -e "$cur" ] && [ ! -L "$cur" ]; do
    local parent
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ]; then
      break
    fi
    cur="$parent"
  done
  if [ ! -L "$cur" ] && [ -e "$cur" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$cur" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#222) == 0 )); then
      echo "error: refusing read-only ${label} directory: $(_scrub_path "$cur")" >&2
      exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
      if ! python3 -c 'import os, sys; st = os.statvfs(sys.argv[1]); fl = getattr(st, "f_flag", None); sys.exit(1 if (isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1))) else 0)' "$cur" 2>/dev/null; then
        echo "error: refusing read-only filesystem for ${label}: $(_scrub_path "$cur")" >&2
        exit 2
      fi
    fi
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  if [ -e "$p" ]; then
    local mode_oct=""
    mode_oct="$(stat -c '%a' -- "$p" 2>/dev/null || true)"
    if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#444) == 0 )); then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
    if [ ! -r "$p" ]; then
      echo "error: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
      exit 2
    fi
  fi
}

_reject_unsafe_path() {
  local label="$1" p="$2"
  local sp
  sp="$(_scrub_path "$p")"
  if [ -z "${p//[[:space:]]/}" ]; then
    echo "error: ${label} path must not be empty" >&2
    exit 2
  fi
  case "$p" in
    *[[:cntrl:]]*)
      echo "error: refusing control character in ${label}: $sp" >&2
      exit 2
      ;;
  esac
  local p_norm="${p//\\//}"
  case "$p_norm" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $p_norm; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $sp" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="$p_norm"
  while [[ "$p_slash" == //* ]]; do
    p_slash="${p_slash#/}"
  done
  case "$p_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $sp" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $sp" >&2
    exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ] || { [ -e "$p" ] && [ ! -f "$p" ] && [ ! -d "$p" ]; }; then
    echo "error: refusing special file in ${label}: $sp" >&2
    exit 2
  fi
  local cur="$p" parent=""
  while :; do
    parent="$(dirname -- "$cur")"
    if [ "$parent" = "$cur" ] || [ "$parent" = "." ] || [ "$parent" = "/" ]; then
      break
    fi
    if [ -L "$parent" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $(_scrub_path "$parent")" >&2
      exit 2
    fi
    if [ -e "$parent" ] && [ ! -d "$parent" ]; then
      echo "error: refusing non-directory ancestor in ${label}: $(_scrub_path "$parent")" >&2
      exit 2
    fi
    cur="$parent"
  done
  local check_dir
  check_dir="$(dirname -- "$p")"
  if [ -d "$check_dir" ]; then
    local rp
    rp="$(realpath -m -- "$p" 2>/dev/null || true)"
    case "$rp" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "error: refusing resolved virtual system path in ${label}: $(_scrub_path "$rp")" >&2
        exit 2
        ;;
    esac
  fi
}
if [ "$#" -ne 1 ]; then
  echo "usage: build-wine-prefix-template.sh ROOTFS_DIR" >&2
  exit 2
fi
if [ "${FORCE_WINE_TEMPLATE+set}" = set ] && [ -z "$FORCE_WINE_TEMPLATE" ]; then
  echo "error: FORCE_WINE_TEMPLATE must be 0 or 1" >&2
  exit 2
fi
case "${FORCE_WINE_TEMPLATE:-0}" in
  0|1) ;;
  *) echo "error: FORCE_WINE_TEMPLATE must be 0 or 1" >&2; exit 2 ;;
esac
D="$1"
_reject_unsafe_path "ROOTFS_DIR" "$D"
D_RP="$(realpath -m -- "$D" 2>/dev/null || true)"
if [ "$D" = "/" ] || [ "$D_RP" = "/" ] || [ -L "$D" ] || [ -p "$D" ] || [ ! -d "$D" ]; then
  echo "error: ROOTFS_DIR must be an existing non-root directory: $(_scrub_path "$D")" >&2
  exit 2
fi
if [ -L "$D/etc" ] || [ ! -d "$D/etc" ]; then
  echo "build-wine-prefix-template: $(_scrub_path "$D") is not a rootfs tree" >&2
  exit 2
fi
for sub in usr proc dev; do
  if [ -L "$D/$sub" ] || { [ -e "$D/$sub" ] && [ ! -d "$D/$sub" ]; }; then
    echo "error: refusing non-directory ${sub} in ROOTFS_DIR: $(_scrub_path "$D/$sub")" >&2
    exit 2
  fi
done
_reject_readonly_dir "ROOTFS_DIR" "$D"
_reject_readonly_dir "ROOTFS_DIR/usr" "$D/usr"

TPL="$D/usr/share/wcos/wine-prefix-template"
STAMP="$TPL/.wcos-template-version"
_reject_unsafe_path "TPL" "$TPL"
_reject_unsafe_path "STAMP" "$STAMP"
if [ -e "$TPL" ] && [ ! -d "$TPL" ]; then
  echo "error: refusing non-directory TPL: $(_scrub_path "$TPL")" >&2
  exit 2
fi
if [ -d "$STAMP" ]; then
  echo "error: refusing directory STAMP: $(_scrub_path "$STAMP")" >&2
  exit 2
fi
MISSING_TOOLS=()
for t in sudo chroot mountpoint python3; do
  command -v "$t" >/dev/null 2>&1 || MISSING_TOOLS+=("$t")
done
if [ "${#MISSING_TOOLS[@]}" -gt 0 ]; then
  echo "error: missing required tools: $(IFS=' '; echo "${MISSING_TOOLS[*]}")" >&2
  exit 1
fi
APP_ID=1001
APP_HOME=/var/lib/wcos-app

BUILD_REL=""
BUILD_HOST=""
MOUNTED_PROC=0
MOUNTED_DEV=0
cleanup() {
  if [ "$MOUNTED_DEV" = 1 ]; then sudo umount -l "$D/dev" 2>/dev/null || true; fi
  if [ "$MOUNTED_PROC" = 1 ]; then sudo umount -l "$D/proc" 2>/dev/null || true; fi
  [ -z "$BUILD_HOST" ] || sudo rm -rf "$BUILD_HOST" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Mount minimal /proc before invoking wine (Wine reads /proc/self/exe to locate ntdll.so)
sudo mkdir -p "$D/proc" "$D/dev"
if ! mountpoint -q "$D/proc" 2>/dev/null; then
  sudo mount -t proc proc "$D/proc"
  MOUNTED_PROC=1
fi

WINE_VER="$(sudo chroot "$D" wine --version)"
if [ "${FORCE_WINE_TEMPLATE:-0}" != 1 ] \
  && [ ! -L "$STAMP" ] && [ ! -p "$STAMP" ] && [ -f "$STAMP" ] \
  && [ "$(head -c 256 "$STAMP")" = "$WINE_VER" ] \
  && [ -f "$TPL/system.reg" ] \
  && [ -f "$TPL/.update-timestamp" ]; then
  echo "wine-prefix-template: up to date ($WINE_VER, $(sudo du -sh "$TPL" | cut -f1))"
  exit 0
fi

sudo mkdir -p "$D/tmp"
BUILD_HOST="$(sudo mktemp -d "$D/tmp/wcos-prefix-build.XXXXXX")"
BUILD_REL="/tmp/$(basename "$BUILD_HOST")"
sudo chmod 0700 "$BUILD_HOST"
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
