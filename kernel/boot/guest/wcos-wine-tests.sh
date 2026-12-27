#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Wine bring-up and app-corpus tests, run inside the WCOS guest (PID 1 = wcos-guest-init).
# Every step prints a "WCOS-WINE:" marker with its result and wall time (seconds); per-app checks
# print "WCOS-WINE: CHECK <name> PASS|FAIL" and the run ends with
# "WCOS-WINE: summary <n> passed, <m> failed" and "WCOS-WINE: done". Logs go to /results.
# Kernel command line knobs: wcos.minfree=<MB> (free space needed on /, default 1024).
# Run as the unprivileged app account (wcos-guest-init starts this script as wcos-app, uid 1001,
# HOME=/var/lib/wcos-app). The prefix lives in HOME and is owned by that account.
set -u
IFS='
	'
umask 077

_scrub_path() {
  _sp_s="${1:-}"
  _sp_sed="$(command -v sed 2>/dev/null || true)"
  if [ -z "$_sp_sed" ] && [ -x /usr/bin/sed ]; then _sp_sed=/usr/bin/sed; fi
  if [ -z "$_sp_sed" ] && [ -x /bin/sed ]; then _sp_sed=/bin/sed; fi
  _sp_tr="$(command -v tr 2>/dev/null || true)"
  if [ -z "$_sp_tr" ] && [ -x /usr/bin/tr ]; then _sp_tr=/usr/bin/tr; fi
  if [ -z "$_sp_tr" ] && [ -x /bin/tr ]; then _sp_tr=/bin/tr; fi
  if [ -n "$_sp_sed" ]; then
    _sp_matched=0
    case "$_sp_s" in
      *%*|*\&*)
        _sp_dec="$(printf '%s' "$_sp_s" | "$_sp_sed" -E \
          -e 's#%25#%#gI' -e 's#%25#%#gI' -e 's#%25#%#gI' \
          -e 's#%u002[fF]#/#gI' -e 's#%u005[cC]#\\#gI' \
          -e 's@&#92;|&#x0*5[cC];|&bsol;@\\@gI' -e 's@&#47;|&#x0*2[fF];|&sol;@/@gI' \
          -e 's#%2[fF]#/#g' -e 's#%5[cC]#\\#g' -e 's#%72#r#g' -e 's#%52#R#g' -e 's#%3[aA]#:#g')"
        if [ "$_sp_dec" != "$_sp_s" ]; then
          _sp_dec_out="$(printf '%s' "$_sp_dec" | "$_sp_sed" -E \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt|root)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
          if [ "$_sp_dec_out" != "$_sp_dec" ]; then
            _sp_s="$_sp_dec_out"
            _sp_matched=1
          fi
        fi
        ;;
    esac
    if [ "$_sp_matched" -eq 0 ]; then
      _sp_s="$(printf '%s' "$_sp_s" | "$_sp_sed" -E \
      -e 's#[A-Za-z]:[/\\]+Users[/\\]+[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt|root)[/\\])[^/\\[:space:]:",;'\'']+#/<user-dir>#gI' \
      -e 's#(^|file://localhost|[^A-Za-z0-9_])[/\\]root([/\\][^/\\[:space:]:",;'\'')]*)?([^A-Za-z0-9_-]|$)#\1/<user-dir>\3#gI')"
    fi
  fi
  if [ -n "$_sp_tr" ]; then
    _sp_s="$(printf '%s' "$_sp_s" | "$_sp_tr" '\000-\037\177' ' ')"
  fi
  printf '%s' "$_sp_s"
}

_reject_readonly_dir() {
  _ro_label="$1"; _ro_dir="$2"
  _ro_cur="$_ro_dir"
  while [ ! -e "$_ro_cur" ] && [ ! -L "$_ro_cur" ]; do
    _ro_parent="$(dirname -- "$_ro_cur")"
    if [ "$_ro_parent" = "$_ro_cur" ] || [ "$_ro_parent" = "/" ] || [ "$_ro_parent" = "." ]; then
      break
    fi
    _ro_cur="$_ro_parent"
  done
  if [ ! -L "$_ro_cur" ] && [ -d "$_ro_cur" ]; then
    _ro_mode="$(stat -c '%a' -- "$_ro_cur" 2>/dev/null || true)"
    case "$_ro_mode" in
      [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7])
        if [ $(( (0${_ro_mode} & 0222) )) -eq 0 ]; then
          echo "error: refusing read-only ${_ro_label} directory: $(_scrub_path "$_ro_cur")" >&2
          exit 2
        fi
        ;;
    esac
    if command -v python3 >/dev/null 2>&1; then
      if ! python3 -c 'import os, sys; st = os.statvfs(sys.argv[1]); fl = getattr(st, "f_flag", None); sys.exit(1 if (isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1))) else 0)' "$_ro_cur" 2>/dev/null; then
        echo "error: refusing read-only filesystem for ${_ro_label}: $(_scrub_path "$_ro_cur")" >&2
        exit 2
      fi
    elif [ ! -w "$_ro_cur" ]; then
      echo "error: refusing read-only ${_ro_label} directory: $(_scrub_path "$_ro_cur")" >&2
      exit 2
    fi
  fi
}

_reject_unreadable_file() {
  _ur_label="$1"; _ur_p="$2"
  if [ -e "$_ur_p" ]; then
    _ur_mode="$(stat -c '%a' -- "$_ur_p" 2>/dev/null || true)"
    case "$_ur_mode" in
      [0-7][0-7][0-7]|[0-7][0-7][0-7][0-7])
        if [ $(( (0${_ur_mode} & 0444) )) -eq 0 ]; then
          echo "error: refusing unreadable ${_ur_label}: $(_scrub_path "$_ur_p")" >&2
          exit 2
        fi
        ;;
    esac
    if [ ! -r "$_ur_p" ]; then
      echo "error: refusing unreadable ${_ur_label}: $(_scrub_path "$_ur_p")" >&2
      exit 2
    fi
  fi
}

_reject_unsafe_path() {
  _rp_label="$1"; _rp_p="$2"
  if [ -z "$(printf '%s' "$_rp_p" | tr -d '[:space:]')" ]; then
    echo "error: ${_rp_label} path must not be empty" >&2
    exit 2
  fi
  case "$_rp_p" in
    *[[:cntrl:]]*)
      echo "error: refusing control character in ${_rp_label}: $(_scrub_path "$_rp_p")" >&2
      exit 2
      ;;
  esac
  _rp_norm="$(printf '%s' "$_rp_p" | tr '\\' '/')"
  case "$_rp_norm" in
    *".."*)
      _rp_old_ifs="$IFS"
      IFS='/'
      for _rp_comp in $_rp_norm; do
        if [ "$_rp_comp" = ".." ]; then
          IFS="$_rp_old_ifs"
          echo "error: refusing '..' traversal in ${_rp_label}: $(_scrub_path "$_rp_p")" >&2
          exit 2
        fi
      done
      IFS="$_rp_old_ifs"
      ;;
  esac
  _rp_slash="$_rp_norm"
  while :; do
    case "$_rp_slash" in
      //*) _rp_slash="${_rp_slash#/}" ;;
      *) break ;;
    esac
  done
  case "$_rp_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${_rp_label}: $(_scrub_path "$_rp_p")" >&2
      exit 2
      ;;
  esac
  if [ -L "$_rp_p" ]; then
    echo "error: refusing symlink in ${_rp_label}: $(_scrub_path "$_rp_p")" >&2
    exit 2
  fi
  if [ -p "$_rp_p" ] || [ -S "$_rp_p" ] || [ -b "$_rp_p" ] || [ -c "$_rp_p" ] || { [ -e "$_rp_p" ] && [ ! -f "$_rp_p" ] && [ ! -d "$_rp_p" ]; }; then
    echo "error: refusing special file in ${_rp_label}: $(_scrub_path "$_rp_p")" >&2
    exit 2
  fi
  _rp_cur="$_rp_p"
  while :; do
    _rp_parent="$(dirname -- "$_rp_cur")"
    if [ "$_rp_parent" = "$_rp_cur" ] || [ "$_rp_parent" = "." ] || [ "$_rp_parent" = "/" ]; then
      break
    fi
    if [ -L "$_rp_parent" ]; then
      echo "error: refusing symlinked ancestor in ${_rp_label}: $(_scrub_path "$_rp_parent")" >&2
      exit 2
    fi
    if [ -e "$_rp_parent" ] && [ ! -d "$_rp_parent" ]; then
      echo "error: refusing non-directory ancestor in ${_rp_label}: $(_scrub_path "$_rp_parent")" >&2
      exit 2
    fi
    _rp_cur="$_rp_parent"
  done
  _rp_check_dir="$(dirname -- "$_rp_p")"
  if [ -d "$_rp_check_dir" ] && command -v realpath >/dev/null 2>&1; then
    _rp_res="$(realpath -m -- "$_rp_p" 2>/dev/null || true)"
    case "$_rp_res" in
      /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "error: refusing resolved virtual system path in ${_rp_label}: $(_scrub_path "$_rp_res")" >&2
        exit 2
        ;;
    esac
  fi
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
  echo "usage: wcos-wine-tests.sh"
  exit 0
fi
if [ "$#" -gt 0 ]; then
  echo "usage: wcos-wine-tests.sh" >&2
  exit 2
fi
case "${WCOS_NO_WINE_TEMPLATE:-0}" in
  0|1) ;;
  *) echo "error: WCOS_NO_WINE_TEMPLATE must be 0 or 1" >&2; exit 2 ;;
esac
if [ "${HOME+set}" != "set" ]; then HOME=/var/lib/wcos-app; fi
if [ "${WINEPREFIX+set}" != "set" ]; then WINEPREFIX="$HOME/.wine"; fi
export HOME WINEPREFIX
_reject_unsafe_path "HOME" "$HOME"
if [ -e "$HOME" ] && [ ! -d "$HOME" ]; then echo "error: HOME must be a directory: $(_scrub_path "$HOME")" >&2; exit 2; fi
_reject_unsafe_path "WINEPREFIX" "$WINEPREFIX"
if [ -e "$WINEPREFIX" ] && [ ! -d "$WINEPREFIX" ]; then echo "error: WINEPREFIX must be a directory: $(_scrub_path "$WINEPREFIX")" >&2; exit 2; fi
_reject_readonly_dir "HOME" "$HOME"
_reject_readonly_dir "WINEPREFIX" "$WINEPREFIX"
if [ -n "${WCOS_WINE_TEMPLATE:-}" ]; then
  _reject_unsafe_path "WCOS_WINE_TEMPLATE" "$WCOS_WINE_TEMPLATE"
  _reject_unreadable_file "WCOS_WINE_TEMPLATE" "$WCOS_WINE_TEMPLATE"
  if [ -L "$WCOS_WINE_TEMPLATE" ] || [ -p "$WCOS_WINE_TEMPLATE" ] || { [ -e "$WCOS_WINE_TEMPLATE" ] && [ ! -d "$WCOS_WINE_TEMPLATE" ]; }; then
    echo "error: refusing non-directory WCOS_WINE_TEMPLATE: $(_scrub_path "$WCOS_WINE_TEMPLATE")" >&2
    exit 2
  fi
fi
WT_TMP="$(mktemp -d /tmp/wcos-wine-tests.XXXXXX)"
chmod 0700 "$WT_TMP" 2>/dev/null || true
trap 'rm -rf "$WT_TMP"' EXIT INT TERM
export WINEDEBUG=-all WINEDLLOVERRIDES="mscoree,mshtml="
export LANG=C.UTF-8 XDG_RUNTIME_DIR=/tmp/xdg
mkdir -p /tmp/xdg && chmod 0700 /tmp/xdg
APPS=/opt/wcos/apps; W=/tmp/7ztest; R=/results; mkdir -p $W/data $W/out
WZ='Z:\tmp\7ztest'
P=0; F=0; SK=0; FAILED=""
skip() { SK=$((SK+1)); printf 'WCOS-WINE: CHECK %s SKIP - %s\n' "$1" "$2"; }
t0() { S=$(date +%s); }
el() { echo "$(( $(date +%s) - S ))s"; }
t1() { echo "WCOS-WINE: $1 ($(el))"; }
# check NAME RC [detail]: RC 0 = pass
check() {
  if [ "$2" -eq 0 ]; then P=$((P+1)); printf 'WCOS-WINE: CHECK %s PASS (%s)%s\n' "$1" "$(el)" "${3:+ - $3}"
  else F=$((F+1)); FAILED="$FAILED $1"; printf 'WCOS-WINE: CHECK %s FAIL (%s)%s\n' "$1" "$(el)" "${3:+ - $3}"; fi
}
# run LOG CMD...: run a command, CR-stripped output to $R/LOG, return its exit code
run() { log=$1; shift; "$@" > "$R/$log.raw" 2>&1; rc=$?; tr -d '\r' < "$R/$log.raw" > "$R/$log"; rm -f -- "$R/$log.raw"; return $rc; }
has() { grep -q -- "$2" "$R/$1"; }
# last LOG VALUE: last output line equals VALUE (0/1, safe for non-numeric output)
last() { [ "$(tail -n1 "$R/$1")" = "$2" ]; }
summary() {
  SKS=""; [ "${SK:-0}" -gt 0 ] && SKS=", $SK skipped"
  echo "WCOS-WINE: summary $P passed, $F failed${FAILED:+ (failed:$FAILED)}$SKS"
  echo "$P passed, $F failed$FAILED" > $R/summary.txt
}
verify() { ( cd "$1" && sha256sum -c $W/orig.sha256 ) > $R/$2 2>&1; }

# Phase 1 non-root contract (Testing parses this line): uid of the account the checks run under.
U=$(id -u)
if [ "$U" -ne 0 ]; then echo "PHASE1-NONROOT: uid $U PASS"; else echo "PHASE1-NONROOT: uid 0 FAIL"; fi
echo "WCOS-WINE: id -u = $U"
echo "WCOS-WINE: $(wine --version)"
df -h / /tmp /dev/shm | sed "s/^/  | df: /"; df -i / | sed "s/^/  | df -i: /"

# --- 0. guest disk space: fail early and clearly instead of a half-created prefix ------------
MIN_MB=$(head -c 4096 /proc/cmdline | sed -n 's/.*wcos\.minfree=\([0-9]*\).*/\1/p'); MIN_MB=${MIN_MB:-1024}
AVAIL_MB=$(df -Pm / | awk 'NR==2{print $4}')
t0
if [ "${AVAIL_MB:-0}" -lt "$MIN_MB" ]; then
  check disk-space 1 "only ${AVAIL_MB} MB free on /, need >= $MIN_MB MB"
  echo "WCOS-WINE: FATAL low disk: ${AVAIL_MB} MB free on / (need >= $MIN_MB MB for the Wine prefix and tests). Grow the image: ROOTFS_HEADROOM_MB in kernel/boot/build-rootfs.sh"
  summary; exit 1
fi
check disk-space 0 "${AVAIL_MB} MB free on /, need >= $MIN_MB MB"

TPL="${WCOS_WINE_TEMPLATE:-/usr/share/wcos/wine-prefix-template}"
WINE_VER="$(wine --version)"
t0
if [ "${WCOS_NO_WINE_TEMPLATE:-0}" != 1 ] \
  && [ ! -L "$TPL/.wcos-template-version" ] && [ ! -p "$TPL/.wcos-template-version" ] && [ -f "$TPL/.wcos-template-version" ] \
  && [ "$(head -c 256 "$TPL/.wcos-template-version")" = "$WINE_VER" ] \
  && [ -f "$TPL/system.reg" ] \
  && [ ! -f "$WINEPREFIX/system.reg" ]; then
  mkdir -p "$WINEPREFIX" && chmod 0700 "$WINEPREFIX"
  if cp -a "$TPL/." "$WINEPREFIX/" \
    && find "$WINEPREFIX" ! -type l -exec chmod u+w {} + \
    && chmod 0700 "$WINEPREFIX"; then
    rc=0
    t1 "wineboot rc=0 (template copy, $WINE_VER)"
  else
    rm -rf "$WINEPREFIX"; mkdir -p "$WINEPREFIX" && chmod 0700 "$WINEPREFIX"
    wineboot -i >$R/wineboot.log 2>&1; rc=$?; wineserver -w; t1 "wineboot rc=$rc (template fallback)"
  fi
else
  wineboot -i >$R/wineboot.log 2>&1; rc=$?; wineserver -w; t1 "wineboot rc=$rc"
fi
if [ "$rc" -ne 0 ]; then
  tail -n 15 $R/wineboot.log | sed "s/^/  | /"
  check wineboot 1 "rc=$rc; later checks would only repeat this failure"
  echo "WCOS-WINE: FATAL wineboot failed (rc=$rc), stopping"; summary; exit 1
fi

# --- 1. 7zr.exe (32-bit 7-Zip console) compress + extract + verify ---------------------------
head -c 3000000 /dev/urandom > $W/data/random.bin
yes "WCOS says hello to 7-Zip" | head -n 50000 > $W/data/text.txt
cp -- /opt/wcos/wcos-wine-tests.sh "$W/data/script.sh"
( cd $W/data && sha256sum random.bin text.txt script.sh ) > $W/orig.sha256
cd $W || exit 1
t0; run 7zr-add.log wine $APPS/7zr.exe a -mx=5 "$WZ\test.7z" "$WZ\data\*"; rc=$?; t1 "7zr add rc=$rc"
tail -n 4 $R/7zr-add.log | sed 's/^/  | /'
t0; run 7zr-x.log wine $APPS/7zr.exe x -y "-o$WZ\out" "$WZ\test.7z"; rc=$?; t1 "7zr extract rc=$rc"
if verify $W/out verify.log; then echo "WCOS-WINE: 7zr checksum verify PASS"; r=0; else echo "WCOS-WINE: 7zr checksum verify FAIL"; r=1; fi
sed 's/^/  | /' $R/verify.log
check 7zr-add-extract-verify $r

# --- 2. 7za.exe (x64, from 7z2606-extra.7z): zip format round trip ---------------------------
t0; run 7za-add.log wine $APPS/7za.exe a -tzip "$WZ\test.zip" "$WZ\data\*"; a=$?
run 7za-x.log wine $APPS/7za.exe x -y "-o$WZ\out-7za" "$WZ\test.zip"; x=$?
verify $W/out-7za 7za-verify.log; v=$?
check 7za-x64-zip-add-extract-verify $(( a + x + v )) "add rc=$a extract rc=$x verify rc=$v; $(grep -m1 '^7-Zip' $R/7za-add.log)"

# --- 3. 7-Zip x64 installer (silent) + installed 64-bit 7z.exe -------------------------------
t0; run 7z-install.log wine $APPS/7z2606-x64.exe /S; rc=$?; wineserver -w; t1 "7z2606-x64 silent install rc=$rc"
SZ="$WINEPREFIX/drive_c/Program Files/7-Zip/7z.exe"
if [ -f "$SZ" ]; then
  echo "WCOS-WINE: installed: $(ls "$WINEPREFIX/drive_c/Program Files/7-Zip" | tr '\n' ' ')"
  t0; run 7z-test.log wine "$SZ" t "$WZ\test.7z"; rc=$?; t1 "7z.exe (x64) archive test rc=$rc"
  grep -E "Everything is Ok|Files:|Size:" $R/7z-test.log | sed 's/^/  | /'
  t0; run 7z64-add.log wine "$SZ" a -mx=5 "$WZ\test64.7z" "$WZ\data\*"; a=$?
  run 7z64-x.log wine "$SZ" x -y "-o$WZ\out64" "$WZ\test64.7z"; x=$?
  verify $W/out64 7z64-verify.log; v=$?
  check 7z-x64-installed-add-extract-verify $(( a + x + v )) "add rc=$a extract rc=$x verify rc=$v; $(grep -m1 '^7-Zip' $R/7z64-add.log)"
else
  t0; check 7z-x64-installed-add-extract-verify 1 "installed 7z.exe not found (install rc=$rc)"
fi

# --- 4. binfmt_misc: run ./7zr.exe directly, Wine handler vs. the peloader-style handler -----
BM=/proc/sys/fs/binfmt_misc
[ -e $BM/register ] || mount -t binfmt_misc binfmt_misc $BM 2>/dev/null
# binfmt_misc control files are root-only. As wcos-app, writes go through the FIFO that
# wcos-guest-init (root) serves; it accepts only the registrations and toggles used below.
bm_write() {
  if [ "$(id -u)" -eq 0 ] || [ ! -p /run/wcos/bm.req ]; then echo "$2" > $BM/$1
  else printf '%s %s\n' "$1" "$2" > /run/wcos/bm.req && read -r bmrc < /run/wcos/bm.ack && [ "$bmrc" = 0 ]; fi
}
mkdir -p /tmp/bin && cp -- "$APPS/7zr.exe" /tmp/bin/ && chmod 0755 /tmp/bin/7zr.exe
# Stand-in for the initramfs handler ':wcos-pe:M::MZ::/bin/wcos-binfmt:' (wcos-peload is not in
# this image); its interpreter only identifies itself so the test shows which handler ran.
printf '#!/bin/sh\necho "WCOS-PELOAD-STUB: would run $1"\nexit 42\n' > /tmp/bin/wcos-binfmt-stub
chmod 0755 /tmp/bin/wcos-binfmt-stub
t0
if [ -e $BM/register ]; then
  bm_write register ':wcos-pe:M::MZ::/tmp/bin/wcos-binfmt-stub:' 2>/dev/null
  bm_write register ':wine:M::MZ::/usr/bin/wine:' 2>/dev/null
  sed 's/^/  | binfmt wine: /' $BM/wine 2>/dev/null
  cd /tmp/bin || exit 1
  run binfmt-7zr.log ./7zr.exe l "$WZ\test.7z"; rc=$?
  has binfmt-7zr.log '7-Zip (r) 26.06' && has binfmt-7zr.log 'random.bin' && ! has binfmt-7zr.log WCOS-PELOAD-STUB; ok=$?
  check binfmt-wine-direct-exec $(( rc + ok )) "./7zr.exe l -> rc=$rc via $(sed -n 's/^interpreter //p' $BM/wine)"
  # Newest registration is matched first; disable 'wine' and the older 'wcos-pe' entry must win.
  bm_write wine 0
  run binfmt-fallback.log ./7zr.exe; rc=$?
  bm_write wine 1
  has binfmt-fallback.log WCOS-PELOAD-STUB; ok=$?
  check binfmt-order-newest-wins $(( ok + (rc != 42) )) "with wine disabled, wcos-pe handler ran (rc=$rc)"
  bm_write wcos-pe -1
  cd $W || exit 1
else
  check binfmt-wine-direct-exec 1 "binfmt_misc not available in the guest"
fi

# pe_arch FILE: "x86", "x64" or "unknown" from the PE machine field (0x14c / 0x8664)
pe_arch() {
  m=$(od -An -tx1 -j "$(( $(od -An -tu4 -j 60 -N 4 "$1" 2>/dev/null | tr -d ' ') + 4 ))" -N 2 "$1" 2>/dev/null | tr -d ' \n')
  case "$m" in 4c01) echo x86 ;; 6486) echo x64 ;; *) echo "unknown($m)" ;; esac
}
# tail_log LOG: last 3 non-empty lines of a log, joined, for failure details
tail_log() { grep -v '^[[:space:]]*$' "$R/$1" 2>/dev/null | tail -n 3 | tr '\n' '|' | cut -c1-240; }

# --- 5. console corpus apps ---------------------------------------------------------------
t0; run plink.log wine $APPS/plink.exe -V
has plink.log 'Release 0.85'; h=$?
check plink-version $h "$(head -n1 $R/plink.log)"

# psftp (PuTTY SFTP client, x64): version banner. SKIP if the exe is not in this rootfs.
if [ -f $APPS/psftp.exe ]; then
  t0; run psftp.log wine $APPS/psftp.exe -V; rc=$?
  has psftp.log 'Release 0.85'; h=$?
  check psftp-version $(( (rc != 0) + h )) "rc=$rc arch=$(pe_arch $APPS/psftp.exe) version-ok=$((1 - h)); $(head -n1 $R/psftp.log); output tail: $(tail_log psftp.log)"
else
  t0; skip psftp-version "no $APPS/psftp.exe in this rootfs"
fi

# WinSCP console (32-bit): WinSCP.com /help prints "WinSCP, Version 6.7.2 ..." and exits. No network, no credentials.
# This also exercises the 32-bit Wine loader and wineserver32.
WSCDIR=/opt/wcos/appdirs/winscp
if [ -f "$WSCDIR/WinSCP.com" ]; then
  t0; run winscp-help.log wine "$WSCDIR/WinSCP.com" /help /ini=nul; rc=$?
  has winscp-help.log 'WinSCP, Version 6.7.2'; h=$?
  check winscp-console-help $(( (rc != 0) + h )) "rc=$rc arch=$(pe_arch "$WSCDIR/WinSCP.com")/$(pe_arch "$WSCDIR/WinSCP.exe") version-ok=$((1 - h)); $(head -n1 $R/winscp-help.log); output tail: $(tail_log winscp-help.log)"
  sed 's/^/  | winscp help: /' $R/winscp-help.log | head -n 4
else
  t0; skip winscp-console-help "no $WSCDIR/WinSCP.com in this rootfs"
fi

t0; run curl-v.log wine $APPS/curl.exe --version; v=$?
run curl-file.log wine $APPS/curl.exe -sS -o 'Z:\tmp\curl-copy.txt' "file:///Z:/tmp/7ztest/data/text.txt"; d=$?
cmp -s /tmp/curl-copy.txt $W/data/text.txt; c=$?
has curl-v.log 'curl 8.24.0'; h=$?
check curl-version-and-file-download $(( v + d + c + h )) "version rc=$v download rc=$d cmp=$c; $(head -n1 $R/curl-v.log | cut -c1-60)"

t0; run sqlite.log wine $APPS/sqlite3.exe 'Z:\tmp\wcos.db' "create table t(x); insert into t values (1),(2),(3); select sum(x) from t;"; rc=$?
last sqlite.log 6; v=$?
check sqlite3-db-file $(( rc + v )) "rc=$rc sum=$(tail -n1 $R/sqlite.log); db $(stat -c %s /tmp/wcos.db 2>/dev/null) bytes"

printf "db 'WCOS'\n" > /tmp/wcos.asm
t0; run nasm-v.log wine $APPS/nasm.exe -v
run nasm.log wine $APPS/nasm.exe -f bin -o 'Z:\tmp\wcos.bin' 'Z:\tmp\wcos.asm'; rc=$?
b=1; [ "$(cat /tmp/wcos.bin 2>/dev/null)" = WCOS ] && [ "$(stat -c %s /tmp/wcos.bin)" = 4 ] && b=0
has nasm-v.log 'NASM version 3.02'; h=$?
check nasm-assemble $(( rc + b + h )) "rc=$rc bytes-ok=$((1 - b)); $(head -n1 $R/nasm-v.log | cut -c1-40)"

printf '{"a":[1,2,3]}' > /tmp/wcos.json
t0; run jq.log wine $APPS/jq.exe '.a|add' 'Z:\tmp\wcos.json'; rc=$?
last jq.log 6; v=$?
check jq-add $(( rc + v )) "rc=$rc result=$(tail -n1 $R/jq.log)"

t0; run rg.log wine $APPS/rg.exe -c "WCOS says" "$WZ\data\text.txt"; rc=$?
last rg.log 50000; v=$?
check ripgrep-count $(( rc + v )) "rc=$rc count=$(tail -n1 $R/rg.log)"

# age (file encryption tool, Go, x64): the sixth corpus app. SKIP if the exe is not in this rootfs.
# A throwaway classic X25519 identity is made at test time with the guest's openssl (PKCS#8 DER, last
# 32 bytes = the scalar) and bech32-encoded by a small inline Python helper (standard library only).
# Then age.exe --version, encrypt the test text file to that identity (age --encrypt -i), decrypt it
# again (age -d -i) and compare with the original. No network, no stored keys.
AGE=$APPS/age.exe; AGED=/tmp/agetest
if [ -f "$AGE" ]; then
  mkdir -p "$AGED"; rm -f -- "$AGED"/*
  t0
  run age-version.log wine "$AGE" --version; vr=$?
  has age-version.log 'v1.4.0'; vh=$?
  openssl genpkey -algorithm X25519 -out $AGED/k.pem 2>$R/age-keygen.log; kr=$?
  openssl pkey -in $AGED/k.pem -outform DER -out $AGED/k.der 2>>$R/age-keygen.log; kr=$((kr + $?))
  python3 - $AGED/k.der > $AGED/id.txt 2>>$R/age-keygen.log <<'PY'
import sys
raw = open(sys.argv[1], "rb").read()[-32:]
cs = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
def polymod(v):
    g = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]; c = 1
    for x in v:
        b = c >> 25; c = (c & 0x1ffffff) << 5 ^ x
        for i in range(5):
            c ^= g[i] if (b >> i) & 1 else 0
    return c
acc = bits = 0; d = []
for b in raw:
    acc = (acc << 8) | b; bits += 8
    while bits >= 5:
        bits -= 5; d.append((acc >> bits) & 31)
if bits:
    d.append((acc << (5 - bits)) & 31)
hrp = "age-secret-key-"
pm = polymod([ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp] + d + [0] * 6) ^ 1
chk = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
print((hrp + "1" + "".join(cs[x] for x in d + chk)).upper())
PY
  kr=$((kr + $?))
  grep -q '^AGE-SECRET-KEY-1' $AGED/id.txt 2>/dev/null || kr=$((kr + 1))
  cp -- "$W/data/text.txt" "$AGED/plain.txt"
  run age-encrypt.log wine "$AGE" --encrypt -i 'Z:\tmp\agetest\id.txt' -o 'Z:\tmp\agetest\enc.age' 'Z:\tmp\agetest\plain.txt'; er=$?
  hdr=1; head -c 21 $AGED/enc.age 2>/dev/null | grep -q '^age-encryption.org/v1' && hdr=0
  differs=1; [ -f $AGED/enc.age ] && ! cmp -s $AGED/enc.age $AGED/plain.txt && differs=0
  run age-decrypt.log wine "$AGE" -d -i 'Z:\tmp\agetest\id.txt' -o 'Z:\tmp\agetest\dec.txt' 'Z:\tmp\agetest\enc.age'; dr=$?
  cmp -s $AGED/plain.txt $AGED/dec.txt; cr=$?
  check age-encrypt-decrypt-verify $(( (vr != 0) + vh + (kr != 0) + (er != 0) + hdr + differs + (dr != 0) + cr )) "version rc=$vr version-ok=$((1 - vh)) ($(head -n1 $R/age-version.log)); arch=$(pe_arch "$AGE"); identity rc=$kr; encrypt rc=$er header-ok=$((1 - hdr)) ciphertext-differs=$((1 - differs)) ($(stat -c %s $AGED/enc.age 2>/dev/null) bytes); decrypt rc=$dr cmp=$cr; sha256 plain=$(sha256sum < $AGED/plain.txt | cut -c1-16) dec=$(sha256sum < $AGED/dec.txt 2>/dev/null | cut -c1-16); output tail: $(tail_log age-decrypt.log)"
  rm -f -- "$AGED/k.pem" "$AGED/k.der" "$AGED/id.txt"
else
  t0; skip age-encrypt-decrypt-verify "no $AGE in this rootfs"
fi

# --- 6. Wine's own Win32 programs ----------------------------------------------------------
t0; out=$(wine cmd /c ver 2>&1 | tr -d '\r' | grep -v '^$'); t1 "cmd /c ver -> $out"
t0; wine reg add 'HKCU\Software\WCOS' /v Hello /d World /f >/dev/null 2>&1
out=$(wine reg query 'HKCU\Software\WCOS' /v Hello 2>&1 | tr -d '\r' | grep Hello); t1 "reg query -> $out"

# --- 7. GUI under Xvfb: scriptable window checks (wcos-wintext.exe) + screenshots ----------
ntsync_info() {
  dev=absent; [ -e /dev/ntsync ] && dev=present
  ws=0; cl=0
  for p in $(pgrep -f wineserver); do ws=$(( ws + $(readlink /proc/"$p"/fd/* 2>/dev/null | grep -c ntsync) )); done
  for p in $(pgrep -f '\.exe'); do cl=$(( cl + $(readlink /proc/"$p"/fd/* 2>/dev/null | grep -c ntsync) )); done
  bin=$(grep -c -a ntsync /usr/lib/wine/wineserver64 2>/dev/null)
  echo "WCOS-WINE: ntsync /dev/ntsync=$dev open-fds wineserver=$ws wine-clients=$cl wineserver64-mentions=${bin:-0}"
}
if command -v Xvfb >/dev/null; then
  Xvfb :1 -screen 0 1024x768x24 -nolisten tcp >$R/xvfb.log 2>&1 &
  sleep 3
  export DISPLAY=:1
  printf 'Hello from Notepad under Wine on the WCOS kernel.\r\nThis file was opened by notepad.exe.\r\n' > /tmp/hello.txt
  t0; wine notepad 'Z:\tmp\hello.txt' >$R/notepad.log 2>&1 &
  run wintext-notepad.log wine $APPS/wcos-wintext.exe 'hello.txt' 120; rc=$?
  sed 's/^/  | /' $R/wintext-notepad.log
  has wintext-notepad.log 'title=hello.txt - Notepad'; tt=$?
  has wintext-notepad.log 'edit=Hello from Notepad under Wine on the WCOS kernel.\\nThis file was opened by notepad.exe.'; ed=$?
  t1 "notepad window $(sed -n 's/^WINTEXT title=/"/p' $R/wintext-notepad.log)\""
  check notepad-window-and-text $(( rc + tt + ed )) "wintext rc=$rc title-ok=$((1 - tt)) edit-text-ok=$((1 - ed))"
  ntsync_info
  xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > $R/notepad.png 2>/dev/null && echo "WCOS-WINE: screenshot notepad.png $(stat -c %s $R/notepad.png) bytes"
  t0; run wintext-notepad-close.log wine $APPS/wcos-wintext.exe --close 'hello.txt' 20; rc=$?
  for _ in $(seq 1 20); do pgrep -f 'notepad' >/dev/null || break; sleep 1; done
  pgrep -f notepad >/dev/null; gone=$(( $? == 0 ))
  check notepad-close $(( rc + gone )) "WM_CLOSE rc=$rc, process $( [ $gone -eq 0 ] && echo exited || echo 'still running')"

  t0; wine $APPS/putty.exe >$R/putty.log 2>&1 &
  run wintext-putty.log wine $APPS/wcos-wintext.exe --close 'PuTTY Configuration' 120; rc=$?
  sed 's/^/  | /' $R/wintext-putty.log
  check putty-config-window $rc "$(grep -m1 'title=' $R/wintext-putty.log)"

  t0; wine winemine >$R/winemine.log 2>&1 &
  for _ in $(seq 1 90); do if xwininfo -root -tree 2>/dev/null | grep -qi 'mine'; then break; fi; sleep 2; done
  t1 "winemine window $(xwininfo -root -tree 2>/dev/null | grep -i -o '"[^"]*Mine[^"]*"' | head -1)"
  sleep 3
  xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > $R/desktop.png 2>/dev/null && echo "WCOS-WINE: screenshot desktop.png $(stat -c %s $R/desktop.png) bytes"
  wineserver -k

  # --- 8. Notepad++ (whole-folder app with its own plugin DLLs) ----------------------------
  # Runs only if the rootfs has the app folder (Kernel's build-rootfs.sh app-folder support).
  # Without it every Notepad++ check prints SKIP, is not counted, and the summary stays
  # at the count of the checks that ran (the skip count is printed after it). With Notepad++,
  # psftp, WinSCP and SumatraPDF present, the expected summary is "24 passed, 0 failed" (19 + 4 + 1).
  NPPDIR=/opt/wcos/appdirs/notepadpp-x64; NPP="$NPPDIR/notepad++.exe"
  if [ ! -f "$NPP" ]; then
    t0; skip notepadpp-window "no $NPP in this rootfs"
    skip notepadpp-scintilla-text "no $NPP in this rootfs"
    skip notepadpp-save-as "no $NPP in this rootfs"
    skip notepadpp-close "no $NPP in this rootfs"
  else
    NP=/tmp/npp; rm -rf -- "$NP"; mkdir -p "$NP"
    printf 'Hello from Notepad++ under Wine on the WCOS kernel.\r\nSecond line of npp-hello.txt.\r\n' > $NP/npp-hello.txt
    NPLUG=$(find "$NPPDIR/plugins" -name '*.dll' 2>/dev/null | wc -l)
    t0; wine "$NPP" -multiInst -nosession 'Z:\tmp\npp\npp-hello.txt' >$R/notepadpp.log 2>&1 &
    run wintext-npp.log wine $APPS/wcos-wintext.exe --class 'Notepad++' 'npp-hello.txt - Notepad++' 180; rc=$?
    sed 's/^/  | /' $R/wintext-npp.log
    # The title is "<path>npp-hello.txt - Notepad++<suffix>": Notepad++ shows the path it was given
    # (here Z:\tmp\npp\) and appends " [Administrator]" when the process is elevated (Wine as root).
    # Match "npp-hello.txt - Notepad++" as the file part and print the path prefix and any suffix.
    NPPTITLE=$(sed -n 's/^WINTEXT title=//p' $R/wintext-npp.log | head -1)
    NPPKEY='npp-hello.txt - Notepad++'
    case "$NPPTITLE" in *"$NPPKEY"*) tt=0 ;; *) tt=1 ;; esac
    NPPPRE=; NPPSUF=
    if [ $tt -eq 0 ]; then NPPPRE=${NPPTITLE%%"$NPPKEY"*}; NPPSUF=${NPPTITLE#*"$NPPKEY"}; fi
    has wintext-npp.log 'class=Notepad++'; cl=$?
    check notepadpp-window $(( rc + tt + cl )) "wintext rc=$rc title-ok=$((1 - tt)) class-ok=$((1 - cl)) title-path-prefix='$NPPPRE' title-suffix='$NPPSUF'; $NPLUG plugin DLLs in $NPPDIR/plugins"
    # Editor text: wcos-wintext reads the Scintilla control with WM_GETTEXT (compared with CR removed).
    # (SCI_GETTEXT would need a buffer inside the Notepad++ process, so it came back empty.)
    sed -n 's/^WINTEXT scintilla=//p' $R/wintext-npp.log > $NP/sci.txt
    tr -d '\r' < $NP/npp-hello.txt | sed 's/$/\\n/' | tr -d '\n' > $NP/want.txt
    if [ -s $NP/sci.txt ] && [ "$(cat $NP/sci.txt)" = "$(cat $NP/want.txt)" ]; then sc=0; else sc=1; fi
    check notepadpp-scintilla-text $sc "$(grep -E '^WINTEXT (sci_class|sci_count|sci_encoding|scintilla_len_wm)=' $R/wintext-npp.log | sed 's/^WINTEXT //' | tr '\n' ' '); got: $(head -c 90 $NP/sci.txt)"
    xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > $R/notepadpp.png 2>/dev/null && echo "WCOS-WINE: screenshot notepadpp.png $(stat -c %s $R/notepadpp.png) bytes"
    # Save as: post the marker to the editor (WM_CHAR, no keyboard focus needed), then Notepad++'s
    # File > Save As command (IDM_FILE_SAVEAS 41008, from the public menuCmdID.h) and fill in the dialog it
    # opens. If the copy was not written, fall back to File > Save (IDM_FILE_SAVE 41006) on the opened file.
    # Pass = the marker is in the saved copy (or, for the fallback, in the original file). On failure the
    # visible top-level windows are listed (--dump) and a screenshot is kept, to show which dialog is open.
    t0; run wintext-npp-save.log wine $APPS/wcos-wintext.exe --class 'Notepad++' --sci-type 'WCOS-SAVEAS-MARKER ' --cmd 41008 --dialog-file 'Z:\tmp\npp\npp-saveas.txt' --dump 'npp-hello.txt - Notepad++' 30
    sed 's/^/  | save-as: /' $R/wintext-npp-save.log
    how="save-as"
    if ! grep -q WCOS-SAVEAS-MARKER $NP/npp-saveas.txt 2>/dev/null; then
      run wintext-npp-save2.log wine $APPS/wcos-wintext.exe --class 'Notepad++' --cmd 41006 --dump 'Notepad++' 30
      sed 's/^/  | save: /' $R/wintext-npp-save2.log
      how="File>Save fallback"
    fi
    if grep -q WCOS-SAVEAS-MARKER $NP/npp-saveas.txt 2>/dev/null; then sv=0; elif [ "$how" != "save-as" ] && grep -q WCOS-SAVEAS-MARKER $NP/npp-hello.txt; then sv=0; else sv=1; fi
    check notepadpp-save-as $sv "$how; saveas file $( [ -f $NP/npp-saveas.txt ] && echo present || echo absent); marker in saveas=$(grep -c WCOS-SAVEAS-MARKER $NP/npp-saveas.txt 2>/dev/null || echo 0) in original=$(grep -c WCOS-SAVEAS-MARKER $NP/npp-hello.txt); $(grep -E '^WINTEXT (sci-type|cmd|dialog|dialog-file)' $R/wintext-npp-save.log | sed 's/^WINTEXT //' | tr '\n' ' ')"
    if [ $sv -ne 0 ]; then
      run wintext-npp-dump.log wine $APPS/wcos-wintext.exe --class '*' --dump 'Notepad++' 10
      sed 's/^/  | save-as FAIL windows: /' $R/wintext-npp-dump.log
      xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > $R/notepadpp-saveas-fail.png 2>/dev/null && echo "WCOS-WINE: screenshot notepadpp-saveas-fail.png $(stat -c %s $R/notepadpp-saveas-fail.png) bytes"
    fi
    # If the save step left unsaved changes, Notepad++ would ask "save?" on close; save first.
    t0; run wintext-npp-save3.log wine $APPS/wcos-wintext.exe --class 'Notepad++' --cmd 41006 'Notepad++' 30
    run wintext-npp-close.log wine $APPS/wcos-wintext.exe --class 'Notepad++' --close 'Notepad++' 30; rc=$?
    for _ in $(seq 1 30); do pgrep -f 'notepad++' >/dev/null || break; sleep 1; done
    pgrep -f 'notepad++' >/dev/null; gone=$(( $? == 0 ))
    check notepadpp-close $gone "WM_CLOSE rc=$rc, process $( [ $gone -eq 0 ] && echo exited || echo 'still running')"
    wineserver -k
  fi

  # --- 8b. Notepad++ 32-bit portable (notepadpp-x86-8.9.9.1, WoW64): same four checks as x64.
  NPP86DIR=/opt/wcos/appdirs/notepadpp-x86; NPP86="$NPP86DIR/notepad++.exe"
  if [ ! -f "$NPP86" ]; then
    t0; skip notepadpp-x86-window "no $NPP86 in this rootfs"
    skip notepadpp-x86-scintilla-text "no $NPP86 in this rootfs"
    skip notepadpp-x86-save-as "no $NPP86 in this rootfs"
    skip notepadpp-x86-close "no $NPP86 in this rootfs"
  else
    NP86=/tmp/npp86; rm -rf -- "$NP86"; mkdir -p "$NP86"
    printf 'Hello from Notepad++ 32-bit under Wine on the WCOS kernel.\r\nSecond line of npp86-hello.txt.\r\n' > $NP86/npp86-hello.txt
    NPLUG86=$(find "$NPP86DIR/plugins" -name '*.dll' 2>/dev/null | wc -l)
    t0; wine "$NPP86" -multiInst -nosession 'Z:\tmp\npp86\npp86-hello.txt' >$R/notepadpp-x86.log 2>&1 &
    run wintext-npp86.log wine $APPS/wcos-wintext.exe --class 'Notepad++' 'npp86-hello.txt - Notepad++' 180; rc=$?
    sed 's/^/  | /' $R/wintext-npp86.log
    NPP86TITLE=$(sed -n 's/^WINTEXT title=//p' $R/wintext-npp86.log | head -1)
    NPP86KEY='npp86-hello.txt - Notepad++'
    case "$NPP86TITLE" in *"$NPP86KEY"*) tt=0 ;; *) tt=1 ;; esac
    NPP86PRE=; NPP86SUF=
    if [ $tt -eq 0 ]; then NPP86PRE=${NPP86TITLE%%"$NPP86KEY"*}; NPP86SUF=${NPP86TITLE#*"$NPP86KEY"}; fi
    has wintext-npp86.log 'class=Notepad++'; cl=$?
    check notepadpp-x86-window $(( rc + tt + cl )) "wintext rc=$rc title-ok=$((1 - tt)) class-ok=$((1 - cl)) title-path-prefix='$NPP86PRE' title-suffix='$NPP86SUF'; $NPLUG86 plugin DLLs in $NPP86DIR/plugins"
    sed -n 's/^WINTEXT scintilla=//p' $R/wintext-npp86.log > $NP86/sci.txt
    tr -d '\r' < $NP86/npp86-hello.txt | sed 's/$/\\n/' | tr -d '\n' > $NP86/want.txt
    if [ -s $NP86/sci.txt ] && [ "$(cat $NP86/sci.txt)" = "$(cat $NP86/want.txt)" ]; then sc=0; else sc=1; fi
    check notepadpp-x86-scintilla-text $sc "$(grep -E '^WINTEXT (sci_class|sci_count|sci_encoding|scintilla_len_wm)=' $R/wintext-npp86.log | sed 's/^WINTEXT //' | tr '\n' ' '); got: $(head -c 90 $NP86/sci.txt)"
    xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > $R/notepadpp-x86.png 2>/dev/null && echo "WCOS-WINE: screenshot notepadpp-x86.png $(stat -c %s $R/notepadpp-x86.png) bytes"
    t0; run wintext-npp86-save.log wine $APPS/wcos-wintext.exe --class 'Notepad++' --sci-type 'WCOS-SAVEAS-MARKER ' --cmd 41008 --dialog-file 'Z:\tmp\npp86\npp86-saveas.txt' --dump 'npp86-hello.txt - Notepad++' 30
    sed 's/^/  | save-as: /' $R/wintext-npp86-save.log
    how="save-as"
    if ! grep -q WCOS-SAVEAS-MARKER $NP86/npp86-saveas.txt 2>/dev/null; then
      run wintext-npp86-save2.log wine $APPS/wcos-wintext.exe --class 'Notepad++' --cmd 41006 --dump 'Notepad++' 30
      sed 's/^/  | save: /' $R/wintext-npp86-save2.log
      how="File>Save fallback"
    fi
    if grep -q WCOS-SAVEAS-MARKER $NP86/npp86-saveas.txt 2>/dev/null; then sv=0; elif [ "$how" != "save-as" ] && grep -q WCOS-SAVEAS-MARKER $NP86/npp86-hello.txt; then sv=0; else sv=1; fi
    check notepadpp-x86-save-as $sv "$how; saveas file $( [ -f $NP86/npp86-saveas.txt ] && echo present || echo absent); marker in saveas=$(grep -c WCOS-SAVEAS-MARKER $NP86/npp86-saveas.txt 2>/dev/null || echo 0) in original=$(grep -c WCOS-SAVEAS-MARKER $NP86/npp86-hello.txt); $(grep -E '^WINTEXT (sci-type|cmd|dialog|dialog-file)' $R/wintext-npp86-save.log | sed 's/^WINTEXT //' | tr '\n' ' ')"
    if [ $sv -ne 0 ]; then
      run wintext-npp86-dump.log wine $APPS/wcos-wintext.exe --class '*' --dump 'Notepad++' 10
      sed 's/^/  | save-as FAIL windows: /' $R/wintext-npp86-dump.log
      xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > $R/notepadpp-x86-saveas-fail.png 2>/dev/null && echo "WCOS-WINE: screenshot notepadpp-x86-saveas-fail.png $(stat -c %s $R/notepadpp-x86-saveas-fail.png) bytes"
    fi
    t0; run wintext-npp86-save3.log wine $APPS/wcos-wintext.exe --class 'Notepad++' --cmd 41006 'Notepad++' 30
    run wintext-npp86-close.log wine $APPS/wcos-wintext.exe --class 'Notepad++' --close 'Notepad++' 30; rc=$?
    for _ in $(seq 1 30); do pgrep -f 'notepad++' >/dev/null || break; sleep 1; done
    pgrep -f 'notepad++' >/dev/null; gone=$(( $? == 0 ))
    check notepadpp-x86-close $gone "WM_CLOSE rc=$rc, process $( [ $gone -eq 0 ] && echo exited || echo 'still running')"
    wineserver -k
  fi

  # --- 9. WinSCP GUI (32-bit): the main window appears, then WinSCP must exit on a polite close. No network, no credentials.
  # The expected title is not known in advance, so wcos-wintext looks for a visible top-level window whose
  # title contains 'WinSCP' and lists all top-level windows (--dump, --dump-all); the full title and class are logged.
  # Launch: WinSCP.exe /ini=nul = the documented default configuration, nothing read from or saved to the registry
  # or an INI file (https://winscp.net/eng/docs/commandline, https://winscp.net/eng/docs/config).
  # Close: WinSCP shows its Login dialog on startup (https://winscp.net/eng/docs/ui_login). Cancelling that dialog does NOT
  # end the program here: "Keep main window open when the last session is closed" only decides whether the application
  # closes after the Login dialog that opens automatically when the last session is closed is cancelled
  # (https://winscp.net/eng/docs/ui_pref_window), so a cancelled startup dialog leaves the main window open with no session
  # (the first real guest run, wintext-winscp-dlg-close.log: dialog gone, main window enabled and visible, process alive).
  # And a WM_CLOSE posted to the main window while the dialog is still being created or is modal is lost (same run,
  # wintext-winscp-close.log: closed=0, the dialog became visible and disabled the main window). So the order is:
  #   1. close the Login dialog (WM_CLOSE, what its Close button / Esc does); wcos-wintext waits for it to be visible
  #      (exit-path=dialog-close if the process already ends there);
  #   2. WM_CLOSE to the main window once it is enabled, re-sent once if it is still there after 10 s
  #      (exit-path=dialog-then-wm_close; exit-path=wm_close when no dialog ever appeared);
  #   3. only if still alive and time is left: IDOK/IDYES to a dialog (exit-path=dialog-ok, or dialog-ok-then-wm_close or
  #      wm_close-then-dialog-ok when a main-window close follows or precedes it).
  # No session is open, so the exit confirmation of https://winscp.net/eng/docs/ui_pref_environment (active sessions only)
  # does not apply. It passes only when the WinSCP process is really gone; a kill is never a pass.
  # The detail line starts with exit-path and steps, then a short list of the WinSCP windows (not the full dump); the full
  # window lists stay in /results/wintext-winscp-*.log. Worst case is about 110 s (the third step only runs under 60 s).
  if [ -f "$WSCDIR/WinSCP.exe" ] && [ -f $APPS/wcos-wintext.exe ]; then
    t0; wine "$WSCDIR/WinSCP.exe" /ini=nul >$R/winscp-gui.log 2>&1 &
    WPID=$!
    run wintext-winscp.log wine $APPS/wcos-wintext.exe --class '*' --dump --dump-all 'WinSCP' 180; rc=$?
    sed 's/^/  | /' $R/wintext-winscp.log
    WT=$(sed -n 's/^WINTEXT title=//p' $R/wintext-winscp.log | head -1)
    WC=$(sed -n 's/^WINTEXT class=//p' $R/wintext-winscp.log | head -1)
    case "$WT" in *WinSCP*) tt=0 ;; *) tt=1 ;; esac
    check winscp-window $(( rc + tt )) "wintext rc=$rc arch=$(pe_arch "$WSCDIR/WinSCP.exe") title='$WT' class='$WC'; windows: $(grep '^WINTEXT window ' $R/wintext-winscp.log | sed 's/WINTEXT window //' | tr '\n' ';' | cut -c1-300); app output tail: $(tail_log winscp-gui.log)"
    xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > $R/winscp.png 2>/dev/null && echo "WCOS-WINE: screenshot winscp.png $(stat -c %s $R/winscp.png) bytes"
    # wsc_alive: the WinSCP process (the wine process started above, not a zombie) or any process
    # with WinSCP.exe on its command line. wsc_wait N: wait up to N s for it to be gone (0 = gone).
    wsc_alive() {
      st=$(sed 's/.*) //' /proc/$WPID/stat 2>/dev/null | cut -c1)
      if [ -n "$st" ] && [ "$st" != Z ]; then return 0; fi
      pgrep -f 'WinSCP\.exe' >/dev/null 2>&1
    }
    wsc_wait() { n=$1; while [ "$n" -gt 0 ] && wsc_alive; do sleep 1; n=$((n-1)); done; ! wsc_alive; }
    # wsc_show LOG PREFIX: print a short digest of a wintext log: its non-window lines, then only the windows of the WinSCP
    # process without the helper/tooltip/combo-box noise (the complete list stays in $R/LOG).
    wsc_mainpid() { sed -n 's/^WINTEXT win .* pid=\([0-9]*\) .*class=TScpCommanderForm .*/\1/p' "$R/$1" 2>/dev/null | head -n 1; }
    wsc_show() {
      mp=$(wsc_mainpid "$1")
      grep -v -E '^WINTEXT (win|window)' "$R/$1" | head -n 12 | sed "s/^/  | $2: /"
      grep '^WINTEXT win ' "$R/$1" | grep -E "${mp:+ pid=$mp }" | grep -v -E 'class=(TPUtilWindow|ComboLBox|tooltips_class32|Wine IME|IME|TThreadWindow|WinSCPHiddenWindow[0-9]*) ' | head -n 20 | sed "s/^/  | $2: /"
    }
    # wsc_digest LOG: class(vis,en) of the WinSCP windows in the last snapshot of that log, noise classes left out
    wsc_digest() {
      mp=$(wsc_mainpid "$1")
      awk -v mp="$mp" '
        /^WINTEXT after-/ { out = "" }
        /^WINTEXT win / {
          if (mp != "" && index($0, " pid=" mp " ") == 0) next
          if ($0 ~ /class=(TPUtilWindow|ComboLBox|tooltips_class32|Wine IME|IME|TThreadWindow|WinSCPHiddenWindow[0-9]*) /) next
          v = ""; e = ""; c = ""
          if (match($0, / vis=[01]/)) v = substr($0, RSTART + 5, 1)
          if (match($0, / en=[01]/)) e = substr($0, RSTART + 4, 1)
          if (match($0, / class=[^ ]+/)) c = substr($0, RSTART + 7, RLENGTH - 7)
          out = out c "(vis=" v ",en=" e ");"
        }
        END { sub(/;$/, "", out); print (out == "" ? "none" : out) }' "$R/$1" 2>/dev/null | cut -c1-300
    }
    # wsc_shot FILE: screenshot of the guest display, kept as evidence
    wsc_shot() { xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > "$R/$1" 2>/dev/null && echo "WCOS-WINE: screenshot $1 $(stat -c %s "$R/$1") bytes"; }
    WTT="${WT:-WinSCP}"; EXITP=""; STEPS=""; DLG=none; RETRY=0
    t0
    # 1. the Login dialog first: wait up to 30 s for it to be visible, then WM_CLOSE to it
    run wintext-winscp-dlg-close.log wine $APPS/wcos-wintext.exe --class '*' --dump-all --dialog close --dialog-wait 30 "$WTT" 10; drc=$?
    LASTLOG=wintext-winscp-dlg-close.log; STEPS="dialog-close(rc=$drc)"
    wsc_show "$LASTLOG" "winscp dialog-close"
    if [ "$drc" -eq 0 ]; then
      DLG=closed
      if wsc_wait 3; then EXITP=dialog-close; fi
    fi
    # 2. WM_CLOSE to the main window once it is enabled; wcos-wintext re-sends it once after 10 s
    if [ -z "$EXITP" ]; then
      wsc_shot winscp-close.png
      run wintext-winscp-close.log wine $APPS/wcos-wintext.exe --class '*' --dump-all --wait-enabled 8 --close --close-retry "$WTT" 10; rc=$?
      LASTLOG=wintext-winscp-close.log; STEPS="$STEPS wm_close(rc=$rc)"
      grep -q '^WINTEXT close-retry=1' $R/$LASTLOG && RETRY=1
      wsc_show "$LASTLOG" "winscp wm_close"
      if wsc_wait 10; then
        if [ "$DLG" = closed ]; then EXITP=dialog-then-wm_close; else EXITP=wm_close; fi
      fi
    fi
    # 3. still alive and time left: IDOK, then IDYES, to a dialog that is up (a confirmation or message box)
    if [ -z "$EXITP" ] && [ $(( $(date +%s) - S )) -lt 60 ]; then
      run wintext-winscp-dlg-ok.log wine $APPS/wcos-wintext.exe --class '*' --dump-all --dialog ok --dialog-wait 4 "$WTT" 10; orc=$?
      LASTLOG=wintext-winscp-dlg-ok.log; STEPS="$STEPS dialog-ok(rc=$orc)"
      wsc_show "$LASTLOG" "winscp dialog-ok"
      if [ "$orc" -eq 0 ]; then
        if [ "$DLG" = closed ]; then PRE=dialog-ok-then-wm_close; else PRE=wm_close-then-dialog-ok; fi
        if wsc_wait 5; then EXITP=dialog-ok
        else
          run wintext-winscp-close2.log wine $APPS/wcos-wintext.exe --class '*' --dump-all --wait-enabled 5 --close "$WTT" 5; rc=$?
          LASTLOG=wintext-winscp-close2.log; STEPS="$STEPS wm_close(rc=$rc)"
          if wsc_wait 6; then EXITP=$PRE; fi
        fi
      fi
    fi
    if [ -n "$EXITP" ]; then gone=0; else
      gone=1
      wsc_shot winscp-close-final.png
    fi
    if [ "$gone" -eq 0 ]; then
      check winscp-close 0 "exit-path=$EXITP; steps: $STEPS; close-retry=$RETRY; WinSCP process exited without a kill"
    else
      check winscp-close 1 "exit-path=none, process still running (killed afterwards so later checks are unaffected); steps: $STEPS; close-retry=$RETRY; windows: $(wsc_digest "$LASTLOG"); app output tail: $(tail_log winscp-gui.log)"
    fi
    kill $WPID 2>/dev/null
    wineserver -k
  else
    t0; skip winscp-window "no $WSCDIR/WinSCP.exe in this rootfs"
    skip winscp-close "no $WSCDIR/WinSCP.exe in this rootfs"
  fi

  # --- 10. SumatraPDF (portable x64, single exe): open a PDF made here, check the window title, screenshot, close. ---
  # No third-party document: the PDF is generated below (one page, Helvetica text, a valid xref table), so it is ours.
  # Launch: -appdata <writable dir> keeps settings out of the read-only app folder (documented command-line option,
  # https://www.sumatrapdfreader.org/docs/Command-line-arguments); the settings file is pre-seeded with CheckForUpdates = false
  # so the test sends no update-check request. The window title is "<file name> - SumatraPDF" (the FullPathInTitle advanced
  # setting is off by default), so the key is 'wcos-sumatra-test.pdf - SumatraPDF'; the class is logged, not gated.
  # One check = one scenario: it passes only if the title matched AND the SumatraPDF process is really gone after WM_CLOSE
  # (wait-enabled, one re-send). A kill is never a pass; leftovers are killed after the verdict so later checks are unaffected.
  # Summary with Notepad++, psftp, WinSCP and SumatraPDF present: "24 passed, 0 failed".
  SMP=$APPS/SumatraPDF.exe
  if [ -f "$SMP" ] && [ -f $APPS/wcos-wintext.exe ]; then
    SD=/tmp/sumatra; rm -rf -- "$SD"; mkdir -p "$SD/appdata"
    printf 'CheckForUpdates = false\n' > $SD/appdata/SumatraPDF-settings.txt
    SPDF=$SD/wcos-sumatra-test.pdf; SKEY='wcos-sumatra-test.pdf - SumatraPDF'
    # mkpdf FILE: one-page PDF, objects 1-5, byte offsets taken from the file as it grows
    mkpdf() {
      f=$1; offs=""
      printf '%%PDF-1.4\n' > "$f"
      addobj() { offs="$offs $(wc -c < "$f" | tr -d ' ')"; printf '%s\n' "$1" >> "$f"; }
      addobj '1 0 obj
<< /Type /Catalog /Pages 2 0 R >>
endobj'
      addobj '2 0 obj
<< /Type /Pages /Kids [3 0 R] /Count 1 >>
endobj'
      addobj '3 0 obj
<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>
endobj'
      cs='BT /F1 24 Tf 72 700 Td (WCOS PDF test page) Tj ET'
      addobj "4 0 obj
<< /Length ${#cs} >>
stream
$cs
endstream
endobj"
      addobj '5 0 obj
<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>
endobj'
      xo=$(wc -c < "$f" | tr -d ' ')
      { printf 'xref\n0 6\n0000000000 65535 f \n'
        _old_ifs="$IFS"; IFS=' '; for o in $offs; do printf '%010d 00000 n \n' "$o"; done; IFS="$_old_ifs"
        printf 'trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' "$xo"; } >> "$f"
    }
    mkpdf "$SPDF"
    PDFB=$(wc -c < "$SPDF" | tr -d ' ')
    t0; wine "$SMP" -appdata 'Z:\tmp\sumatra\appdata' 'Z:\tmp\sumatra\wcos-sumatra-test.pdf' >$R/sumatrapdf-gui.log 2>&1 &
    SPID=$!
    run wintext-sumatra.log wine $APPS/wcos-wintext.exe --class '*' --noedit --dump --dump-all 'wcos-sumatra-test.pdf' 180; rc=$?
    sed 's/^/  | /' $R/wintext-sumatra.log
    ST=$(sed -n 's/^WINTEXT title=//p' $R/wintext-sumatra.log | head -1)
    SC=$(sed -n 's/^WINTEXT class=//p' $R/wintext-sumatra.log | head -1)
    case "$ST" in *"$SKEY"*) tt=0 ;; *) tt=1 ;; esac
    SPRE=; [ $tt -eq 0 ] && SPRE=${ST%%"$SKEY"*}
    xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > $R/sumatrapdf.png 2>/dev/null && echo "WCOS-WINE: screenshot sumatrapdf.png $(stat -c %s $R/sumatrapdf.png) bytes"
    # smp_alive: the wine process started above (not a zombie) or any process with SumatraPDF.exe on its command line
    smp_alive() {
      st=$(sed 's/.*) //' /proc/$SPID/stat 2>/dev/null | cut -c1)
      if [ -n "$st" ] && [ "$st" != Z ]; then return 0; fi
      pgrep -f 'SumatraPDF\.exe' >/dev/null 2>&1
    }
    smp_wait() { n=$1; while [ "$n" -gt 0 ] && smp_alive; do sleep 1; n=$((n-1)); done; ! smp_alive; }
    SGONE=1; SRC=skipped
    if [ "$rc" -eq 0 ]; then
      run wintext-sumatra-close.log wine $APPS/wcos-wintext.exe --class '*' --noedit --dump-all --wait-enabled 8 --close --close-retry 'wcos-sumatra-test.pdf' 30; SRC=$?
      sed 's/^/  | sumatra close: /' $R/wintext-sumatra-close.log
      if smp_wait 15; then SGONE=0; fi
    fi
    if [ "$SGONE" -ne 0 ]; then
      xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > $R/sumatrapdf-close-final.png 2>/dev/null && echo "WCOS-WINE: screenshot sumatrapdf-close-final.png $(stat -c %s $R/sumatrapdf-close-final.png) bytes"
    fi
    SRETRY=0; grep -q '^WINTEXT close-retry=1' $R/wintext-sumatra-close.log 2>/dev/null && SRETRY=1
    if [ $(( rc + tt + SGONE )) -eq 0 ]; then
      check sumatrapdf-open-close 0 "generated test PDF $PDFB bytes; wintext rc=$rc title-ok=1 class='$SC' title-path-prefix='$SPRE' title='$ST'; close rc=$SRC close-retry=$SRETRY; SumatraPDF process exited without a kill"
    else
      check sumatrapdf-open-close 1 "generated test PDF $PDFB bytes; wintext rc=$rc title-ok=$((1 - tt)) class='$SC' title='$ST'; close rc=$SRC close-retry=$SRETRY; process $( [ "$SGONE" -eq 0 ] && echo exited || echo 'still running (killed afterwards so later checks are unaffected)' ); windows: $(grep '^WINTEXT win ' $R/wintext-sumatra.log | sed 's/WINTEXT win //' | tr '\n' ';' | cut -c1-300); app output tail: $(tail_log sumatrapdf-gui.log)"
    fi
    kill $SPID 2>/dev/null
    wineserver -k
  else
    t0; skip sumatrapdf-open-close "no $SMP in this rootfs"
  fi
  # --- 11. KeePassXC portable (x64): CLI round-trip + GUI window + clean close ---
  KPXDIR=/opt/wcos/appdirs/keepassxc/KeePassXC-2.7.12-Win64
  KPXC="$KPXDIR/KeePassXC.exe"
  KPXCLI="$KPXDIR/keepassxc-cli.exe"
  if [ -f "$KPXCLI" ] && [ -f "$KPXC" ] && [ -f $APPS/wcos-wintext.exe ]; then
    t0; KD=/tmp/kpxc; rm -rf "$KD"; mkdir -p "$KD"
    run keepassxc-cli-ver.log wine "$KPXCLI" --version; KVRC=$?
    KVER=$(tr -d '\r' < "$R/keepassxc-cli-ver.log" | head -1)
    printf 'wcos-test-pass\nwcos-test-pass\n' | run keepassxc-cli-create.log wine "$KPXCLI" db-create 'Z:\tmp\kpxc\test.kdbx' -p; KCRC=$?
    printf 'wcos-test-pass\nwcos-entry-val-42\n' | run keepassxc-cli-add.log wine "$KPXCLI" add 'Z:\tmp\kpxc\test.kdbx' 'SampleEntry' -u 'wcos-user' --url 'https://example.invalid' -p; KARC=$?
    printf 'wcos-test-pass\n' | run keepassxc-cli-show.log wine "$KPXCLI" show -s 'Z:\tmp\kpxc\test.kdbx' 'SampleEntry'; KSRC=$?
    KSHOW=$(tr -d '\r' < "$R/keepassxc-cli-show.log")
    KOK=0
    case "$KVER" in *2.7.12*) ;; *) KOK=1 ;; esac
    [ -s "$KD/test.kdbx" ] || KOK=1
    case "$KSHOW" in *'Title: SampleEntry'*'UserName: wcos-user'*'Password: wcos-entry-val-42'*'URL: https://example.invalid'*) ;; *) KOK=1 ;; esac
    if [ $(( KVRC + KCRC + KARC + KSRC + KOK )) -eq 0 ]; then
      check keepassxc-cli-roundtrip 0 "keepassxc-cli $KVER db-create + add + show -s round-trip matched ($(wc -c < "$KD/test.kdbx" | tr -d ' ') byte .kdbx)"
    else
      check keepassxc-cli-roundtrip 1 "ver rc=$KVRC ('$KVER') create rc=$KCRC add rc=$KARC show rc=$KSRC ok=$KOK; show tail: $(tail_log keepassxc-cli-show.log)"
    fi

    cat > "$KD/keepassxc.ini" <<'KPXCINI'
[General]
UpdateCheckMessageShown=true
[GUI]
MinimizeOnClose=false
MinimizeOnStartup=false
ShowTrayIcon=false
KPXCINI
    t0; wine "$KPXC" --config 'Z:\tmp\kpxc\keepassxc.ini' >"$R/keepassxc-gui.log" 2>&1 &
    KPID=$!
    run wintext-keepassxc.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all 'KeePassXC' 90; KWRC=$?
    sed 's/^/  | /' "$R/wintext-keepassxc.log"
    KT=$(sed -n 's/^WINTEXT title=//p' "$R/wintext-keepassxc.log" | head -1)
    KC=$(sed -n 's/^WINTEXT class=//p' "$R/wintext-keepassxc.log" | head -1)
    xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > "$R/keepassxc.png" 2>/dev/null && echo "WCOS-WINE: screenshot keepassxc.png $(stat -c %s "$R/keepassxc.png") bytes"
    case "$KT" in *KeePassXC*) KTOK=0 ;; *) KTOK=1 ;; esac
    if [ $(( KWRC + KTOK )) -eq 0 ]; then
      check keepassxc-window 0 "KeePassXC.exe window found: class='$KC' title='$KT'"
    else
      check keepassxc-window 1 "wintext rc=$KWRC title='$KT' class='$KC'; gui tail: $(tail_log keepassxc-gui.log)"
    fi

    t0
    kpxc_alive() {
      st=$(sed 's/.*) //' /proc/$KPID/stat 2>/dev/null | cut -c1)
      if [ -n "$st" ] && [ "$st" != Z ]; then return 0; fi
      pgrep -f 'KeePassXC\.exe' >/dev/null 2>&1
    }
    kpxc_wait() { n=$1; while [ "$n" -gt 0 ] && kpxc_alive; do sleep 1; n=$((n-1)); done; ! kpxc_alive; }
    KGONE=1; KCLRC=skipped
    if [ "$KWRC" -eq 0 ]; then
      run wintext-keepassxc-close.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all --wait-enabled 8 --close --close-retry 'KeePassXC' 30; KCLRC=$?
      sed 's/^/  | keepassxc close: /' "$R/wintext-keepassxc-close.log"
      if kpxc_wait 15; then KGONE=0; fi
    fi
    KRETRY=0; grep -q '^WINTEXT close-retry=1' "$R/wintext-keepassxc-close.log" 2>/dev/null && KRETRY=1
    if [ $(( KWRC + KGONE )) -eq 0 ]; then
      check keepassxc-close 0 "close rc=$KCLRC close-retry=$KRETRY; KeePassXC process exited without a kill"
    else
      check keepassxc-close 1 "close rc=$KCLRC close-retry=$KRETRY; process $( [ "$KGONE" -eq 0 ] && echo exited || echo 'still running (killed afterwards)' ); gui tail: $(tail_log keepassxc-gui.log)"
    fi
    kill "$KPID" 2>/dev/null
    wineserver -k
  else
    t0; skip keepassxc-cli-roundtrip "no $KPXCLI in this rootfs"
    t0; skip keepassxc-window "no $KPXC in this rootfs"
    t0; skip keepassxc-close "no $KPXC in this rootfs"
  fi
  # --- 12. WinDirStat portable (x64): GUI window + directory scan + clean WM_CLOSE ---
  WDS="$APPS/WinDirStat.exe"
  if [ -f "$WDS" ] && [ -f $APPS/wcos-wintext.exe ]; then
    t0; WDSD=/tmp/wds-scan; rm -rf "$WDSD"; mkdir -p "$WDSD/sub"
    head -c 4096 /dev/zero > "$WDSD/a.bin"
    head -c 8192 /dev/zero > "$WDSD/sub/b.bin"
    wineserver -p 30
    wine "$WDS" 'Z:\tmp\wds-scan' >"$R/windirstat-gui.log" 2>&1 &
    WDSPID=$!
    run wintext-wds-open.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all 'WinDirStat 2.9.3' 90; WDSORC=$?
    run wintext-wds-dlg.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all --dialog close --dialog-wait 8 'WinDirStat 2.9.3' 30; WDSDRC=$?
    run wintext-wds-scan.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all 'Z:\tmp\wds-scan' 60; WDSSRC=$?
    sed 's/^/  | /' "$R/wintext-wds-scan.log"
    WDST=$(sed -n 's/^WINTEXT title=//p' "$R/wintext-wds-scan.log" | head -1)
    WDSC=$(sed -n 's/^WINTEXT class=//p' "$R/wintext-wds-scan.log" | head -1)
    sleep 2
    xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > "$R/windirstat.png" 2>/dev/null && echo "WCOS-WINE: screenshot windirstat.png $(stat -c %s "$R/windirstat.png") bytes"
    case "$WDST" in *WinDirStat*wds-scan*) WDSTOK=0 ;; *) WDSTOK=1 ;; esac
    if [ $(( WDSORC + WDSSRC + WDSTOK )) -eq 0 ]; then
      check windirstat-scan 0 "WinDirStat scanned Z:\tmp\wds-scan (12 KiB test dir): class='$WDSC' title='$WDST' dlg-rc=$WDSDRC"
    else
      check windirstat-scan 1 "open rc=$WDSORC dlg rc=$WDSDRC scan rc=$WDSSRC title='$WDST' class='$WDSC'; gui tail: $(tail_log windirstat-gui.log)"
    fi

    t0
    wds_alive() {
      st=$(sed 's/.*) //' /proc/$WDSPID/stat 2>/dev/null | cut -c1)
      if [ -n "$st" ] && [ "$st" != Z ]; then return 0; fi
      pgrep -f 'WinDirStat\.exe' >/dev/null 2>&1
    }
    wds_wait() { n=$1; while [ "$n" -gt 0 ] && wds_alive; do sleep 1; n=$((n-1)); done; ! wds_alive; }
    WDSGONE=1; WDSCLRC=skipped
    if [ "$WDSSRC" -eq 0 ]; then
      run wintext-wds-close.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all --wait-enabled 8 --close --close-retry 'Z:\tmp\wds-scan' 30; WDSCLRC=$?
      sed 's/^/  | windirstat close: /' "$R/wintext-wds-close.log"
      if wds_wait 15; then WDSGONE=0; fi
    fi
    WDSRETRY=0; grep -q '^WINTEXT close-retry=1' "$R/wintext-wds-close.log" 2>/dev/null && WDSRETRY=1
    if [ $(( WDSSRC + WDSGONE )) -eq 0 ]; then
      check windirstat-close 0 "close rc=$WDSCLRC close-retry=$WDSRETRY; WinDirStat process exited without a kill"
    else
      check windirstat-close 1 "close rc=$WDSCLRC close-retry=$WDSRETRY; process $( [ "$WDSGONE" -eq 0 ] && echo exited || echo 'still running (killed afterwards)' ); gui tail: $(tail_log windirstat-gui.log)"
    fi
    kill "$WDSPID" 2>/dev/null
    wineserver -k
  else
    t0; skip windirstat-scan "no $WDS in this rootfs"
    t0; skip windirstat-close "no $WDS in this rootfs"
  fi
  # --- 13. PeaZip portable (x64, LCL): bundled 7z round-trip + LCL GUI archive view + clean WM_CLOSE ---
  PZDIR=/opt/wcos/appdirs/peazip/peazip_portable-11.5.0.WIN64
  PZ="$PZDIR/peazip.exe"
  PZ7Z="$PZDIR/res/bin/7z/7z.exe"
  if [ -f "$PZ" ] && [ -f "$PZ7Z" ] && [ -f $APPS/wcos-wintext.exe ]; then
    t0; PZD=/tmp/pztest; rm -rf "$PZD"; mkdir -p "$PZD/in" "$PZD/out"
    printf 'hello from PeaZip on WCOS\n' > "$PZD/in/hello.txt"
    wineserver -p 30
    run peazip-7z-add.log wine "$PZ7Z" a -tzip 'Z:\tmp\pztest\sample.zip' 'Z:\tmp\pztest\in\hello.txt'; PZA=$?
    run peazip-7z-x.log wine "$PZ7Z" x -y '-oZ:\tmp\pztest\out' 'Z:\tmp\pztest\sample.zip'; PZX=$?
    cmp "$PZD/in/hello.txt" "$PZD/out/hello.txt" >/dev/null 2>&1; PZC=$?
    if [ $(( PZA + PZX + PZC )) -eq 0 ]; then
      check peazip-archive-roundtrip 0 "bundled 7z.exe zip create + extract + cmp matched ($(wc -c < "$PZD/sample.zip" | tr -d ' ') byte archive)"
    else
      check peazip-archive-roundtrip 1 "add rc=$PZA extract rc=$PZX cmp rc=$PZC; add tail: $(tail_log peazip-7z-add.log)"
    fi

    t0; wine "$PZ" 'Z:\tmp\pztest\sample.zip' >"$R/peazip-gui.log" 2>&1 &
    PZPID=$!
    run wintext-peazip.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all 'sample.zip |' 90; PZWRC=$?
    sed 's/^/  | /' "$R/wintext-peazip.log"
    PZT=$(sed -n 's/^WINTEXT title=//p' "$R/wintext-peazip.log" | head -1)
    PZC_CLS=$(sed -n 's/^WINTEXT class=//p' "$R/wintext-peazip.log" | head -1)
    xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > "$R/peazip.png" 2>/dev/null && echo "WCOS-WINE: screenshot peazip.png $(stat -c %s "$R/peazip.png") bytes"
    case "$PZT" in *sample.zip*'1 file(s)'*) PZTOK=0 ;; *) PZTOK=1 ;; esac
    if [ $(( PZWRC + PZTOK )) -eq 0 ]; then
      check peazip-window 0 "PeaZip LCL window opened sample.zip: class='$PZC_CLS' title='$PZT'"
    else
      check peazip-window 1 "wintext rc=$PZWRC title='$PZT' class='$PZC_CLS'; gui tail: $(tail_log peazip-gui.log)"
    fi

    t0
    pz_alive() {
      st=$(sed 's/.*) //' /proc/$PZPID/stat 2>/dev/null | cut -c1)
      if [ -n "$st" ] && [ "$st" != Z ]; then return 0; fi
      pgrep -f 'peazip\.exe' >/dev/null 2>&1
    }
    pz_wait() { n=$1; while [ "$n" -gt 0 ] && pz_alive; do sleep 1; n=$((n-1)); done; ! pz_alive; }
    PZGONE=1; PZCLRC=skipped
    if [ "$PZWRC" -eq 0 ]; then
      run wintext-peazip-close.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all --wait-enabled 8 --close --close-retry 'sample.zip |' 30; PZCLRC=$?
      sed 's/^/  | peazip close: /' "$R/wintext-peazip-close.log"
      if pz_wait 15; then PZGONE=0; fi
    fi
    PZRETRY=0; grep -q '^WINTEXT close-retry=1' "$R/wintext-peazip-close.log" 2>/dev/null && PZRETRY=1
    if [ $(( PZWRC + PZGONE )) -eq 0 ]; then
      check peazip-close 0 "close rc=$PZCLRC close-retry=$PZRETRY; PeaZip process exited without a kill"
    else
      check peazip-close 1 "close rc=$PZCLRC close-retry=$PZRETRY; process $( [ "$PZGONE" -eq 0 ] && echo exited || echo 'still running (killed afterwards)' ); gui tail: $(tail_log peazip-gui.log)"
    fi
    kill "$PZPID" 2>/dev/null
    wineserver -k
  else
    t0; skip peazip-archive-roundtrip "no $PZ7Z in this rootfs"
    t0; skip peazip-window "no $PZ in this rootfs"
    t0; skip peazip-close "no $PZ in this rootfs"
  fi
  # --- 16. DB Browser for SQLite (x86, Qt5 GUI): open SQLite DB + clean close ---
  DB4SDIR=/opt/wcos/appdirs/sqlitebrowser-x86
  DB4S="$DB4SDIR/DB Browser for SQLite.exe"
  if [ -f "$DB4S" ] && [ -f $APPS/sqlite3.exe ] && [ -f $APPS/wcos-wintext.exe ]; then
    t0; DB4SD=/tmp/db4s; rm -rf "$DB4SD"; mkdir -p "$DB4SD"
    run sqlitebrowser-seed.log wine $APPS/sqlite3.exe 'Z:\tmp\db4s\sample.db' "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items VALUES (1, 'wcos'), (2, 'compat');"
    wine "$DB4S" --read-only 'Z:\tmp\db4s\sample.db' >"$R/sqlitebrowser-gui.log" 2>&1 &
    DB4SPID=$!
    run wintext-sqlitebrowser.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all 'sample.db' 90; DB4SWRC=$?
    run wintext-sqlitebrowser-dlg.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all --dialog close --dialog-wait 8 'sample.db' 30; DB4SDRC=$?
    sed 's/^/  | /' "$R/wintext-sqlitebrowser.log"
    DB4ST=$(sed -n 's/^WINTEXT title=//p' "$R/wintext-sqlitebrowser.log" | head -1)
    DB4SC=$(sed -n 's/^WINTEXT class=//p' "$R/wintext-sqlitebrowser.log" | head -1)
    xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > "$R/sqlitebrowser-x86.png" 2>/dev/null && echo "WCOS-WINE: screenshot sqlitebrowser-x86.png $(stat -c %s "$R/sqlitebrowser-x86.png") bytes"
    DB4SOK=0
    case "$DB4ST" in *'DB Browser for SQLite'*'sample.db'*) ;; *) DB4SOK=1 ;; esac
    if [ $(( DB4SWRC + DB4SOK )) -eq 0 ]; then
      check sqlitebrowser-x86-window 0 "DB Browser for SQLite (x86 Qt5) opened sample.db: class='$DB4SC' title='$DB4ST' dlg-rc=$DB4SDRC"
    else
      check sqlitebrowser-x86-window 1 "wintext rc=$DB4SWRC dlg-rc=$DB4SDRC title='$DB4ST' class='$DB4SC'; gui tail: $(tail_log sqlitebrowser-gui.log)"
    fi

    t0
    db4s_alive() {
      st=$(sed 's/.*) //' /proc/$DB4SPID/stat 2>/dev/null | cut -c1)
      if [ -n "$st" ] && [ "$st" != Z ]; then return 0; fi
      pgrep -f 'DB Browser for SQLite\.exe' >/dev/null 2>&1
    }
    db4s_wait() { n=$1; while [ "$n" -gt 0 ] && db4s_alive; do sleep 1; n=$((n-1)); done; ! db4s_alive; }
    DB4SGONE=1; DB4SCLRC=skipped
    if [ "$DB4SWRC" -eq 0 ]; then
      run wintext-sqlitebrowser-close.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all --wait-enabled 8 --close --close-retry 'sample.db' 30; DB4SCLRC=$?
      sed 's/^/  | sqlitebrowser close: /' "$R/wintext-sqlitebrowser-close.log"
      if db4s_wait 15; then DB4SGONE=0; fi
    fi
    DB4SRETRY=0; grep -q '^WINTEXT close-retry=1' "$R/wintext-sqlitebrowser-close.log" 2>/dev/null && DB4SRETRY=1
    if [ $(( DB4SWRC + DB4SGONE )) -eq 0 ]; then
      check sqlitebrowser-x86-close 0 "close rc=$DB4SCLRC close-retry=$DB4SRETRY; DB Browser for SQLite (x86) exited without a kill"
    else
      check sqlitebrowser-x86-close 1 "close rc=$DB4SCLRC close-retry=$DB4SRETRY; process $( [ "$DB4SGONE" -eq 0 ] && echo exited || echo 'still running (killed afterwards)' ); gui tail: $(tail_log sqlitebrowser-gui.log)"
    fi
    kill "$DB4SPID" 2>/dev/null
    wineserver -k
  else
    t0; skip sqlitebrowser-x86-window "no $DB4S in this rootfs"
    t0; skip sqlitebrowser-x86-close "no $DB4S in this rootfs"
  fi
  # --- 17. qView (x64, Qt 6.8 GUI): open generated PNG + dismiss Welcome + clean close ---
  QVDIR=/opt/wcos/appdirs/qview-x64/qView
  QV="$QVDIR/qView.exe"
  if [ -f "$QV" ] && [ -f $APPS/wcos-wintext.exe ]; then
    t0; QVD=/tmp/qview; rm -rf "$QVD"; mkdir -p "$QVD"
    printf 'P3\n4 4\n255\n' > "$QVD/sample.ppm"
    printf '40 120 200 40 120 200 40 120 200 40 120 200\n40 120 200 220 180 40 220 180 40 40 120 200\n40 120 200 220 180 40 220 180 40 40 120 200\n40 120 200 40 120 200 40 120 200 40 120 200\n' >> "$QVD/sample.ppm"
    pnmtopng "$QVD/sample.ppm" > "$QVD/sample.png" 2>/dev/null
    wine "$QV" 'Z:\tmp\qview\sample.png' >"$R/qview-gui.log" 2>&1 &
    QVPID=$!
    run wintext-qview.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all 'sample.png' 90; QVWRC=$?
    run wintext-qview-dlg.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all --dialog close --dialog-wait 8 'sample.png' 30; QVDRC=$?
    sed 's/^/  | /' "$R/wintext-qview.log"
    QVT=$(sed -n 's/^WINTEXT title=//p' "$R/wintext-qview.log" | head -1)
    QVC=$(sed -n 's/^WINTEXT class=//p' "$R/wintext-qview.log" | head -1)
    xwd -root -silent | xwdtopnm 2>/dev/null | pnmtopng > "$R/qview-x64.png" 2>/dev/null && echo "WCOS-WINE: screenshot qview-x64.png $(stat -c %s "$R/qview-x64.png") bytes"
    QVOK=0
    case "$QVT" in *'sample.png'*) ;; *) QVOK=1 ;; esac
    case "$QVC" in Qt6*) ;; *) QVOK=1 ;; esac
    if [ $(( QVWRC + QVOK )) -eq 0 ]; then
      check qview-x64-window 0 "qView (x64 Qt6) opened sample.png: class='$QVC' title='$QVT' dlg-rc=$QVDRC"
    else
      check qview-x64-window 1 "wintext rc=$QVWRC dlg-rc=$QVDRC title='$QVT' class='$QVC'; gui tail: $(tail_log qview-gui.log)"
    fi

    t0
    qv_alive() {
      st=$(sed 's/.*) //' /proc/$QVPID/stat 2>/dev/null | cut -c1)
      if [ -n "$st" ] && [ "$st" != Z ]; then return 0; fi
      pgrep -f 'qView\.exe' >/dev/null 2>&1
    }
    qv_wait() { n=$1; while [ "$n" -gt 0 ] && qv_alive; do sleep 1; n=$((n-1)); done; ! qv_alive; }
    QVGONE=1; QVCLRC=skipped
    if [ "$QVWRC" -eq 0 ]; then
      run wintext-qview-close.log wine "$APPS/wcos-wintext.exe" --class '*' --noedit --dump-all --wait-enabled 8 --close --close-retry 'sample.png' 30; QVCLRC=$?
      sed 's/^/  | qview close: /' "$R/wintext-qview-close.log"
      if qv_wait 15; then QVGONE=0; fi
    fi
    QVRETRY=0; grep -q '^WINTEXT close-retry=1' "$R/wintext-qview-close.log" 2>/dev/null && QVRETRY=1
    if [ $(( QVWRC + QVGONE )) -eq 0 ]; then
      check qview-x64-close 0 "close rc=$QVCLRC close-retry=$QVRETRY; qView (x64 Qt6) exited without a kill"
    else
      check qview-x64-close 1 "close rc=$QVCLRC close-retry=$QVRETRY; process $( [ "$QVGONE" -eq 0 ] && echo exited || echo 'still running (killed afterwards)' ); gui tail: $(tail_log qview-gui.log)"
    fi
    kill "$QVPID" 2>/dev/null
    wineserver -k
  else
    t0; skip qview-x64-window "no $QV in this rootfs"
    t0; skip qview-x64-close "no $QV in this rootfs"
  fi
fi
# --- 14. Syncthing (x64, Go): offline --version + generate + device-id readback ---
STEXE=$APPS/syncthing.exe
if [ -f "$STEXE" ]; then
  t0; STHOME=/tmp/sthome; rm -rf "$STHOME"; mkdir -p "$STHOME"
  run syncthing-version.log wine "$STEXE" --version; STVRC=$?
  run syncthing-generate.log wine "$STEXE" generate --home 'Z:\tmp\sthome'; STGRC=$?
  run syncthing-device-id.log wine "$STEXE" device-id --home 'Z:\tmp\sthome'; STDRC=$?
  STVER=$(tr -d '\r' < "$R/syncthing-version.log" | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | grep -m1 'syncthing v' || true)
  STDID=$(tr -d '\r' < "$R/syncthing-device-id.log" | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | grep -Eo '[A-Z2-7]{7}(-[A-Z2-7]{7}){7}' | head -1 || true)
  STOK=0
  case "$STVER" in *'syncthing v2.2.0'*) ;; *) STOK=1 ;; esac
  [ -s "$STHOME/cert.pem" ] && [ -s "$STHOME/key.pem" ] && [ -s "$STHOME/config.xml" ] || STOK=1
  [ -n "$STDID" ] && grep -q "id=\"$STDID\"" "$STHOME/config.xml" || STOK=1
  if [ $(( STVRC + STGRC + STDRC + STOK )) -eq 0 ]; then
    check syncthing-generate-device-id 0 "ver rc=0 ('$STVER'); generate rc=0 (cert.pem=$(wc -c < "$STHOME/cert.pem" | tr -d ' ')B key.pem=$(wc -c < "$STHOME/key.pem" | tr -d ' ')B config.xml=$(wc -c < "$STHOME/config.xml" | tr -d ' ')B); device-id rc=0 matched config.xml ($STDID)"
  else
    check syncthing-generate-device-id 1 "ver rc=$STVRC ('$STVER') gen rc=$STGRC did rc=$STDRC ok=$STOK did='$STDID'; gen tail: $(tail_log syncthing-generate.log)"
  fi
else
  t0; skip syncthing-generate-device-id "no $STEXE in this rootfs"
fi
# --- 15. CPython (x64, embeddable): offline stdlib + ctypes + sqlite3 + OpenSSL ---
PYEXE=/opt/wcos/appdirs/python-3.13/python.exe
if [ -f "$PYEXE" ]; then
  t0; PYWORK=/tmp/pywork; rm -rf "$PYWORK"; mkdir -p "$PYWORK"
  run cpython-version.log wine "$PYEXE" --version; PYVRC=$?
  run cpython-roundtrip.log wine "$PYEXE" -c 'import ctypes, hashlib, json, os, platform, sqlite3, ssl, sys, zipfile
pid = ctypes.windll.kernel32.GetCurrentProcessId()
assert pid > 0
db = r"Z:\tmp\pywork\test.db"
con = sqlite3.connect(db)
con.execute("CREATE TABLE kv(k TEXT, v INT)")
con.execute("INSERT INTO kv VALUES (?, ?)", ("wcos", 2026))
con.commit()
row = con.execute("SELECT k, v FROM kv").fetchone()
con.close()
assert row == ("wcos", 2026)
z = r"Z:\tmp\pywork\a.zip"
with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("hello.json", json.dumps({"pid": pid, "row": list(row)}))
with zipfile.ZipFile(z, "r") as zf:
    data = json.loads(zf.read("hello.json").decode())
assert data["pid"] == pid and data["row"] == ["wcos", 2026]
h = hashlib.sha256(b"wcos-cpython-check").hexdigest()
assert h == "cbf744768f0ff1c2de5c9e9c4cffa9ed69819563be3d4a2f53b11db0b091e865"
print("PY_OK", sys.version.split()[0], platform.machine(), "pid=" + str(pid), "sqlite=" + sqlite3.sqlite_version, "openssl=" + ssl.OPENSSL_VERSION, "sha256=" + h[:16])'; PYRRC=$?
  PYVER=$(tr -d '\r' < "$R/cpython-version.log" | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | grep -m1 'Python 3\.' || true)
  PYOUT=$(tr -d '\r' < "$R/cpython-roundtrip.log" | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | grep -m1 'PY_OK ' || true)
  PYOK=0
  case "$PYVER" in *'Python 3.13.17'*) ;; *) PYOK=1 ;; esac
  case "$PYOUT" in *'PY_OK 3.13.17 AMD64'*'sqlite='*'openssl=OpenSSL '*'sha256=cbf744768f0ff1c2'*) ;; *) PYOK=1 ;; esac
  [ -s "$PYWORK/test.db" ] && [ -s "$PYWORK/a.zip" ] || PYOK=1
  if [ $(( PYVRC + PYRRC + PYOK )) -eq 0 ]; then
    check cpython-stdlib-ctypes-roundtrip 0 "ver rc=0 ('$PYVER'); roundtrip rc=0 ($PYOUT; test.db=$(wc -c < "$PYWORK/test.db" | tr -d ' ')B a.zip=$(wc -c < "$PYWORK/a.zip" | tr -d ' ')B)"
  else
    check cpython-stdlib-ctypes-roundtrip 1 "ver rc=$PYVRC ('$PYVER') rt rc=$PYRRC ok=$PYOK out='$PYOUT'; rt tail: $(tail_log cpython-roundtrip.log)"
  fi
else
  t0; skip cpython-stdlib-ctypes-roundtrip "no $PYEXE in this rootfs"
fi
# --- 18. FLAC 1.5.0 (x64 audio codec): lossless WAV -> FLAC -> WAV round-trip + metaflac ---
FLACDIR=/opt/wcos/appdirs/flac-x64/flac-1.5.0-win/Win64
FLACEXE="$FLACDIR/flac.exe"
METAFLACEXE="$FLACDIR/metaflac.exe"
if [ -f "$FLACEXE" ] && [ -f "$METAFLACEXE" ]; then
  t0
  FLACWORK=/tmp/flacwork
  rm -rf "$FLACWORK"; mkdir -p "$FLACWORK"
  # Deterministic 4140-byte 16-bit mono 44.1 kHz PCM WAV (44B header + 2048 samples = 4096B, PCM MD5 d06bf1a8b30686f399a1a3939c26e3eb)
  printf '\122\111\106\106\044\020\000\000\127\101\126\105\146\155\164\040\020\000\000\000\001\000\001\000\104\254\000\000\210\130\001\000\002\000\020\000\144\141\164\141\000\020\000\000' > "$FLACWORK/sample.wav"
  _fi=0
  while [ "$_fi" -lt 256 ]; do
    printf '\000\000\000\040\000\100\000\040\000\000\000\340\000\300\000\340'
    _fi=$((_fi + 1))
  done >> "$FLACWORK/sample.wav"
  run flac-version.log wine "$FLACEXE" --version; FLVRC=$?
  run flac-encode.log wine "$FLACEXE" --silent --verify -8 -f -o 'Z:\tmp\flacwork\sample.flac' 'Z:\tmp\flacwork\sample.wav'; FLERC=$?
  run flac-meta.log wine "$METAFLACEXE" --show-sample-rate --show-channels --show-bps --show-total-samples --show-md5sum 'Z:\tmp\flacwork\sample.flac'; FLMRC=$?
  run flac-decode.log wine "$FLACEXE" --silent -d -f -o 'Z:\tmp\flacwork\decoded.wav' 'Z:\tmp\flacwork\sample.flac'; FLDRC=$?
  FLVER=$(tr -d '\r' < "$R/flac-version.log" | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | grep -m1 'flac 1\.' || true)
  FLMETA=$(tr -d '\r' < "$R/flac-meta.log" | sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' | tr '\n' ' ' | sed 's/  */ /g; s/^ //; s/ $//')
  FLOK=0
  case "$FLVER" in *'flac 1.5.0'*) ;; *) FLOK=1 ;; esac
  case "$FLMETA" in *'44100 1 16 2048 d06bf1a8b30686f399a1a3939c26e3eb'*) ;; *) FLOK=1 ;; esac
  [ -s "$FLACWORK/sample.flac" ] && [ -s "$FLACWORK/decoded.wav" ] && cmp -s "$FLACWORK/sample.wav" "$FLACWORK/decoded.wav" || FLOK=1
  if [ $(( FLVRC + FLERC + FLMRC + FLDRC + FLOK )) -eq 0 ]; then
    check flac-x64-roundtrip 0 "ver='$FLVER' enc/meta/dec rc=0/0/0 wav=$(wc -c < "$FLACWORK/sample.wav" | tr -d ' ')B flac=$(wc -c < "$FLACWORK/sample.flac" | tr -d ' ')B cmp=identical meta='$FLMETA'"
  else
    check flac-x64-roundtrip 1 "rc=$FLVRC/$FLERC/$FLMRC/$FLDRC ok=$FLOK ver='$FLVER' meta='$FLMETA' enc: $(tail_log flac-encode.log) dec: $(tail_log flac-decode.log)"
  fi
else
  t0; skip flac-x64-roundtrip "no $FLACEXE in this rootfs"
fi
summary
echo "WCOS-WINE: done"
