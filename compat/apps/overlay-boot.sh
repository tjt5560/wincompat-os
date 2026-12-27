#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Boot the unmodified Wine rootfs under software emulation with an app overlay disk, choosing the CPU model, and judge the log.
# Heavy job: take the box slot first. Not part of smoke. Images are never written (-snapshot, overlay read-only);
# every run gets a new results disk, because the guest overwrites it with a tar stream.
#
#   overlay-boot.sh --overlay FILE --out DIR [--cpu max,avx2=off] [--timeout 2400] [--kind suite|probe]
#   overlay-boot.sh --judge LOG [--cpu MODEL] [--kind suite|probe]       judge an existing console log, no boot
#
# Prints "OVERLAY-BOOT: PASS|FAIL|INVALID ..." and exits 0, 1 or 2. INVALID means the run says nothing about the apps:
# no non-root marker, no final line, or the guest's AVX2 state is not what --cpu asked for.
set -euo pipefail
IFS=$'\n\t'
umask 077
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
if [ "${WCOS_KERNEL+set}" = "set" ] && [ -z "${WCOS_KERNEL}" ]; then echo "OVERLAY-BOOT: INVALID empty kernel"; exit 2; fi
if [ "${WINE_IMG+set}" = "set" ] && [ -z "${WINE_IMG}" ]; then echo "OVERLAY-BOOT: INVALID empty image"; exit 2; fi
KERNEL="${WCOS_KERNEL:-$ROOT/kernel/boot/work/bzImage-wcos}"; IMG="${WINE_IMG:-$ROOT/kernel/boot/work/rootfs-wine.ext4}"
CPU=max; OVERLAY=; OUT=; LIMIT=2400; KIND=suite; JUDGE=; JUDGE_SET=0
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || { echo "missing value for $1" >&2; exit 2; }
  case "$1" in
    --cpu) CPU=$2;; --overlay) OVERLAY=$2;; --out) OUT=$2;; --timeout) LIMIT=$2;; --kind) KIND=$2;; --judge) JUDGE=$2; JUDGE_SET=1;;
    *) echo "unknown option $1" >&2; exit 2;;
  esac; shift 2
done
case "$KIND" in suite|probe) ;; *) echo "bad --kind $KIND" >&2; exit 64;; esac
[[ "$LIMIT" =~ ^[1-9][0-9]*$ ]] || { echo "bad --timeout $LIMIT" >&2; exit 64; }
[[ "$CPU" =~ ^[A-Za-z0-9_,=+.:-]+$ ]] || { echo "bad --cpu $CPU" >&2; exit 64; }

MAX_LOG_BYTES=$((32 * 1024 * 1024))

scrub_path() {
  local s="${1:-}" _sed _expr
  _sed="$(command -v sed 2>/dev/null || { [ -x /usr/bin/sed ] && echo /usr/bin/sed || echo /bin/sed; })"
  _expr='s#[A-Za-z]:[/\\]+Users[/\\]+[^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\](home|Users|run[/\\]media|media|mnt)[/\\][^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\]root[/\\][^]/\\[:space:]"'\''):]+#/<user-dir>#gI; s#[/\\]root($|[^A-Za-z0-9_-])#/<user-dir>\1#gI'
  if [[ "$s" == *%* || "$s" == *"&"* ]]; then
    local out="" rest="$s" tok dec prev pass hex val ch scrubbed tmp i len tail
    local _re_u='^[uU]00([0-9A-Fa-f]{2})$'
    local _re_named='^&([Bb][Ss][Oo][Ll]|[Ss][Oo][Ll]);'
    local _re_dec='^&#([0-9]{1,7});'
    local _re_hex='^&#[xX]([0-9A-Fa-f]{1,6});'
    while [ -n "$rest" ]; do
      if [[ "$rest" =~ ^([[:space:]]+) ]]; then
        out+="${BASH_REMATCH[1]}"
        rest="${rest#"${BASH_REMATCH[1]}"}"
        continue
      fi
      if [[ "$rest" =~ ^([^[:space:]]+) ]]; then
        tok="${BASH_REMATCH[1]}"
        rest="${rest#"$tok"}"
      else
        break
      fi
      if [[ "$tok" == *%* || "$tok" == *"&"* ]]; then
        dec="$tok"
        for pass in 1 2 3; do
          prev="$dec"
          tmp=""
          i=0
          len=${#dec}
          while [ "$i" -lt "$len" ]; do
            if [ "${dec:i:1}" = "%" ]; then
              if [ $((i + 5)) -lt "$len" ] && [[ "${dec:i+1:5}" =~ $_re_u ]]; then
                hex="${BASH_REMATCH[1]}"
                val=$((16#$hex))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + 6))
                  continue
                fi
              elif [ $((i + 2)) -lt "$len" ] && [[ "${dec:i+1:2}" =~ ^[0-9A-Fa-f]{2}$ ]]; then
                hex="${dec:i+1:2}"
                val=$((16#$hex))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + 3))
                  continue
                fi
              fi
            elif [ "${dec:i:1}" = "&" ]; then
              tail="${dec:i}"
              if [[ "$tail" =~ $_re_named ]]; then
                if [[ "${BASH_REMATCH[1]}" == [Bb]* ]]; then
                  tmp+='\'
                else
                  tmp+='/'
                fi
                i=$((i + ${#BASH_REMATCH[0]}))
                continue
              elif [[ "$tail" =~ $_re_dec ]]; then
                val=$((10#${BASH_REMATCH[1]}))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v hex '%02x' "$val"
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + ${#BASH_REMATCH[0]}))
                  continue
                fi
              elif [[ "$tail" =~ $_re_hex ]]; then
                val=$((16#${BASH_REMATCH[1]}))
                if [ "$val" -ge 32 ] && [ "$val" -le 126 ]; then
                  printf -v hex '%02x' "$val"
                  printf -v ch "\x$hex"
                  tmp+="$ch"
                  i=$((i + ${#BASH_REMATCH[0]}))
                  continue
                fi
              fi
            fi
            tmp+="${dec:i:1}"
            i=$((i + 1))
          done
          dec="$tmp"
          if [ "$dec" = "$prev" ]; then
            break
          fi
        done
        if [ "$dec" != "$tok" ]; then
          scrubbed="$(printf '%s' "$dec" | "$_sed" -E "$_expr")"
          if [ "$scrubbed" != "$dec" ]; then
            out+="$scrubbed"
            continue
          fi
        fi
      fi
      out+="$tok"
    done
    s="$out"
  fi
  printf '%s' "$s" | "$_sed" -E "$_expr"
}

check_safe_path() {  # LABEL PATH MODE(file|newdir)
  local label="$1" p="$2" mode="$3" cur sp par perm
  sp="$(scrub_path "$p")"
  [ -n "$p" ] && [[ "$p" =~ [^[:space:]] ]] || { echo "OVERLAY-BOOT: INVALID empty $label"; exit 2; }
  case "$p" in *[[:cntrl:]]*) echo "OVERLAY-BOOT: INVALID control characters in $label"; exit 2;; esac
  case "/${p//\\//}/" in */../*) echo "OVERLAY-BOOT: INVALID parent traversal in $label: $sp"; exit 2;; esac
  local _norm="${p//\\//}"
  while [[ "$_norm" == //* ]]; do _norm="${_norm#/}"; done
  for cand in "$p" "$_norm" "$(realpath -m -- "$p" 2>/dev/null || printf '%s' "$p")"; do
    case "$cand" in
      /|/dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
        echo "OVERLAY-BOOT: INVALID system path in $label: $sp"; exit 2;;
    esac
  done
  [ ! -L "$p" ] || { echo "OVERLAY-BOOT: INVALID symlink in $label: $sp"; exit 2; }
  cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ]; do
    cur="$(dirname -- "$cur")"
    [ ! -L "$cur" ] || { echo "OVERLAY-BOOT: INVALID symlinked ancestor in $label: $(scrub_path "$cur")"; exit 2; }
    [ ! -e "$cur" ] || [ -d "$cur" ] || { echo "OVERLAY-BOOT: INVALID non-directory ancestor in $label: $(scrub_path "$cur")"; exit 2; }
  done
  if [ "$mode" = file ]; then
    [ -f "$p" ] && [ ! -p "$p" ] && [ ! -S "$p" ] && [ ! -c "$p" ] && [ ! -b "$p" ] && [ ! -d "$p" ] || { echo "OVERLAY-BOOT: INVALID non-regular $label: $sp"; exit 2; }
    perm="$(stat -c %a -- "$p" 2>/dev/null || echo 0)"
    [ $(( 8#$perm & 0444 )) -ne 0 ] && [ -r "$p" ] || { echo "OVERLAY-BOOT: INVALID unreadable $label: $sp"; exit 2; }
  elif [ "$mode" = newdir ]; then
    par="$p"
    while [ ! -e "$par" ] && [ "$par" != "/" ] && [ "$par" != "." ]; do
      par="$(dirname -- "$par")"
    done
    if [ -e "$par" ] && [ ! -d "$par" ]; then
      echo "OVERLAY-BOOT: INVALID non-directory ancestor for $label: $(scrub_path "$par")"; exit 2
    fi
    if [ -d "$par" ]; then
      perm="$(stat -c %a -- "$par" 2>/dev/null || echo 0)"
      if [ $(( 8#$perm & 0222 )) -eq 0 ] || [ ! -w "$par" ] || (command -v python3 >/dev/null 2>&1 && ! python3 -c 'import os,sys; fl=os.statvfs(sys.argv[1]).f_flag; sys.exit(1 if (isinstance(fl,int) and (fl & getattr(os,"ST_RDONLY",1))) else 0)' "$par" 2>/dev/null); then
        echo "OVERLAY-BOOT: INVALID read-only parent for $label: $(scrub_path "$par")"; exit 2
      fi
    fi
  fi
}

judge() {  # LOG
  local log avx want faults last sz
  check_safe_path "log" "$1" file
  sz="$(stat -c %s -- "$1" 2>/dev/null || echo 0)"
  [ "$sz" -le "$MAX_LOG_BYTES" ] || { echo "OVERLAY-BOOT: INVALID log exceeds ${MAX_LOG_BYTES} bytes (cpu=$CPU)"; exit 2; }
  log="$(tr -d '\r' < "$1")"
  avx="$(sed -n 's/^.*WCOS-CPU avx2 \([0-9][0-9]*\) of [0-9][0-9]*$/\1/p' <<<"$log" | tail -n1)"
  faults="$(grep -c 'Unhandled page fault' <<<"$log" || true)"
  if [ "$KIND" = suite ]; then last="$(grep -o 'WCOS-WINE: summary [0-9]* passed, [0-9]* failed.*' <<<"$log" | tail -n1 || true)"
  else last="$(grep -o 'PROBE total ok=[0-9]* crash=[0-9]* other=[0-9]*' <<<"$log" | tail -n1 || true)"; fi
  bad() { echo "OVERLAY-BOOT: INVALID $1 (cpu=$CPU)"; exit 2; }
  case ",$CPU," in *,avx2=off,*|*,-avx2,*|,Westmere*|,Nehalem*|,qemu64*) want=off;; ,max,*) want=on;; *) want=any;; esac
  [ -n "$avx" ] || bad "no WCOS-CPU line"
  if [ "$want" = off ] && [ "$avx" -ne 0 ]; then bad "guest still reports AVX2"; fi
  if [ "$want" = on ] && [ "$avx" -eq 0 ]; then bad "guest reports no AVX2"; fi
  if [ "$KIND" = suite ]; then grep -q 'PHASE1-NONROOT: uid [1-9][0-9]* PASS' <<<"$log" || bad "no non-root marker"
  else grep -q 'PROBE uid=[1-9]' <<<"$log" || bad "no non-root marker"; fi
  [ -n "$last" ] || bad "no final line"
  grep -E 'CHECK sqlitebrowser|PROBE launch' <<<"$log" || true
  if [[ "$last" =~ (summary\ [1-9][0-9]*\ passed,\ 0\ failed|ok=[1-9][0-9]*\ crash=0\ other=0) ]]
  then echo "OVERLAY-BOOT: PASS cpu=$CPU avx2-cpus=$avx fault-lines=$faults: $last"; exit 0
  else echo "OVERLAY-BOOT: FAIL cpu=$CPU avx2-cpus=$avx fault-lines=$faults: $last"; exit 1; fi
}
if [ "$JUDGE_SET" -eq 1 ]; then judge "$JUDGE"; fi

if [ -z "$OVERLAY" ] || [ -z "$OUT" ]; then echo "--overlay and --out are required" >&2; exit 64; fi
check_safe_path "kernel" "$KERNEL" file
check_safe_path "image" "$IMG" file
check_safe_path "overlay" "$OVERLAY" file
check_safe_path "out" "$OUT" newdir
[ ! -e "$OUT" ] || { echo "$(scrub_path "$OUT") already exists; use a new directory" >&2; exit 64; }
PATH="$PATH:/usr/sbin:/sbin"
for tool in truncate mkfs.ext4 sha256sum timeout tar qemu-system-x86_64; do
  command -v "$tool" >/dev/null 2>&1 || { echo "OVERLAY-BOOT: INVALID missing required tool: $tool"; exit 2; }
done
mkdir -p "$OUT/results"; RES="$OUT/results.disk"
if ! truncate -s 64M "$RES" || ! mkfs.ext4 -q -F "$RES"; then echo "OVERLAY-BOOT: INVALID cannot make results disk"; exit 2; fi
sums() { sha256sum "$KERNEL" "$IMG" "$OVERLAY"; }
sums > "$OUT/inputs.sha256"
{ echo "cpu=$CPU kind=$KIND start=$(date '+%F %T %Z')"; qemu-system-x86_64 --version | head -n1; } > "$OUT/run.txt"
# shellcheck disable=SC2016  # $(...) is for the guest's shell
INIT='mount -t proc p /proc;echo WCOS-CPU avx2 $(grep -cw avx2 /proc/cpuinfo) of $(grep -cw processor /proc/cpuinfo);echo WCOS-FLAGS $(grep -m1 flags /proc/cpuinfo);umount /proc;mount -t devtmpfs d /dev;mkdir -p /mnt/ov;mount -o ro /dev/vdc /mnt/ov;exec /mnt/ov/run-overlay.sh'
qemu_rc=0
timeout "$LIMIT" qemu-system-x86_64 -M q35 -accel tcg -cpu "$CPU" -smp 4 -m 2048 -nographic -no-reboot -snapshot \
  -kernel "$KERNEL" \
  -drive file="$IMG",format=raw,if=virtio \
  -drive file="$RES",format=raw,if=virtio,snapshot=off \
  -drive file="$OVERLAY",format=raw,if=virtio,readonly=on \
  -append "root=/dev/vda rw rootwait console=ttyS0 panic=1 init=/bin/sh -- -c \"$INIT\"" \
  > "$OUT/console.log" 2>&1 < /dev/null || qemu_rc=$?
echo "qemu-exit=$qemu_rc end=$(date '+%F %T %Z')" >> "$OUT/run.txt"
if tar -xf "$RES" -C "$OUT/results" 2>/dev/null; then rm -f "$RES"; fi
sums | cmp -s - "$OUT/inputs.sha256" || { echo "OVERLAY-BOOT: INVALID an input file changed during the run" | tee "$OUT/verdict.txt"; exit 2; }
v_rc=0
( judge "$OUT/console.log" ) | tee "$OUT/verdict.txt" || v_rc="${PIPESTATUS[0]}"
exit "$v_rc"
