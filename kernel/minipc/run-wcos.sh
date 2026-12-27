#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Run the WCOS boot test or Wine boot test from the mini PC bundle on a Linux host (for example
# WSL2 on the test mini PC (test-pc), with KVM through nested virtualization), or on the shared box (TCG).
#
# Usage: run-wcos.sh --test boot|wine [options]
#   --test boot|wine     boot = kernel + initramfs (as kernel/boot/boot-test.sh)
#                        wine = kernel + Debian/Wine rootfs (as kernel/boot/wine-boot-test.sh)
#   --accel auto|kvm|tcg default auto: kvm if /dev/kvm is readable and writable, else tcg
#   --bundle DIR         bundle directory (default: this script's directory if it holds
#                        bzImage-wcos, else <script dir>/work/bundle)
#   --results DIR        where logs and extracted Wine results go
#                        (default: <script dir>/work/results, or <bundle>/../results if the
#                        script sits inside the bundle)
#   --smp N              vCPUs (default 4)        --mem SIZE   RAM (default 512M boot, 3G wine)
#   --cpu MODEL          CPU model (default max, as on the box; for kvm e.g. --cpu host)
#   --timeout SEC        default 300 boot, 3000 wine
#   --skip-hash          do not verify SHA256SUMS (not recommended)
#   --wait-idle SEC      wait up to SEC seconds for any other qemu-system process on this host to
#                        exit before starting (default 0 = refuse while another QEMU runs).
#                        Never kills other processes.
#   --live-log PATH|none append-only live log for a watcher on the Windows side (default
#                        /mnt/c/WCOS-VM/logs/live.log). Only used if the file already exists: it is
#                        never created, truncated, recreated or deleted. A header line
#                        "=== <test> start <ISO-8601 time> runner=minipc-<accel> ===" is appended,
#                        then the run's console output (tee -a). "none" disables it.
#   -h | --help          show this help
#
# The bundle is never written to: the wine test copies the clean bundle results.tar to
# <results>/wine-<stamp>.results.tar for each run, gives QEMU that copy and extracts from it, so the
# bundle's SHA256SUMS stay valid.
#
# Output: everything goes to stdout and is tee'd into the saved log, so the log holds the guest
# serial lines unchanged (WCOS-INIT:, WCOS-GUEST:, WCOS-WINE:, ...), the summary line
# ("boot-test: N passed, M failed" or "wine-boot-test: N passed, M failed (Ss)") and, as the last
# non-empty line:   WCOS-RUN: test=<boot|wine> accel=<kvm|tcg> exit=<code> secs=<n>
# secs = QEMU run time only (whole seconds), excluding SHA-256 verification and decompression.
# Exit codes (same as exit=): 0 pass; 1 marker check failed; 2 setup error (bad arguments, bundle
# or QEMU missing, SHA-256 mismatch, rootfs missing, another QEMU running); 3 QEMU timed out;
# 4 QEMU itself failed (could not start or accelerator failed) and produced no guest output.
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
      -e 's#([A-Za-z]:[/\\]+Users[/\\]+)[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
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
      -e 's#([A-Za-z]:[/\\]+Users[/\\]+)[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
      -e 's#([/\\](home|Users|run[/\\]media|media|mnt)[/\\])[^/\\[:space:]:",;'\'']+#\1[REDACTED]#gI' \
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
      echo "run-wcos: refusing read-only ${label} directory: $(_scrub_path "$cur")" >&2
      exit 2
    fi
    if command -v python3 >/dev/null 2>&1; then
      if ! python3 -c 'import os, sys; st = os.statvfs(sys.argv[1]); fl = getattr(st, "f_flag", None); sys.exit(1 if (isinstance(fl, int) and (fl & getattr(os, "ST_RDONLY", 1))) else 0)' "$cur" 2>/dev/null; then
        echo "run-wcos: refusing read-only filesystem for ${label}: $(_scrub_path "$cur")" >&2
        exit 2
      fi
    elif [ ! -w "$cur" ]; then
      echo "run-wcos: refusing non-writable ${label} directory: $(_scrub_path "$cur")" >&2
      exit 2
    fi
  fi
}

_reject_unreadable_file() {
  local label="$1" p="$2"
  local mode_oct=""
  mode_oct="$(stat -c '%a' -- "$p" 2>/dev/null || true)"
  if [ -n "$mode_oct" ] && (( (8#${mode_oct} & 8#444) == 0 )); then
    echo "run-wcos: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  if [ -e "$p" ] && [ ! -r "$p" ]; then
    echo "run-wcos: refusing unreadable ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
}

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]]; then
    echo "error: ${label} path must not be empty or whitespace" >&2
    exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "error: refusing control character in ${label}" >&2
    exit 2
  fi
  local norm_p="${p//\\/\/}"
  case "$norm_p" in
    *".."*)
      local old_ifs="$IFS" comp
      IFS='/'
      for comp in $norm_p; do
        if [ "$comp" = ".." ]; then
          IFS="$old_ifs"
          echo "error: refusing '..' traversal in ${label}: $(_scrub_path "$p")" >&2
          exit 2
        fi
      done
      IFS="$old_ifs"
      ;;
  esac
  local p_slash="${p//\\//}"
  while [[ "$p_slash" == //* ]]; do
    p_slash="${p_slash#/}"
  done
  case "$p_slash" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing virtual system path in ${label}: $(_scrub_path "$p")" >&2
      exit 2
      ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $(_scrub_path "$p")" >&2
    exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: refusing special file in ${label}: $(_scrub_path "$p")" >&2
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

HERE="$(cd "$(dirname "$0")" && pwd)"
ORIG_ARGS=("$@")
TEST=""; ACCEL="auto"; BUNDLE=""; RESULTS=""; SMP=4; MEM=""; CPU="max"; TIMEOUT=""; SKIP_HASH=0; WAIT_IDLE=0
LIVE_LOG="/mnt/c/WCOS-VM/logs/live.log"

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
need_val() { [ "$1" -ge 2 ] || { echo "run-wcos: $2 needs a value" >&2; exit 2; }; }

while [ $# -gt 0 ]; do
  case "$1" in
    --test) need_val $# "$1"; TEST="$2"; shift 2 ;;
    --accel) need_val $# "$1"; ACCEL="$2"; shift 2 ;;
    --bundle) need_val $# "$1"; _reject_unsafe_path "--bundle" "$2"; BUNDLE="$2"; shift 2 ;;
    --results) need_val $# "$1"; _reject_unsafe_path "--results" "$2"; RESULTS="$2"; shift 2 ;;
    --smp) need_val $# "$1"; SMP="$2"; shift 2 ;;
    --mem) need_val $# "$1"; [ -n "$2" ] || { echo "run-wcos: --mem must not be empty" >&2; exit 2; }; MEM="$2"; shift 2 ;;
    --cpu) need_val $# "$1"; CPU="$2"; shift 2 ;;
    --timeout) need_val $# "$1"; [ -n "$2" ] || { echo "run-wcos: --timeout must not be empty" >&2; exit 2; }; TIMEOUT="$2"; shift 2 ;;
    --wait-idle) need_val $# "$1"; WAIT_IDLE="$2"; shift 2 ;;
    --live-log) need_val $# "$1"; [ "$2" = "none" ] || _reject_unsafe_path "--live-log" "$2"; LIVE_LOG="$2"; shift 2 ;;
    --skip-hash) SKIP_HASH=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "run-wcos: unknown argument: $(_scrub_path "$1")" >&2; usage >&2; exit 2 ;;
  esac
done

case "$TEST" in boot|wine) ;; *) echo "run-wcos: --test boot|wine is required" >&2; exit 2 ;; esac
case "$ACCEL" in auto|kvm|tcg) ;; *) echo "run-wcos: --accel must be auto, kvm or tcg" >&2; exit 2 ;; esac
[[ "$SMP" =~ ^[1-9][0-9]*$ ]] && [ "$SMP" -le 128 ] || { echo "run-wcos: --smp must be an integer 1..128" >&2; exit 2; }
[[ "$WAIT_IDLE" =~ ^[0-9]+$ ]] && [ "$WAIT_IDLE" -le 86400 ] || { echo "run-wcos: --wait-idle must be an integer 0..86400" >&2; exit 2; }
[ -z "$TIMEOUT" ] || [[ "$TIMEOUT" =~ ^[1-9][0-9]*$ ]] || { echo "run-wcos: --timeout must be a positive integer" >&2; exit 2; }
[ -z "$MEM" ] || [[ "$MEM" =~ ^[1-9][0-9]*[MmGg]?$ ]] || { echo "run-wcos: --mem must be a positive size like 512M or 3G" >&2; exit 2; }
[[ "$CPU" =~ ^[A-Za-z0-9._,+:-]+$ ]] || { echo "run-wcos: invalid --cpu value: $(_scrub_path "$CPU")" >&2; exit 2; }
if [ -n "$BUNDLE" ]; then
  _reject_unsafe_path "--bundle" "$BUNDLE"
  if [ -e "$BUNDLE" ] && [ ! -d "$BUNDLE" ]; then echo "run-wcos: --bundle exists and is not a directory: $(_scrub_path "$BUNDLE")" >&2; exit 2; fi
fi
if [ -n "$RESULTS" ]; then
  _reject_unsafe_path "--results" "$RESULTS"
  if [ -e "$RESULTS" ] && [ ! -d "$RESULTS" ]; then
    echo "run-wcos: --results exists and is not a directory: $(_scrub_path "$RESULTS")" >&2
    exit 2
  fi
fi
if [ "$LIVE_LOG" != "none" ]; then
  _reject_unsafe_path "--live-log" "$LIVE_LOG"
  if [ -e "$LIVE_LOG" ] && { [ -L "$LIVE_LOG" ] || [ -p "$LIVE_LOG" ] || [ -d "$LIVE_LOG" ]; }; then
    echo "run-wcos: refusing non-regular --live-log target: $(_scrub_path "$LIVE_LOG")" >&2
    exit 2
  fi
fi

# ---- locate bundle and results dir
if [ -z "$BUNDLE" ]; then
  if [ -f "$HERE/bzImage-wcos" ]; then BUNDLE="$HERE"; else BUNDLE="$HERE/work/bundle"; fi
fi
if [ -z "$RESULTS" ]; then
  if [ "$HERE" = "$(cd "$BUNDLE" 2>/dev/null && pwd)" ]; then RESULTS="$(dirname "$BUNDLE")/results"
  else RESULTS="$HERE/work/results"; fi
fi

if [ "$TEST" = boot ]; then MEM="${MEM:-512M}"; TIMEOUT="${TIMEOUT:-300}"
else MEM="${MEM:-3G}"; TIMEOUT="${TIMEOUT:-3000}"; fi

_reject_readonly_dir "--results" "$RESULTS"
mkdir -p "$RESULTS" || { echo "run-wcos: cannot create $(_scrub_path "$RESULTS")" >&2; exit 2; }
RESULTS="$(cd "$RESULTS" && pwd)"                    # absolute: the script cd's into the bundle later
[ -d "$BUNDLE" ] && BUNDLE="$(cd "$BUNDLE" && pwd)"
STAMP="$(date +%Y%m%d-%H%M%S)"
LOG="$RESULTS/$TEST-$STAMP.log"

# ---- tee all output (stdout+stderr) into the log; the trailer is printed last, then tee drains
if [ -z "${WCOS_RUN_TEE:-}" ]; then
  export WCOS_RUN_TEE=1 WCOS_RUN_LOG="$LOG"
  # live log: append only, and only if it already exists (never create it)
  LIVE_NOTE=""; LIVE_TARGET=""
  if [ "$LIVE_LOG" = none ]; then LIVE_NOTE="live log disabled (--live-log none)"
  elif [ -f "$LIVE_LOG" ] && [ -w "$LIVE_LOG" ]; then LIVE_TARGET="$LIVE_LOG"
  else LIVE_NOTE="live log $(_scrub_path "$LIVE_LOG") does not exist or is not writable; skipping it (not creating it)"; fi
  export WCOS_RUN_LIVE_NOTE="$LIVE_NOTE"
  if [ -n "$LIVE_TARGET" ]; then
    case "$ACCEL" in
      auto) if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then la=kvm; else la=tcg; fi ;;
      *) la="$ACCEL" ;;
    esac
    printf '=== %s start %s runner=minipc-%s ===\n' "$TEST" "$(date -Iseconds)" "$la" >> "$LIVE_TARGET"
    rc=0
    "$0" "${ORIG_ARGS[@]}" > >(tee "$LOG" | tee -a "$LIVE_TARGET") 2>&1 || rc=$?
  else
    rc=0
    "$0" "${ORIG_ARGS[@]}" > >(tee "$LOG") 2>&1 || rc=$?
  fi
  wait || true
  cp -f "$LOG" "$RESULTS/$TEST-latest.log" 2>/dev/null || true
  exit "$rc"
fi
LOG="$WCOS_RUN_LOG"

USED_ACCEL=""
QEMU_SECS=0
finish() {  # finish <exit code>
  local a="$USED_ACCEL"
  if [ -z "$a" ]; then
    if [ "$ACCEL" = tcg ]; then a=tcg
    elif [ "$ACCEL" = kvm ]; then a=kvm
    elif [ -r /dev/kvm ] && [ -w /dev/kvm ]; then a=kvm
    else a=tcg; fi
  fi
  echo "run-wcos: log: $(_scrub_path "$LOG")"
  echo "WCOS-RUN: test=$TEST accel=$a exit=$1 secs=$QEMU_SECS"
  exit "$1"
}
fail() { echo "run-wcos: ERROR: $1"; finish "${2:-2}"; }

echo "run-wcos: test=$TEST bundle=$BUNDLE results=$RESULTS host=$(hostname) started $(date '+%Y-%m-%d %H:%M:%S %Z')"
[ -z "${WCOS_RUN_LIVE_NOTE:-}" ] || echo "run-wcos: note: $WCOS_RUN_LIVE_NOTE"
[ -d "$BUNDLE" ] || fail "bundle directory $(_scrub_path "$BUNDLE") not found"
command -v qemu-system-x86_64 >/dev/null || fail "qemu-system-x86_64 not installed"
command -v timeout >/dev/null || fail "timeout (coreutils) not installed"

# ---- accelerator
kvm_ok=0; { [ -r /dev/kvm ] && [ -w /dev/kvm ]; } && kvm_ok=1 || true
if [ "$ACCEL" = auto ]; then
  if [ "$kvm_ok" = 1 ]; then USED_ACCEL=kvm; else USED_ACCEL=tcg; fi
  if [ "$kvm_ok" = 1 ]; then kv="usable"; else kv="not usable"; fi
  echo "run-wcos: accel=auto -> $USED_ACCEL (/dev/kvm $kv)"
elif [ "$ACCEL" = kvm ] && [ "$kvm_ok" != 1 ]; then
  fail "--accel kvm requested but /dev/kvm is not usable"
else
  USED_ACCEL="$ACCEL"
fi

# ---- verify bundle
cd "$BUNDLE" || fail "cannot cd to $BUNDLE"
if [ "$SKIP_HASH" = 0 ]; then
  [ -f SHA256SUMS ] || fail "SHA256SUMS missing in $BUNDLE"
  echo "run-wcos: verifying SHA256SUMS in $BUNDLE"
  [ ! -L SHA256SUMS ] && [ ! -p SHA256SUMS ] || fail "SHA256SUMS must be a regular file"
  _reject_unreadable_file "SHA256SUMS" "$BUNDLE/SHA256SUMS"
  for f in bzImage-wcos initramfs.cpio.gz; do
    [ ! -L "$f" ] && [ ! -p "$f" ] && [ -f "$f" ] || fail "$f missing or non-regular in bundle"
    _reject_unreadable_file "$f" "$BUNDLE/$f"
  done
  if [ "$TEST" = wine ]; then
    if [ ! -f rootfs-wine.ext4 ]; then
      [ -f rootfs-wine.ext4.zst ] || fail "neither rootfs-wine.ext4 nor rootfs-wine.ext4.zst in bundle"
      command -v zstd >/dev/null || fail "rootfs-wine.ext4 not unpacked and zstd not installed (apt-get install zstd)"
      if ! grep ' rootfs-wine.ext4.zst$' SHA256SUMS | sha256sum -c --quiet - >/dev/null 2>&1; then
        fail "rootfs-wine.ext4.zst failed SHA-256 verification (or is not listed)"
      fi
      echo "run-wcos: unpacking rootfs-wine.ext4.zst"
      zstd -d -q -f rootfs-wine.ext4.zst -o rootfs-wine.ext4 || fail "zstd decompression failed"
    fi
    grep -q ' rootfs-wine.ext4$' SHA256SUMS || fail "SHA256SUMS has no entry for rootfs-wine.ext4"
  fi
  hrc=0; out="$(sha256sum -c --ignore-missing SHA256SUMS 2>&1)" || hrc=$?
  echo "$out" | sed 's/^/  /'
  [ "$hrc" -eq 0 ] || fail "SHA-256 verification failed; not booting"
else
  echo "run-wcos: WARNING: --skip-hash given; bundle not verified"
fi

# ---- shared QEMU slot: never run beside another QEMU, never kill one.
# Decide from pgrep's OUTPUT, not its exit code: pgrep under WSL has returned 0 with no output.
qemu_others() { QEMU_OTHERS="$(pgrep -a qemu-system 2>/dev/null || true)"; [ -n "$QEMU_OTHERS" ]; }
if qemu_others; then
  if [ "$WAIT_IDLE" -gt 0 ]; then
    echo "run-wcos: another qemu-system process is running; waiting up to ${WAIT_IDLE}s"
    waited=0
    while qemu_others && [ "$waited" -lt "$WAIT_IDLE" ]; do sleep 5; waited=$((waited+5)); done
  fi
  if qemu_others; then
    printf '%s\n' "$QEMU_OTHERS" | cut -c1-160 | sed 's/^/  /'
    fail "another qemu-system process is running on this host; not starting (use --wait-idle SEC to wait)"
  fi
fi

# ---- results disk for wine: a per-run working copy of the clean bundle results.tar (64 MiB,
# as wine-boot-test.sh). The bundle copy is never written, so its SHA256SUMS entry stays valid.
WINE_OUT="$RESULTS/wine-results-$STAMP"
RESULTS_TAR="$RESULTS/$TEST-$STAMP.results.tar"
if [ "$TEST" = wine ]; then
  [ -f "$BUNDLE/results.tar" ] || fail "results.tar missing from bundle $BUNDLE"
  cp --sparse=always "$BUNDLE/results.tar" "$RESULTS_TAR" || fail "cannot copy results.tar to $RESULTS_TAR"
  rm -rf "$WINE_OUT"; mkdir -p "$WINE_OUT"; chmod 700 "$WINE_OUT" 2>/dev/null || true
fi

SERIAL="$RESULTS/$TEST-$STAMP.serial.log"
QARGS=(-machine "q35,accel=$USED_ACCEL" -cpu "$CPU" -smp "$SMP" -m "$MEM" -nic none -nographic -no-reboot)
if [ "$TEST" = boot ]; then
  QARGS+=(-kernel bzImage-wcos -initrd initramfs.cpio.gz -append "console=ttyS0 panic=-1 loglevel=4")
else
  QARGS+=(-snapshot -kernel bzImage-wcos
          -drive file=rootfs-wine.ext4,format=raw,if=virtio
          -drive "file=$RESULTS_TAR,format=raw,if=virtio,snapshot=off"
          -append "console=ttyS0 root=/dev/vda rw rootfstype=ext4 init=/sbin/wcos-guest-init panic=-1 loglevel=4")
fi
printf 'run-wcos: qemu: qemu-system-x86_64'; printf ' %q' "${QARGS[@]}"; printf '\n'
echo "run-wcos: booting test=$TEST accel=$USED_ACCEL cpu=$CPU smp=$SMP mem=$MEM timeout=${TIMEOUT}s"

start=$(date +%s)
qrc=0
timeout "$TIMEOUT" qemu-system-x86_64 "${QARGS[@]}" < /dev/null > "$SERIAL" 2> "$SERIAL.stderr" || qrc=$?
QEMU_SECS=$(( $(date +%s) - start ))

# guest serial console, passed through unchanged (QEMU's own stderr after it, if any)
[ -f "$SERIAL" ] && cat "$SERIAL"
if [ -s "$SERIAL.stderr" ]; then echo "run-wcos: ----- qemu stderr -----"; cat "$SERIAL.stderr"; fi

timed_out=0; [ "$qrc" -eq 124 ] && timed_out=1 || true

pass=0; failed=0
expect() { if grep -aq -- "$1" "$SERIAL" 2>/dev/null; then pass=$((pass+1)); echo "  ok   $2"; else failed=$((failed+1)); echo "  FAIL $2"; fi; }
if [ "$TEST" = boot ]; then
  echo "boot finished in ${QEMU_SECS}s (qemu exit=$qrc), serial log: $SERIAL"
  expect "WCOS-INIT: started on kernel" "WCOS-INIT: started on kernel"
  expect "cpus ${SMP}[[:space:]]*\$" "cpus ${SMP}"
  expect "Hello from a Windows PE executable" "Hello from a Windows PE executable"
  expect "hello_min.exe exit=42" "hello_min.exe exit=42"
  expect "WCOS-BOOT-OK" "WCOS-BOOT-OK"
  grep -a "WCOS-INIT" "$SERIAL" 2>/dev/null | sed 's/^/  | /' || true
  echo "boot-test: $pass passed, $failed failed"
else
  tar -xf "$RESULTS_TAR" -C "$WINE_OUT" 2>/dev/null || true
  echo "qemu exit=$qrc after ${QEMU_SECS}s; serial log: $SERIAL; results: $WINE_OUT"
  expect "WCOS-GUEST: kernel 7.3.9-wcos" "WCOS-GUEST: kernel 7.3.9-wcos"
  expect "WCOS-WINE: wine-10" "WCOS-WINE: wine-10"
  expect "WCOS-WINE: 7zr add rc=0" "WCOS-WINE: 7zr add rc=0"
  expect "WCOS-WINE: 7zr extract rc=0" "WCOS-WINE: 7zr extract rc=0"
  expect "WCOS-WINE: 7zr checksum verify PASS" "WCOS-WINE: 7zr checksum verify PASS"
  expect "WCOS-WINE: done" "WCOS-WINE: done"
  echo "wine-boot-test: $pass passed, $failed failed (${QEMU_SECS}s)"
  grep -aq 'WCOS-WINE: summary' "$SERIAL" 2>/dev/null || echo "run-wcos: WCOS-WINE: summary line NOT FOUND"
fi
[ "$timed_out" = 1 ] && echo "run-wcos: note: QEMU was killed by the ${TIMEOUT}s timeout" || true
echo "run-wcos: accelerator in effect: $USED_ACCEL (cpu $CPU, smp $SMP, mem $MEM); QEMU run ${QEMU_SECS}s"

code=0
if [ "$timed_out" = 1 ]; then code=3
elif [ "$failed" -gt 0 ]; then
  code=1
  if [ ! -s "$SERIAL" ] && [ "$qrc" -ne 0 ]; then code=4; fi
fi
finish "$code"
