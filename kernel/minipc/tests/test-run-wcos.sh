#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# No-QEMU test for kernel/minipc/run-wcos.sh. A fake qemu-system-x86_64 and a fake pgrep are put on
# PATH, so no emulator is ever started. Checks:
#   1. the QEMU guard decides from pgrep's OUTPUT: exit 0 with empty output runs, any output refuses
#   2. the wine run never writes into the bundle (results.tar hash unchanged, SHA256SUMS still valid);
#      QEMU is given a per-run working copy in the results dir and results are extracted from it
#   3. live log: appended (header + console output), never created when absent, never recreated, "none" skips it
#   4. bash -n passes
set -euo pipefail
IFS=$'\n\t'
umask 077

_reject_unsafe_path() {
  local label="$1" p="$2"
  if [ -z "$p" ] || [[ "$p" =~ ^[[:space:]]+$ ]]; then
    echo "error: ${label} must not be empty or whitespace" >&2; exit 2
  fi
  if [[ "$p" == *[[:cntrl:]]* ]]; then
    echo "error: refusing control character in ${label}" >&2; exit 2
  fi
  if [[ "$p" == *".."* ]]; then
    echo "error: refusing parent traversal in ${label}: $p" >&2; exit 2
  fi
  case "$p" in
    /dev|/dev/*|/proc|/proc/*|/sys|/sys/*)
      echo "error: refusing pseudo-filesystem path in ${label}: $p" >&2; exit 2 ;;
  esac
  if [ -L "$p" ]; then
    echo "error: refusing symlink in ${label}: $p" >&2; exit 2
  fi
  if [ -p "$p" ] || [ -S "$p" ] || [ -b "$p" ] || [ -c "$p" ]; then
    echo "error: refusing special file in ${label}: $p" >&2; exit 2
  fi
  local cur="$p"
  while [ "$cur" != "/" ] && [ "$cur" != "." ] && [ -n "$cur" ]; do
    cur="$(dirname "$cur")"
    if [ -L "$cur" ]; then
      echo "error: refusing symlinked ancestor in ${label}: $cur" >&2; exit 2
    fi
  done
}

if [ "$#" -gt 0 ]; then
  echo "error: unexpected CLI argument(s): $*" >&2
  exit 2
fi
if [ -n "${TMPDIR+x}" ]; then
  _reject_unsafe_path "TMPDIR" "$TMPDIR"
fi

HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="$HERE/../run-wcos.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT INT TERM
pass=0; failn=0
ok()   { pass=$((pass+1)); echo "  ok   $1"; }
bad()  { failn=$((failn+1)); echo "  FAIL $1"; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# ---- fake bin dir
FB="$T/fakebin"; mkdir -p "$FB"
cat > "$FB/pgrep" <<'EOF'
#!/bin/sh
# exit code 0 always (as pgrep under WSL did); output only when FAKE_PGREP_OUT is set
[ -n "${FAKE_PGREP_OUT:-}" ] && echo "$FAKE_PGREP_OUT"
exit 0
EOF
cat > "$FB/qemu-system-x86_64" <<'EOF'
#!/bin/bash
echo "$*" >> "$FAKE_QEMU_CALLS"
tarfile=""
for a in "$@"; do case "$a" in file=*results.tar,*) tarfile="${a#file=}"; tarfile="${tarfile%%,*}";; esac; done
echo "WCOS-INIT: started on kernel 7.3.9-wcos"
echo "WCOS-INIT: memory 400000 kB, cpus 4"
if [ -n "$tarfile" ]; then
  echo "WCOS-GUEST: kernel 7.3.9-wcos"; echo "WCOS-WINE: wine-10.0"
  echo "WCOS-WINE: 7zr add rc=0"; echo "WCOS-WINE: 7zr extract rc=0"
  echo "WCOS-WINE: 7zr checksum verify PASS"; echo "WCOS-WINE: summary x"; echo "WCOS-WINE: done"
  d="$(mktemp -d)"; echo "guest result" > "$d/guest.txt"; tar -cf "$tarfile" -C "$d" guest.txt; rm -rf "$d"
else
  echo "Hello from a Windows PE executable"; echo "WCOS-INIT: hello_min.exe exit=42 (via binfmt_misc)"; echo "WCOS-BOOT-OK"
fi
exit 0
EOF
chmod u+x "$FB/pgrep" "$FB/qemu-system-x86_64"
export FAKE_QEMU_CALLS="$T/qemu-calls"; : > "$FAKE_QEMU_CALLS"

# ---- fake bundle
B="$T/bundle"; mkdir -p "$B"
for f in bzImage-wcos initramfs.cpio.gz rootfs-wine.ext4; do head -c 4096 /dev/urandom > "$B/$f"; done
head -c 1048576 /dev/zero > "$B/results.tar"
(cd "$B" && sha256sum bzImage-wcos initramfs.cpio.gz rootfs-wine.ext4 results.tar > SHA256SUMS)
bundle_hash() { (cd "$B" && sha256sum -- * | sha256sum | cut -d' ' -f1); }
H0="$(bundle_hash)"
R="$T/results"
run() { PATH="$FB:$PATH" "$SCRIPT" --bundle "$B" --results "$R" --accel tcg --smp 4 "$@"; }

echo "[bash -n / syntax]"
check "bash -n run-wcos.sh" 'bash -n "$SCRIPT"'

echo "[guard: decided by pgrep output, not exit code]"
rc=0; FAKE_PGREP_OUT="" run --test boot --live-log none > "$T/o1" 2>&1 || rc=$?
check "pgrep rc=0 with empty output -> run proceeds (exit 0)" '[ "$rc" -eq 0 ]'
check "  qemu was invoked once" '[ "$(wc -l < "$FAKE_QEMU_CALLS")" -eq 1 ]'
check "  boot-test: 5 passed, 0 failed" 'grep -q "boot-test: 5 passed, 0 failed" "$T/o1"'
rc=0; FAKE_PGREP_OUT="4242 qemu-system-x86_64 -m 1G -kernel other" run --test boot --live-log none > "$T/o2" 2>&1 || rc=$?
check "pgrep output present -> refused with exit 2" '[ "$rc" -eq 2 ]'
check "  refusal message and the other process listed" 'grep -q "another qemu-system process is running" "$T/o2" && grep -q "4242 qemu-system-x86_64" "$T/o2"'
check "  qemu not invoked again" '[ "$(wc -l < "$FAKE_QEMU_CALLS")" -eq 1 ]'
check "  trailer WCOS-RUN ... exit=2" 'grep -q "^WCOS-RUN: test=boot accel=tcg exit=2" "$T/o2"'

echo "[wine: bundle results.tar is never written]"
sleep 1  # distinct STAMP
rc=0; FAKE_PGREP_OUT="" run --test wine --live-log none > "$T/o3" 2>&1 || rc=$?
check "wine run exits 0" '[ "$rc" -eq 0 ]'
check "bundle unchanged (all files, incl. results.tar)" '[ "$(bundle_hash)" = "$H0" ]'
check "bundle SHA256SUMS still verify" '(cd "$B" && sha256sum -c --quiet SHA256SUMS >/dev/null 2>&1)'
WT="$(ls "$R"/wine-*.results.tar 2>/dev/null | head -1 || true)"
check "per-run working copy <results>/wine-<stamp>.results.tar exists" '[ -n "$WT" ]'
check "  QEMU was given the working copy, not the bundle file" 'grep -q "file=$WT," "$FAKE_QEMU_CALLS" && ! grep -q "file=$B/results.tar" "$FAKE_QEMU_CALLS"'
check "  guest results extracted from the working copy" 'grep -rq "guest result" "$R"/wine-results-*/guest.txt'
check "  wine-boot-test: 6 passed, 0 failed" 'grep -q "wine-boot-test: 6 passed, 0 failed" "$T/o3"'

echo "[live log: append only, never create]"
LL="$T/live.log"; printf 'pre-existing line\n' > "$LL"; INO0="$(stat -c %i "$LL")"
sleep 1
rc=0; FAKE_PGREP_OUT="" run --test boot --live-log "$LL" > "$T/o4" 2>&1 || rc=$?
check "boot with live log exits 0" '[ "$rc" -eq 0 ]'
check "first line preserved (not truncated)" '[ "$(head -1 "$LL")" = "pre-existing line" ]'
check "header appended: === boot start <ISO-8601 with offset> runner=minipc-tcg ===" 'sed -n 2p "$LL" | grep -Eq "^=== boot start [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[+-][0-9]{2}:[0-9]{2} runner=minipc-tcg ===$"'
check "console output teed into it (guest lines and WCOS-RUN trailer)" 'grep -q "WCOS-INIT: started on kernel" "$LL" && grep -q "^WCOS-RUN: test=boot accel=tcg exit=0" "$LL"'
check "same file, not recreated (inode unchanged)" '[ "$(stat -c %i "$LL")" = "$INO0" ]'
sleep 1
FAKE_PGREP_OUT="" run --test boot --live-log "$LL" > "$T/o5" 2>&1 || true
check "second run appends a second header" '[ "$(grep -c "^=== boot start " "$LL")" -eq 2 ]'
ABSENT="$T/nologs/live.log"
sleep 1
rc=0; FAKE_PGREP_OUT="" run --test boot --live-log "$ABSENT" > "$T/o6" 2>&1 || rc=$?
check "absent live log: run still passes" '[ "$rc" -eq 0 ]'
check "  not created (file and directory)" '[ ! -e "$ABSENT" ] && [ ! -e "$T/nologs" ]'
check "  note printed" 'grep -q "does not exist or is not writable; skipping it (not creating it)" "$T/o6"'
BEFORE="$(sha256sum "$LL" | cut -d' ' -f1)"; sleep 1
FAKE_PGREP_OUT="" run --test boot --live-log none > "$T/o7" 2>&1 || true
check "--live-log none leaves an existing file untouched" '[ "$(sha256sum "$LL" | cut -d" " -f1)" = "$BEFORE" ]'

echo "test-run-wcos: $pass passed, $failn failed"
[ "$failn" -eq 0 ]
