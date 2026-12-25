#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Fast offline unit tests verifying that ab-rollback-test.sh and wine-boot-test.sh
# run without sudo or mmdebstrap when prebuilt images are present, and cleanly SKIP
# (exit 77) when images are missing and sudo/mmdebstrap are unavailable.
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
ROOT="$(cd "$HERE/../../.." && pwd)"
AB_SCRIPT="$ROOT/kernel/systemd-image/ab-rollback-test.sh"
WINE_SCRIPT="$ROOT/kernel/boot/wine-boot-test.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

pass=0; fail=0
check() {
  local name="$1"; shift
  if "$@"; then pass=$((pass+1)); echo "  ok   $name"; else fail=$((fail+1)); echo "  FAIL $name"; fi
}

# Build a minimal PATH containing standard coreutils + fake qemu, but NO sudo and NO mmdebstrap.
SAFEBIN="$TMP/safebin"
mkdir -p "$SAFEBIN"
for cmd in bash sh env dirname basename mkdir rm cp mv cat tr grep sed head tail cut sort date truncate tar timeout mktemp touch chmod uname; do
  p="$(command -v "$cmd" 2>/dev/null || true)"
  [ -n "$p" ] && ln -sf "$p" "$SAFEBIN/$cmd"
done

# 1. Syntax & shellcheck
check "bash -n ab-rollback-test.sh" bash -n "$AB_SCRIPT"
check "bash -n wine-boot-test.sh" bash -n "$WINE_SCRIPT"
if command -v shellcheck >/dev/null 2>&1; then
  check "shellcheck ab-rollback-test.sh" shellcheck "$AB_SCRIPT"
  check "shellcheck wine-boot-test.sh" shellcheck "$WINE_SCRIPT"
fi

# 2. ab-rollback-test.sh: copy into temp dir with stub run-uefi-qemu.sh
AB_DIR="$TMP/ab"
mkdir -p "$AB_DIR/work" "$TMP/ovmf"
cp "$AB_SCRIPT" "$AB_DIR/ab-rollback-test.sh"
chmod u+x "$AB_DIR/ab-rollback-test.sh"
: > "$TMP/ovmf/code.fd"
: > "$TMP/ovmf/vars.fd"
: > "$AB_DIR/work/wcos-systemd-abtest-bootcheck.img"
: > "$AB_DIR/work/wcos-systemd-abtest-watchdog.img"

cat <<'STUB' > "$SAFEBIN/qemu-system-x86_64"
#!/usr/bin/env sh
cat <<'OUT'
WCOS-GUEST: kernel 7.3.9-wcos, 4 cpus, 2909 MB
WCOS-WINE: wine-10.0 (fake)
WCOS-WINE: 7zr add rc=0 (1s)
WCOS-WINE: 7zr extract rc=0 (1s)
WCOS-WINE: 7zr checksum verify PASS
WCOS-WINE: done
OUT
exit 0
STUB
cat <<'STUB' > "$SAFEBIN/qemu-img"
#!/usr/bin/env sh
exit 0
STUB
chmod u+x "$SAFEBIN/qemu-system-x86_64" "$SAFEBIN/qemu-img"

cat <<'STUB' > "$AB_DIR/run-uefi-qemu.sh"
#!/usr/bin/env sh
img="$1"
case "$img" in
  *bootcheck*)
    cat <<'LOG' > "$QEMU_LOG"
BdsDxe: starting
WCOS-BOOTCHECK: FAIL forced by wcos.abtest=bootcheck
WCOS-AB: boot not complete, rebooting
BdsDxe: starting
WCOS-BOOTCHECK: FAIL forced by wcos.abtest=bootcheck
WCOS-AB: boot not complete, rebooting
BdsDxe: starting
WCOS-BOOTCHECK: FAIL forced by wcos.abtest=bootcheck
WCOS-AB: boot not complete, rebooting
BdsDxe: starting
WCOS-SELFTEST: boot-assessment entry=wcos-b+3-0.conf boot-complete=active bless=good
WCOS-SELFTEST: loader-entries=wcos-a+0-3.conf wcos-b.conf
WCOS-AB: boot complete on entry wcos-b
reboot: Power down
LOG
    ;;
  *watchdog*)
    cat <<'LOG' > "$QEMU_LOG"
BdsDxe: starting
WCOS-BOOTCHECK: freezing PID 1
BdsDxe: starting
WCOS-BOOTCHECK: freezing PID 1
BdsDxe: starting
WCOS-BOOTCHECK: freezing PID 1
BdsDxe: starting
WCOS-SELFTEST: boot-assessment entry=wcos-b+3-0.conf boot-complete=active bless=good
WCOS-SELFTEST: loader-entries=wcos-a+0-3.conf wcos-b.conf
WCOS-AB: boot complete on entry wcos-b
reboot: Power down
LOG
    ;;
esac
exit 0
STUB
chmod u+x "$AB_DIR/run-uefi-qemu.sh"

# Case A: MODE=bootcheck with prebuilt image and NO sudo/mmdebstrap in PATH
RC_BC=0; OUT_BC="$(env -i PATH="$SAFEBIN" MODE=bootcheck OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$AB_DIR/ab-rollback-test.sh" 2>&1)" || RC_BC=$?
check "ab-rollback bootcheck passes without sudo/mmdebstrap" test "$RC_BC" -eq 0
check "ab-rollback bootcheck logs prebuilt image use" grep -q "using prebuilt image" <<< "$OUT_BC"
check "ab-rollback bootcheck summary 10/0" grep -q "ab-rollback-test: 10 passed, 0 failed" <<< "$OUT_BC"

# Case B: MODE=watchdog with prebuilt image and NO sudo/mmdebstrap in PATH
RC_WD=0; OUT_WD="$(env -i PATH="$SAFEBIN" MODE=watchdog OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$AB_DIR/ab-rollback-test.sh" 2>&1)" || RC_WD=$?
check "ab-rollback watchdog passes without sudo/mmdebstrap" test "$RC_WD" -eq 0
check "ab-rollback watchdog summary 9/0" grep -q "ab-rollback-test: 9 passed, 0 failed" <<< "$OUT_WD"

# Case C: missing prebuilt image + no sudo -> SKIP (exit 77)
: > "$TMP/fake-bzImage"
RC_MISS=0; OUT_MISS="$(env -i PATH="$SAFEBIN" MODE=bootcheck KERNEL="$TMP/fake-bzImage" ABTEST_IMG="$TMP/does-not-exist.img" OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$AB_DIR/ab-rollback-test.sh" 2>&1)" || RC_MISS=$?
check "ab-rollback missing image without sudo skips (exit 77)" test "$RC_MISS" -eq 77
check "ab-rollback missing image prints SKIP:" grep -q "^SKIP:" <<< "$OUT_MISS"

# Case D: AB_REBUILD=1 + no sudo -> SKIP (exit 77)
RC_REB=0; OUT_REB="$(env -i PATH="$SAFEBIN" MODE=bootcheck AB_REBUILD=1 KERNEL="$TMP/fake-bzImage" OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$AB_DIR/ab-rollback-test.sh" 2>&1)" || RC_REB=$?
check "ab-rollback AB_REBUILD=1 without sudo skips (exit 77)" test "$RC_REB" -eq 77
check "ab-rollback AB_REBUILD=1 prints SKIP:" grep -q "^SKIP:" <<< "$OUT_REB"

# 3. wine-boot-test.sh: copy into temp dir with fake kernel + prebuilt image
WINE_DIR="$TMP/wine"
mkdir -p "$WINE_DIR/work"
cp "$WINE_SCRIPT" "$WINE_DIR/wine-boot-test.sh"
chmod u+x "$WINE_DIR/wine-boot-test.sh"
: > "$WINE_DIR/work/bzImage-wcos"
: > "$WINE_DIR/work/rootfs-wine.ext4"

RC_WINE=0; OUT_WINE="$(env -i PATH="$SAFEBIN" "$WINE_DIR/wine-boot-test.sh" "$WINE_DIR/work/bzImage-wcos" 2>&1)" || RC_WINE=$?
check "wine-boot-test passes with prebuilt image and no sudo/mmdebstrap" test "$RC_WINE" -eq 0
check "wine-boot-test summary 6/0" grep -q "wine-boot-test: 6 passed, 0 failed" <<< "$OUT_WINE"

RC_WMISS=0; OUT_WMISS="$(env -i PATH="$SAFEBIN" WINE_IMG="$TMP/missing-rootfs.ext4" "$WINE_DIR/wine-boot-test.sh" "$WINE_DIR/work/bzImage-wcos" 2>&1)" || RC_WMISS=$?
check "wine-boot-test missing image without sudo skips (exit 77)" test "$RC_WMISS" -eq 77
check "wine-boot-test missing image prints SKIP:" grep -q "^SKIP:" <<< "$OUT_WMISS"

echo "test_nonroot_prebuilt: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
