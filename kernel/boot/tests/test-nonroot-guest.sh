#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Static + local checks for the non-root Wine guest (Phase 1 exit 2). No QEMU, no sudo.
# 1) guest init drops to wcos-app with setpriv; 2) the test script prints the Testing contract line
# and no longer hard-codes /root; 3) the root-side binfmt_misc FIFO server and the test's bm_write
# client talk correctly (run against a temporary directory instead of /proc/sys/fs/binfmt_misc);
# 4) install-guest.sh uses the same uid as the systemd image's sysusers file (when present).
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
if [ -n "${TESTS_OVERRIDE+x}" ]; then
  _reject_unsafe_path "TESTS_OVERRIDE" "$TESTS_OVERRIDE"
fi

HERE="$(cd "$(dirname "$0")/.." && pwd)"
INIT="$HERE/guest/wcos-guest-init"
TESTS="${TESTS_OVERRIDE:-$HERE/guest/wcos-wine-tests.sh}"
INST="$HERE/install-guest.sh"
P=0; F=0
ok() { P=$((P+1)); echo "  ok   $1"; }
no() { F=$((F+1)); echo "  FAIL $1"; }
t() { if eval "$2"; then ok "$1"; else no "$1"; fi; }

t "init runs the tests via setpriv as wcos-app" "grep -q 'setpriv --reuid=\"\$APP_USER\" --regid=\"\$APP_USER\" --init-groups' '$INIT' && grep -Eq '^APP_USER=wcos-app([[:space:]]*;|$)' '$INIT' && grep -q 'APP_HOME=/var/lib/wcos-app' '$INIT'"
t "init chowns /results to the app account" "grep -q 'chown \"\$APP_USER:\$APP_USER\" /results' '$INIT'"
t "tests script no longer hard-codes /root" "! grep -q 'HOME=/root\|WINEPREFIX=/root' '$TESTS'"
t "tests script prints PHASE1-NONROOT PASS/FAIL" "grep -q 'echo \"PHASE1-NONROOT: uid \$U PASS\"' '$TESTS' && grep -q 'echo \"PHASE1-NONROOT: uid 0 FAIL\"' '$TESTS'"
t "PHASE1 line comes before the first check" "[ \$(grep -n 'PHASE1-NONROOT: uid \$U PASS' '$TESTS' | cut -d: -f1) -lt \$(grep -n '^check disk-space' '$TESTS' | head -1 | cut -d: -f1) ]"
t "summary format unchanged" "grep -q 'echo \"WCOS-WINE: summary \$P passed, \$F failed' '$TESTS'"
t "no direct writes to binfmt_misc control files left" "! grep -Eq '> *\\\$BM/(register|wine|wcos-pe)' '$TESTS'"

# contract line evaluated for both cases
for u in 1001 0; do
  out=$(U=$u sh -c "$(grep '^if \[ "\$U" -ne 0 \]' "$TESTS")" || true)
  want="PHASE1-NONROOT: uid $u PASS"; [ "$u" = 0 ] && want="PHASE1-NONROOT: uid 0 FAIL"
  t "contract line for uid $u" "[ \"$out\" = \"$want\" ]"
done

# FIFO protocol, against a temp dir
SRV=""
TMP="$(mktemp -d)"
trap 'if [ -n "$SRV" ]; then kill "$SRV" 2>/dev/null || true; fi; rm -rf "$TMP"' EXIT INT TERM
mkdir -p "$TMP/bm" "$TMP/run"; mkfifo "$TMP/run/bm.req" "$TMP/run/bm.ack"
: > "$TMP/bm/register"; : > "$TMP/bm/wine"; : > "$TMP/bm/wcos-pe"
# loop body only (drop the "(" and ") &" lines), so $SRV is the loop itself and the trap stops it
sed -n '/^  ($/,/^  ) &$/p' "$INIT" | sed '1d;$d' | sed "s#/run/wcos#$TMP/run#g" > "$TMP/server.sh"
BMDIR="$TMP/bm" sh "$TMP/server.sh" & SRV=$!
{ echo "BM=$TMP/bm"; sed -n '/^bm_write() {/,/^}/p' "$TESTS" | sed "s#/run/wcos#$TMP/run#g; s#\[ \"\$(id -u)\" -eq 0 \] ||##"; } > "$TMP/client.sh"
# shellcheck disable=SC1091
. "$TMP/client.sh"
r1=0; bm_write register ':wine:M::MZ::/usr/bin/wine:' || r1=$?
t "allowed registration is written (rc 0)" "[ $r1 = 0 ] && grep -qx ':wine:M::MZ::/usr/bin/wine:' '$TMP/bm/register'"
r2=0; bm_write wine 0 || r2=$?
t "allowed toggle is written (rc 0)" "[ $r2 = 0 ] && grep -qx 0 '$TMP/bm/wine'"
r3=0; bm_write register ':evil:M::MZ::/tmp/x:' || r3=$?
t "other registrations are refused" "[ $r3 != 0 ] && ! grep -q evil '$TMP/bm/register'"
r4=0; bm_write status -1 || r4=$?
t "other control files are refused" "[ $r4 != 0 ] && [ ! -e '$TMP/bm/status' ]"
r5=0; bm_write wcos-pe -1 || r5=$?
t "entry removal is written (rc 0)" "[ $r5 = 0 ] && grep -qx -- -1 '$TMP/bm/wcos-pe'"

SYS="$HERE/../systemd-image/guest/wcos-app.sysusers.conf"
if [ -f "$SYS" ]; then
  t "same uid in install-guest.sh and sysusers" "grep -q '^APP_USER=wcos-app; APP_ID=1001;' '$INST' && grep -Eq '^u wcos-app 1001(:1001)? ' '$SYS'"
else
  t "install-guest.sh uses uid 1001" "grep -q '^APP_USER=wcos-app; APP_ID=1001;' '$INST'"
fi
echo "test-nonroot-guest: $P passed, $F failed"
[ "$F" -eq 0 ]
