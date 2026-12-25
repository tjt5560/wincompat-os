#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Unit test for the read-only Wine prefix template scripts and runtime copy/fallback logic
# (no sudo or QEMU needed).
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
BOOT="$(cd "$HERE/.." && pwd)"
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  ok   $1"; }
bad() { fail=$((fail+1)); echo "  FAIL $1${2:+ ($2)}"; }

bash -n "$BOOT/build-wine-prefix-template.sh" && ok "bash -n build-wine-prefix-template.sh" || bad "bash -n build-wine-prefix-template.sh"
bash -n "$BOOT/build-rootfs.sh"               && ok "bash -n build-rootfs.sh"               || bad "bash -n build-rootfs.sh"
sh -n   "$BOOT/guest/wcos-wine-tests.sh"      && ok "sh -n wcos-wine-tests.sh"              || bad "sh -n wcos-wine-tests.sh"
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck "$BOOT/build-wine-prefix-template.sh" && ok "shellcheck build-wine-prefix-template.sh" || bad "shellcheck build-wine-prefix-template.sh"
fi

grep -q 'build-wine-prefix-template.sh' "$BOOT/build-rootfs.sh" \
  && ok "build-rootfs.sh invokes build-wine-prefix-template.sh" \
  || bad "build-rootfs.sh missing build-wine-prefix-template.sh"

# Extract and exercise the runtime template-copy / fallback snippet from wcos-wine-tests.sh
T="$(mktemp -d)"
trap 'chmod -R u+w "$T/tpl" 2>/dev/null || true; rm -rf "$T"' EXIT INT TERM
BIN="$T/bin"; mkdir -p "$BIN" "$T/results" "$T/tpl/dosdevices" "$T/tpl/drive_c/windows/system32"

cat > "$BIN/wine" <<'EOF'
#!/usr/bin/env sh
echo "wine-10.0 (Test)"
EOF
cat > "$BIN/wineboot" <<'EOF'
#!/usr/bin/env sh
echo "WINEBOOT_CALLED" >> "$MARKER"
mkdir -p "$WINEPREFIX"
echo "fallback" > "$WINEPREFIX/system.reg"
exit 0
EOF
cat > "$BIN/wineserver" <<'EOF'
#!/usr/bin/env sh
exit 0
EOF
chmod u+x "$BIN/wine" "$BIN/wineboot" "$BIN/wineserver"

# Populate a read-only template with a symlink to / (like dosdevices/z:)
printf 'wine-10.0 (Test)\n' > "$T/tpl/.wcos-template-version"
printf '1700000000\n'       > "$T/tpl/.update-timestamp"
printf 'REG\n'              > "$T/tpl/system.reg"
ln -s / "$T/tpl/dosdevices/z:"
chmod -R a+rX,a-w "$T/tpl"

# Helper that runs just the prefix-setup block from wcos-wine-tests.sh
run_block() {
  local mode="$1" pfx="$2" tpl="$3" extra="$4"
  MARKER="$T/marker.$mode"; rm -f "$MARKER"
  PATH="$BIN:$PATH" MARKER="$MARKER" WINEPREFIX="$pfx" WCOS_WINE_TEMPLATE="$tpl" R="$T/results" \
    sh -c "
      t0() { S=\$(date +%s); }
      el() { echo \"\$(( \$(date +%s) - S ))s\"; }
      t1() { echo \"WCOS-WINE: \$1 (\$(el))\"; }
      check() { :; }
      summary() { :; }
      $extra
      $(sed -n '/^TPL=/,/^if \[ "\$rc" -ne 0 \]/p' "$BOOT/guest/wcos-wine-tests.sh" | sed '$d')
    "
}

# Case 1: matching version -> copies template without calling wineboot, prefix is 0700 and writable
out1="$(run_block match "$T/pfx1" "$T/tpl" "" || true)"
grep -q "WCOS-WINE: wineboot rc=0 (template copy, wine-10.0 (Test))" <<<"$out1" \
  && ok "matching version uses template copy" || bad "matching version output" "$out1"
[ ! -e "$T/marker.match" ] \
  && ok "matching version does not invoke wineboot" || bad "wineboot was invoked"
[ "$(stat -c %a "$T/pfx1")" = "700" ] \
  && ok "copied prefix has mode 0700" || bad "prefix mode" "$(stat -c %a "$T/pfx1")"
[ -w "$T/pfx1/system.reg" ] && [ -L "$T/pfx1/dosdevices/z:" ] \
  && ok "copied prefix is writable and preserves symlinks" || bad "copied prefix state"

# Case 2: mismatched version -> falls back to wineboot -i
mkdir -p "$T/tpl-old"
printf 'wine-9.0 (Old)\n' > "$T/tpl-old/.wcos-template-version"
printf 'REG\n'            > "$T/tpl-old/system.reg"
out2="$(run_block mismatch "$T/pfx2" "$T/tpl-old" "" || true)"
[ -e "$T/marker.mismatch" ] && grep -q "WCOS-WINE: wineboot rc=0 (" <<<"$out2" \
  && ok "version mismatch falls back to wineboot -i" || bad "mismatch fallback" "$out2"

# Case 3: missing template -> falls back to wineboot -i
out3="$(run_block missing "$T/pfx3" "$T/does-not-exist" "" || true)"
[ -e "$T/marker.missing" ] && grep -q "WCOS-WINE: wineboot rc=0 (" <<<"$out3" \
  && ok "missing template falls back to wineboot -i" || bad "missing fallback" "$out3"

# Restore write perms on $T/tpl before cleanup
chmod -R u+w "$T/tpl"
echo "test-wine-prefix-template: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
