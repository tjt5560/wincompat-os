#!/usr/bin/env bash
# Fast offline unit tests for kernel/preview/package-vm-preview.sh and run-wcos-vm.sh.
# Runs entirely as a normal user (no sudo, no KVM, no network).
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PREV="$(cd "$HERE/.." && pwd)"
PKG="$PREV/package-vm-preview.sh"
RUN="$PREV/run-wcos-vm.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass=0; fail=0
check() {
  local name="$1"; shift
  if "$@"; then pass=$((pass+1)); echo "  ok   $name"; else fail=$((fail+1)); echo "  FAIL $name"; fi
}

# 1. Syntax & shellcheck
check "bash -n package-vm-preview.sh" bash -n "$PKG"
check "bash -n run-wcos-vm.sh" bash -n "$RUN"
if command -v shellcheck >/dev/null 2>&1; then
  check "shellcheck package-vm-preview.sh" shellcheck "$PKG"
  check "shellcheck run-wcos-vm.sh" shellcheck "$RUN"
fi

# 2. Build a tiny synthetic 4 MB raw image and package it twice with the same SOURCE_DATE_EPOCH
IMG="$TMP/fake-wcos.img"
python3 - "$IMG" <<'PYEOF'
import sys
with open(sys.argv[1], "wb") as f:
    f.write(b"WCOS-TEST-IMG" + b"\x00" * (4 * 1024 * 1024 - 13))
PYEOF

OUT1="$TMP/out1"
OUT2="$TMP/out2"
SOURCE_DATE_EPOCH=1700000000 "$PKG" --variant systemd --image "$IMG" --out-dir "$OUT1" --version 0.0.1-test --compress gz >/dev/null
RC1=$?
SOURCE_DATE_EPOCH=1700000000 "$PKG" --variant systemd --image "$IMG" --out-dir "$OUT2" --version 0.0.1-test --compress gz >/dev/null
RC2=$?
check "first packaging run succeeds" test "$RC1" -eq 0
check "second packaging run succeeds" test "$RC2" -eq 0

B1="$OUT1/wcos-vm-preview-systemd-0.0.1-test"
B2="$OUT2/wcos-vm-preview-systemd-0.0.1-test"
A1="$OUT1/wcos-vm-preview-systemd-0.0.1-test.tar.gz"
A2="$OUT2/wcos-vm-preview-systemd-0.0.1-test.tar.gz"

check "bundle contains qcow2, launcher, README, MANIFEST, SHA256SUMS" \
  test -f "$B1/wcos-systemd.qcow2" -a -x "$B1/run-wcos-vm.sh" -a -f "$B1/README.md" -a -f "$B1/MANIFEST.json" -a -f "$B1/SHA256SUMS"
check "SHA256SUMS verifies cleanly" bash -c "cd '$B1' && sha256sum -c --quiet SHA256SUMS"
check "archive .sha256 verifies cleanly" bash -c "cd '$OUT1' && sha256sum -c --quiet '$(basename "$A1").sha256'"
check "reproducible SHA256SUMS across runs" cmp -s "$B1/SHA256SUMS" "$B2/SHA256SUMS"
check "reproducible MANIFEST.json across runs" cmp -s "$B1/MANIFEST.json" "$B2/MANIFEST.json"
check "reproducible tar.gz archive across runs" cmp -s "$A1" "$A2"
check "--verify passes on valid bundle" "$PKG" --verify "$B1" >/dev/null

# 3. Tamper detection: modify README.md in B2 and confirm --verify fails
printf '\ntampered\n' >> "$B2/README.md"
if "$PKG" --verify "$B2" >/dev/null 2>&1; then
  check "--verify rejects tampered bundle" false
else
  check "--verify rejects tampered bundle" true
fi

# 4. Test run-wcos-vm.sh inside the unpacked bundle under a restricted PATH (no sudo)
SAFEBIN="$TMP/safebin"
mkdir -p "$SAFEBIN" "$TMP/ovmf"
: > "$TMP/ovmf/code.fd"
: > "$TMP/ovmf/vars.fd"
for cmd in bash sh env dirname basename realpath mkdir rm cp mv cat sed grep sha256sum mktemp timeout qemu-img; do
  p="$(command -v "$cmd" 2>/dev/null || true)"
  [ -n "$p" ] && ln -sf "$p" "$SAFEBIN/$cmd"
done
cat <<'STUB' > "$SAFEBIN/qemu-system-x86_64"
#!/usr/bin/env sh
echo "FAKE-QEMU-ARGS: $*"
exit 0
STUB
chmod +x "$SAFEBIN/qemu-system-x86_64"

BASE_SHA_BEFORE="$(sha256sum "$B1/wcos-systemd.qcow2" | cut -d' ' -f1)"
CHK_OUT="$(env -i PATH="$SAFEBIN" OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$B1/run-wcos-vm.sh" --check 2>&1)"
CHK_RC=$?
check "run-wcos-vm.sh --check passes without sudo" test "$CHK_RC" -eq 0
check "run-wcos-vm.sh --check prints OK" grep -q "wcos-vm-check: OK" <<< "$CHK_OUT"

BOOT_OUT="$(env -i PATH="$SAFEBIN" TMPDIR="$TMP" OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$B1/run-wcos-vm.sh" --accel tcg 2>&1)"
BOOT_RC=$?
BASE_SHA_AFTER="$(sha256sum "$B1/wcos-systemd.qcow2" | cut -d' ' -f1)"
check "run-wcos-vm.sh boots via overlay without sudo" test "$BOOT_RC" -eq 0
check "run-wcos-vm.sh uses overlay.qcow2" grep -q "overlay.qcow2" <<< "$BOOT_OUT"
check "base qcow2 image is untouched after run" test "$BASE_SHA_BEFORE" = "$BASE_SHA_AFTER"

# Tampered bundle must be rejected by run-wcos-vm.sh --check
if env -i PATH="$SAFEBIN" OVMF_CODE="$TMP/ovmf/code.fd" OVMF_VARS="$TMP/ovmf/vars.fd" "$B2/run-wcos-vm.sh" --check >/dev/null 2>&1; then
  check "run-wcos-vm.sh rejects tampered SHA256SUMS" false
else
  check "run-wcos-vm.sh rejects tampered SHA256SUMS" true
fi

echo "test_package_vm_preview: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
